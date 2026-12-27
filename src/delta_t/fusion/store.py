# SPDX-License-Identifier: Apache-2.0
"""SQLite WAL-backed Fusion Center ledger, threshold counter & immutable v1->v2+ revision engine."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import sys
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..batch import parse_scanner_report
from ..calculator import assess_vulnerability
from ..html_report import validate_no_symlink_ancestors
from ..intel import fetch_epss_batch, load_kev_index
from ..model import AuditEntry
from ..repo_intel import RepoTelemetry, collect_repo_telemetry
from .chains import (
    SSVC_RANK,
    TEMPO_RANK,
    CandidateChain,
    SubmissionRecord,
    classify_chain_roles,
    discover_candidate_chains,
    normalize_target_hierarchy,
)
from .dotenv import (
    _resolve_llm_provider,
    load_dotenv,
    prompt_llm_credentials_interactive,
)
from .http_security import (
    _MAX_SCANNER_REPORT_BYTES,
    _safe_write_report_json,
    _slug,
    _utc_now,
    _validate_submission_id,
    default_fusion_db_path,
)
from .llm import (
    EscalationEvent,
    FusionRunResult,
    IngestResult,
    ScannerIngestResult,
    send_escalation_webhook,
    verify_chain_with_llm,
)

def _pkg_collect_repo_telemetry(*args: Any, **kwargs: Any) -> Any:
    pkg = sys.modules.get("delta_t.fusion")
    fn = getattr(pkg, "collect_repo_telemetry", collect_repo_telemetry) if pkg is not None else collect_repo_telemetry
    return fn(*args, **kwargs)

def _pkg_fetch_epss_batch(*args: Any, **kwargs: Any) -> Any:
    pkg = sys.modules.get("delta_t.fusion")
    fn = getattr(pkg, "fetch_epss_batch", fetch_epss_batch) if pkg is not None else fetch_epss_batch
    return fn(*args, **kwargs)

def _pkg_load_kev_index(*args: Any, **kwargs: Any) -> Any:
    pkg = sys.modules.get("delta_t.fusion")
    fn = getattr(pkg, "load_kev_index", load_kev_index) if pkg is not None else load_kev_index
    return fn(*args, **kwargs)


class FusionLedger:
    """SQLite-backed local submission store, threshold counter, and v1->v2+ chain revision engine."""

    def __init__(self, db_path: Optional[Union[str, Path]] = None) -> None:
        is_default = db_path is None
        self.db_path = validate_no_symlink_ancestors(
            Path(db_path) if db_path else default_fusion_db_path(),
            label="SQLite database",
        )
        parent_existed = self.db_path.parent.exists()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        if not parent_existed or is_default:
            try:
                os.chmod(self.db_path.parent, 0o700)
            except OSError:
                pass
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._lock_db_permissions()

    def _lock_db_permissions(self) -> None:
        """Restrict SQLite DB and WAL/SHM sidecar files to owner-only 0600 (FUS-11)."""
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(self.db_path) + suffix)
            if p.exists() and not p.is_symlink():
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "FusionLedger":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            PRAGMA journal_mode=WAL;
            PRAGMA foreign_keys=ON;

            CREATE TABLE IF NOT EXISTS submissions (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                submission_id TEXT NOT NULL UNIQUE,
                external_ref TEXT,
                company TEXT NOT NULL,
                app TEXT NOT NULL,
                repo TEXT NOT NULL,
                repo_target TEXT NOT NULL,
                surface TEXT NOT NULL,
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                cwe_raw TEXT NOT NULL,
                cvss_raw TEXT,
                vrt_raw TEXT,
                assess_opts_json TEXT NOT NULL,
                chain_roles_json TEXT NOT NULL,
                current_version INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_sub_company ON submissions(company);
            CREATE INDEX IF NOT EXISTS idx_sub_app ON submissions(company, app);
            CREATE INDEX IF NOT EXISTS idx_sub_repo ON submissions(repo);
            CREATE INDEX IF NOT EXISTS idx_sub_surface ON submissions(repo, surface);

            CREATE TABLE IF NOT EXISTS report_revisions (
                revision_id TEXT PRIMARY KEY,
                submission_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                status TEXT NOT NULL,
                supersedes TEXT,
                superseded_by TEXT,
                chain_id TEXT,
                chained_with_json TEXT NOT NULL,
                cvss_score REAL NOT NULL,
                cvss_vector TEXT,
                carver_raw INTEGER NOT NULL,
                carver_vector TEXT NOT NULL,
                ssvc_decision TEXT NOT NULL,
                ooda_status TEXT NOT NULL,
                delta_t_minutes REAL NOT NULL,
                rho REAL NOT NULL,
                escalated INTEGER NOT NULL DEFAULT 0,
                escalation_reasons_json TEXT NOT NULL,
                report_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(submission_id) REFERENCES submissions(submission_id)
            );

            CREATE INDEX IF NOT EXISTS idx_rev_sub ON report_revisions(submission_id, version);

            CREATE TABLE IF NOT EXISTS exploit_chains (
                chain_id TEXT PRIMARY KEY,
                scope_level TEXT NOT NULL,
                scope_value TEXT NOT NULL,
                upstream_id TEXT NOT NULL,
                downstream_id TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                verification_mode TEXT NOT NULL,
                llm_provider TEXT,
                confidence REAL NOT NULL,
                compound_cwe TEXT NOT NULL,
                compound_cvss_vector TEXT NOT NULL,
                compound_cvss_score REAL NOT NULL,
                narrative TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scope_counters (
                scope_key TEXT PRIMARY KEY,
                pending_count INTEGER NOT NULL DEFAULT 0,
                last_fused_at TEXT
            );
            """
        )
        self._conn.commit()

    def _next_submission_id(self) -> str:
        row = self._conn.execute("SELECT COALESCE(MAX(seq), 0) + 1 AS nxt FROM submissions").fetchone()
        nxt = int(row["nxt"]) if row else 1
        return f"SUB-{nxt:04d}"

    def ingest_submission(
        self,
        *,
        repo_target: str,
        cwe: Optional[str] = None,
        cvss: Optional[str] = None,
        cve: Optional[str] = None,
        ghsa: Optional[str] = None,
        vrt: Optional[str] = None,
        title: Optional[str] = None,
        summary: Optional[str] = None,
        submission_id: Optional[str] = None,
        external_ref: Optional[str] = None,
        company: Optional[str] = None,
        app: Optional[str] = None,
        surface: Optional[str] = None,
        subpath: Optional[str] = None,
        asset_type: str = "auto",
        exposure: str = "auto",
        mission_tier: str = "auto",
        data_sensitivity: str = "auto",
        epss: Optional[float] = None,
        in_kev: Optional[bool] = None,
        has_poc: Optional[bool] = None,
        has_waf_or_flag: Optional[bool] = None,
        kev_file: Optional[str] = None,
        intel_mirror: Optional[str] = None,
        ssvc_role: str = "coordinator",
        offline: bool = False,
        fuse_every: int = 0,
        fuse_scope: str = "repo",
        llm_provider: str = "auto",
        llm_model: Optional[str] = None,
        llm_url: Optional[str] = None,
        llm_style: Optional[str] = None,
        llm_effort: Optional[str] = None,
        llm_max_tokens: Optional[int] = None,
        llm_temperature: Optional[float] = None,
        llm_timeout: Optional[int] = None,
        env_file: Optional[Union[str, Path]] = None,
        interactive: bool = False,
        report_dir: Optional[Union[str, Path]] = None,
        notify_webhook: Optional[str] = None,
        precollected_repo: Optional[RepoTelemetry] = None,
        package: Optional[str] = None,
        kev_ransomware: Optional[bool] = None,
        epss_percentile: Optional[float] = None,
        http_opener: Optional[Any] = None,
    ) -> IngestResult:
        """Evaluate & persist an immutable v1 report, auto-triggering LLM-verified chain fusion every N submissions."""
        if ssvc_role not in ("coordinator", "deployer"):
            raise ValueError(f"ssvc_role must be 'coordinator' or 'deployer', got {ssvc_role!r}")
        if submission_id is not None:
            sub_id = _validate_submission_id(submission_id)
        else:
            sub_id = self._next_submission_id()

        load_dotenv(env_file)
        if (
            not offline
            and fuse_every > 0
            and interactive
            and llm_provider.strip().lower() not in ("none", "off", "false", "")
            and _resolve_llm_provider(llm_provider, llm_url=llm_url) is None
        ):
            prompt_llm_credentials_interactive(env_file=env_file)

        hierarchy = normalize_target_hierarchy(repo_target, company=company, app=app, surface=surface)

        assess_kwargs: Dict[str, Any] = dict(
            repo_target=repo_target,
            cwe=cwe,
            cvss=cvss,
            cve=cve,
            ghsa=ghsa,
            vrt=vrt,
            subpath=subpath,
            asset_type=asset_type,
            exposure=exposure,
            mission_tier=mission_tier,
            data_sensitivity=data_sensitivity,
            epss=epss,
            epss_percentile=epss_percentile,
            in_kev=in_kev,
            kev_ransomware=kev_ransomware,
            has_poc=has_poc,
            has_waf_or_flag=has_waf_or_flag,
            package=package,
            kev_file=kev_file,
            intel_mirror=intel_mirror,
            offline=offline,
            precollected_repo=precollected_repo,
        )
        if ssvc_role != "coordinator" or "ssvc_role" in assess_vulnerability.__code__.co_varnames:
            assess_kwargs["ssvc_role"] = ssvc_role
        assessment = assess_vulnerability(**assess_kwargs)

        existing = self._conn.execute(
            "SELECT 1 FROM submissions WHERE submission_id = ?", (sub_id,)
        ).fetchone()
        if existing:
            raise ValueError(f"Submission ID {sub_id!r} already exists in {self.db_path}")

        cwe_effective = cwe or assessment.cwe.cwe_id
        cvss_effective = cvss or assessment.cvss.canonical_vector or assessment.cvss.raw
        roles = classify_chain_roles(cwe_effective, assessment.cvss, assessment.cwe)

        final_title = (title or (assessment.advisory.summary if assessment.advisory and assessment.advisory.summary else None) or f"{assessment.cwe.cwe_id} on {hierarchy.repo}").strip()
        final_summary = (summary or final_title).strip()
        ext_ref = external_ref or cve or ghsa

        now = _utc_now()
        v1_dict = assessment.to_dict()
        v1_dict["fusion"] = {
            "submission_id": sub_id,
            "external_ref": ext_ref,
            "revision": 1,
            "status": "active",
            "supersedes": None,
            "superseded_by": None,
            "hierarchy": hierarchy.to_dict(),
            "chain_roles": roles,
            "chain_id": None,
            "chained_with": [],
            "escalated": False,
            "escalation_reasons": [],
            "created_at": now,
        }

        assess_opts = {
            "subpath": subpath,
            "asset_type": asset_type,
            "exposure": exposure,
            "mission_tier": mission_tier,
            "data_sensitivity": data_sensitivity,
            "has_waf_or_flag": has_waf_or_flag,
            "ssvc_role": ssvc_role,
            "offline": offline,
        }

        ooda = assessment.carver_v.ooda
        assert ooda is not None
        rev_id = f"{sub_id}:v1"

        self._conn.execute(
            """
            INSERT INTO submissions (
                submission_id, external_ref, company, app, repo, repo_target, surface,
                title, summary, cwe_raw, cvss_raw, vrt_raw, assess_opts_json,
                chain_roles_json, current_version, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            """,
            (
                sub_id,
                ext_ref,
                hierarchy.company,
                hierarchy.app,
                hierarchy.repo,
                repo_target,
                hierarchy.surface,
                final_title,
                final_summary,
                cwe_effective,
                cvss_effective,
                vrt,
                json.dumps(assess_opts),
                json.dumps(roles),
                now,
                now,
            ),
        )

        self._conn.execute(
            """
            INSERT INTO report_revisions (
                revision_id, submission_id, version, status, supersedes, superseded_by,
                chain_id, chained_with_json, cvss_score, cvss_vector, carver_raw,
                carver_vector, ssvc_decision, ooda_status, delta_t_minutes, rho,
                escalated, escalation_reasons_json, report_json, created_at
            ) VALUES (?, ?, 1, 'active', NULL, NULL, NULL, '[]', ?, ?, ?, ?, ?, ?, ?, ?, 0, '[]', ?, ?)
            """,
            (
                rev_id,
                sub_id,
                assessment.cvss.effective_score,
                assessment.cvss.canonical_vector,
                assessment.carver_v.raw_total,
                assessment.carver_v.vector_string,
                assessment.carver_v.ssvc_decision,
                ooda.status,
                ooda.delta_t_minutes,
                ooda.rho,
                json.dumps(v1_dict, allow_nan=False),
                now,
            ),
        )

        if report_dir:
            _safe_write_report_json(report_dir, f"{sub_id}.v1.json", v1_dict)

        scope_val = hierarchy.scope_value(fuse_scope)
        scope_key = f"{fuse_scope}:{scope_val}"
        self._conn.execute(
            """
            INSERT INTO scope_counters (scope_key, pending_count, last_fused_at)
            VALUES (?, 1, NULL)
            ON CONFLICT(scope_key) DO UPDATE SET pending_count = pending_count + 1
            """,
            (scope_key,),
        )
        self._conn.commit()
        self._lock_db_permissions()

        cnt_row = self._conn.execute(
            "SELECT pending_count FROM scope_counters WHERE scope_key = ?", (scope_key,)
        ).fetchone()
        pending = int(cnt_row["pending_count"]) if cnt_row else 1

        auto_fusion: Optional[FusionRunResult] = None
        if fuse_every > 0 and pending >= fuse_every:
            auto_fusion = self.run_fusion(
                scope_level=fuse_scope,
                scope_value=scope_val,
                llm_provider=llm_provider,
                llm_model=llm_model,
                llm_url=llm_url,
                llm_style=llm_style,
                llm_effort=llm_effort,
                llm_max_tokens=llm_max_tokens,
                llm_temperature=llm_temperature,
                llm_timeout=llm_timeout,
                env_file=env_file,
                interactive=interactive,
                report_dir=report_dir,
                notify_webhook=notify_webhook,
                offline=offline,
                http_opener=http_opener,
            )

        return IngestResult(
            submission_id=sub_id,
            external_ref=ext_ref,
            hierarchy=hierarchy,
            chain_roles=roles,
            v1_report=v1_dict,
            pending_in_scope=(
                0
                if (auto_fusion and not offline and _resolve_llm_provider(llm_provider, llm_url=llm_url) is not None)
                else pending
            ),
            fuse_threshold=fuse_every,
            auto_fusion=auto_fusion,
        )

    def ingest_scanner_report(
        self,
        *,
        repo_target: str,
        report_path: Union[str, Path],
        company: Optional[str] = None,
        app: Optional[str] = None,
        subpath: Optional[str] = None,
        asset_type: str = "auto",
        exposure: str = "auto",
        mission_tier: str = "auto",
        data_sensitivity: str = "auto",
        has_waf_or_flag: Optional[bool] = None,
        kev_file: Optional[str] = None,
        intel_mirror: Optional[str] = None,
        ssvc_role: str = "coordinator",
        offline: bool = False,
        auto_fuse: bool = True,
        fuse_scope: str = "repo",
        llm_provider: str = "auto",
        llm_model: Optional[str] = None,
        llm_url: Optional[str] = None,
        llm_style: Optional[str] = None,
        llm_effort: Optional[str] = None,
        llm_max_tokens: Optional[int] = None,
        llm_temperature: Optional[float] = None,
        llm_timeout: Optional[int] = None,
        env_file: Optional[Union[str, Path]] = None,
        interactive: bool = False,
        report_dir: Optional[Union[str, Path]] = None,
        notify_webhook: Optional[str] = None,
        http_opener: Optional[Any] = None,
    ) -> ScannerIngestResult:
        """Ingest a Trivy/Grype/OSV/SARIF/SBOM scanner report into the Fusion Center in 1 repo pass, deduplicated."""
        if ssvc_role not in ("coordinator", "deployer"):
            raise ValueError(f"ssvc_role must be 'coordinator' or 'deployer', got {ssvc_role!r}")

        rpath = Path(report_path).expanduser()
        if rpath.is_symlink():
            raise ValueError(f"Refusing to read scanner report through symlink: {report_path!r}")
        if not rpath.is_file():
            raise ValueError(f"Scanner report file not found: {report_path!r}")
        if rpath.stat().st_size > _MAX_SCANNER_REPORT_BYTES:
            raise ValueError(
                f"Scanner report exceeds maximum allowed size ({_MAX_SCANNER_REPORT_BYTES} bytes): {report_path!r}"
            )
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(rpath), flags)
        with os.fdopen(fd, "rb") as fh:
            raw_bytes = fh.read(_MAX_SCANNER_REPORT_BYTES + 1)
        if len(raw_bytes) > _MAX_SCANNER_REPORT_BYTES:
            raise ValueError(
                f"Scanner report exceeds maximum allowed size ({_MAX_SCANNER_REPORT_BYTES} bytes): {report_path!r}"
            )

        raw_text = raw_bytes.decode("utf-8", errors="replace")
        source_fmt, raw_findings = parse_scanner_report(raw_text)

        # Collect repo telemetry ONCE
        repo_tel = _pkg_collect_repo_telemetry(repo_target, subpath=subpath, offline=offline)
        base_hierarchy = normalize_target_hierarchy(repo_target, company=company, app=app, surface=None)

        # Batch EPSS / KEV enrichment once when online
        all_cves = sorted({rf.cve_id for rf in raw_findings if rf.cve_id})
        epss_map: Dict[str, Tuple[float, Optional[float], Optional[str]]] = {}
        kev_index: Dict[str, Dict[str, str]] = {}
        if not offline and all_cves:
            epss_map = _pkg_fetch_epss_batch(all_cves, offline=False)
            kev_index = _pkg_load_kev_index(kev_file=kev_file, offline=False)
        elif kev_file:
            kev_index = _pkg_load_kev_index(kev_file=kev_file, offline=True)

        # Existing dedupe set in same (company, app, repo): (external_ref, cwe_raw, surface)
        existing_keys: Set[Tuple[str, str, str]] = set()
        rows = self._conn.execute(
            "SELECT external_ref, cwe_raw, surface FROM submissions WHERE company = ? AND app = ? AND repo = ?",
            (base_hierarchy.company, base_hierarchy.app, base_hierarchy.repo),
        ).fetchall()
        for r in rows:
            existing_keys.add((
                str(r["external_ref"] or ""),
                str(r["cwe_raw"] or ""),
                str(r["surface"] or "*"),
            ))

        results: List[IngestResult] = []
        skipped_duplicates = 0
        skipped_errors: List[str] = []

        for rf in raw_findings:
            ext_ref = rf.cve_id or rf.ghsa_id or rf.vrt_id or rf.finding_id
            cwe_str = ",".join(rf.cwe_ids) if rf.cwe_ids else None
            surface_val = rf.package or "*"
            cwe_norm = cwe_str or "CWE-UNKNOWN"
            dedupe_key = (str(ext_ref or ""), cwe_norm, surface_val)
            if dedupe_key in existing_keys:
                skipped_duplicates += 1
                continue

            epss_tuple = epss_map.get(rf.cve_id) if rf.cve_id else None
            kev_rec = kev_index.get(rf.cve_id) if rf.cve_id else None
            in_kev_flag = True if kev_rec is not None else (False if kev_index else None)
            ransomware_flag = bool(kev_rec and str(kev_rec.get("knownRansomwareCampaignUse") or "").lower() == "known")
            need_live_adv = (rf.cvss_input is None and rf.vrt_id is None)

            try:
                ing = self.ingest_submission(
                    repo_target=repo_target,
                    cwe=cwe_str,
                    cvss=rf.cvss_input,
                    cve=rf.cve_id if need_live_adv else None,
                    ghsa=rf.ghsa_id if (need_live_adv and not rf.cve_id) else None,
                    vrt=rf.vrt_id,
                    title=rf.title or f"{ext_ref} ({cwe_norm})",
                    summary=rf.title or f"Scanner ({source_fmt}) finding {ext_ref} on {surface_val}",
                    external_ref=ext_ref,
                    company=company,
                    app=app,
                    surface=surface_val,
                    subpath=subpath,
                    asset_type=asset_type,
                    exposure=exposure,
                    mission_tier=mission_tier,
                    data_sensitivity=data_sensitivity,
                    epss=epss_tuple[0] if epss_tuple else None,
                    epss_percentile=epss_tuple[1] if epss_tuple else None,
                    in_kev=in_kev_flag,
                    kev_ransomware=ransomware_flag if kev_rec is not None else None,
                    has_waf_or_flag=has_waf_or_flag,
                    kev_file=kev_file,
                    intel_mirror=intel_mirror,
                    ssvc_role=ssvc_role,
                    offline=offline,
                    fuse_every=0,
                    fuse_scope=fuse_scope,
                    report_dir=report_dir,
                    precollected_repo=repo_tel,
                    package=rf.package,
                )
                actual_cwe = str(ing.v1_report["inputs"]["cwe"]["id"])
                existing_keys.add(dedupe_key)
                existing_keys.add((str(ext_ref or ""), actual_cwe, surface_val))
                results.append(ing)
            except ValueError as exc:
                skipped_errors.append(f"{ext_ref}: {exc}")

        auto_fusion: Optional[FusionRunResult] = None
        if auto_fuse and results:
            auto_fusion = self.run_fusion(
                scope_level=fuse_scope,
                scope_value=base_hierarchy.scope_value(fuse_scope),
                llm_provider=llm_provider,
                llm_model=llm_model,
                llm_url=llm_url,
                llm_style=llm_style,
                llm_effort=llm_effort,
                llm_max_tokens=llm_max_tokens,
                llm_temperature=llm_temperature,
                llm_timeout=llm_timeout,
                env_file=env_file,
                interactive=interactive,
                report_dir=report_dir,
                notify_webhook=notify_webhook,
                offline=offline,
                http_opener=http_opener,
            )

        return ScannerIngestResult(
            source_format=source_fmt,
            repo=base_hierarchy.repo,
            total_raw_findings=len(raw_findings),
            ingested_count=len(results),
            skipped_duplicates=skipped_duplicates,
            skipped_errors=skipped_errors,
            results=results,
            auto_fusion=auto_fusion,
        )

    def _load_scope_records(self, scope_level: str, scope_value: str) -> List[SubmissionRecord]:
        if scope_level == "company":
            where_sql, params = "s.company = ?", (scope_value,)
        elif scope_level == "app":
            if "/" in scope_value:
                comp, ap = scope_value.split("/", 1)
                where_sql, params = "s.company = ? AND s.app = ?", (comp, ap)
            else:
                where_sql, params = "s.app = ?", (scope_value,)
        elif scope_level == "repo":
            where_sql, params = "s.repo = ?", (scope_value,)
        elif scope_level == "surface":
            if ":" in scope_value:
                rp, sf = scope_value.split(":", 1)
                where_sql, params = "s.repo = ? AND s.surface = ?", (rp, sf)
            else:
                where_sql, params = "s.surface = ?", (scope_value,)
        else:
            raise ValueError(f"Invalid scope_level {scope_level!r}; expected company|app|repo|surface")

        rows = self._conn.execute(
            f"""
            SELECT s.*,
                   r_act.report_json AS active_report_json,
                   r_v1.report_json AS v1_report_json
            FROM submissions s
            JOIN report_revisions r_act
              ON r_act.submission_id = s.submission_id AND r_act.version = s.current_version
            JOIN report_revisions r_v1
              ON r_v1.submission_id = s.submission_id AND r_v1.version = 1
            WHERE {where_sql}
            ORDER BY s.seq ASC
            """,
            params,
        ).fetchall()

        out: List[SubmissionRecord] = []
        for r in rows:
            out.append(
                SubmissionRecord(
                    submission_id=r["submission_id"],
                    external_ref=r["external_ref"],
                    company=r["company"],
                    app=r["app"],
                    repo=r["repo"],
                    repo_target=r["repo_target"],
                    surface=r["surface"],
                    title=r["title"],
                    summary=r["summary"],
                    cwe_raw=r["cwe_raw"],
                    cvss_raw=r["cvss_raw"],
                    vrt_raw=r["vrt_raw"],
                    chain_roles=json.loads(r["chain_roles_json"]),
                    current_version=int(r["current_version"]),
                    active_report=json.loads(r["active_report_json"]),
                    v1_report=json.loads(r["v1_report_json"]),
                )
            )
        return out

    def run_fusion(
        self,
        *,
        scope_level: str = "repo",
        scope_value: Optional[str] = None,
        llm_provider: str = "auto",
        llm_model: Optional[str] = None,
        llm_url: Optional[str] = None,
        llm_style: Optional[str] = None,
        llm_effort: Optional[str] = None,
        llm_max_tokens: Optional[int] = None,
        llm_temperature: Optional[float] = None,
        llm_timeout: Optional[int] = None,
        env_file: Optional[Union[str, Path]] = None,
        interactive: bool = False,
        report_dir: Optional[Union[str, Path]] = None,
        notify_webhook: Optional[str] = None,
        offline: bool = False,
        http_opener: Optional[Any] = None,
    ) -> FusionRunResult:
        """Execute LLM-gated Two-Pass Chain Fusion across a scope, rewriting affected reports to v2+ and firing alerts."""
        load_dotenv(env_file)
        eff_webhook = notify_webhook or os.environ.get("DELTA_T_NOTIFY_WEBHOOK") or None

        if (
            not offline
            and interactive
            and llm_provider.strip().lower() not in ("none", "off", "false", "")
            and _resolve_llm_provider(llm_provider, llm_url=llm_url) is None
        ):
            prompt_llm_credentials_interactive(env_file=env_file)

        if not scope_value:
            # Fuse all repos currently in the ledger
            repos = [
                r["repo"]
                for r in self._conn.execute("SELECT DISTINCT repo FROM submissions ORDER BY repo").fetchall()
            ]
            agg = FusionRunResult(
                scope_level="all_repos",
                scope_value="*",
                submissions_inspected=0,
                candidate_chains_found=0,
                verified_chains_committed=0,
            )
            for rp in repos:
                sub_res = self.run_fusion(
                    scope_level="repo",
                    scope_value=rp,
                    llm_provider=llm_provider,
                    llm_model=llm_model,
                    llm_url=llm_url,
                    llm_style=llm_style,
                    llm_effort=llm_effort,
                    llm_max_tokens=llm_max_tokens,
                    llm_temperature=llm_temperature,
                    llm_timeout=llm_timeout,
                    env_file=env_file,
                    interactive=False,
                    report_dir=report_dir,
                    notify_webhook=None,
                    offline=offline,
                    http_opener=http_opener,
                )
                agg.submissions_inspected += sub_res.submissions_inspected
                agg.candidate_chains_found += sub_res.candidate_chains_found
                agg.verified_chains_committed += sub_res.verified_chains_committed
                agg.revisions_written.extend(sub_res.revisions_written)
                agg.notes.extend(sub_res.notes)
            if eff_webhook and agg.escalations and not offline:
                err = send_escalation_webhook(eff_webhook, agg.escalations, http_opener=http_opener)
                if err:
                    agg.notes.append(err)
            return agg

        records = self._load_scope_records(scope_level, scope_value)
        result = FusionRunResult(
            scope_level=scope_level,
            scope_value=scope_value,
            submissions_inspected=len(records),
            candidate_chains_found=0,
            verified_chains_committed=0,
        )
        if len(records) < 2:
            self._reset_scope_counter(scope_level, scope_value)
            return result

        candidates = discover_candidate_chains(
            records, scope_level=scope_level, scope_value=scope_value
        )
        result.candidate_chains_found = len(candidates)

        # Filter out chains already persisted so repeated batch runs are idempotent
        existing_chain_ids = {
            r["chain_id"]
            for r in self._conn.execute("SELECT chain_id FROM exploit_chains").fetchall()
        }
        pending_candidates = [c for c in candidates if c.chain_id not in existing_chain_ids]
        if not pending_candidates:
            self._reset_scope_counter(scope_level, scope_value)
            return result

        # FAIL-CLOSED OFFLINE GATE (FUS-10): never make outbound LLM/webhook calls when offline=True
        if offline:
            result.notes.append(
                f"Offline mode active: skipped outbound LLM verification and webhooks for "
                f"{len(pending_candidates)} Pass-1 math candidate(s) (run `delta-t fuse` online to verify)."
            )
            return result

        # FAIL-CLOSED LLM GATE: Never rewrite v1 -> v2 or fire Bold Red Alerts without an active LLM verifier
        resolved_llm = _resolve_llm_provider(llm_provider, llm_url=llm_url)
        if resolved_llm is None:
            result.notes.append(
                f"Blocked unverified v2 rewrite for {len(pending_candidates)} Pass-1 math candidate(s): "
                "configure an LLM endpoint & API key in .env (or run `delta-t fuse` interactively in terminal)."
            )
            return result

        verified_chains: List[CandidateChain] = []
        for cand in pending_candidates:
            viable, updated_cand, note = verify_chain_with_llm(
                cand,
                provider=resolved_llm,
                model=llm_model,
                llm_url=llm_url,
                llm_style=llm_style,
                llm_effort=llm_effort,
                max_tokens=llm_max_tokens,
                temperature=llm_temperature,
                timeout_sec=llm_timeout,
                http_opener=http_opener,
            )
            if note:
                result.notes.append(note)
            if not viable:
                result.notes.append(
                    f"Pruned {cand.chain_id} ({cand.upstream.submission_id}->{cand.downstream.submission_id}) via LLM verifier ({resolved_llm})"
                )
                continue
            verified_chains.append(updated_cand)

        if not verified_chains:
            self._reset_scope_counter(scope_level, scope_value)
            return result

        # Group best chain(s) per participating submission so each affected submission gets one cohesive v(k+1) rewrite
        chains_by_sub: Dict[str, List[CandidateChain]] = {}
        now = _utc_now()
        for ch in verified_chains:
            self._conn.execute(
                """
                INSERT OR IGNORE INTO exploit_chains (
                    chain_id, scope_level, scope_value, upstream_id, downstream_id,
                    rule_id, verification_mode, llm_provider, confidence,
                    compound_cwe, compound_cvss_vector, compound_cvss_score,
                    narrative, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ch.chain_id,
                    ch.scope_level,
                    ch.scope_value,
                    ch.upstream.submission_id,
                    ch.downstream.submission_id,
                    ch.rule_id,
                    ch.verification_mode,
                    ch.llm_provider,
                    ch.confidence,
                    ch.compound_cwe,
                    ch.compound_cvss_vector,
                    ch.compound_cvss.effective_score,
                    ch.attack_narrative,
                    now,
                ),
            )
            result.verified_chains_committed += 1
            chains_by_sub.setdefault(ch.upstream.submission_id, []).append(ch)
            chains_by_sub.setdefault(ch.downstream.submission_id, []).append(ch)

        repo_tel_cache: Dict[str, RepoTelemetry] = {}
        rec_by_id = {r.submission_id: r for r in records}

        for sub_id, sub_chains in chains_by_sub.items():
            rec = rec_by_id[sub_id]
            # Pick the highest-severity chain involving this submission as primary driver, while linking all partners
            best_chain = max(
                sub_chains,
                key=lambda c: (c.compound_cvss.effective_score, len(c.preconditions_collapsed)),
            )
            opt_row = self._conn.execute(
                "SELECT assess_opts_json FROM submissions WHERE submission_id = ?", (sub_id,)
            ).fetchone()
            opts = json.loads(opt_row["assess_opts_json"]) if opt_row else {}
            offline_flag = bool(opts.get("offline", True))

            cache_key = f"{rec.repo_target}::{opts.get('subpath') or ''}::{offline_flag}"
            if cache_key not in repo_tel_cache:
                repo_tel_cache[cache_key] = _pkg_collect_repo_telemetry(
                    rec.repo_target,
                    subpath=opts.get("subpath"),
                    offline=offline_flag,
                )

            # Re-score using compound CWE + compound CVSS + PoC-grade chain exploitability
            comp_kwargs: Dict[str, Any] = dict(
                repo_target=rec.repo_target,
                cwe=best_chain.compound_cwe,
                cvss=best_chain.compound_cvss_vector,
                subpath=opts.get("subpath"),
                asset_type=opts.get("asset_type", "auto"),
                exposure=opts.get("exposure", "auto"),
                mission_tier=opts.get("mission_tier", "auto"),
                data_sensitivity=opts.get("data_sensitivity", "auto"),
                has_poc=True,
                has_waf_or_flag=opts.get("has_waf_or_flag"),
                offline=offline_flag,
                precollected_repo=repo_tel_cache[cache_key],
            )
            if "ssvc_role" in assess_vulnerability.__code__.co_varnames:
                comp_kwargs["ssvc_role"] = opts.get("ssvc_role", "coordinator")
            compound_assessment = assess_vulnerability(**comp_kwargs)

            old_rep = rec.active_report
            old_ver = rec.current_version
            old_cvss = float(old_rep["inputs"]["cvss"]["effective_score"])
            old_carver = int(old_rep["carver_v"]["raw_total"])
            old_ssvc = str(
                old_rep["carver_v"].get("ssvc_decision")
                or old_rep["carver_v"].get("gov_cisa_ssvc_decision")
                or ""
            )
            old_ooda = str(old_rep["delta_t"]["status"])
            old_dt_min = float(old_rep["delta_t"]["delta_t_minutes"])
            old_dt_human = str(old_rep["delta_t"]["delta_t_human"])

            new_ooda_obj = compound_assessment.carver_v.ooda
            assert new_ooda_obj is not None
            new_cvss = compound_assessment.cvss.effective_score
            new_carver = compound_assessment.carver_v.raw_total
            new_ssvc = compound_assessment.carver_v.ssvc_decision
            new_ooda = new_ooda_obj.status
            new_dt_min = new_ooda_obj.delta_t_minutes
            new_dt_human = new_ooda_obj.delta_t_human

            reasons: List[str] = []
            if new_cvss > old_cvss:
                reasons.append(f"CVSS {old_cvss:.1f} -> {new_cvss:.1f}")
            if new_carver > old_carver:
                reasons.append(f"CARVER-V {old_carver}/30 -> {new_carver}/30")
            if SSVC_RANK.get(new_ssvc, 0) > SSVC_RANK.get(old_ssvc, 0):
                reasons.append(f"SSVC {old_ssvc} -> {new_ssvc}")
            if TEMPO_RANK.get(new_ooda, 0) > TEMPO_RANK.get(old_ooda, 0):
                reasons.append(f"OODA {old_ooda} -> {new_ooda}")
            elif new_dt_min < old_dt_min - 1.0 and reasons:
                reasons.append(f"Δt {old_dt_human} -> {new_dt_human}")

            # Only rewrite to v(k+1) if the compound chain genuinely worsens at least one risk dimension
            # (never downgrade a High finding using a weaker chain!)
            if not reasons:
                continue

            new_ver = old_ver + 1
            old_rev_id = f"{sub_id}:v{old_ver}"
            new_rev_id = f"{sub_id}:v{new_ver}"

            partners = sorted(
                {
                    other_id
                    for ch in sub_chains
                    for other_id in (ch.upstream.submission_id, ch.downstream.submission_id)
                    if other_id != sub_id
                }
            )
            all_chain_ids = [ch.chain_id for ch in sub_chains]

            new_dict = compound_assessment.to_dict()
            fusion_audit_entries = [
                AuditEntry(
                    rule_id=ch.rule_id,
                    signal=f"{ch.chain_id}: {ch.upstream.submission_id} ({ch.upstream_role}) -> {ch.downstream.submission_id} ({ch.downstream_role})",
                    effect=f"Compound {ch.compound_cvss_vector} ({ch.compound_cvss.effective_score})",
                    source=f"fusion:{ch.verification_mode}" + (f":{ch.llm_provider}" if ch.llm_provider else ""),
                ).to_dict()
                for ch in sub_chains
            ]
            new_dict["audit_trail"]["FUSION"] = fusion_audit_entries
            new_dict["fusion"] = {
                "submission_id": sub_id,
                "external_ref": rec.external_ref,
                "revision": new_ver,
                "status": "active",
                "supersedes": old_rev_id,
                "superseded_by": None,
                "hierarchy": {
                    "company": rec.company,
                    "app": rec.app,
                    "repo": rec.repo,
                    "surface": rec.surface,
                },
                "chain_roles": rec.chain_roles,
                "chain_id": best_chain.chain_id,
                "all_chain_ids": all_chain_ids,
                "chained_with": partners,
                "verification_mode": best_chain.verification_mode,
                "llm_provider": best_chain.llm_provider,
                "escalated": True,
                "escalation_reasons": reasons,
                "v_diff": {
                    "from_revision": old_rev_id,
                    "to_revision": new_rev_id,
                    "cvss_effective": {"from": old_cvss, "to": new_cvss},
                    "carver_raw": {"from": old_carver, "to": new_carver},
                    "ssvc_decision": {"from": old_ssvc, "to": new_ssvc},
                    "ooda_status": {"from": old_ooda, "to": new_ooda},
                    "delta_t_human": {"from": old_dt_human, "to": new_dt_human},
                },
                "attack_narrative": best_chain.attack_narrative,
                "created_at": now,
            }

            # Mark prior revision superseded (updating both SQL column and JSON metadata)
            old_rep.setdefault("fusion", {})["status"] = "superseded"
            old_rep["fusion"]["superseded_by"] = new_rev_id
            self._conn.execute(
                """
                UPDATE report_revisions
                SET status = 'superseded', superseded_by = ?, report_json = ?
                WHERE revision_id = ?
                """,
                (new_rev_id, json.dumps(old_rep, allow_nan=False), old_rev_id),
            )

            self._conn.execute(
                """
                INSERT INTO report_revisions (
                    revision_id, submission_id, version, status, supersedes, superseded_by,
                    chain_id, chained_with_json, cvss_score, cvss_vector, carver_raw,
                    carver_vector, ssvc_decision, ooda_status, delta_t_minutes, rho,
                    escalated, escalation_reasons_json, report_json, created_at
                ) VALUES (?, ?, ?, 'active', ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    new_rev_id,
                    sub_id,
                    new_ver,
                    old_rev_id,
                    best_chain.chain_id,
                    json.dumps(partners),
                    new_cvss,
                    compound_assessment.cvss.canonical_vector,
                    new_carver,
                    compound_assessment.carver_v.vector_string,
                    new_ssvc,
                    new_ooda,
                    new_dt_min,
                    new_ooda_obj.rho,
                    json.dumps(reasons),
                    json.dumps(new_dict, allow_nan=False),
                    now,
                ),
            )

            self._conn.execute(
                "UPDATE submissions SET current_version = ?, updated_at = ? WHERE submission_id = ?",
                (new_ver, now, sub_id),
            )

            exported_str: Optional[str] = None
            if report_dir:
                safe_sub_id = _validate_submission_id(sub_id)
                out_file = _safe_write_report_json(report_dir, f"{safe_sub_id}.v{new_ver}.json", new_dict)
                exported_str = str(out_file)

            result.revisions_written.append(
                EscalationEvent(
                    submission_id=sub_id,
                    external_ref=rec.external_ref,
                    repo=rec.repo,
                    surface=rec.surface,
                    title=rec.title,
                    old_version=old_ver,
                    new_version=new_ver,
                    chain_id=best_chain.chain_id,
                    chained_with=partners,
                    old_cvss=old_cvss,
                    new_cvss=new_cvss,
                    old_carver=old_carver,
                    new_carver=new_carver,
                    old_ssvc=old_ssvc,
                    new_ssvc=new_ssvc,
                    old_ooda=old_ooda,
                    new_ooda=new_ooda,
                    old_delta_t_human=old_dt_human,
                    new_delta_t_human=new_dt_human,
                    escalated=True,
                    reasons=reasons,
                    narrative=best_chain.attack_narrative,
                    exported_path=exported_str,
                )
            )

        self._reset_scope_counter(scope_level, scope_value)
        self._conn.commit()
        self._lock_db_permissions()

        if eff_webhook and result.escalations and not offline:
            err = send_escalation_webhook(eff_webhook, result.escalations, http_opener=http_opener)
            if err:
                result.notes.append(err)

        return result

    def _reset_scope_counter(self, scope_level: str, scope_value: str) -> None:
        scope_key = f"{scope_level}:{scope_value}"
        self._conn.execute(
            """
            INSERT INTO scope_counters (scope_key, pending_count, last_fused_at)
            VALUES (?, 0, ?)
            ON CONFLICT(scope_key) DO UPDATE SET pending_count = 0, last_fused_at = excluded.last_fused_at
            """,
            (scope_key, _utc_now()),
        )
        self._conn.commit()

    def query_ledger(
        self,
        *,
        company: Optional[str] = None,
        app: Optional[str] = None,
        repo: Optional[str] = None,
        submission_id: Optional[str] = None,
        escalated_only: bool = False,
    ) -> Dict[str, Any]:
        """Return stored submissions, revision histories (v1->v2+), and discovered exploit chains."""
        clauses: List[str] = []
        params: List[Any] = []
        if company:
            clauses.append("s.company = ?")
            params.append(_slug(company))
        if app:
            clauses.append("s.app = ?")
            params.append(_slug(app))
        if repo:
            clauses.append("s.repo = ?")
            params.append(repo.strip().lower())
        if submission_id:
            clauses.append("s.submission_id = ?")
            params.append(submission_id.strip())
        if escalated_only:
            clauses.append("s.current_version > 1")

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sub_rows = self._conn.execute(
            f"""
            SELECT s.*,
                   r_act.cvss_score AS active_cvss,
                   r_act.carver_raw AS active_carver,
                   r_act.ssvc_decision AS active_ssvc,
                   r_act.ooda_status AS active_ooda,
                   r_act.delta_t_minutes AS active_delta_t_minutes,
                   r_act.chain_id AS active_chain_id,
                   r_act.chained_with_json AS active_chained_with,
                   r_act.escalation_reasons_json AS active_reasons,
                   r_act.report_json AS active_report_json,
                   r_v1.cvss_score AS v1_cvss,
                   r_v1.carver_raw AS v1_carver,
                   r_v1.ssvc_decision AS v1_ssvc,
                   r_v1.ooda_status AS v1_ooda
            FROM submissions s
            JOIN report_revisions r_act
              ON r_act.submission_id = s.submission_id AND r_act.version = s.current_version
            JOIN report_revisions r_v1
              ON r_v1.submission_id = s.submission_id AND r_v1.version = 1
            {where_sql}
            ORDER BY s.seq ASC
            """,
            params,
        ).fetchall()

        submissions_out: List[Dict[str, Any]] = []
        for r in sub_rows:
            try:
                act_rep = json.loads(r["active_report_json"]) if r["active_report_json"] else {}
            except (TypeError, json.JSONDecodeError):
                act_rep = {}
            act_dt = act_rep.get("delta_t") if isinstance(act_rep, dict) else {}
            act_mt = act_rep.get("standalone_mitigation_tempo") if isinstance(act_rep, dict) else {}
            act_cv = act_rep.get("carver_v") if isinstance(act_rep, dict) else {}
            item: Dict[str, Any] = {
                "submission_id": r["submission_id"],
                "external_ref": r["external_ref"],
                "company": r["company"],
                "app": r["app"],
                "repo": r["repo"],
                "surface": r["surface"],
                "title": r["title"],
                "cwe": r["cwe_raw"],
                "chain_roles": json.loads(r["chain_roles_json"]),
                "current_version": int(r["current_version"]),
                "v1": {
                    "cvss": r["v1_cvss"],
                    "carver_raw": r["v1_carver"],
                    "ssvc": r["v1_ssvc"],
                    "ooda": r["v1_ooda"],
                },
                "active": {
                    "cvss": r["active_cvss"],
                    "carver_raw": r["active_carver"],
                    "ssvc": r["active_ssvc"],
                    "ooda": r["active_ooda"],
                    "delta_t_minutes": r["active_delta_t_minutes"],
                    "delta_t_human": (act_dt or {}).get("delta_t_human"),
                    "tau_d_minutes": (act_dt or {}).get("tau_d_minutes"),
                    "tau_a_minutes": (act_dt or {}).get("tau_a_minutes"),
                    "mt_score": (act_mt or {}).get("score"),
                    "recommended_80pct_action": (act_mt or {}).get("recommended_80pct_action"),
                    "recommended_sla": (act_cv or {}).get("recommended_sla"),
                    "chain_id": r["active_chain_id"],
                    "chained_with": json.loads(r["active_chained_with"]),
                    "escalation_reasons": json.loads(r["active_reasons"]),
                },
            }
            if submission_id:
                revs = self._conn.execute(
                    """
                    SELECT revision_id, version, status, supersedes, superseded_by,
                           chain_id, chained_with_json, cvss_score, cvss_vector,
                           carver_raw, carver_vector, ssvc_decision, ooda_status,
                           escalated, escalation_reasons_json, report_json, created_at
                    FROM report_revisions
                    WHERE submission_id = ?
                    ORDER BY version ASC
                    """,
                    (r["submission_id"],),
                ).fetchall()
                item["revisions"] = [
                    {
                        "revision_id": rv["revision_id"],
                        "version": rv["version"],
                        "status": rv["status"],
                        "supersedes": rv["supersedes"],
                        "superseded_by": rv["superseded_by"],
                        "chain_id": rv["chain_id"],
                        "chained_with": json.loads(rv["chained_with_json"]),
                        "cvss_score": rv["cvss_score"],
                        "cvss_vector": rv["cvss_vector"],
                        "carver_raw": rv["carver_raw"],
                        "carver_vector": rv["carver_vector"],
                        "ssvc_decision": rv["ssvc_decision"],
                        "ooda_status": rv["ooda_status"],
                        "escalated": bool(rv["escalated"]),
                        "escalation_reasons": json.loads(rv["escalation_reasons_json"]),
                        "created_at": rv["created_at"],
                        "report": json.loads(rv["report_json"]),
                    }
                    for rv in revs
                ]
            submissions_out.append(item)

        chain_rows = self._conn.execute(
            "SELECT * FROM exploit_chains ORDER BY compound_cvss_score DESC, created_at ASC"
        ).fetchall()
        sub_ids_set = {s["submission_id"] for s in submissions_out}
        chains_out = [
            {
                "chain_id": c["chain_id"],
                "scope_level": c["scope_level"],
                "scope_value": c["scope_value"],
                "upstream_id": c["upstream_id"],
                "downstream_id": c["downstream_id"],
                "rule_id": c["rule_id"],
                "verification_mode": c["verification_mode"],
                "llm_provider": c["llm_provider"],
                "confidence": c["confidence"],
                "compound_cwe": c["compound_cwe"],
                "compound_cvss_vector": c["compound_cvss_vector"],
                "compound_cvss_score": c["compound_cvss_score"],
                "narrative": c["narrative"],
                "created_at": c["created_at"],
            }
            for c in chain_rows
            if not clauses or (c["upstream_id"] in sub_ids_set or c["downstream_id"] in sub_ids_set)
        ]

        return {
            "db_path": str(self.db_path),
            "total_submissions": len(submissions_out),
            "escalated_submissions": sum(1 for s in submissions_out if s["current_version"] > 1),
            "total_chains": len(chains_out),
            "submissions": submissions_out,
            "chains": chains_out,
        }
