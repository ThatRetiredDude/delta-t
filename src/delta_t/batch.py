"""Native zero-dependency batch scanner ingestion for `delta-t batch`.

Auto-detects and ingests vulnerability reports from:
  - Trivy JSON (`Results[].Vulnerabilities[]`)
  - Grype JSON (`matches[]`)
  - OSV-Scanner JSON (`results[].packages[].vulnerabilities[]`)
  - GitHub Dependabot Alerts JSON (`[{"security_advisory": ..., "security_vulnerability": ...}]`)
  - pip-audit / npm-audit JSON (`dependencies[].vulns[]`)
  - SARIF v2.1.0 (`runs[].results[]`)
  - JSONL / CSV / plain-text CVE or GHSA lists

Collects repository AST/CI telemetry ONCE, batch-enriches FIRST.org EPSS (100 CVEs/call)
and CISA KEV once, and ranks all findings by warfighter urgency:
  (CISA SSVC DESC, Pre-Exploit Deficit DESC, OODA BEHIND/CONTESTED/INSIDE, Δt ASC, CARVER-V DESC).
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import json
import math
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request

from ._version import __version__
from .calculator import AutoAssessment, assess_vulnerability
from .config import load_delta_t_config
from .cvss import parse_cvss
from .model import MT_EVIDENCE_LEVELS, normalize_clock_origin
from .intel import (
    AdvisoryIntel,
    _MAX_HTTP_JSON_BYTES,
    _safe_urlopen,
    _validate_http_url,
    fetch_epss_batch,
    load_kev_index,
)
from .repo_intel import collect_repo_telemetry

_MAX_REPORT_BYTES = 50 * 1024 * 1024

_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,})\b", re.I)
_GHSA_RE = re.compile(r"\b(GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})\b", re.I)
_CWE_RE = re.compile(r"\bCWE-(\d+)\b", re.I)

_SEVERITY_FALLBACK_SCORE = {
    "critical": "9.5",
    "high": "7.8",
    "medium": "5.5",
    "moderate": "5.5",
    "low": "3.1",
    "negligible": "0.0",
    "info": "0.0",
    "informational": "0.0",
    "none": "0.0",
}

_ECO_MAP = {
    "pip": "pypi",
    "pypi": "pypi",
    "python": "pypi",
    "poetry": "pypi",
    "uv": "pypi",
    "npm": "npm",
    "yarn": "npm",
    "pnpm": "npm",
    "node": "npm",
    "cargo": "cargo",
    "crates.io": "cargo",
    "rust": "cargo",
    "rust-crate": "cargo",
    "go": "go",
    "gomod": "go",
    "go-module": "go",
    "golang": "go",
}

_SSVC_RANK = {
    "TRACK": 1, "DEFER": 1,
    "TRACK*": 2, "SCHEDULED": 2,
    "ATTEND": 3, "OUT-OF-CYCLE": 3,
    "ACT": 4, "IMMEDIATE": 4,
}
_OODA_RANK = {"INSIDE": 1, "CONTESTED": 2, "BEHIND": 3}


@dataclass
class RawFinding:
    finding_id: str
    cve_id: Optional[str] = None
    ghsa_id: Optional[str] = None
    vrt_id: Optional[str] = None
    cwe_ids: List[str] = field(default_factory=list)
    cvss_input: Optional[str] = None
    package: Optional[str] = None      # "ecosystem:name"
    title: Optional[str] = None
    source_format: str = "unknown"


@dataclass
class BatchAssessment:
    source_format: str
    target_repo: str
    total_raw_findings: int
    assessments: List[AutoAssessment]
    skipped: List[str] = field(default_factory=list)
    ssvc_role: str = "coordinator"
    config_applied: Optional[Dict[str, Any]] = None

    def __post_init__(self) -> None:
        if self.assessments:
            first_inputs = self.assessments[0].carver_v.ssvc_inputs
            if first_inputs is not None and first_inputs.role in ("coordinator", "deployer"):
                self.ssvc_role = first_inputs.role
            if self.config_applied is None:
                cfg_app = getattr(self.assessments[0], "config_applied", None)
                if cfg_app is not None:
                    self.config_applied = cfg_app

    @property
    def ssvc_counts(self) -> Dict[str, int]:
        cnt = Counter(a.carver_v.ssvc_decision for a in self.assessments)
        if self.ssvc_role == "deployer":
            return {k: cnt.get(k, 0) for k in ("IMMEDIATE", "OUT-OF-CYCLE", "SCHEDULED", "DEFER")}
        return {k: cnt.get(k, 0) for k in ("ACT", "ATTEND", "TRACK*", "TRACK")}

    @property
    def ooda_counts(self) -> Dict[str, int]:
        cnt = Counter(a.carver_v.ooda.status for a in self.assessments if a.carver_v.ooda)
        return {k: cnt.get(k, 0) for k in ("BEHIND", "CONTESTED", "INSIDE")}

    @property
    def pre_exploit_deficit_count(self) -> int:
        return sum(1 for a in self.assessments if a.carver_v.pre_exploit_tempo_deficit)

    @property
    def urgent_count(self) -> int:
        if self.ssvc_role == "deployer":
            return sum(1 for a in self.assessments if a.carver_v.ssvc_decision in ("IMMEDIATE", "OUT-OF-CYCLE"))
        return sum(1 for a in self.assessments if a.carver_v.ssvc_decision in ("ACT", "ATTEND"))

    @property
    def noise_reduction_pct(self) -> float:
        high_cvss = [a for a in self.assessments if a.cvss.base_score >= 7.0]
        if not high_cvss:
            return 0.0
        downgraded_verbs = ("DEFER", "SCHEDULED") if self.ssvc_role == "deployer" else ("TRACK", "TRACK*")
        downgraded = sum(1 for a in high_cvss if a.carver_v.ssvc_decision in downgraded_verbs)
        return round((downgraded / len(high_cvss)) * 100.0, 1)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": "carver-v-batch/1.0-draft",
            "tool": {"name": "delta-t", "version": __version__},
            "ssvc_role": self.ssvc_role,
            "config_applied": self.config_applied,
            "source_format": self.source_format,
            "target_repo": self.target_repo,
            "summary": {
                "ssvc_role": self.ssvc_role,
                "total_raw_findings": self.total_raw_findings,
                "assessed_count": len(self.assessments),
                "skipped_count": len(self.skipped),
                "ssvc_counts": self.ssvc_counts,
                "ooda_counts": self.ooda_counts,
                "urgent_count": self.urgent_count,
                "urgent_act_attend_count": self.urgent_count,
                "pre_exploit_tempo_deficit_count": self.pre_exploit_deficit_count,
                "high_cvss_noise_compression_pct": self.noise_reduction_pct,
            },
            "findings": [a.to_dict() for a in self.assessments],
            "skipped": list(self.skipped),
        }


def _parse_purl(purl: Optional[str]) -> Optional[str]:
    """Extract normalized 'ecosystem:name' from a Package URL (e.g. 'pkg:pypi/requests@2.31.0')."""
    if not purl or not isinstance(purl, str):
        return None
    raw = purl.strip()
    if not raw.lower().startswith("pkg:"):
        return None
    body = raw[4:].split("?", 1)[0].split("#", 1)[0]
    if "/" not in body:
        return None
    ptype, rest = body.split("/", 1)
    # Strip @version suffix safely (preserving npm @scope/name)
    if "@" in rest:
        if rest.startswith("@") or rest.startswith("%40"):
            parts = rest.split("/", 1)
            if len(parts) == 2:
                scope = urllib.parse.unquote(parts[0])
                name = urllib.parse.unquote(parts[1].split("@", 1)[0])
                return _norm_pkg(ptype, f"{scope}/{name}")
        rest = rest.split("@", 1)[0]
    name = urllib.parse.unquote(rest).strip("/")
    if not name:
        return None
    return _norm_pkg(ptype, name)


def _norm_pkg(eco_raw: Optional[str], pkg_name: Optional[str]) -> Optional[str]:
    if not pkg_name:
        return None
    name = str(pkg_name).strip()
    if not name:
        return None
    if ":" in name and not name.startswith("@"):
        e, n = name.split(":", 1)
        return f"{_ECO_MAP.get(e.lower(), e.lower())}:{n}"
    eco = _ECO_MAP.get(str(eco_raw or "").strip().lower(), "generic")
    return f"{eco}:{name}"


def _pick_valid_cvss(candidates: Sequence[Any]) -> Optional[str]:
    for cand in candidates:
        if cand is None:
            continue
        s = str(cand).strip()
        if not s:
            continue
        try:
            parse_cvss(s)
            return s
        except ValueError:
            # Try prepending CVSS:3.1/ if vector lacks header
            if s.startswith("AV:"):
                try:
                    parse_cvss(f"CVSS:3.1/{s}")
                    return f"CVSS:3.1/{s}"
                except ValueError:
                    pass
    return None


def parse_scanner_report(raw_text: str) -> Tuple[str, List[RawFinding]]:
    """Auto-detect and parse Trivy, Grype, OSV-Scanner, Dependabot, pip-audit, SARIF, or JSONL/text."""
    stripped = (raw_text or "").strip()
    if not stripped:
        return "empty", []

    data: Any = None
    try:
        data = json.loads(stripped)
    except json.JSONDecodeError:
        data = None

    findings: List[RawFinding] = []

    # 1. Trivy JSON: {"Results": [{"Type": "...", "Vulnerabilities": [...]}]}
    if isinstance(data, dict) and isinstance(data.get("Results"), list):
        for res_blk in data["Results"]:
            if not isinstance(res_blk, dict):
                continue
            rtype = res_blk.get("Type") or res_blk.get("Class")
            vulns = res_blk.get("Vulnerabilities")
            if not isinstance(vulns, list):
                continue
            for v in vulns:
                if not isinstance(v, dict):
                    continue
                vid = str(v.get("VulnerabilityID") or "").strip()
                if not vid:
                    continue
                m_cve = _CVE_RE.search(vid)
                m_ghsa = _GHSA_RE.search(vid)
                raw_cwes = v.get("CweIDs")
                cwes = (
                    [f"CWE-{m.group(1)}" for c in raw_cwes for m in [_CWE_RE.search(str(c))] if m]
                    if isinstance(raw_cwes, list)
                    else []
                )
                cvss_cands: List[Any] = []
                cvss_map = v.get("CVSS")
                if isinstance(cvss_map, dict):
                    # Prefer V40Vector, then V3Vector, then V40Score/V3Score across vendors (nvd first)
                    ordered = sorted(cvss_map.items(), key=lambda kv: 0 if kv[0] == "nvd" else 1)
                    for _, blk in ordered:
                        if isinstance(blk, dict):
                            cvss_cands.extend([blk.get("V40Vector"), blk.get("V3Vector"), blk.get("V40Score"), blk.get("V3Score")])
                sev = str(v.get("Severity") or "").lower()
                if sev in _SEVERITY_FALLBACK_SCORE:
                    cvss_cands.append(_SEVERITY_FALLBACK_SCORE[sev])
                findings.append(
                    RawFinding(
                        finding_id=vid,
                        cve_id=m_cve.group(1).upper() if m_cve else None,
                        ghsa_id=m_ghsa.group(1) if m_ghsa else None,
                        cwe_ids=cwes,
                        cvss_input=_pick_valid_cvss(cvss_cands),
                        package=_norm_pkg(rtype, v.get("PkgName")),
                        title=str(v.get("Title") or "")[:160] or None,
                        source_format="trivy",
                    )
                )
        return "trivy", findings

    # 2. Grype JSON: {"matches": [{"vulnerability": ..., "artifact": ...}]}
    if isinstance(data, dict) and isinstance(data.get("matches"), list):
        for m in data["matches"]:
            if not isinstance(m, dict):
                continue
            vuln = m.get("vulnerability")
            if not isinstance(vuln, dict):
                continue
            art = m.get("artifact")
            art_dict = art if isinstance(art, dict) else {}
            vid = str(vuln.get("id") or "").strip()
            if not vid:
                continue
            cve_id = vid.upper() if vid.upper().startswith("CVE-") else None
            ghsa_id = vid if vid.upper().startswith("GHSA-") else None
            rel_list = m.get("relatedVulnerabilities")
            rel_dicts = [r for r in rel_list if isinstance(r, dict)] if isinstance(rel_list, list) else []
            for rel in rel_dicts:
                rid = str(rel.get("id") or "")
                if not cve_id and rid.upper().startswith("CVE-"):
                    cve_id = rid.upper()
            cvss_cands = []
            vuln_cvss = vuln.get("cvss")
            cvss_entries: List[Any] = list(vuln_cvss) if isinstance(vuln_cvss, list) else []
            for rel in rel_dicts:
                rc = rel.get("cvss")
                if isinstance(rc, list):
                    cvss_entries.extend(rc)
            for c_entry in cvss_entries:
                if isinstance(c_entry, dict):
                    cvss_cands.append(c_entry.get("vector"))
                    metrics = c_entry.get("metrics")
                    if isinstance(metrics, dict):
                        cvss_cands.append(metrics.get("baseScore"))
            sev = str(vuln.get("severity") or "").lower()
            if sev in _SEVERITY_FALLBACK_SCORE:
                cvss_cands.append(_SEVERITY_FALLBACK_SCORE[sev])
            findings.append(
                RawFinding(
                    finding_id=cve_id or ghsa_id or vid,
                    cve_id=cve_id,
                    ghsa_id=ghsa_id,
                    cvss_input=_pick_valid_cvss(cvss_cands),
                    package=_norm_pkg(art_dict.get("type"), art_dict.get("name")),
                    title=str(vuln.get("description") or "")[:160] or None,
                    source_format="grype",
                )
            )
        return "grype", findings

    # 3. OSV-Scanner JSON: {"results": [{"packages": [{"package": ..., "vulnerabilities": [...]}]}]}
    if isinstance(data, dict) and isinstance(data.get("results"), list):
        for rblk in data["results"]:
            if not isinstance(rblk, dict):
                continue
            pkgs = rblk.get("packages")
            if not isinstance(pkgs, list):
                continue
            for pblk in pkgs:
                if not isinstance(pblk, dict):
                    continue
                pkg_info = pblk.get("package")
                pkg_dict = pkg_info if isinstance(pkg_info, dict) else {}
                pkg_str = _norm_pkg(pkg_dict.get("ecosystem"), pkg_dict.get("name"))
                p_vulns = pblk.get("vulnerabilities")
                if not isinstance(p_vulns, list):
                    continue
                for v in p_vulns:
                    if not isinstance(v, dict):
                        continue
                    vid = str(v.get("id") or "").strip()
                    raw_aliases = v.get("aliases")
                    aliases = [str(a) for a in raw_aliases] if isinstance(raw_aliases, list) else []
                    all_ids = [vid] + aliases
                    cve_id = next((x.upper() for x in all_ids if x.upper().startswith("CVE-")), None)
                    ghsa_id = next((x for x in all_ids if x.upper().startswith("GHSA-")), None)
                    db_raw = v.get("database_specific")
                    db_spec = db_raw if isinstance(db_raw, dict) else {}
                    raw_cwes = db_spec.get("cwe_ids")
                    cwes = (
                        [f"CWE-{mc.group(1)}" for c in raw_cwes for mc in [_CWE_RE.search(str(c))] if mc]
                        if isinstance(raw_cwes, list)
                        else []
                    )
                    raw_sev_list = v.get("severity")
                    cvss_cands = (
                        [s.get("score") for s in raw_sev_list if isinstance(s, dict)]
                        if isinstance(raw_sev_list, list)
                        else []
                    )
                    sev = str(db_spec.get("severity") or "").lower()
                    if sev in _SEVERITY_FALLBACK_SCORE:
                        cvss_cands.append(_SEVERITY_FALLBACK_SCORE[sev])
                    findings.append(
                        RawFinding(
                            finding_id=cve_id or ghsa_id or vid,
                            cve_id=cve_id,
                            ghsa_id=ghsa_id,
                            cwe_ids=cwes,
                            cvss_input=_pick_valid_cvss(cvss_cands),
                            package=pkg_str,
                            title=str(v.get("summary") or "")[:160] or None,
                            source_format="osv-scanner",
                        )
                    )
        return "osv-scanner", findings

    # 4. SARIF v2.1.0: {"runs": [{"tool": ..., "results": [...]}]}
    if isinstance(data, dict) and isinstance(data.get("runs"), list):
        for run in data["runs"]:
            if not isinstance(run, dict):
                continue
            rules_by_id: Dict[str, Dict[str, Any]] = {}
            tool_obj = run.get("tool")
            driver_obj = tool_obj.get("driver") if isinstance(tool_obj, dict) else None
            raw_rules = driver_obj.get("rules") if isinstance(driver_obj, dict) else None
            if isinstance(raw_rules, list):
                for rule in raw_rules:
                    if isinstance(rule, dict) and rule.get("id"):
                        rules_by_id[str(rule["id"])] = rule
            raw_results = run.get("results")
            if not isinstance(raw_results, list):
                continue
            for res_item in raw_results:
                if not isinstance(res_item, dict):
                    continue
                rid = str(res_item.get("ruleId") or "").strip()
                rule = rules_by_id.get(rid, {})
                rprops = rule.get("properties") if isinstance(rule.get("properties"), dict) else {}
                iprops = res_item.get("properties") if isinstance(res_item.get("properties"), dict) else {}
                raw_tags = rprops.get("tags")
                tags = [str(t) for t in raw_tags] if isinstance(raw_tags, list) else []
                msg_obj = res_item.get("message")
                msg = str(msg_obj.get("text") or "") if isinstance(msg_obj, dict) else ""
                hay = f"{rid} {msg} {' '.join(tags)}"
                m_cve = _CVE_RE.search(hay)
                m_ghsa = _GHSA_RE.search(hay)
                cwes = []
                for mc in _CWE_RE.finditer(hay):
                    cid = f"CWE-{mc.group(1)}"
                    if cid not in cwes:
                        cwes.append(cid)
                cvss_cands = [
                    iprops.get("cvss_plus_mt_vector"),
                    iprops.get("cvss"),
                    rprops.get("security-severity"),
                ]
                lvl = str(res_item.get("level") or "").lower()
                if lvl == "error":
                    cvss_cands.append("8.0")
                elif lvl == "warning":
                    cvss_cands.append("5.5")
                else:
                    cvss_cands.append("3.1")
                findings.append(
                    RawFinding(
                        finding_id=m_cve.group(1).upper() if m_cve else (m_ghsa.group(1) if m_ghsa else (rid or "SARIF-FINDING")),
                        cve_id=m_cve.group(1).upper() if m_cve else None,
                        ghsa_id=m_ghsa.group(1) if m_ghsa else None,
                        cwe_ids=cwes,
                        cvss_input=_pick_valid_cvss(cvss_cands),
                        title=msg[:160] or None,
                        source_format="sarif",
                    )
                )
        return "sarif", findings

    # 5. pip-audit JSON: {"dependencies": [{"name": ..., "vulns": [...]}]}
    if isinstance(data, dict) and isinstance(data.get("dependencies"), list):
        for dep in data["dependencies"]:
            if not isinstance(dep, dict):
                continue
            pkg_str = _norm_pkg("pypi", dep.get("name"))
            raw_vulns = dep.get("vulns")
            if not isinstance(raw_vulns, list):
                continue
            for v in raw_vulns:
                if not isinstance(v, dict):
                    continue
                vid = str(v.get("id") or "").strip()
                raw_aliases = v.get("aliases")
                aliases = [str(a) for a in raw_aliases] if isinstance(raw_aliases, list) else []
                all_ids = [vid] + aliases
                cve_id = next((x.upper() for x in all_ids if x.upper().startswith("CVE-")), None)
                ghsa_id = next((x for x in all_ids if x.upper().startswith("GHSA-")), None)
                findings.append(
                    RawFinding(
                        finding_id=cve_id or ghsa_id or vid,
                        cve_id=cve_id,
                        ghsa_id=ghsa_id,
                        package=pkg_str,
                        title=str(v.get("description") or "")[:160] or None,
                        source_format="pip-audit",
                    )
                )
        return "pip-audit", findings

    # 5b. CycloneDX JSON: {"bomFormat": "CycloneDX", "components": [...], "vulnerabilities": [...]}
    if isinstance(data, dict) and str(data.get("bomFormat") or "").strip().lower() == "cyclonedx":
        comp_by_ref: Dict[str, Optional[str]] = {}
        raw_comps = data.get("components")
        if isinstance(raw_comps, list):
            for comp in raw_comps:
                if not isinstance(comp, dict):
                    continue
                ref = str(comp.get("bom-ref") or comp.get("purl") or comp.get("name") or "").strip()
                if not ref:
                    continue
                pkg_s = _parse_purl(comp.get("purl")) or _norm_pkg(comp.get("type"), comp.get("name"))
                comp_by_ref[ref] = pkg_s
                if comp.get("purl") and isinstance(comp.get("purl"), str):
                    comp_by_ref[comp["purl"].strip()] = pkg_s

        raw_vulns = data.get("vulnerabilities")
        if isinstance(raw_vulns, list):
            for v in raw_vulns:
                if not isinstance(v, dict):
                    continue
                vid = str(v.get("id") or "").strip()
                if not vid:
                    continue
                m_cve = _CVE_RE.search(vid)
                m_ghsa = _GHSA_RE.search(vid)
                cve_id = m_cve.group(1).upper() if m_cve else None
                ghsa_id = m_ghsa.group(1) if m_ghsa else None

                raw_cwes = v.get("cwes")
                cwes: List[str] = []
                if isinstance(raw_cwes, list):
                    for c in raw_cwes:
                        if isinstance(c, int) and not isinstance(c, bool):
                            cid = f"CWE-{c}"
                        else:
                            mc = _CWE_RE.search(str(c or ""))
                            cid = f"CWE-{mc.group(1)}" if mc else (f"CWE-{str(c).strip()}" if str(c).strip().isdigit() else "")
                        if cid and cid not in cwes:
                            cwes.append(cid)

                cvss_cands: List[Any] = []
                raw_ratings = v.get("ratings")
                if isinstance(raw_ratings, list):
                    for r in raw_ratings:
                        if not isinstance(r, dict):
                            continue
                        cvss_cands.append(r.get("vector"))
                        cvss_cands.append(r.get("score"))
                        sev = str(r.get("severity") or "").lower()
                        if sev in _SEVERITY_FALLBACK_SCORE:
                            cvss_cands.append(_SEVERITY_FALLBACK_SCORE[sev])

                pkg_str: Optional[str] = None
                raw_affects = v.get("affects")
                if isinstance(raw_affects, list):
                    for aff in raw_affects:
                        if not isinstance(aff, dict):
                            continue
                        aref = str(aff.get("ref") or "").strip()
                        if not aref:
                            continue
                        pkg_str = comp_by_ref.get(aref) or _parse_purl(aref)
                        if pkg_str:
                            break

                findings.append(
                    RawFinding(
                        finding_id=cve_id or ghsa_id or vid,
                        cve_id=cve_id,
                        ghsa_id=ghsa_id,
                        cwe_ids=cwes,
                        cvss_input=_pick_valid_cvss(cvss_cands),
                        package=pkg_str,
                        title=str(v.get("description") or v.get("detail") or "")[:160] or None,
                        source_format="cyclonedx",
                    )
                )
        return "cyclonedx", findings

    # 5c. SPDX JSON: {"spdxVersion": "SPDX-2.3", "packages": [{"externalRefs": [...]}]}
    if isinstance(data, dict) and str(data.get("spdxVersion") or "").strip().upper().startswith("SPDX-"):
        raw_pkgs = data.get("packages")
        if isinstance(raw_pkgs, list):
            for pkg_blk in raw_pkgs:
                if not isinstance(pkg_blk, dict):
                    continue
                raw_refs = pkg_blk.get("externalRefs")
                if not isinstance(raw_refs, list):
                    continue
                pkg_purl: Optional[str] = None
                sec_refs: List[Dict[str, Any]] = []
                for ref in raw_refs:
                    if not isinstance(ref, dict):
                        continue
                    cat = str(ref.get("referenceCategory") or "").upper()
                    rtype = str(ref.get("referenceType") or "").lower()
                    loc = str(ref.get("referenceLocator") or "").strip()
                    if rtype == "purl" and not pkg_purl:
                        pkg_purl = _parse_purl(loc)
                    if (
                        cat == "SECURITY"
                        or rtype in ("advisory", "cve", "ghsa", "fix")
                        or _CVE_RE.search(loc)
                        or _GHSA_RE.search(loc)
                    ):
                        sec_refs.append(ref)

                pkg_str = pkg_purl or _norm_pkg("generic", pkg_blk.get("name"))
                for ref in sec_refs:
                    loc = str(ref.get("referenceLocator") or "").strip()
                    comment = str(ref.get("comment") or "")
                    hay = f"{loc} {comment}"
                    m_cve = _CVE_RE.search(hay)
                    m_ghsa = _GHSA_RE.search(hay)
                    if not (m_cve or m_ghsa):
                        continue
                    cwes: List[str] = []
                    for mc in _CWE_RE.finditer(hay):
                        cid = f"CWE-{mc.group(1)}"
                        if cid not in cwes:
                            cwes.append(cid)
                    cve_id = m_cve.group(1).upper() if m_cve else None
                    ghsa_id = m_ghsa.group(1) if m_ghsa else None
                    findings.append(
                        RawFinding(
                            finding_id=cve_id or ghsa_id or loc,
                            cve_id=cve_id,
                            ghsa_id=ghsa_id,
                            cwe_ids=cwes,
                            cvss_input=_pick_valid_cvss([ref.get("cvss"), ref.get("score")]),
                            package=pkg_str,
                            title=(comment or str(pkg_blk.get("name") or ""))[:160] or None,
                            source_format="spdx",
                        )
                    )
        return "spdx", findings

    # 6. Dependabot Alerts JSON array or generic JSON list of findings
    if isinstance(data, list):
        if data and isinstance(data[0], dict) and "security_advisory" in data[0]:
            for alert in data:
                if not isinstance(alert, dict):
                    continue
                adv_raw = alert.get("security_advisory")
                if not isinstance(adv_raw, dict):
                    continue
                adv = adv_raw
                sv_raw = alert.get("security_vulnerability")
                sv = sv_raw if isinstance(sv_raw, dict) else {}
                pkg_raw = sv.get("package")
                pkg_blk = pkg_raw if isinstance(pkg_raw, dict) else {}
                cve_id = str(adv.get("cve_id") or "").upper() or None
                ghsa_id = str(adv.get("ghsa_id") or "") or None
                raw_cwes = adv.get("cwes")
                cwes = []
                if isinstance(raw_cwes, list):
                    for c in raw_cwes:
                        c_val = c.get("cwe_id") if isinstance(c, dict) else c
                        mc = _CWE_RE.search(str(c_val or ""))
                        if mc:
                            cwes.append(f"CWE-{mc.group(1)}")
                cvss_sevs = adv.get("cvss_severities") if isinstance(adv.get("cvss_severities"), dict) else {}
                v4_blk = cvss_sevs.get("cvss_v4") if isinstance(cvss_sevs.get("cvss_v4"), dict) else {}
                v3_blk = cvss_sevs.get("cvss_v3") if isinstance(cvss_sevs.get("cvss_v3"), dict) else {}
                leg_blk = adv.get("cvss") if isinstance(adv.get("cvss"), dict) else {}
                cvss_v4 = v4_blk.get("vector_string")
                cvss_v3 = v3_blk.get("vector_string")
                cvss_leg = leg_blk.get("vector_string")
                cvss_sc = leg_blk.get("score")
                sev = str(adv.get("severity") or "").lower()
                cands = [cvss_v4, cvss_v3, cvss_leg, cvss_sc, _SEVERITY_FALLBACK_SCORE.get(sev)]
                findings.append(
                    RawFinding(
                        finding_id=cve_id or ghsa_id or "DEPENDABOT-ALERT",
                        cve_id=cve_id,
                        ghsa_id=ghsa_id,
                        cwe_ids=cwes,
                        cvss_input=_pick_valid_cvss(cands),
                        package=_norm_pkg(pkg_blk.get("ecosystem"), pkg_blk.get("name")),
                        title=str(adv.get("summary") or "")[:160] or None,
                        source_format="dependabot",
                    )
                )
            return "dependabot", findings

        # Generic JSON array of objects or strings
        for item in data:
            if isinstance(item, str):
                mc = _CVE_RE.search(item)
                mg = _GHSA_RE.search(item)
                if mc or mg:
                    findings.append(
                        RawFinding(
                            finding_id=mc.group(1).upper() if mc else mg.group(1),
                            cve_id=mc.group(1).upper() if mc else None,
                            ghsa_id=mg.group(1) if mg else None,
                            source_format="json-list",
                        )
                    )
            elif isinstance(item, dict):
                cve_id = str(item.get("cve") or item.get("cve_id") or "").strip().upper() or None
                ghsa_id = str(item.get("ghsa") or item.get("ghsa_id") or "").strip() or None
                vrt_id = str(item.get("vrt") or item.get("vrt_id") or "").strip() or None
                cwe_raw = item.get("cwe") or item.get("cwes")
                cwes = [f"CWE-{mc.group(1)}" for mc in _CWE_RE.finditer(str(cwe_raw or ""))]
                findings.append(
                    RawFinding(
                        finding_id=cve_id or ghsa_id or vrt_id or str(item.get("id") or "CUSTOM"),
                        cve_id=cve_id,
                        ghsa_id=ghsa_id,
                        vrt_id=vrt_id,
                        cwe_ids=cwes,
                        cvss_input=_pick_valid_cvss([item.get("cvss"), item.get("score")]),
                        package=_norm_pkg(item.get("ecosystem"), item.get("package")) if item.get("package") else None,
                        title=str(item.get("title") or item.get("summary") or "")[:160] or None,
                        source_format="json-list",
                    )
                )
        return "json-list", findings

    # 7. JSONL or plain-text CVE/GHSA list
    fmt_tag = "text-list"
    for line in stripped.splitlines():
        ln = line.strip()
        if not ln or ln.startswith("#"):
            continue
        if ln.startswith("{"):
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict):
                    fmt_tag = "jsonl"
                    cve_id = str(obj.get("cve") or obj.get("cve_id") or "").strip().upper() or None
                    ghsa_id = str(obj.get("ghsa") or obj.get("ghsa_id") or "").strip() or None
                    vrt_id = str(obj.get("vrt") or obj.get("vrt_id") or "").strip() or None
                    cwes = [f"CWE-{mc.group(1)}" for mc in _CWE_RE.finditer(str(obj.get("cwe") or ""))]
                    findings.append(
                        RawFinding(
                            finding_id=cve_id or ghsa_id or vrt_id or str(obj.get("id") or "JSONL"),
                            cve_id=cve_id,
                            ghsa_id=ghsa_id,
                            vrt_id=vrt_id,
                            cwe_ids=cwes,
                            cvss_input=_pick_valid_cvss([obj.get("cvss"), obj.get("score")]),
                            package=_norm_pkg(obj.get("ecosystem"), obj.get("package")) if obj.get("package") else None,
                            source_format="jsonl",
                        )
                    )
                    continue
            except json.JSONDecodeError:
                pass
        mc = _CVE_RE.search(ln)
        mg = _GHSA_RE.search(ln)
        if mc or mg:
            findings.append(
                RawFinding(
                    finding_id=mc.group(1).upper() if mc else mg.group(1),
                    cve_id=mc.group(1).upper() if mc else None,
                    ghsa_id=mg.group(1) if mg else None,
                    source_format="text-list",
                )
            )
    return fmt_tag, findings


def assess_batch_report(
    *,
    repo_target: str,
    report_path: str,
    subpath: Optional[str] = None,
    asset_type: str = "auto",
    exposure: str = "auto",
    mission_tier: str = "auto",
    data_sensitivity: str = "auto",
    has_waf_or_flag: Optional[bool] = None,
    contact_observed: Optional[bool] = None,
    clock_origin: Optional[str] = None,
    mt_overlay_mode: str = "hybrid",
    compat_cvss_version: str = "3.1",
    github_token: Optional[str] = None,
    nvd_api_key: Optional[str] = None,
    kev_file: Optional[str] = None,
    intel_mirror: Optional[str] = None,
    ssvc_role: Optional[str] = None,
    safety_impact: Optional[str] = None,
    ssvc_exposure: Optional[str] = None,
    mission_impact: Optional[str] = None,
    strict_ssvc: bool = False,
    tau_d_minutes: Optional[float] = None,
    mt_evidence_level: Optional[str] = None,
    mt_evidence_ref: Optional[str] = None,
    eta: Optional[float] = None,
    config_path: Optional[str] = None,
    offline: bool = False,
    use_cache: bool = True,
) -> BatchAssessment:
    """Ingest a multi-finding scanner report, inspect the target repo once, batch-enrich EPSS/KEV, and rank."""
    if ssvc_role is not None and ssvc_role not in ("coordinator", "deployer"):
        raise ValueError(f"Invalid ssvc_role: {ssvc_role!r} (expected 'coordinator' or 'deployer')")
    if ssvc_exposure is not None and ssvc_exposure not in ("auto", "small", "controlled", "open"):
        raise ValueError(f"Invalid ssvc_exposure: {ssvc_exposure!r} (expected 'auto', 'small', 'controlled', or 'open')")
    if tau_d_minutes is not None:
        td_f = float(tau_d_minutes)
        if not (math.isfinite(td_f) and 1.0 <= td_f <= 525600.0):
            raise ValueError(f"tau_d_minutes must be finite and in [1.0, 525600.0], got {tau_d_minutes!r}")
    if eta is not None:
        eta_f = float(eta)
        if not (math.isfinite(eta_f) and 0.0 < eta_f <= 1.0):
            raise ValueError(f"eta must be finite and in (0.0, 1.0], got {eta!r}")
    if mt_evidence_level is not None and mt_evidence_level not in MT_EVIDENCE_LEVELS:
        raise ValueError(
            f"Invalid mt_evidence_level: {mt_evidence_level!r} (expected one of {', '.join(MT_EVIDENCE_LEVELS)})"
        )
    if contact_observed is not None and not isinstance(contact_observed, bool):
        raise ValueError(f"contact_observed must be a boolean or None, got {contact_observed!r}")
    norm_clock_origin = normalize_clock_origin(clock_origin)
    if norm_clock_origin == "contact-observed" and contact_observed is False:
        raise ValueError(
            "Conflicting inputs: clock_origin='contact-observed' cannot be combined with contact_observed=False"
        )

    cfg_applied: Optional[Dict[str, Any]] = None
    effective_role = ssvc_role or "coordinator"
    if config_path is not None:
        cfg = load_delta_t_config(config_path=config_path)
        if cfg.source_path:
            active_fn = getattr(cfg, "active_overrides", None)
            overrides = active_fn() if callable(active_fn) else {}
            cfg_applied = {"source_path": cfg.source_path, "overrides": overrides}
        if ssvc_role is None and cfg.ssvc_role:
            effective_role = cfg.ssvc_role

    rpath = Path(report_path).expanduser()
    if not rpath.is_file():
        raise ValueError(f"Scanner report file not found: {report_path!r}")
    if rpath.stat().st_size > _MAX_REPORT_BYTES:
        raise ValueError(f"Scanner report exceeds maximum allowed size ({_MAX_REPORT_BYTES} bytes): {report_path!r}")
    with rpath.open("rb") as fh:
        raw_bytes = fh.read(_MAX_REPORT_BYTES + 1)
    if len(raw_bytes) > _MAX_REPORT_BYTES:
        raise ValueError(f"Scanner report exceeds maximum allowed size ({_MAX_REPORT_BYTES} bytes): {report_path!r}")
    raw_text = raw_bytes.decode("utf-8", errors="replace")
    source_fmt, raw_findings = parse_scanner_report(raw_text)

    # 1. Inspect target repository ONCE
    repo_tel = collect_repo_telemetry(
        repo_target,
        subpath=subpath,
        github_token=github_token,
        offline=offline,
        use_cache=use_cache,
    )

    # 2. Deduplicate (finding_id, package) pairs while preserving richer metadata
    dedup: Dict[Tuple[str, str], RawFinding] = {}
    for rf in raw_findings:
        key = (rf.cve_id or rf.ghsa_id or rf.vrt_id or rf.finding_id, rf.package or "")
        if key not in dedup:
            dedup[key] = rf
        else:
            prev = dedup[key]
            if not prev.cvss_input and rf.cvss_input:
                prev.cvss_input = rf.cvss_input
            if not prev.cwe_ids and rf.cwe_ids:
                prev.cwe_ids = rf.cwe_ids

    unique_findings = list(dedup.values())

    # 3. Batch-fetch via optional Cloudflare D1 mirror first, then FIRST.org EPSS & CISA KEV fallback
    all_cves = [rf.cve_id for rf in unique_findings if rf.cve_id]
    epss_map: Dict[str, Tuple[float, Optional[float], Optional[str]]] = {}
    kev_index: Dict[str, Dict[str, str]] = {}
    mirror_adv: Dict[str, Dict[str, Any]] = {}
    mirror_base = (intel_mirror or "").strip().rstrip("/")
    if mirror_base and not offline and all_cves:
        try:
            safe_mirror = _validate_http_url(f"{mirror_base}/api/v1/intel/batch")
        except ValueError:
            safe_mirror = None
        if safe_mirror:
            for i in range(0, len(all_cves), 200):
                chunk = all_cves[i : i + 200]
                try:
                    req = urllib.request.Request(
                        safe_mirror,
                        data=json.dumps({"cves": chunk}).encode("utf-8"),
                        headers={"Content-Type": "application/json", "User-Agent": f"delta-t/{__version__}"},
                        method="POST",
                    )
                    raw_resp = _safe_urlopen(req, timeout=8, max_bytes=_MAX_HTTP_JSON_BYTES, allow_redirects=False)
                    mresp = json.loads(raw_resp.decode("utf-8"))
                    if not isinstance(mresp, dict):
                        continue
                    items_map = mresp.get("items")
                    if not isinstance(items_map, dict):
                        continue
                    for cid, blk in items_map.items():
                        if not isinstance(blk, dict):
                            continue
                        if isinstance(blk.get("epss"), dict) and blk["epss"].get("epss") is not None:
                            e_obj = blk["epss"]
                            epss_map[cid] = (
                                float(e_obj["epss"]),
                                float(e_obj["percentile"]) if e_obj.get("percentile") is not None else None,
                                str(e_obj.get("score_date") or "") or None,
                            )
                        if isinstance(blk.get("kev"), dict) and blk["kev"].get("cve_id"):
                            k_obj = blk["kev"]
                            kev_index[cid] = {
                                "cveID": cid,
                                "dateAdded": str(k_obj.get("date_added") or ""),
                                "dueDate": str(k_obj.get("due_date") or ""),
                                "knownRansomwareCampaignUse": str(k_obj.get("ransomware_use") or "Unknown"),
                            }
                        if isinstance(blk.get("advisory"), dict) and blk["advisory"].get("cvss_vector"):
                            mirror_adv[cid] = blk["advisory"]
                except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError, ValueError):
                    pass

    remaining_cves = [c for c in all_cves if c not in epss_map]
    if remaining_cves:
        epss_map.update(fetch_epss_batch(remaining_cves, offline=offline, use_cache=use_cache))
    if not kev_index:
        kev_index = load_kev_index(kev_file=kev_file, offline=offline, use_cache=use_cache)

    assessments: List[AutoAssessment] = []
    skipped: List[str] = []

    for rf in unique_findings:
        if rf.cve_id and rf.cve_id in mirror_adv:
            ma = mirror_adv[rf.cve_id]
            if not rf.cvss_input and ma.get("cvss_vector"):
                rf.cvss_input = str(ma["cvss_vector"])
            if not rf.cwe_ids and ma.get("cwe"):
                rf.cwe_ids = [str(ma["cwe"])]
        epss_tuple = epss_map.get(rf.cve_id) if rf.cve_id else None
        kev_rec = kev_index.get(rf.cve_id) if rf.cve_id else None
        in_kev_flag = True if kev_rec is not None else (False if kev_index else None)
        ransomware_flag = bool(kev_rec and str(kev_rec.get("knownRansomwareCampaignUse") or "").lower() == "known")

        # When scanner already gave CVSS (or VRT), avoid slow per-CVE NVD calls!
        need_live_advisory = (rf.cvss_input is None and rf.vrt_id is None)
        try:
            res = assess_vulnerability(
                repo_target=repo_target,
                cwe=rf.cwe_ids if rf.cwe_ids else None,
                cvss=rf.cvss_input,
                cve=rf.cve_id if need_live_advisory else None,
                ghsa=rf.ghsa_id if (need_live_advisory and not rf.cve_id) else None,
                vrt=rf.vrt_id,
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
                contact_observed=contact_observed,
                clock_origin=clock_origin,
                mt_overlay_mode=mt_overlay_mode,
                compat_cvss_version=compat_cvss_version,
                package=rf.package,
                github_token=github_token,
                nvd_api_key=nvd_api_key,
                kev_file=kev_file,
                intel_mirror=intel_mirror,
                ssvc_role=ssvc_role,
                safety_impact=safety_impact,
                ssvc_exposure=ssvc_exposure,
                mission_impact=mission_impact,
                strict_ssvc=strict_ssvc,
                tau_d_minutes=tau_d_minutes,
                mt_evidence_level=mt_evidence_level,
                mt_evidence_ref=mt_evidence_ref,
                eta=eta,
                config_path=config_path,
                offline=offline,
                use_cache=use_cache,
                precollected_repo=repo_tel,
            )
            # Attach CVE/GHSA advisory metadata even when fast-path skipped live NVD HTTP lookup
            if res.advisory is None and (rf.cve_id or rf.ghsa_id):
                sources: List[str] = [f"scanner:{source_fmt}"]
                if epss_tuple:
                    sources.append("first-epss")
                if kev_index:
                    sources.append("cisa-kev-file" if kev_file else "cisa-kev")
                res.advisory = AdvisoryIntel(
                    cve_id=rf.cve_id,
                    ghsa_id=rf.ghsa_id,
                    summary=rf.title,
                    cvss_vector=res.cvss.canonical_vector,
                    cvss_score=res.cvss.base_score,
                    cvss_version=res.cvss.version,
                    cvss_source=source_fmt,
                    cwes=[res.cwe.cwe_id],
                    epss=epss_tuple[0] if epss_tuple else None,
                    epss_percentile=epss_tuple[1] if epss_tuple else None,
                    epss_date=epss_tuple[2] if epss_tuple else None,
                    in_kev=bool(kev_rec),
                    kev_date_added=kev_rec.get("dateAdded") if kev_rec else None,
                    kev_due_date=kev_rec.get("dueDate") if kev_rec else None,
                    kev_ransomware=kev_rec.get("knownRansomwareCampaignUse") if kev_rec else None,
                    sources_consulted=sources,
                )
                res.extra_factors["cve"] = rf.cve_id
                res.extra_factors["ghsa"] = rf.ghsa_id
            assessments.append(res)
        except ValueError as exc:
            err_low = str(exc).lower()
            if any(
                tok in err_low
                for tok in (
                    "strict_ssvc",
                    "strict-ssvc",
                    "effectiveness-verified",
                    "mt_evidence",
                    "mission_impact",
                    "safety_impact",
                    "tau_d_minutes",
                    "clock_origin",
                    "contact_observed",
                    "configuration",
                )
            ):
                raise
            skipped.append(f"{rf.finding_id}: {exc}")

    # Sort warfighter-first: SSVC rank DESC, pre_exploit_tempo_deficit DESC, OODA rank DESC, Δt ASC, CARVER-V DESC
    assessments.sort(
        key=lambda a: (
            -_SSVC_RANK[a.carver_v.ssvc_decision],
            0 if a.carver_v.pre_exploit_tempo_deficit else 1,
            -_OODA_RANK[a.carver_v.ooda.status] if a.carver_v.ooda else 0,
            a.carver_v.ooda.delta_t_minutes if a.carver_v.ooda else 0.0,
            -a.carver_v.raw_total,
            -a.cvss.base_score,
        )
    )

    if assessments:
        first_inputs = assessments[0].carver_v.ssvc_inputs
        if first_inputs is not None and first_inputs.role in ("coordinator", "deployer"):
            effective_role = first_inputs.role
        first_cfg = getattr(assessments[0], "config_applied", None)
        if first_cfg is not None:
            cfg_applied = first_cfg

    return BatchAssessment(
        source_format=source_fmt,
        target_repo=repo_tel.full_name,
        total_raw_findings=len(raw_findings),
        assessments=assessments,
        skipped=skipped,
        ssvc_role=effective_role,
        config_applied=cfg_applied,
    )
