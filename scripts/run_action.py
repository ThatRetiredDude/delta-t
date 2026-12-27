#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Isolated GitHub Action entrypoint for Δt (delta-t).

Invoked by `action.yml` via `python3 -S "${GITHUB_ACTION_PATH}/scripts/run_action.py"`
so untrusted checked-out PR workspaces (CWD) can never shadow Python stdlib modules,
`sitecustomize.py`, or `delta_t`.
"""

from __future__ import annotations

import sys  # C built-in module (never resolved from filesystem)


def _bootstrap_sys_path() -> None:
    """Strip empty, relative, and CWD entries from sys.path using only built-ins."""
    cwd = ""
    for mod_name in ("posix", "nt"):
        if mod_name in sys.builtin_module_names:
            try:
                cwd = __import__(mod_name).getcwd()
            except OSError:
                cwd = ""
            break

    is_win = "nt" in sys.builtin_module_names
    blocked_cwds: set[str] = set()
    if cwd:
        norm = cwd.rstrip("/\\")
        blocked_cwds.add(norm.lower() if is_win else norm)
        if not is_win:
            if norm.startswith("/private/") and len(norm) > len("/private/"):
                blocked_cwds.add(norm[len("/private") :])
            elif norm.startswith(("/var/", "/tmp/")):
                blocked_cwds.add("/private" + norm)

    cleaned: list[str] = []
    for entry in sys.path:
        if not entry or entry in (".", "./", ".\\"):
            continue
        if is_win:
            is_abs = (
                (len(entry) >= 3 and entry[1] == ":" and entry[2] in ("\\", "/"))
                or entry.startswith("\\\\")
                or entry.startswith("//")
            )
        else:
            is_abs = entry.startswith("/")
        if not is_abs:
            continue
        entry_key = entry.rstrip("/\\").lower() if is_win else entry.rstrip("/\\")
        if entry_key in blocked_cwds:
            continue
        cleaned.append(entry)
    sys.path[:] = cleaned


_bootstrap_sys_path()

import os  # noqa: E402


def _pin_action_src() -> str:
    """Resolve the trusted action `src/` directory and pin it at sys.path[0]."""
    script_dir = os.path.dirname(os.path.realpath(__file__))
    action_src = os.path.realpath(os.path.join(os.path.dirname(script_dir), "src"))
    cwd_norm = os.path.normcase(os.path.realpath(os.getcwd()))
    action_src_norm = os.path.normcase(action_src)
    script_dir_norm = os.path.normcase(script_dir)

    filtered: list[str] = []
    for entry in sys.path:
        if not entry or entry in (".", "./", ".\\"):
            continue
        try:
            entry_norm = os.path.normcase(os.path.realpath(entry))
        except OSError:
            continue
        if entry_norm == cwd_norm and entry_norm != action_src_norm:
            continue
        if entry_norm in (script_dir_norm, action_src_norm):
            continue
        filtered.append(entry)

    sys.path[:] = [action_src, *filtered]
    return action_src


_pin_action_src()

import json  # noqa: E402
from pathlib import Path  # noqa: E402
import tempfile  # noqa: E402
import uuid  # noqa: E402

import delta_t.model as _delta_t_model  # noqa: E402
from delta_t.batch import assess_batch_report  # noqa: E402
from delta_t.calculator import assess_vulnerability  # noqa: E402
from delta_t.cli import (  # noqa: E402
    _SSVC_RANK,
    _TEMPO_RANK,
    _render_batch_markdown,
    _render_markdown,
)
from delta_t.sarif import assessment_to_sarif, assessments_to_sarif  # noqa: E402

_STATIC_TEMPO_GATE_FLOOR_MINUTES: float = 2880.0  # MT:3 (48h)


def _configure_utf8_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def opt(name: str) -> str | None:
    val = os.environ.get(name, "").strip()
    return val or None


def opt_bool(name: str) -> bool | None:
    val = opt(name)
    if val is None:
        return None
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    print(f"::error::Invalid boolean for {name}: {val!r} (expected 'true' or 'false')")
    sys.exit(1)


def _safe_write_temp(path: Path, text: str) -> Path:
    if path.is_symlink():
        path.unlink()
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


def _is_os_alias_symlink(p: Path) -> bool:
    return os.name == "posix" and sys.platform == "darwin" and str(p) in ("/tmp", "/var", "/etc")


def _check_no_symlink_ancestors(target: Path, raw_label: str) -> None:
    if target.is_symlink():
        print(f"::error::Refusing to write SARIF output through symlink: {raw_label!r}")
        sys.exit(1)
    abs_p = Path(os.path.abspath(str(target)))
    for anc in abs_p.parents:
        if _is_os_alias_symlink(anc):
            continue
        if anc.is_symlink():
            print(f"::error::Refusing to write SARIF output inside symlink directory {anc}: {raw_label!r}")
            sys.exit(1)


def _resolve_safe_sarif_path(raw_target: str, runner_temp: Path) -> Path:
    raw_p = Path(raw_target)
    ws_env = os.environ.get("GITHUB_WORKSPACE", "").strip()
    if ws_env:
        ws_root = Path(ws_env).resolve()
        candidate = (ws_root / raw_p) if not raw_p.is_absolute() else raw_p
        _check_no_symlink_ancestors(candidate, raw_target)
        resolved = candidate.resolve()
        action_temp_dir = (runner_temp / "delta-t").resolve()
        allowed_roots = [ws_root, action_temp_dir]
        in_allowed = False
        for allowed in allowed_roots:
            try:
                resolved.relative_to(allowed)
                in_allowed = True
                break
            except ValueError:
                continue
        if not in_allowed:
            print(
                f"::error::sarif-file {raw_target!r} escapes GITHUB_WORKSPACE ({ws_root}) "
                f"and dedicated temp dir ({action_temp_dir})"
            )
            sys.exit(1)
        if candidate.is_symlink() or resolved.is_symlink():
            print(f"::error::Refusing to write SARIF output through symlink: {raw_target!r}")
            sys.exit(1)
        return resolved
    _check_no_symlink_ancestors(raw_p, raw_target)
    resolved = raw_p.resolve()
    if resolved.is_symlink():
        print(f"::error::Refusing to write SARIF output through symlink: {raw_target!r}")
        sys.exit(1)
    return resolved


def _path_is_within(candidate: Path, root: Path) -> bool:
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


def _validate_action_config_path(
    config_path: str | None,
    *,
    target_repo: str,
    github_workspace: str | None = None,
    trust_repo_config: bool = False,
) -> str | None:
    """Refuse `config` pointing inside an untrusted scanned checkout unless `trust_repo_config=True`."""
    if not config_path or trust_repo_config:
        return config_path

    cfg_raw = Path(config_path).expanduser()
    cfg_abs = Path(os.path.abspath(str(cfg_raw)))
    cfg_resolved = cfg_raw.resolve()
    cfg_parent_resolved = cfg_abs.parent.resolve()

    untrusted_roots: list[tuple[Path, Path]] = []
    target_p = Path(target_repo).expanduser()
    if (
        target_p.exists()
        or target_repo in (".", "..")
        or target_repo.startswith(("./", "../", ".\\", "..\\"))
    ):
        try:
            untrusted_roots.append((Path(os.path.abspath(str(target_p))), target_p.resolve()))
        except OSError:
            pass
    if github_workspace:
        ws_p = Path(github_workspace).expanduser()
        try:
            ws_pair = (Path(os.path.abspath(str(ws_p))), ws_p.resolve())
            if ws_pair not in untrusted_roots:
                untrusted_roots.append(ws_pair)
        except OSError:
            pass

    for root_abs, root_resolved in untrusted_roots:
        if (
            _path_is_within(cfg_resolved, root_resolved)
            or _path_is_within(cfg_parent_resolved, root_resolved)
            or _path_is_within(cfg_abs, root_abs)
            or _path_is_within(cfg_abs, root_resolved)
        ):
            raise ValueError(
                f"Refusing config path {config_path!r} (resolves to {cfg_resolved}) inside scanned "
                f"target repository ({root_resolved}): config points inside an untrusted target "
                "checkout and must live outside the scanned repo (e.g., fetched from a trusted base "
                "ref into $RUNNER_TEMP) unless trust-repo-config: 'true' is explicitly set."
            )
    return config_path


def _evaluate_tempo_gate(
    ooda: object,
    evidence_level: str,
    *,
    allow_static: bool = False,
) -> tuple[str, bool]:
    """Evaluate OODA status for fail-on-tempo, capping static-only evidence at MT:3 (2880m)."""
    fn = getattr(_delta_t_model, "evaluate_tempo_gate_status", None)
    if callable(fn):
        return fn(ooda, evidence_level, allow_static=allow_static)
    if evidence_level == "static" and not allow_static:
        tau_d = float(ooda.tau_d_minutes)
        gate_tau_d = max(tau_d, _STATIC_TEMPO_GATE_FLOOR_MINUTES)
        was_capped = gate_tau_d > tau_d
        rho = float(ooda.tau_a_minutes) / gate_tau_d
        status = "INSIDE" if rho >= 1.5 else ("CONTESTED" if rho >= 0.67 else "BEHIND")
        return status, was_capped
    return str(ooda.status), False


def _emit_static_tempo_cap_warning(detail: str) -> None:
    msg = (
        f"{detail} Static-only MT evidence was capped at MT:3 (48h) for fail-on-tempo; "
        "confirm controls via waf/tau-d-minutes/config or set allow-static-tempo-gate: 'true' to opt in."
    )
    print(f"::warning::{msg}")
    print(f"warning: {msg}", file=sys.stderr)


def main() -> None:
    _configure_utf8_streams()

    runner_temp = Path(os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()).resolve()
    runner_temp.mkdir(parents=True, exist_ok=True)

    md_path = runner_temp / "delta-t-summary.md"
    try:
        if md_path.is_symlink() or md_path.exists():
            md_path.unlink()
    except OSError:
        pass

    fail_on_raw = opt("INPUT_FAIL_ON_SSVC")
    fail_on = fail_on_raw.upper() if fail_on_raw else None
    if fail_on is not None and fail_on not in _SSVC_RANK:
        valid = ", ".join(_SSVC_RANK.keys())
        print(f"::error::Invalid fail-on-ssvc value {fail_on_raw!r}; expected one of: {valid}")
        sys.exit(1)

    fail_tempo_raw = opt("INPUT_FAIL_ON_TEMPO")
    fail_tempo = fail_tempo_raw.upper() if fail_tempo_raw else None
    if fail_tempo is not None and fail_tempo not in _TEMPO_RANK:
        valid_t = ", ".join(("BEHIND", "CONTESTED"))
        print(f"::error::Invalid fail-on-tempo value {fail_tempo_raw!r}; expected one of: {valid_t}")
        sys.exit(1)

    epss_raw = opt("INPUT_EPSS")
    epss_val = None
    if epss_raw is not None:
        try:
            epss_val = float(epss_raw)
        except ValueError:
            print(f"::error::Invalid epss value {epss_raw!r}; expected float in [0.0, 1.0]")
            sys.exit(1)

    tau_d_raw = opt("INPUT_TAU_D_MINUTES")
    tau_d_val = None
    if tau_d_raw is not None:
        try:
            tau_d_val = float(tau_d_raw)
        except ValueError:
            print(f"::error::Invalid tau-d-minutes value {tau_d_raw!r}; expected float >= 1.0")
            sys.exit(1)

    eta_raw = opt("INPUT_ETA")
    eta_val = None
    if eta_raw is not None:
        try:
            eta_val = float(eta_raw)
        except ValueError:
            print(f"::error::Invalid eta value {eta_raw!r}; expected float in (0.0, 1.0]")
            sys.exit(1)

    mt_only = bool(opt_bool("INPUT_MT_ONLY"))
    offline = bool(opt_bool("INPUT_OFFLINE"))
    strict_ssvc = bool(opt_bool("INPUT_STRICT_SSVC"))
    allow_static_tempo_gate = bool(opt_bool("INPUT_ALLOW_STATIC_TEMPO_GATE"))
    trust_repo_config = bool(opt_bool("INPUT_TRUST_REPO_CONFIG"))

    ssvc_role_raw = opt("INPUT_SSVC_ROLE")
    ssvc_role = ssvc_role_raw.lower() if ssvc_role_raw is not None else None
    if ssvc_role is not None and ssvc_role not in ("coordinator", "deployer"):
        print(f"::error::Invalid ssvc-role value {ssvc_role!r}; expected 'coordinator' or 'deployer'")
        sys.exit(1)
    ssvc_exposure = opt("INPUT_SSVC_EXPOSURE")
    safety_impact = opt("INPUT_SAFETY_IMPACT")
    mission_impact = opt("INPUT_MISSION_IMPACT")
    mt_evidence_level = opt("INPUT_MT_EVIDENCE_LEVEL")
    mt_evidence_ref = opt("INPUT_MT_EVIDENCE_REF")
    contact_observed = opt_bool("INPUT_CONTACT_OBSERVED")
    clock_origin = opt("INPUT_CLOCK_ORIGIN")
    target_repo = opt("INPUT_TARGET_REPO") or "."
    config_path = opt("INPUT_CONFIG")
    scanner_report = opt("INPUT_SCANNER_REPORT")

    try:
        config_path = _validate_action_config_path(
            config_path,
            target_repo=target_repo,
            github_workspace=os.environ.get("GITHUB_WORKSPACE", "").strip() or None,
            trust_repo_config=trust_repo_config,
        )
    except ValueError as exc:
        print(f"::error::delta-t config error: {exc}")
        sys.exit(1)

    if scanner_report:
        try:
            batch_kwargs = dict(
                repo_target=target_repo,
                report_path=scanner_report,
                subpath=opt("INPUT_SUBPATH"),
                asset_type=opt("INPUT_ASSET_TYPE") or "auto",
                exposure=opt("INPUT_EXPOSURE") or "auto",
                mission_tier=opt("INPUT_MISSION_TIER") or "auto",
                data_sensitivity=opt("INPUT_DATA_SENSITIVITY") or "auto",
                has_waf_or_flag=opt_bool("INPUT_WAF"),
                contact_observed=contact_observed,
                clock_origin=clock_origin,
                kev_file=opt("INPUT_KEV_FILE"),
                intel_mirror=opt("INPUT_INTEL_MIRROR"),
                mt_overlay_mode=opt("INPUT_MT_OVERLAY_MODE") or "hybrid",
                compat_cvss_version=opt("INPUT_CVSS_VERSION") or "3.1",
                ssvc_role=ssvc_role,
                ssvc_exposure=ssvc_exposure,
                safety_impact=safety_impact,
                mission_impact=mission_impact,
                strict_ssvc=strict_ssvc,
                tau_d_minutes=tau_d_val,
                mt_evidence_level=mt_evidence_level,
                mt_evidence_ref=mt_evidence_ref,
                eta=eta_val,
                config_path=config_path,
                offline=offline,
            )
            batch_res = assess_batch_report(**batch_kwargs)
        except ValueError as exc:
            print(f"::error::delta-t batch error: {exc}")
            sys.exit(1)

        json_path = _safe_write_temp(
            runner_temp / "delta-t-report.json",
            json.dumps(batch_res.to_dict(), indent=2, allow_nan=False) + "\n",
        )
        sarif_target = opt("INPUT_SARIF_FILE")
        sarif_resolved = ""
        if sarif_target:
            sarif_path = _resolve_safe_sarif_path(sarif_target, runner_temp)
            sarif_path.parent.mkdir(parents=True, exist_ok=True)
            _safe_write_temp(
                sarif_path,
                json.dumps(assessments_to_sarif(batch_res.assessments), indent=2, allow_nan=False) + "\n",
            )
            sarif_resolved = str(sarif_path)
        md = _render_batch_markdown(batch_res)
        _safe_write_temp(md_path, md + "\n")
        step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if step_summary:
            with open(step_summary, "a", encoding="utf-8") as fh:
                fh.write(md + "\n\n")

        gh_out = os.environ.get("GITHUB_OUTPUT")
        if gh_out:
            top = batch_res.assessments[0] if batch_res.assessments else None
            outputs = {
                "carver_vector": top.carver_v.vector_string if top else "",
                "cvss_mt_vector": (top.standalone_cvss_with_mt or "") if top else "",
                "mt_overlay": top.mt_overlay if top else "",
                "mt_score": str(top.carver_v.mitigation_tempo.score) if top else "",
                "delta_t_human": top.carver_v.ooda.delta_t_human if (top and top.carver_v.ooda) else "",
                "rho": f"{top.carver_v.ooda.rho:.3f}" if (top and top.carver_v.ooda) else "",
                "ooda_status": top.carver_v.ooda.status if (top and top.carver_v.ooda) else "",
                "ssvc_decision": top.carver_v.ssvc_decision if top else "",
                "raw_total": str(top.carver_v.raw_total) if top else "",
                "normalized_index": f"{top.carver_v.normalized_index:.1f}" if top else "",
                "recommended_sla": top.carver_v.bod_22_01_sla if top else "",
                "sarif_path": sarif_resolved,
                "json_path": str(json_path),
            }
            delim = f"EOF_{uuid.uuid4().hex}"
            with open(gh_out, "a", encoding="utf-8") as fh:
                for k, v in outputs.items():
                    fh.write(f"{k}<<{delim}\n{v}\n{delim}\n")

        print(md)
        if fail_on is not None and any(
            _SSVC_RANK[a.carver_v.ssvc_decision] >= _SSVC_RANK[fail_on] for a in batch_res.assessments
        ):
            print(f"::error::delta-t batch policy gate failed: SSVC >= {fail_on}")
            sys.exit(2)
        if fail_tempo is not None:
            failing_batch: list[tuple[str, bool]] = []
            for a in batch_res.assessments:
                if a.carver_v.ooda is None:
                    continue
                eff_status, was_capped = _evaluate_tempo_gate(
                    a.carver_v.ooda,
                    a.carver_v.mitigation_tempo.evidence_level,
                    allow_static=allow_static_tempo_gate,
                )
                if _TEMPO_RANK[eff_status] >= _TEMPO_RANK[fail_tempo]:
                    failing_batch.append((eff_status, was_capped))
            if failing_batch:
                if any(capped for _, capped in failing_batch):
                    _emit_static_tempo_cap_warning("Batch tempo gate triggered under static evidence floor.")
                print(f"::error::delta-t batch tempo gate failed: OODA >= {fail_tempo}")
                sys.exit(2)
        sys.exit(0)

    try:
        assess_kwargs = dict(
            repo_target=target_repo,
            subpath=opt("INPUT_SUBPATH"),
            cve=opt("INPUT_CVE"),
            ghsa=opt("INPUT_GHSA"),
            vrt=opt("INPUT_VRT"),
            cwe=opt("INPUT_CWE"),
            cvss=opt("INPUT_CVSS"),
            asset_type=opt("INPUT_ASSET_TYPE") or "auto",
            package=opt("INPUT_PACKAGE"),
            exposure=opt("INPUT_EXPOSURE") or "auto",
            mission_tier=opt("INPUT_MISSION_TIER") or "auto",
            data_sensitivity=opt("INPUT_DATA_SENSITIVITY") or "auto",
            epss=epss_val,
            in_kev=opt_bool("INPUT_KEV"),
            has_poc=opt_bool("INPUT_POC"),
            contact_observed=contact_observed,
            clock_origin=clock_origin,
            has_waf_or_flag=opt_bool("INPUT_WAF"),
            kev_file=opt("INPUT_KEV_FILE"),
            intel_mirror=opt("INPUT_INTEL_MIRROR"),
            mt_overlay_mode=opt("INPUT_MT_OVERLAY_MODE") or "hybrid",
            compat_cvss_version=opt("INPUT_CVSS_VERSION") or "3.1",
            ssvc_role=ssvc_role,
            ssvc_exposure=ssvc_exposure,
            safety_impact=safety_impact,
            mission_impact=mission_impact,
            strict_ssvc=strict_ssvc,
            tau_d_minutes=tau_d_val,
            mt_evidence_level=mt_evidence_level,
            mt_evidence_ref=mt_evidence_ref,
            eta=eta_val,
            config_path=config_path,
            offline=offline,
        )
        res = assess_vulnerability(**assess_kwargs)
    except ValueError as exc:
        print(f"::error::delta-t error: {exc}")
        sys.exit(1)

    payload = res.to_dict()
    if mt_only:
        mt_payload = {
            "schema_version": payload["schema_version"],
            "tool": payload["tool"],
            "target_repo": payload["target_repo"],
            "delta_t": payload["delta_t"],
            "standalone_mitigation_tempo": payload["standalone_mitigation_tempo"],
        }
        if payload.get("config_applied") is not None:
            mt_payload["config_applied"] = payload["config_applied"]
        payload = mt_payload
    json_path = _safe_write_temp(
        runner_temp / "delta-t-report.json",
        json.dumps(payload, indent=2, allow_nan=False) + "\n",
    )

    sarif_target = opt("INPUT_SARIF_FILE")
    sarif_resolved = ""
    if sarif_target:
        sarif_path = _resolve_safe_sarif_path(sarif_target, runner_temp)
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        _safe_write_temp(
            sarif_path,
            json.dumps(assessment_to_sarif(res), indent=2, allow_nan=False) + "\n",
        )
        sarif_resolved = str(sarif_path)

    md = _render_markdown(res, mt_only=mt_only)
    _safe_write_temp(md_path, md + "\n")

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as fh:
            fh.write(md + "\n\n")

    cv = res.carver_v
    mt = cv.mitigation_tempo
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        outputs = {
            "carver_vector": cv.vector_string,
            "cvss_mt_vector": res.standalone_cvss_with_mt or "",
            "mt_overlay": res.mt_overlay,
            "mt_score": str(mt.score),
            "delta_t_human": cv.ooda.delta_t_human,
            "rho": f"{cv.ooda.rho:.3f}",
            "ooda_status": cv.ooda.status,
            "ssvc_decision": cv.ssvc_decision,
            "raw_total": str(cv.raw_total),
            "normalized_index": f"{cv.normalized_index:.1f}",
            "recommended_sla": cv.bod_22_01_sla,
            "sarif_path": sarif_resolved,
            "json_path": str(json_path),
        }
        delim = f"EOF_{uuid.uuid4().hex}"
        with open(gh_out, "a", encoding="utf-8") as fh:
            for k, v in outputs.items():
                fh.write(f"{k}<<{delim}\n{v}\n{delim}\n")

    print(md)

    if fail_on is not None:
        if _SSVC_RANK[cv.ssvc_decision] >= _SSVC_RANK[fail_on]:
            print(f"::error::delta-t policy gate failed: SSVC={cv.ssvc_decision} >= {fail_on}")
            sys.exit(2)
    if fail_tempo is not None and cv.ooda is not None:
        eff_status, was_capped = _evaluate_tempo_gate(
            cv.ooda,
            mt.evidence_level,
            allow_static=allow_static_tempo_gate,
        )
        if _TEMPO_RANK[eff_status] >= _TEMPO_RANK[fail_tempo]:
            if was_capped:
                _emit_static_tempo_cap_warning(
                    f"Tempo gate triggered (MT:{mt.score}, display OODA={cv.ooda.status}, gate OODA={eff_status})."
                )
            print(f"::error::delta-t tempo gate failed: OODA={eff_status} >= {fail_tempo}")
            sys.exit(2)


if __name__ == "__main__":
    main()
