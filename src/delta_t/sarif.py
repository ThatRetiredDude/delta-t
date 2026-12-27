"""SARIF v2.1.0 serializer for GitHub Code Scanning, DefectDojo, and Federal DevSecOps pipelines."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple
import urllib.parse

from ._version import __version__
from .calculator import AutoAssessment
from .code_inspector import _SKIP_DIRS

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_NUMERIC_CWE_RE = re.compile(r"^CWE-(\d+)$", re.I)


def _sarif_level(ssvc_decision: str) -> str:
    if ssvc_decision in ("ACT", "ATTEND", "IMMEDIATE", "OUT-OF-CYCLE"):
        return "error"
    if ssvc_decision in ("TRACK*", "SCHEDULED"):
        return "warning"
    return "note"


def _sanitize_rule_name(name: str) -> str:
    """Produce a SARIF §3.49.7 compliant identifier strictly matching [A-Za-z0-9_]+."""
    cleaned = re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_")
    if not cleaned:
        return "UnspecifiedWeakness"
    if cleaned[0].isdigit():
        return f"Rule_{cleaned}"
    return cleaned


def _to_posix_uri(raw_path: str) -> str:
    posix = raw_path.replace("\\", "/").strip()
    while posix.startswith("./"):
        posix = posix[2:]
    posix = posix.lstrip("/")
    if not posix:
        return "."
    return urllib.parse.quote(posix, safe="/-_.~")


_KNOWN_EXTLESS_FILES = {"dockerfile", "jenkinsfile", "makefile", "caddyfile"}


def _is_valid_file_candidate(cand: str, *, require_sep_or_dot: bool = True) -> bool:
    """Reject '.' / '..' / traversal entries and verify candidate looks like a real relative file path."""
    if not cand:
        return False
    norm = cand.replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.strip("/")
    if not norm or norm in (".", ".."):
        return False
    parts = [seg for seg in norm.split("/") if seg]
    if not parts or any(seg in (".", "..") for seg in parts):
        return False
    if not require_sep_or_dot:
        return True
    return ("/" in norm) or ("." in parts[-1]) or (parts[-1].lower() in _KNOWN_EXTLESS_FILES)


def _extract_candidate_file(assessment: AutoAssessment) -> Optional[str]:
    insp = assessment.repo.inspection
    scoped = (insp.scoped_path or "").replace("\\", "/").strip("/")

    def _qualify(rel: str, is_root_relative: bool = False) -> str:
        clean = rel.replace("\\", "/").strip()
        while clean.startswith("./"):
            clean = clean[2:]
        clean = clean.lstrip("/")
        if scoped and not is_root_relative and not clean.startswith(f"{scoped}/"):
            return f"{scoped}/{clean}"
        return clean

    for entries in insp.crown_jewel_evidence.values():
        for entry in entries:
            cand = entry.split(" (", 1)[0].strip()
            if _is_valid_file_candidate(cand, require_sep_or_dot=True):
                return _qualify(cand)

    for entries in insp.guardrail_evidence.values():
        for entry in entries:
            cand = entry.split(": ", 1)[0].split(" (", 1)[0].strip()
            if _is_valid_file_candidate(cand, require_sep_or_dot=True):
                return _qualify(cand)

    for entry in insp.test_evidence:
        cand = entry.split(" (", 1)[0].strip()
        if _is_valid_file_candidate(cand, require_sep_or_dot=False):
            return _qualify(cand)

    for entry in insp.ci_evidence:
        cand = entry.split(": ", 1)[0].strip()
        if _is_valid_file_candidate(cand, require_sep_or_dot=False):
            return _qualify(cand, is_root_relative=True)

    # Check common manifest / entrypoint files or bounded recursive file walk in local checkout
    local_root = Path(assessment.repo.target).expanduser()
    if local_root.is_dir():
        search_base = (local_root / scoped) if scoped else local_root
        if search_base.is_dir():
            base_resolved = search_base.resolve()
            for fname in ("pyproject.toml", "package.json", "Cargo.toml", "go.mod", "Dockerfile", "README.md"):
                fp = search_base / fname
                if fp.is_file():
                    try:
                        fp.resolve().relative_to(base_resolved)
                        return _qualify(fname)
                    except (OSError, ValueError):
                        continue
            # First non-hidden top-level file
            for child in sorted(search_base.iterdir()):
                if child.is_file() and not child.name.startswith("."):
                    try:
                        child.resolve().relative_to(base_resolved)
                        return _qualify(child.name)
                    except (OSError, ValueError):
                        continue
            # Bounded recursive fallback for nested-only subtrees (e.g. apps/api/src/main.py) (SA2-03)
            dirs_visited = 0
            for cur_dir, dirs, files in os.walk(search_base, followlinks=False):
                dirs_visited += 1
                if dirs_visited > 200:
                    break
                safe_dirs: List[str] = []
                for d in sorted(dirs):
                    if d in _SKIP_DIRS or d.startswith("."):
                        continue
                    try:
                        (Path(cur_dir) / d).resolve().relative_to(base_resolved)
                        safe_dirs.append(d)
                    except (OSError, ValueError):
                        continue
                dirs[:] = safe_dirs
                rel_dir = os.path.relpath(cur_dir, search_base).replace("\\", "/")
                for fname in sorted(files):
                    if fname.startswith("."):
                        continue
                    fpath = Path(cur_dir) / fname
                    try:
                        fpath.resolve().relative_to(base_resolved)
                    except (OSError, ValueError):
                        continue
                    rel_f = fname if rel_dir == "." else f"{rel_dir}/{fname}"
                    return _qualify(rel_f)

    return None


def _resolve_artifact_location(assessment: AutoAssessment) -> Tuple[str, bool]:
    """Return (posix_encoded_uri, is_concrete_file)."""
    cand = _extract_candidate_file(assessment)
    if cand:
        return _to_posix_uri(cand), True
    scoped = assessment.repo.inspection.scoped_path
    if scoped:
        return _to_posix_uri(scoped), False
    return ".", False


def _build_sarif_rule_and_result(
    assessment: AutoAssessment,
    rule_index_map: Dict[str, int],
    rules: List[Dict[str, Any]],
) -> Dict[str, Any]:
    cv = assessment.carver_v
    mt = cv.mitigation_tempo
    assert cv.ooda is not None
    assert cv.ssvc_inputs is not None

    rule_id = (
        assessment.advisory.cve_id
        if assessment.advisory and assessment.advisory.cve_id
        else (
            assessment.advisory.ghsa_id
            if assessment.advisory and assessment.advisory.ghsa_id
            else assessment.cwe.cwe_id
        )
    )

    tags: List[str] = ["security"]
    cwe_candidates = list(assessment.cwe.member_cwes) if assessment.cwe.member_cwes else [assessment.cwe.cwe_id]
    for cid in cwe_candidates:
        m_cwe = _NUMERIC_CWE_RE.fullmatch(cid.strip())
        if m_cwe:
            cwe_tag = f"external/cwe/cwe-{m_cwe.group(1)}"
            if cwe_tag not in tags:
                tags.append(cwe_tag)

    ssvc_d = cv.ssvc_inputs.to_dict()
    ssvc_role = str(ssvc_d.get("role") or "coordinator")
    role_label = (
        "CERT/CC Deployer SSVC v1.0.0"
        if ssvc_role == "deployer"
        else "CISA Coordinator SSVC v2.0.3"
    )

    ssvc_tag = "track-star" if cv.ssvc_decision == "TRACK*" else cv.ssvc_decision.lower()
    tags.extend([
        f"ssvc/{ssvc_tag}",
        f"ssvc-role/{ssvc_role}",
        f"mt/mt-{mt.score}",
        f"ooda/{cv.ooda.status.lower()}",
        f"archetype/{assessment.asset_archetype}",
    ])
    if assessment.extra_factors.get("in_kev"):
        tags.append("cisa/kev")
    if assessment.extra_factors.get("kev_ransomware"):
        tags.append("cisa/kev-ransomware")
    if assessment.extra_factors.get("contact_observed"):
        tags.append("ooda/contact-observed")
    if cv.pre_exploit_tempo_deficit:
        tags.append("ooda/pre-exploit-tempo-deficit")

    if rule_id not in rule_index_map:
        rule_index_map[rule_id] = len(rules)
        rules.append(
            {
                "id": rule_id,
                "name": _sanitize_rule_name(assessment.cwe.name),
                "shortDescription": {
                    "text": f"{rule_id}: {assessment.cwe.name} ({assessment.cwe.cwe_id})"
                },
                "fullDescription": {
                    "text": (
                        f"Target-centric CARVER-V/MT, Δt OODA tempo, and {role_label} assessment. "
                        f"Recommended 80% containment guardrail: {mt.recommended_80pct_action}"
                    )
                },
                "help": {
                    "text": (
                        f"SSVC Framework: {role_label} ({cv.ssvc_decision})\n"
                        f"Operational Dispatch: {cv.operational_dispatch}\n"
                        f"Target SLA: {cv.bod_22_01_sla}\n"
                        f"80% Guardrail Action: {mt.recommended_80pct_action}"
                    ),
                },
                "defaultConfiguration": {
                    "level": _sarif_level(cv.ssvc_decision),
                },
                "properties": {
                    "security-severity": f"{cv.normalized_index:.1f}",
                    "tags": tags,
                    "precision": assessment.repo.telemetry_confidence,
                },
            }
        )

    artifact_uri, is_file = _resolve_artifact_location(assessment)
    phys_loc: Dict[str, Any] = {
        "artifactLocation": {"uri": artifact_uri},
    }
    if is_file:
        phys_loc["region"] = {"startLine": 1}

    pkg_salt = str(assessment.extra_factors.get("package") or "")
    fingerprint_seed = f"{assessment.repo.full_name}|{rule_id}|{pkg_salt}|{artifact_uri}|{assessment.cwe.cwe_id}"
    partial_fp = hashlib.sha256(fingerprint_seed.encode("utf-8")).hexdigest()[:32]

    msg_prefix = (
        f"[CERT/CC Deployer SSVC: {cv.ssvc_decision}]"
        if ssvc_role == "deployer"
        else f"[CISA SSVC: {cv.ssvc_decision}]"
    )
    msg_text = (
        f"{msg_prefix} {assessment.cwe.cwe_id} ({assessment.cwe.name}) on {assessment.repo.full_name} — "
        f"{cv.vector_string} | {assessment.mt_overlay} | "
        f"Δt={cv.ooda.delta_t_human} {cv.ooda.tempo_band_human} (ρ={cv.ooda.rho:.2f}x, {cv.ooda.status}) | "
        f"80% Guardrail: {mt.recommended_80pct_action}"
    )

    result_props: Dict[str, Any] = {
        "carver_v_vector": cv.vector_string,
        "cvss_plus_mt_vector": assessment.standalone_cvss_with_mt,
        "mt_overlay": assessment.mt_overlay,
        "mt_score": mt.score,
        "mt_evidence_level": mt.evidence_level,
        "carver_raw_total": cv.raw_total,
        "carver_normalized_10": cv.normalized_index,
        "ssvc_role": ssvc_role,
        "ssvc_decision": cv.ssvc_decision,
        "cisa_ssvc_decision": cv.ssvc_decision if ssvc_role == "coordinator" else None,
        "ssvc_decision_tree": ssvc_d,
        "pre_exploit_tempo_deficit": cv.pre_exploit_tempo_deficit,
        "operational_dispatch": cv.operational_dispatch,
        "recommended_sla": cv.bod_22_01_sla,
        "delta_t": cv.ooda.to_dict(),
        "contact_observed": bool(assessment.extra_factors.get("contact_observed", False)),
        "clock_origin": str(assessment.extra_factors.get("clock_origin") or "unknown"),
        "telemetry_confidence": assessment.repo.telemetry_confidence,
    }
    ev_ref = getattr(mt, "evidence_ref", None)
    if ev_ref is not None:
        result_props["mt_evidence_ref"] = ev_ref
    cfg_applied = getattr(assessment, "config_applied", None)
    if cfg_applied is not None:
        result_props["config_applied"] = cfg_applied

    return {
        "ruleId": rule_id,
        "ruleIndex": rule_index_map[rule_id],
        "level": _sarif_level(cv.ssvc_decision),
        "message": {"text": msg_text},
        "locations": [{"physicalLocation": phys_loc}],
        "partialFingerprints": {"primaryLocationLineHash": partial_fp},
        "properties": result_props,
    }


def assessments_to_sarif(assessments: Sequence[AutoAssessment]) -> Dict[str, Any]:
    """Convert one or more AutoAssessments into a single compliant SARIF v2.1.0 log object."""
    rules: List[Dict[str, Any]] = []
    rule_index_map: Dict[str, int] = {}
    results = [_build_sarif_rule_and_result(a, rule_index_map, rules) for a in assessments]
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "delta-t",
                        "fullName": "Δt (delta-t) — CARVER-V/MT Vulnerability Tempo Engine",
                        "version": __version__,
                        "informationUri": "https://github.com/ThatRetiredDude/delta-t",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def assessment_to_sarif(assessment: AutoAssessment) -> Dict[str, Any]:
    """Convert an AutoAssessment into a compliant SARIF v2.1.0 log object."""
    return assessments_to_sarif([assessment])
