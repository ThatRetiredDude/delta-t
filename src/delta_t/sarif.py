"""SARIF v2.1.0 serializer for GitHub Code Scanning, DefectDojo, and Federal DevSecOps pipelines."""

from __future__ import annotations

from typing import Any, Dict, List

from .calculator import AutoAssessment

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def _sarif_level(ssvc_decision: str) -> str:
    if ssvc_decision in ("ACT", "ATTEND"):
        return "error"
    if ssvc_decision == "TRACK*":
        return "warning"
    return "note"


def assessment_to_sarif(assessment: AutoAssessment) -> Dict[str, Any]:
    """Convert an AutoAssessment into a compliant SARIF v2.1.0 log object."""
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

    tags: List[str] = [
        "security",
        f"external/cwe/{assessment.cwe.cwe_id.lower()}",
        f"ssvc/{cv.ssvc_decision.lower()}",
        f"mt/mt-{mt.score}",
        f"ooda/{cv.ooda.status.lower()}",
        f"archetype/{assessment.asset_archetype}",
    ]
    if assessment.extra_factors.get("in_kev"):
        tags.append("cisa/kev")

    artifact_uri = assessment.repo.inspection.scoped_path or "."

    msg_text = (
        f"[{cv.ssvc_decision}] {assessment.cwe.cwe_id} ({assessment.cwe.name}) on {assessment.repo.full_name} — "
        f"{cv.vector_string} | {assessment.mt_overlay} | "
        f"Δt={cv.ooda.delta_t_human} (ρ={cv.ooda.rho:.2f}x, {cv.ooda.status}) | "
        f"80% Guardrail: {mt.recommended_80pct_action}"
    )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "delta-t",
                        "fullName": "Δt (delta-t) — CARVER-V/MT Vulnerability Tempo Engine",
                        "version": "0.2.0",
                        "informationUri": "https://github.com/ThatRetiredDude/delta-t",
                        "rules": [
                            {
                                "id": rule_id,
                                "name": assessment.cwe.name.replace(" ", ""),
                                "shortDescription": {
                                    "text": f"{rule_id}: {assessment.cwe.name} ({assessment.cwe.cwe_id})"
                                },
                                "fullDescription": {
                                    "text": (
                                        f"Target-centric CARVER-V/MT and Δt OODA tempo assessment. "
                                        f"Recommended 80% containment guardrail: {mt.recommended_80pct_action}"
                                    )
                                },
                                "help": {
                                    "text": (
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
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": rule_id,
                        "level": _sarif_level(cv.ssvc_decision),
                        "message": {"text": msg_text},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": artifact_uri},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                        "properties": {
                            "carver_v_vector": cv.vector_string,
                            "cvss_plus_mt_vector": assessment.standalone_cvss_with_mt,
                            "mt_overlay": assessment.mt_overlay,
                            "mt_score": mt.score,
                            "carver_raw_total": cv.raw_total,
                            "carver_normalized_10": cv.normalized_index,
                            "cisa_ssvc_decision": cv.ssvc_decision,
                            "ssvc_decision_tree": cv.ssvc_inputs.to_dict(),
                            "operational_dispatch": cv.operational_dispatch,
                            "recommended_sla": cv.bod_22_01_sla,
                            "delta_t": cv.ooda.to_dict(),
                            "telemetry_confidence": assessment.repo.telemetry_confidence,
                        },
                    }
                ],
            }
        ],
    }
