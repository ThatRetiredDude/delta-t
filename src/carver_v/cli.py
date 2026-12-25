"""CLI entrypoint for `carver-v`: automated repo + CWE + CVSS -> CARVER-V/MT & standalone MT."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .calculator import AutoAssessment, assess_vulnerability
from .model import evaluate_manual


def _render_report(res: AutoAssessment, mt_only: bool = False) -> str:
    cv = res.carver_v
    mt = cv.mitigation_tempo
    tel = res.repo

    traffic_line = (
        f"stars={tel.stars} | forks={tel.forks} | watchers={tel.watchers}"
    )
    if tel.views_14d is not None or tel.clones_14d is not None:
        traffic_line += (
            f" | 14d_views={tel.views_14d} ({tel.unique_visitors_14d} uniq)"
            f" | 14d_clones={tel.clones_14d} ({tel.unique_cloners_14d} uniq)"
        )

    lines = [
        "==============================================================================",
        f" CARVER-V / MITIGATION TEMPO ASSESSMENT :: {tel.full_name}",
        "==============================================================================",
        f" Visibility & Traffic : {'PUBLIC' if tel.is_public else 'PRIVATE'} ({tel.traffic_source})",
        f" Repo Telemetry       : {traffic_line}",
        f" Weakness & CVSS      : {res.cwe.cwe_id} ({res.cwe.name}) | CVSS v{res.cvss.version} Base={res.cvss.base_score}",
        "------------------------------------------------------------------------------",
        " [STANDALONE OVERLAY] (Drop-in for teams keeping CVSS/EPSS/SSVC):",
        f"   CVSS + Tempo Vector : {res.standalone_cvss_with_mt}",
        f"   Mitigation Tempo    : MT:{mt.score}/5 — {mt.label}",
        f"   Est. 80% Guardrail  : ~{mt.est_80pct_minutes} min ({mt.guardrail_type})",
        f"   80% Action Now      : {mt.recommended_80pct_action}",
    ]

    if not mt_only:
        lines.extend([
            "------------------------------------------------------------------------------",
            " [FULL CARVER-V + MT OPERATIONAL VECTOR]:",
            f"   Vector              : {cv.vector_string}",
            f"   CARVER-V Score      : {cv.raw_total}/30  (Normalized Index: {cv.normalized_index}/10.0)",
            f"   Axes (1-5)          : [C]={cv.criticality}  [A]={cv.accessibility}  [R]={cv.recuperability}  "
            f"[V]={cv.vulnerability}  [E]={cv.effect}  [Rz]={cv.recognizability}  | [MT]={mt.score}",
            "------------------------------------------------------------------------------",
            " [DOCTRINE & GOV / CISA SSVC ALIGNMENT]:",
            f"   Priority Tier       : {cv.priority_tier}",
            f"   CISA SSVC Action    : {cv.ssvc_decision}",
            f"   Target Tempo SLA    : {cv.bod_22_01_sla}",
            f"   OODA Loop Status    : {cv.ooda_advantage}",
            "------------------------------------------------------------------------------",
            " [AUTOMATED AXIS RATIONALE]:",
        ])
        for k, reason in res.rationale.items():
            lines.append(f"   - {k:<20}: {reason}")

    lines.append("==============================================================================")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="carver-v",
        description="CARVER-V + Mitigation Tempo (MT): Automated target-centric vulnerability triage.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. `assess` — Point at a local repo path or GitHub owner/repo + CWE + CVSS
    p_assess = sub.add_parser(
        "assess",
        help="Automatically compute CARVER-V + MT from a GitHub/local repo, traffic, CWE, and CVSS.",
    )
    p_assess.add_argument(
        "--repo",
        required=True,
        help="Target repo: GitHub 'owner/repo', 'https://github.com/owner/repo', or local directory path.",
    )
    p_assess.add_argument("--cwe", required=True, help="CWE identifier (e.g., CWE-89 or 89).")
    p_assess.add_argument(
        "--cvss",
        required=True,
        help="CVSS v3.0/v3.1/v4.0 vector string OR numeric score (e.g. '9.8' or 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H').",
    )
    p_assess.add_argument(
        "--exposure",
        choices=["auto", "internet", "auth-internet", "internal", "airgapped"],
        default="auto",
        help="Runtime network exposure override (default: auto).",
    )
    p_assess.add_argument(
        "--mission-tier",
        choices=["auto", "hvasset", "prod", "internal", "sandbox"],
        default="auto",
        help="Mission / Gov asset tier ('hvasset' = Federal High-Value Asset / FISMA High).",
    )
    p_assess.add_argument(
        "--data",
        choices=["auto", "secrets-pii", "regulated", "standard", "public"],
        default="auto",
        help="Sensitivity of data processed by the target asset.",
    )
    p_assess.add_argument("--epss", type=float, default=None, help="Optional EPSS probability in [0.0, 1.0].")
    p_assess.add_argument("--kev", action="store_true", help="Flag if listed in CISA Known Exploited Vulnerabilities.")
    p_assess.add_argument("--poc", action="store_true", help="Flag if a deterministic PoC / exploit exists.")
    p_assess.add_argument(
        "--waf",
        action="store_true",
        help="Flag if an edge WAF / gateway / feature-flag clamp can be deployed in <15m.",
    )
    p_assess.add_argument(
        "--mt-only",
        action="store_true",
        help="Output only the standalone Mitigation Tempo (MT) overlay attached to CVSS.",
    )
    p_assess.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")

    # 2. `manual` — Direct CARVER-V + MT calculator
    p_man = sub.add_parser("manual", help="Score an explicit CARVER-V + MT vector directly (1-5 per axis).")
    for flag, desc in [
        ("-C", "Criticality (1-5)"),
        ("-A", "Accessibility (1-5)"),
        ("-R", "Recuperability / Irreversibility (1-5)"),
        ("-V", "Vulnerability / Weaponization Velocity (1-5)"),
        ("-E", "Effect / Blast Radius (1-5)"),
        ("-Rz", "Recognizability / Machine Discoverability (1-5)"),
        ("-MT", "Mitigation Tempo (1-5, where 5 = <15m autonomous guardrail)"),
    ]:
        p_man.add_argument(flag, type=int, required=True, choices=[1, 2, 3, 4, 5], help=desc)
    p_man.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "assess":
        assessment = assess_vulnerability(
            repo_target=args.repo,
            cwe=args.cwe,
            cvss=args.cvss,
            exposure=args.exposure,
            mission_tier=args.mission_tier,
            data_sensitivity=args.data,
            epss=args.epss,
            in_kev=args.kev,
            has_poc=args.poc,
            has_waf_or_flag=True if args.waf else None,
        )
        if args.json:
            payload = assessment.to_dict()
            if args.mt_only:
                payload = {
                    "target_repo": payload["target_repo"],
                    "standalone_mitigation_tempo": payload["standalone_mitigation_tempo"],
                }
            print(json.dumps(payload, indent=2))
        else:
            print(_render_report(assessment, mt_only=args.mt_only))
        return 0

    if args.command == "manual":
        score = evaluate_manual(
            c=args.C,
            a=args.A,
            r=args.R,
            v=args.V,
            e=args.E,
            rz=args.Rz,
            mt=args.MT,
        )
        if args.json:
            print(
                json.dumps(
                    {
                        "vector": score.vector_string,
                        "raw_total": score.raw_total,
                        "normalized_10": score.normalized_index,
                        "priority_tier": score.priority_tier,
                        "gov_cisa_ssvc_decision": score.ssvc_decision,
                        "recommended_sla": score.bod_22_01_sla,
                        "ooda_tempo_status": score.ooda_advantage,
                    },
                    indent=2,
                )
            )
        else:
            print(f"Vector          : {score.vector_string}")
            print(f"CARVER-V Total  : {score.raw_total}/30 ({score.normalized_index}/10.0)")
            print(f"Priority Tier   : {score.priority_tier}")
            print(f"CISA SSVC       : {score.ssvc_decision}")
            print(f"Target SLA      : {score.bod_22_01_sla}")
            print(f"OODA Loop       : {score.ooda_advantage}")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
