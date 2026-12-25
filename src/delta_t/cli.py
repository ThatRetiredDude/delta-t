"""CLI entrypoint for `delta-t` (Δt) and legacy `carver-v` alias."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import List, Optional
import urllib.error
import urllib.request

from ._version import __version__
from .batch import BatchAssessment, assess_batch_report
from .calculator import AutoAssessment, assess_vulnerability
from .model import evaluate_manual
from .sarif import assessment_to_sarif, assessments_to_sarif

_SSVC_RANK = {"TRACK": 1, "TRACK*": 2, "ATTEND": 3, "ACT": 4}
_TEMPO_RANK = {"INSIDE": 1, "CONTESTED": 2, "BEHIND": 3}

_ASCII_LOGO_LINES = (
    r"     /\       _   ",
    r"    /  \    _| |_ ",
    r"   / /\ \  |_   _|",
    r"  / /__\ \   | |_ ",
    r" /________\   \__|",
)


def render_startup_banner(width: int = 78) -> str:
    """Render the centered Δt ASCII startup banner with Apache-2.0 AS-IS notice."""
    logo = [line.center(width).rstrip() for line in _ASCII_LOGO_LINES]
    meta = [
        "",
        "Observe | Orient | Decide | Act".center(width).rstrip(),
        "Provided under the Apache-2.0 License by @ThatRetiredDude".center(width).rstrip(),
        'Distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF'.center(width).rstrip(),
        "ANY KIND, express or implied, to the extent permitted by law.".center(width).rstrip(),
    ]
    return "\n".join(logo + meta)


def _render_text(res: AutoAssessment, mt_only: bool = False) -> str:
    cv = res.carver_v
    mt = cv.mitigation_tempo
    tel = res.repo
    assert cv.ooda is not None
    assert cv.ssvc_inputs is not None

    parts = []
    if tel.stars is not None:
        parts.append(f"stars={tel.stars} | forks={tel.forks} | watchers={tel.watchers}")
    if tel.views_14d is not None or tel.clones_14d is not None:
        parts.append(
            f"14d_views={tel.views_14d} ({tel.unique_visitors_14d} uniq) | "
            f"14d_clones={tel.clones_14d} ({tel.unique_cloners_14d} uniq)"
        )
    if tel.registry is not None:
        parts.append(
            f"registry={tel.registry.ecosystem}:{tel.registry.package_name} "
            f"({tel.registry.downloads_30d:,} 30d dl)"
        )
    traffic_line = " | ".join(parts) if parts else f"local files_scanned={tel.inspection.files_scanned}"

    adv_str = ""
    if res.advisory and (res.advisory.cve_id or res.advisory.ghsa_id):
        ids = [x for x in (res.advisory.cve_id, res.advisory.ghsa_id) if x]
        adv_str = f" | Advisory: {' / '.join(ids)}"

    cvss_desc = f"CVSS v{res.cvss.version} Base={res.cvss.base_score}"
    if res.cvss.effective_score != res.cvss.base_score:
        cvss_desc += f" (Effective={res.cvss.effective_score})"
    if res.cvss.macro_vector:
        cvss_desc += f" [MV:{res.cvss.macro_vector}]"

    lines = [
        "==============================================================================",
        f" Δt (delta-t) :: {tel.full_name}" + (f" [{tel.inspection.scoped_path}]" if tel.inspection.scoped_path else ""),
        "==============================================================================",
        f" Target & Archetype   : {res.asset_archetype.upper()} | visibility={tel.visibility.upper()} | confidence={tel.telemetry_confidence.upper()}",
        f" Repo Telemetry       : {traffic_line} ({tel.traffic_source})",
        f" Weakness & CVSS      : {res.cwe.cwe_id} ({res.cwe.name}) | {cvss_desc}{adv_str}",
        "------------------------------------------------------------------------------",
        " [Δt — DEFENDER vs. ATTACKER TIME MARGIN (Δt = τ_A − τ_D)]:",
        f"   Clock Margin (Δt)   : {cv.ooda.delta_t_human}  {cv.ooda.delta_t_ci_human}  (τ_A={cv.ooda.tau_a_human} vs. τ_D={cv.ooda.tau_d_human})",
        f"   OODA Ratio (ρ)      : {cv.ooda.rho:.2f}x  (log10 ρ = {cv.ooda.log10_rho:+.2f}) — {cv.ooda.status}",
        f"   OODA Loop Status    : {cv.ooda.summary}",
    ]
    if cv.ooda.p_breach_14d_unmitigated is not None:
        lam_str = f"{cv.ooda.lambda_per_day:.4f}/d" if cv.ooda.lambda_per_day is not None else "∞ (EPSS=1.0)"
        red_pct = (cv.ooda.relative_14d_risk_reduction or 0.0) * 100.0
        red_str = f"-{red_pct:.1f}%" if red_pct >= 0.05 else "0.0%"
        lines.append(
            f"   Survival (λ_A, η={cv.ooda.eta:.0%}) : λ_A={lam_str} | "
            f"14d Breach: {(cv.ooda.p_breach_14d_unmitigated or 0)*100:.2f}% -> "
            f"{(cv.ooda.p_breach_14d_guarded or 0)*100:.2f}% guarded "
            f"({red_str} risk)"
        )

    lines.extend([
        "------------------------------------------------------------------------------",
        " [STANDALONE MITIGATION TEMPO OVERLAY] (Drop-in for CVSS/EPSS/SSVC pipelines):",
        f"   MT Overlay ({res.mt_overlay_mode:<6}) : {res.mt_overlay}",
        f"   Strict CVSS+MT Vec  : {res.standalone_cvss_with_mt or 'null (numeric-only CBS; use --mt-overlay-mode prefix|compat)'}",
        f"   Mitigation Tempo    : MT:{mt.score}/5 — {mt.label}",
        f"   Est. 80% Guardrail  : τ_D = {cv.ooda.tau_d_human} ({mt.guardrail_type})",
        f"   80% Action Now      : {mt.recommended_80pct_action}",
    ])

    if not mt_only:
        lines.extend([
            "------------------------------------------------------------------------------",
            " [CARVER-V OPERATIONAL TARGET MATRIX]:",
            f"   Vector              : {cv.vector_string}",
            f"   CARVER-V Score      : {cv.raw_total}/30  (Normalized Index: {cv.normalized_index}/10.0)",
            f"   Axes (1-5)          : [C]={cv.criticality}  [A]={cv.accessibility}  [R]={cv.recuperability}  "
            f"[V]={cv.vulnerability}  [E]={cv.effect}  [Rz]={cv.recognizability}  | [MT]={mt.score}",
            "------------------------------------------------------------------------------",
            " [CISA SSVC DECISION TREE & 2D DISPATCH]:",
            f"   CISA SSVC Action    : {cv.ssvc_decision} "
            f"(Exp={cv.ssvc_inputs.exploitation}, Auto={cv.ssvc_inputs.automatable}, "
            f"Tech={cv.ssvc_inputs.technical_impact}, Mission={cv.ssvc_inputs.mission_wellbeing})",
            f"   Priority Tier       : {cv.priority_tier}",
            f"   Operational Dispatch: {cv.operational_dispatch}",
            f"   Target Tempo SLA    : {cv.bod_22_01_sla}",
            "------------------------------------------------------------------------------",
            " [AUDITABLE AXIS BREAKDOWN]:",
        ])
        for axis, entries in res.audit_trail.items():
            summary = "; ".join(f"{e.signal} [{e.effect}]" for e in entries)
            lines.append(f"   - {axis:<20}: {summary}")

    lines.append("==============================================================================")
    return "\n".join(lines)


def _render_markdown(res: AutoAssessment, mt_only: bool = False) -> str:
    cv = res.carver_v
    mt = cv.mitigation_tempo
    tel = res.repo
    assert cv.ooda is not None
    assert cv.ssvc_inputs is not None

    header = f"## Δt (`delta-t`) Vulnerability Tempo Assessment — `{tel.full_name}`"
    if tel.inspection.scoped_path:
        header += f" (`{tel.inspection.scoped_path}`)"

    rows = [
        header,
        "",
        f"> **`{cv.ooda.status}`** · **Δt = `{cv.ooda.delta_t_human}`** (τ_A `{cv.ooda.tau_a_human}` vs. τ_D `{cv.ooda.tau_d_human}`, ρ = `{cv.ooda.rho:.2f}x`) · **CISA SSVC: `{cv.ssvc_decision}`** · **`{res.mt_overlay}`**",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| **Target & Archetype** | `{tel.full_name}` (`{res.asset_archetype}`, visibility=`{tel.visibility}`, confidence=`{tel.telemetry_confidence}`) |",
        f"| **Weakness & CVSS** | `{res.cwe.cwe_id}` ({res.cwe.name}) · CVSS v{res.cvss.version} `{res.cvss.base_score}` |",
        f"| **Mitigation Tempo (`MT`)** | `MT:{mt.score}/5` (τ_D = `{cv.ooda.tau_d_human}`) · `{res.mt_overlay}` |",
        f"| **80% Guardrail Action** | {mt.recommended_80pct_action} |",
    ]

    if not mt_only:
        rows.extend([
            f"| **CARVER-V Vector** | `{cv.vector_string}` (`{cv.raw_total}/30`, index `{cv.normalized_index}/10.0`) |",
            f"| **CISA SSVC Tree** | **`{cv.ssvc_decision}`** (`Exp={cv.ssvc_inputs.exploitation}`, `Auto={cv.ssvc_inputs.automatable}`, `Tech={cv.ssvc_inputs.technical_impact}`, `Mission={cv.ssvc_inputs.mission_wellbeing}`) |",
            f"| **Operational Dispatch** | {cv.operational_dispatch} |",
            f"| **Target SLA** | {cv.bod_22_01_sla} |",
        ])
        if cv.ooda.p_breach_14d_unmitigated is not None:
            red_pct = (cv.ooda.relative_14d_risk_reduction or 0.0) * 100.0
            red_str = f"-{red_pct:.1f}%" if red_pct >= 0.05 else "0.0%"
            rows.append(
                f"| **14d Exposure Risk (EPSS)** | `{(cv.ooda.p_breach_14d_unmitigated or 0)*100:.2f}%` unmitigated → `{(cv.ooda.p_breach_14d_guarded or 0)*100:.2f}%` with 80% guardrail (`{red_str}`) |"
            )
        rows.extend([
            "",
            "<details><summary>Line-by-line Audit Trail</summary>",
            "",
            "| Axis | Rules Fired |",
            "| :--- | :--- |",
        ])
        for axis, entries in res.audit_trail.items():
            joined = "; ".join(f"`{e.rule_id}` {e.signal} (`{e.effect}`)" for e in entries)
            rows.append(f"| `{axis}` | {joined} |")
        rows.extend(["", "</details>"])

    return "\n".join(rows)


def _render_batch_text(batch: BatchAssessment) -> str:
    sc = batch.ssvc_counts
    oc = batch.ooda_counts
    lines = [
        "==============================================================================",
        f" Δt (delta-t) BATCH DISPATCH :: {batch.target_repo}  [format={batch.source_format}]",
        "==============================================================================",
        f" Findings Assessed    : {len(batch.assessments)} unique ({batch.total_raw_findings} raw, {len(batch.skipped)} skipped)",
        f" CISA SSVC Dispatch   : ACT={sc['ACT']} | ATTEND={sc['ATTEND']} | TRACK*={sc['TRACK*']} | TRACK={sc['TRACK']}",
        f" OODA Tempo Regimes   : BEHIND={oc['BEHIND']} | CONTESTED={oc['CONTESTED']} | INSIDE={oc['INSIDE']}",
        f" Pre-Exploit Deficits : {batch.pre_exploit_deficit_count}  |  High-CVSS Noise Compressed: {batch.noise_reduction_pct:.1f}%",
        "------------------------------------------------------------------------------",
        f" {'#':>2}  {'FINDING / PKG':<30} {'CVSS':>4}  {'CARVER-V':<8} {'MT':<4} {'Δt':>7}  {'OODA':<9} {'SSVC':<7}",
        "------------------------------------------------------------------------------",
    ]
    for idx, a in enumerate(batch.assessments, 1):
        cv = a.carver_v
        assert cv.ooda is not None
        fid = (
            a.advisory.cve_id
            if a.advisory and a.advisory.cve_id
            else (a.advisory.ghsa_id if a.advisory and a.advisory.ghsa_id else a.cwe.cwe_id)
        )
        pkg = a.extra_factors.get("package")
        label = f"{fid} ({pkg.split(':', 1)[-1]})" if isinstance(pkg, str) and pkg else str(fid)
        if len(label) > 30:
            label = label[:29] + "…"
        ssvc_lbl = f"{cv.ssvc_decision}!" if cv.pre_exploit_tempo_deficit else cv.ssvc_decision
        lines.append(
            f" {idx:>2}  {label:<30} {a.cvss.base_score:>4.1f}  "
            f"{cv.raw_total:>2}/30    MT:{cv.mitigation_tempo.score} {cv.ooda.delta_t_human:>7}  "
            f"{cv.ooda.status:<9} {ssvc_lbl:<7}"
        )
    lines.append("==============================================================================")
    return "\n".join(lines)


def _render_batch_markdown(batch: BatchAssessment) -> str:
    sc = batch.ssvc_counts
    oc = batch.ooda_counts
    rows = [
        f"## Δt (`delta-t`) Batch Vulnerability Tempo Dispatch — `{batch.target_repo}`",
        "",
        f"> **Assessed:** `{len(batch.assessments)}` (`{batch.source_format}`) · **`ACT`: `{sc['ACT']}`** · **`ATTEND`: `{sc['ATTEND']}`** · **Pre-Exploit Deficits: `{batch.pre_exploit_deficit_count}`** · **High-CVSS Noise Compressed: `{batch.noise_reduction_pct:.1f}%`** (`BEHIND={oc['BEHIND']}`, `CONTESTED={oc['CONTESTED']}`, `INSIDE={oc['INSIDE']}`)",
        "",
        "| # | Finding | CWE | CVSS | CARVER-V | `MT` | `Δt` (`[p10..p90]`) | OODA | CISA SSVC |",
        "| :-: | :--- | :--- | :---: | :---: | :-: | :---: | :---: | :---: |",
    ]
    for idx, a in enumerate(batch.assessments, 1):
        cv = a.carver_v
        assert cv.ooda is not None
        fid = (
            a.advisory.cve_id
            if a.advisory and a.advisory.cve_id
            else (a.advisory.ghsa_id if a.advisory and a.advisory.ghsa_id else a.cwe.cwe_id)
        )
        ssvc_cell = f"**`{cv.ssvc_decision}`**" + (" ⚠️" if cv.pre_exploit_tempo_deficit else "")
        rows.append(
            f"| {idx} | `{fid}` | `{a.cwe.cwe_id}` | `{a.cvss.base_score:.1f}` | "
            f"`{cv.raw_total}/30` | `MT:{cv.mitigation_tempo.score}` | "
            f"`{cv.ooda.delta_t_human}` (`{cv.ooda.delta_t_ci_human}`) | `{cv.ooda.status}` | {ssvc_cell} |"
        )
    return "\n".join(rows)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="delta-t",
        description="Δt (delta-t) — Defender vs. Attacker Time Margin & CARVER-V/MT vulnerability triage.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. `assess`
    p_assess = sub.add_parser(
        "assess",
        help="Compute Δt, CARVER-V/MT, and CISA SSVC from repo telemetry, CVE/GHSA, CWE, and CVSS.",
    )
    p_assess.add_argument(
        "--repo",
        required=True,
        help="Target repo: GitHub 'owner/repo', 'https://github.com/owner/repo', or local directory path.",
    )
    p_assess.add_argument(
        "--path",
        dest="subpath",
        default=None,
        help="Optional subpath inside a monorepo to scope code/crown-jewel inspection.",
    )
    p_assess.add_argument("--cve", default=None, help="CVE ID (e.g., CVE-2024-3094) for live NVD/GHSA/EPSS/KEV enrichment.")
    p_assess.add_argument("--ghsa", default=None, help="GitHub Security Advisory ID (e.g., GHSA-xxxx-xxxx-xxxx).")
    p_assess.add_argument(
        "--vrt",
        default=None,
        help="Bugcrowd VRT priority ('P1'..'P5') or VRT ID/alias (e.g. 'idor', 'sqli', 'ssrf', 'stored_xss').",
    )
    p_assess.add_argument("--cwe", default=None, help="CWE identifier(s), e.g. 'CWE-89' or 'CWE-89,CWE-20' (auto-filled by --cve/--ghsa/--vrt if omitted).")
    p_assess.add_argument(
        "--cvss",
        default=None,
        help="CVSS v3.0/v3.1/v4.0 vector string OR numeric Base Score (auto-filled by --cve/--ghsa if omitted).",
    )
    p_assess.add_argument(
        "--asset-type",
        choices=["auto", "service", "library", "infra", "cli"],
        default="auto",
        help="Asset archetype override (default: auto-detected from manifests/entrypoints).",
    )
    p_assess.add_argument(
        "--package",
        default=None,
        help="Optional package registry override as 'ecosystem:name' (e.g. 'pypi:requests', 'npm:lodash', 'cargo:serde').",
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
    p_assess.add_argument("--kev", action="store_true", default=None, help="Flag if listed in CISA KEV.")
    p_assess.add_argument("--ransomware", action="store_true", default=None, help="Flag confirmed CISA KEV ransomware campaign exploitation.")
    p_assess.add_argument("--poc", action="store_true", default=None, help="Flag if a deterministic PoC / exploit exists.")
    p_assess.add_argument("--waf", action="store_true", default=None, help="Confirm edge WAF / gateway / feature-flag guardrail capability.")
    p_assess.add_argument(
        "--mt-overlay-mode",
        choices=["hybrid", "prefix", "compat"],
        default="hybrid",
        help="Numeric-only CBS overlay mode: hybrid (default), prefix (CBS:x/MT:y), or compat (CVSS:v/CBS:x/MT:y).",
    )
    p_assess.add_argument(
        "--cvss-version",
        choices=["3.0", "3.1", "4.0"],
        default="3.1",
        help="CVSS version prefix used only when --mt-overlay-mode=compat with a numeric-only CBS input (default: 3.1).",
    )
    p_assess.add_argument("--kev-file", default=None, help="Path to local CISA KEV JSON catalog (for air-gapped enclaves).")
    p_assess.add_argument(
        "--intel-mirror",
        default=None,
        help="Optional Δt Cloudflare D1 mirror base URL (e.g. https://delta-t.phrdgjz6zd.workers.dev) for sub-10ms KEV/EPSS/advisory lookup.",
    )
    p_assess.add_argument(
        "--telemetry",
        action="store_true",
        help="Opt-in ONLY: emit anonymous zero-PII CWE/MT calibration event to --intel-mirror (disabled by default).",
    )
    p_assess.add_argument("--offline", action="store_true", help="Air-gapped mode: disable all outbound network requests.")
    p_assess.add_argument("--no-cache", action="store_true", help="Bypass local ~/.cache/delta-t enrichment cache.")
    p_assess.add_argument("--mt-only", action="store_true", help="Output only the standalone Mitigation Tempo (MT) overlay.")
    p_assess.add_argument(
        "--format",
        choices=["text", "json", "sarif", "markdown"],
        default="text",
        help="Output format (default: text).",
    )
    p_assess.add_argument("--json", action="store_true", help="Shortcut for --format json.")
    p_assess.add_argument("--sarif-out", default=None, help="Write SARIF v2.1.0 report to this file path in addition to stdout.")
    p_assess.add_argument("--no-banner", action="store_true", help="Suppress the ASCII startup banner in text output.")
    p_assess.add_argument(
        "--fail-on",
        choices=["ACT", "ATTEND", "TRACK*", "TRACK"],
        default=None,
        help="Exit with code 2 if CISA SSVC decision meets or exceeds this threshold (for CI policy gates).",
    )
    p_assess.add_argument(
        "--fail-on-tempo",
        choices=["BEHIND", "CONTESTED"],
        default=None,
        help="Exit with code 2 if OODA tempo status is BEHIND (or CONTESTED/BEHIND) — 2D tempo gate.",
    )

    # 2. `batch`
    p_batch = sub.add_parser(
        "batch",
        help="Ingest Trivy, Grype, OSV-Scanner, Dependabot, pip-audit, SARIF, or CVE list and rank by Δt & SSVC.",
    )
    p_batch.add_argument("--repo", required=True, help="Target repo ('owner/repo', URL, or local directory path).")
    p_batch.add_argument(
        "--from",
        "--input",
        dest="report_path",
        required=True,
        help="Path to scanner report (Trivy, Grype, OSV-Scanner, Dependabot, pip-audit, SARIF, JSONL, or CVE list).",
    )
    p_batch.add_argument("--path", dest="subpath", default=None, help="Optional monorepo subpath.")
    p_batch.add_argument("--asset-type", choices=["auto", "service", "library", "infra", "cli"], default="auto")
    p_batch.add_argument("--exposure", choices=["auto", "internet", "auth-internet", "internal", "airgapped"], default="auto")
    p_batch.add_argument("--mission-tier", choices=["auto", "hvasset", "prod", "internal", "sandbox"], default="auto")
    p_batch.add_argument("--data", choices=["auto", "secrets-pii", "regulated", "standard", "public"], default="auto")
    p_batch.add_argument("--waf", action="store_true", default=None, help="Confirm edge WAF / gateway / feature-flag guardrail.")
    p_batch.add_argument("--mt-overlay-mode", choices=["hybrid", "prefix", "compat"], default="hybrid")
    p_batch.add_argument("--cvss-version", choices=["3.0", "3.1", "4.0"], default="3.1")
    p_batch.add_argument("--kev-file", default=None, help="Path to local CISA KEV JSON catalog.")
    p_batch.add_argument(
        "--intel-mirror",
        default=None,
        help="Optional Δt Cloudflare D1 mirror base URL (e.g. https://delta-t.phrdgjz6zd.workers.dev).",
    )
    p_batch.add_argument("--offline", action="store_true", help="Disable outbound network calls.")
    p_batch.add_argument("--no-cache", action="store_true", help="Bypass local ~/.cache/delta-t enrichment cache.")
    p_batch.add_argument("--format", choices=["text", "json", "sarif", "markdown"], default="text")
    p_batch.add_argument("--json", action="store_true", help="Shortcut for --format json.")
    p_batch.add_argument("--sarif-out", default=None, help="Write combined multi-finding SARIF v2.1.0 report.")
    p_batch.add_argument("--no-banner", action="store_true", help="Suppress ASCII startup banner in text output.")
    p_batch.add_argument("--fail-on", choices=["ACT", "ATTEND", "TRACK*", "TRACK"], default=None)
    p_batch.add_argument("--fail-on-tempo", choices=["BEHIND", "CONTESTED"], default=None)

    # 2. `manual`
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
    p_man.add_argument("--epss", type=float, default=None, help="Optional EPSS probability in [0.0, 1.0].")
    p_man.add_argument("--kev", action="store_true", help="Flag if listed in CISA KEV.")
    p_man.add_argument("--poc", action="store_true", help="Flag if a deterministic PoC exists.")
    p_man.add_argument("--no-banner", action="store_true", help="Suppress the ASCII startup banner in text output.")
    p_man.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "assess":
        try:
            assessment = assess_vulnerability(
                repo_target=args.repo,
                cwe=args.cwe,
                cvss=args.cvss,
                cve=args.cve,
                ghsa=args.ghsa,
                vrt=args.vrt,
                subpath=args.subpath,
                asset_type=args.asset_type,
                exposure=args.exposure,
                mission_tier=args.mission_tier,
                data_sensitivity=args.data,
                epss=args.epss,
                in_kev=True if args.kev else None,
                kev_ransomware=True if args.ransomware else None,
                has_poc=True if args.poc else None,
                has_waf_or_flag=True if args.waf else None,
                mt_overlay_mode=args.mt_overlay_mode,
                compat_cvss_version=args.cvss_version,
                package=args.package,
                kev_file=args.kev_file,
                intel_mirror=args.intel_mirror,
                offline=args.offline,
                use_cache=not args.no_cache,
            )
        except ValueError as exc:
            print(f"delta-t error: {exc}", file=sys.stderr)
            return 1

        if args.sarif_out:
            sarif_doc = assessment_to_sarif(assessment)
            out_path = Path(args.sarif_out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(sarif_doc, indent=2, allow_nan=False) + "\n", encoding="utf-8")

        fmt = "json" if args.json else args.format
        if fmt == "json":
            payload = assessment.to_dict()
            if args.mt_only:
                payload = {
                    "schema_version": payload["schema_version"],
                    "tool": payload["tool"],
                    "target_repo": payload["target_repo"],
                    "delta_t": payload["delta_t"],
                    "standalone_mitigation_tempo": payload["standalone_mitigation_tempo"],
                }
            print(json.dumps(payload, indent=2, allow_nan=False))
        elif fmt == "sarif":
            print(json.dumps(assessment_to_sarif(assessment), indent=2, allow_nan=False))
        elif fmt == "markdown":
            print(_render_markdown(assessment, mt_only=args.mt_only))
        else:
            if not args.no_banner:
                print(render_startup_banner())
            print(_render_text(assessment, mt_only=args.mt_only))

        if args.telemetry and not args.offline:
            mirror_url = (args.intel_mirror or "https://delta-t.phrdgjz6zd.workers.dev").rstrip("/")
            if assessment.carver_v.ooda is not None:
                try:
                    t_req = urllib.request.Request(
                        f"{mirror_url}/api/v1/telemetry",
                        data=json.dumps({
                            "cwe_id": assessment.cwe.cwe_id,
                            "cvss_version": assessment.cvss.version,
                            "cvss_base": assessment.cvss.base_score,
                            "mt_score": assessment.carver_v.mitigation_tempo.score,
                            "ooda_status": assessment.carver_v.ooda.status,
                            "delta_t_minutes": assessment.carver_v.ooda.delta_t_minutes,
                            "rho": assessment.carver_v.ooda.rho,
                            "carver_raw": assessment.carver_v.raw_total,
                            "ssvc_decision": assessment.carver_v.ssvc_decision,
                        }).encode("utf-8"),
                        headers={"Content-Type": "application/json", "User-Agent": f"delta-t/{__version__}"},
                        method="POST",
                    )
                    with urllib.request.urlopen(t_req, timeout=3):
                        pass
                except (urllib.error.URLError, TimeoutError, OSError):
                    pass

        if args.fail_on:
            cur = _SSVC_RANK[assessment.carver_v.ssvc_decision]
            thresh = _SSVC_RANK[args.fail_on]
            if cur >= thresh:
                return 2
        if args.fail_on_tempo and assessment.carver_v.ooda is not None:
            if _TEMPO_RANK[assessment.carver_v.ooda.status] >= _TEMPO_RANK[args.fail_on_tempo]:
                return 2
        return 0

    if args.command == "batch":
        try:
            batch_res = assess_batch_report(
                repo_target=args.repo,
                report_path=args.report_path,
                subpath=args.subpath,
                asset_type=args.asset_type,
                exposure=args.exposure,
                mission_tier=args.mission_tier,
                data_sensitivity=args.data,
                has_waf_or_flag=True if args.waf else None,
                mt_overlay_mode=args.mt_overlay_mode,
                compat_cvss_version=args.cvss_version,
                kev_file=args.kev_file,
                intel_mirror=args.intel_mirror,
                offline=args.offline,
                use_cache=not args.no_cache,
            )
        except ValueError as exc:
            print(f"delta-t error: {exc}", file=sys.stderr)
            return 1

        if args.sarif_out:
            sarif_doc = assessments_to_sarif(batch_res.assessments)
            out_path = Path(args.sarif_out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(sarif_doc, indent=2, allow_nan=False) + "\n", encoding="utf-8")

        fmt = "json" if args.json else args.format
        if fmt == "json":
            print(json.dumps(batch_res.to_dict(), indent=2, allow_nan=False))
        elif fmt == "sarif":
            print(json.dumps(assessments_to_sarif(batch_res.assessments), indent=2, allow_nan=False))
        elif fmt == "markdown":
            print(_render_batch_markdown(batch_res))
        else:
            if not args.no_banner:
                print(render_startup_banner())
            print(_render_batch_text(batch_res))

        if args.fail_on:
            thresh = _SSVC_RANK[args.fail_on]
            if any(_SSVC_RANK[a.carver_v.ssvc_decision] >= thresh for a in batch_res.assessments):
                return 2
        if args.fail_on_tempo:
            t_thresh = _TEMPO_RANK[args.fail_on_tempo]
            if any(
                a.carver_v.ooda is not None and _TEMPO_RANK[a.carver_v.ooda.status] >= t_thresh
                for a in batch_res.assessments
            ):
                return 2
        return 0

    if args.command == "manual":
        try:
            score = evaluate_manual(
                c=args.C,
                a=args.A,
                r=args.R,
                v=args.V,
                e=args.E,
                rz=args.Rz,
                mt=args.MT,
                epss=args.epss,
                in_kev=args.kev,
                has_poc=args.poc,
            )
        except ValueError as exc:
            print(f"delta-t error: {exc}", file=sys.stderr)
            return 1

        assert score.ooda is not None
        assert score.ssvc_inputs is not None
        mt = score.mitigation_tempo
        if args.json:
            payload = {
                "schema_version": "carver-v/1.0-draft",
                "tool": {"name": "delta-t", "version": __version__},
                "target_repo": "manual",
                "standalone_mitigation_tempo": {
                    "token": mt.vector_token,
                    "score": mt.score,
                    "label": mt.label,
                    "est_80pct_minutes": mt.est_80pct_minutes,
                    "eta": mt.eta,
                    "overlay_mode": "hybrid",
                    "cvss_plus_mt_vector": None,
                    "mt_overlay": score.vector_string,
                    "matched_guardrails": list(mt.matched_guardrails),
                    "recommended_80pct_action": mt.recommended_80pct_action,
                },
                "delta_t": score.ooda.to_dict(),
                "carver_v": {
                    "vector": score.vector_string,
                    "raw_total": score.raw_total,
                    "max_total": 30,
                    "normalized_10": score.normalized_index,
                    "axes": {
                        "C_criticality": score.criticality,
                        "A_accessibility": score.accessibility,
                        "R_recuperability": score.recuperability,
                        "V_vulnerability": score.vulnerability,
                        "E_effect": score.effect,
                        "Rz_recognizability": score.recognizability,
                        "MT_mitigation_tempo": mt.score,
                    },
                    "priority_tier": score.priority_tier,
                    "gov_cisa_ssvc_decision": score.ssvc_decision,
                    "ssvc_decision_tree": score.ssvc_inputs.to_dict(),
                    "operational_dispatch": score.operational_dispatch,
                    "recommended_sla": score.bod_22_01_sla,
                    "ooda_tempo_status": score.ooda_advantage,
                },
            }
            print(json.dumps(payload, indent=2, allow_nan=False))
        else:
            if not args.no_banner:
                print(render_startup_banner())
                print("==============================================================================")
            print(f"Vector          : {score.vector_string}")
            print(f"Δt Margin       : {score.ooda.delta_t_human} (τ_A={score.ooda.tau_a_human} vs. τ_D={score.ooda.tau_d_human}, ρ={score.ooda.rho:.2f}x)")
            print(f"CARVER-V Total  : {score.raw_total}/30 ({score.normalized_index}/10.0)")
            print(f"Priority Tier   : {score.priority_tier}")
            print(f"CISA SSVC       : {score.ssvc_decision}")
            print(f"Dispatch        : {score.operational_dispatch}")
            print(f"Target SLA      : {score.bod_22_01_sla}")
            print(f"OODA Loop       : {score.ooda_advantage}")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
