"""CLI entrypoint for `delta-t` (Δt) and legacy `carver-v` alias."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional
import urllib.error
import urllib.request

from ._version import __version__
from .batch import BatchAssessment, assess_batch_report
from .calculator import AutoAssessment, assess_vulnerability
from .fusion import (
    FusionLedger,
    FusionRunResult,
    IngestResult,
    ScannerIngestResult,
    _fusion_http_open,
    _sanitize_terminal_text,
    _validate_http_url,
    parse_advisory_markdown,
    render_red_escalation_banner,
)
from .html_report import render_batch_html, render_ledger_html, write_text_file_safe
from .model import (
    CLOCK_ORIGIN_VALUES,
    SSVC_DECISION_RANK,
    evaluate_manual,
    evaluate_tempo_gate_status,
)
from .sarif import assessment_to_sarif, assessments_to_sarif

_SSVC_RANK = dict(SSVC_DECISION_RANK)
_CLOCK_ORIGIN_CHOICES = list(CLOCK_ORIGIN_VALUES)
_FAIL_ON_CHOICES = ["ACT", "ATTEND", "TRACK*", "TRACK", "IMMEDIATE", "OUT-OF-CYCLE", "SCHEDULED", "DEFER"]
_SSVC_ROLE_CHOICES = ["coordinator", "deployer"]
_MT_EVIDENCE_CHOICES = ["static", "configured", "tested", "operational-measured", "effectiveness-verified"]
_SAFETY_IMPACT_CHOICES = ["auto", "none", "negligible", "minor", "marginal", "major", "critical", "catastrophic"]
_SSVC_EXPOSURE_CHOICES = ["auto", "small", "controlled", "open"]
_MISSION_IMPACT_CHOICES = ["auto", "degraded", "mef_support_crippled", "mef_failure", "mission_failure"]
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


def _format_config_applied_summary(cfg_applied: Optional[dict]) -> Optional[tuple[str, str]]:
    if not isinstance(cfg_applied, dict) or not cfg_applied.get("source_path"):
        return None
    src_path = str(cfg_applied["source_path"])
    overrides = cfg_applied.get("overrides")
    if isinstance(overrides, dict) and overrides:
        ov_parts = [f"{k}={v}" for k, v in sorted(overrides.items())]
        ov_str = ", ".join(ov_parts)
    else:
        ov_str = "no active overrides"
    return src_path, ov_str


def _format_mt_evidence_provenance(provenance: str) -> str:
    if provenance == "operator_asserted":
        return "operator-asserted; not independently verified by delta-t"
    return "static-analysis"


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
    ]
    cfg_summary = _format_config_applied_summary(getattr(res, "config_applied", None))
    if cfg_summary is not None:
        cfg_src, cfg_ov = cfg_summary
        lines.append(
            f" Config Applied: {_sanitize_terminal_text(cfg_src)} ({_sanitize_terminal_text(cfg_ov)})"
        )
    lines.extend([
        f" Target & Archetype   : {res.asset_archetype.upper()} | visibility={tel.visibility.upper()} | confidence={tel.telemetry_confidence.upper()}",
        f" Repo Telemetry       : {traffic_line} ({tel.traffic_source})",
        f" Weakness & CVSS      : {res.cwe.cwe_id} ({res.cwe.name}) | {cvss_desc}{adv_str}",
        "------------------------------------------------------------------------------",
        " [Δt — DEFENDER vs. ATTACKER TIME MARGIN (Δt = τ_A − τ_D, ordinal anchors)]:",
        f"   Clock Margin (Δt)   : {cv.ooda.delta_t_human}  sensitivity band {cv.ooda.tempo_band_human}  (τ_A={cv.ooda.tau_a_human} vs. τ_D={cv.ooda.tau_d_human})",
        f"   Ordinal Inputs      : T_A={cv.ooda.adversary_tempo_index:.2f}/5 (mean of A={cv.accessibility}, V={cv.vulnerability}, Rz={cv.recognizability}) vs. MT:{mt.score}/5",
        f"   OODA Ratio (ρ)      : {cv.ooda.rho:.2f}x  (log10 ρ = {cv.ooda.log10_rho:+.2f}) — {cv.ooda.status}",
        f"   OODA Loop Status    : {cv.ooda.summary}",
    ])
    if cv.ooda.contact_observed or cv.ooda.clock_origin != "unknown":
        contact_tag = "OBSERVED (immediate contact posture — even if blocked/unsuccessful)" if cv.ooda.contact_observed else "none observed"
        lines.append(
            f"   OODA Clock (t_0)    : origin={cv.ooda.clock_origin} | contact={contact_tag}"
        )
    if cv.ooda.p_exploitation_activity_14d_unmitigated is not None:
        lam_str = f"{cv.ooda.lambda_per_day:.4f}/d" if cv.ooda.lambda_per_day is not None else "∞ (EPSS=1.0)"
        red_pct = (cv.ooda.modeled_14d_exposure_reduction or 0.0) * 100.0
        red_str = f"-{red_pct:.1f}%" if red_pct >= 0.05 else "0.0%"
        lines.append(
            f"   EPSS Prior (λ_A, η={cv.ooda.eta:.0%}) : λ_A={lam_str} | "
            f"14d Exploit Activity (pop. prior): {(cv.ooda.p_exploitation_activity_14d_unmitigated or 0)*100:.2f}% -> "
            f"{(cv.ooda.p_exploitation_activity_14d_guarded or 0)*100:.2f}% modeled guarded "
            f"({red_str} exposure)"
        )

    ev_ref = getattr(mt, "evidence_ref", None)
    ev_prov = _format_mt_evidence_provenance(getattr(mt, "evidence_provenance", "static_analysis"))
    ev_line = f"{mt.evidence_level} ({ev_prov})"
    if ev_ref:
        ev_line += f" (ref={_sanitize_terminal_text(ev_ref)})"
    lines.extend([
        "------------------------------------------------------------------------------",
        " [STANDALONE MITIGATION TEMPO OVERLAY] (Drop-in for CVSS/EPSS/SSVC pipelines):",
        f"   MT Overlay ({res.mt_overlay_mode:<6}) : {res.mt_overlay}",
        f"   Strict CVSS+MT Vec  : {res.standalone_cvss_with_mt or 'null (numeric-only CBS; use --mt-overlay-mode prefix|compat)'}",
        f"   Mitigation Tempo    : MT:{mt.score}/5 — {mt.label}",
        f"   MT Evidence Tier    : {ev_line}",
        f"   Est. 80% Guardrail  : τ_D = {cv.ooda.tau_d_human} ({mt.guardrail_type})",
        f"   80% Action Now      : {mt.recommended_80pct_action}",
    ])

    if not mt_only:
        ssvc_d = cv.ssvc_inputs.to_dict()
        if ssvc_d.get("role") == "deployer":
            ssvc_detail = (
                f"Exp={ssvc_d['exploitation']}, Exposure={ssvc_d['exposure']}, "
                f"Auto={ssvc_d['automatable']}, HumanImpact={ssvc_d['human_impact']} "
                f"[SI={ssvc_d['safety_impact']}, MI={ssvc_d['mission_impact']}], "
                f"Coordinator Equivalent={ssvc_d['coordinator_equivalent']}"
            )
            ssvc_hdr = " [CERT/CC SSVC DEPLOYER v1.0.0 & 2D DISPATCH]:"
            ssvc_lbl = "CERT/CC SSVC Action "
        else:
            ssvc_detail = (
                f"Exp={cv.ssvc_inputs.exploitation}, Auto={cv.ssvc_inputs.automatable}, "
                f"Tech={cv.ssvc_inputs.technical_impact}, Mission={cv.ssvc_inputs.mission_wellbeing}"
            )
            ssvc_hdr = " [CISA SSVC DECISION TREE & 2D DISPATCH]:"
            ssvc_lbl = "CISA SSVC Action    "
        lines.extend([
            "------------------------------------------------------------------------------",
            " [CARVER-V OPERATIONAL TARGET MATRIX]:",
            f"   Vector              : {cv.vector_string}",
            f"   CARVER-V Score      : {cv.raw_total}/30  (Normalized Index: {cv.normalized_index}/10.0)",
            f"   Axes (1-5)          : [C]={cv.criticality}  [A]={cv.accessibility}  [R]={cv.recuperability}  "
            f"[V]={cv.vulnerability}  [E]={cv.effect}  [Rz]={cv.recognizability}  | [MT]={mt.score}",
            "------------------------------------------------------------------------------",
            ssvc_hdr,
            f"   {ssvc_lbl}: {cv.ssvc_decision} ({ssvc_detail})",
            f"   Priority Tier       : {cv.priority_tier}",
            f"   Operational Dispatch: {cv.operational_dispatch}",
            f"   Target Tempo SLA    : {cv.bod_22_01_sla}",
        ])
        if cv.readiness_advisory:
            lines.append(f"   Readiness Advisory  : {cv.readiness_advisory}")
        lines.extend([
            "------------------------------------------------------------------------------",
            " [AUDITABLE AXIS BREAKDOWN]:",
        ])
        for axis, entries in res.audit_trail.items():
            summary = "; ".join(f"{e.signal} [{e.effect}]" for e in entries)
            lines.append(f"   - {axis:<20}: {summary}")

    lines.append("==============================================================================")
    return "\n".join(lines)


def _escape_markdown_cell(text: object) -> str:
    """Sanitize untrusted repository/evidence text before embedding in Markdown tables (CORE-10)."""
    s = _sanitize_terminal_text(text)
    for ch in ("\\", "|", "`", "[", "]", "<", ">"):
        s = s.replace(ch, f"\\{ch}")
    return s


def _render_markdown(res: AutoAssessment, mt_only: bool = False) -> str:
    cv = res.carver_v
    mt = cv.mitigation_tempo
    tel = res.repo
    assert cv.ooda is not None
    assert cv.ssvc_inputs is not None

    ssvc_d = cv.ssvc_inputs.to_dict()
    is_deployer = ssvc_d.get("role") == "deployer"
    ssvc_header_badge = (
        f"**CERT/CC Deployer SSVC: `{cv.ssvc_decision}`**"
        if is_deployer
        else f"**CISA SSVC: `{cv.ssvc_decision}`**"
    )

    safe_repo_name = _escape_markdown_cell(tel.full_name)
    header = f"## Δt (`delta-t`) Vulnerability Tempo Assessment — `{safe_repo_name}`"
    if tel.inspection.scoped_path:
        header += f" (`{_escape_markdown_cell(tel.inspection.scoped_path)}`)"

    rows = [
        header,
        "",
    ]
    cfg_summary = _format_config_applied_summary(getattr(res, "config_applied", None))
    if cfg_summary is not None:
        cfg_src, cfg_ov = cfg_summary
        rows.append(
            f"> **Config Applied:** `{_escape_markdown_cell(cfg_src)}` (`{_escape_markdown_cell(cfg_ov)}`)"
        )
        rows.append("")

    ev_ref = getattr(mt, "evidence_ref", None)
    ev_prov = _format_mt_evidence_provenance(getattr(mt, "evidence_provenance", "static_analysis"))
    ev_suffix = f" · evidence=`{mt.evidence_level}` ({ev_prov})" + (
        f" (`{_escape_markdown_cell(ev_ref)}`)" if ev_ref else ""
    )
    rows.extend([
        f"> **`{cv.ooda.status}`** · **Δt = `{cv.ooda.delta_t_human}`** (τ_A `{cv.ooda.tau_a_human}` vs. τ_D `{cv.ooda.tau_d_human}`, ρ = `{cv.ooda.rho:.2f}x`) · {ssvc_header_badge} · **`{res.mt_overlay}`**",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| **Target & Archetype** | `{safe_repo_name}` (`{res.asset_archetype}`, visibility=`{tel.visibility}`, confidence=`{tel.telemetry_confidence}`) |",
        f"| **Weakness & CVSS** | `{res.cwe.cwe_id}` ({_escape_markdown_cell(res.cwe.name)}) · CVSS v{res.cvss.version} `{res.cvss.base_score}` |",
        f"| **Mitigation Tempo (`MT`)** | `MT:{mt.score}/5` (τ_D = `{cv.ooda.tau_d_human}`) · `{res.mt_overlay}`{ev_suffix} |",
        f"| **80% Guardrail Action** | {_escape_markdown_cell(mt.recommended_80pct_action)} |",
    ])
    if cv.ooda.contact_observed or cv.ooda.clock_origin != "unknown":
        contact_md = "**OBSERVED** (immediate contact posture)" if cv.ooda.contact_observed else "none observed"
        rows.append(
            f"| **OODA Clock (`t_0`)** | origin=`{cv.ooda.clock_origin}` · contact={contact_md} |"
        )

    if not mt_only:
        if is_deployer:
            ssvc_row = (
                f"| **CERT/CC Deployer SSVC (v1.0.0)** | **`{cv.ssvc_decision}`** "
                f"(`Exp={ssvc_d['exploitation']}`, `Exposure={ssvc_d['exposure']}`, "
                f"`Auto={ssvc_d['automatable']}`, `Safety={ssvc_d['safety_impact']}`, "
                f"`Mission={ssvc_d['mission_impact']}`, `Human Impact={ssvc_d['human_impact']}`, "
                f"`Coordinator Equivalent={ssvc_d['coordinator_equivalent']}`) |"
            )
        else:
            ssvc_row = (
                f"| **CISA SSVC Tree** | **`{cv.ssvc_decision}`** "
                f"(`Exp={cv.ssvc_inputs.exploitation}`, `Auto={cv.ssvc_inputs.automatable}`, "
                f"`Tech={cv.ssvc_inputs.technical_impact}`, `Mission={cv.ssvc_inputs.mission_wellbeing}`) |"
            )
        rows.extend([
            f"| **CARVER-V Vector** | `{cv.vector_string}` (`{cv.raw_total}/30`, index `{cv.normalized_index}/10.0`) |",
            ssvc_row,
            f"| **Operational Dispatch** | {_escape_markdown_cell(cv.operational_dispatch)} |",
            f"| **Target SLA** | {_escape_markdown_cell(cv.bod_22_01_sla)} |",
        ])
        if cv.readiness_advisory:
            rows.append(f"| **Readiness Advisory** | {_escape_markdown_cell(cv.readiness_advisory)} |")
        if cv.ooda.p_exploitation_activity_14d_unmitigated is not None:
            red_pct = (cv.ooda.modeled_14d_exposure_reduction or 0.0) * 100.0
            red_str = f"-{red_pct:.1f}%" if red_pct >= 0.05 else "0.0%"
            rows.append(
                f"| **14d Exploit Activity (EPSS pop. prior)** | `{(cv.ooda.p_exploitation_activity_14d_unmitigated or 0)*100:.2f}%` unmitigated → `{(cv.ooda.p_exploitation_activity_14d_guarded or 0)*100:.2f}%` modeled guarded (`{red_str}`) |"
            )
        rows.extend([
            "",
            "<details><summary>Line-by-line Audit Trail</summary>",
            "",
            "| Axis | Rules Fired |",
            "| :--- | :--- |",
        ])
        for axis, entries in res.audit_trail.items():
            joined = "; ".join(
                f"`{_escape_markdown_cell(e.rule_id)}` {_escape_markdown_cell(e.signal)} (`{_escape_markdown_cell(e.effect)}`)"
                for e in entries
            )
            rows.append(f"| `{_escape_markdown_cell(axis)}` | {joined} |")
        rows.extend(["", "</details>"])

    return "\n".join(rows)


def _render_batch_text(batch: BatchAssessment) -> str:
    sc = batch.ssvc_counts
    oc = batch.ooda_counts
    is_deployer = batch.ssvc_role == "deployer"
    if is_deployer:
        ssvc_line = (
            f" CERT/CC Deployer SSVC: IMMEDIATE={sc['IMMEDIATE']} | "
            f"OUT-OF-CYCLE={sc['OUT-OF-CYCLE']} | SCHEDULED={sc['SCHEDULED']} | DEFER={sc['DEFER']}"
        )
        ssvc_col_w = 13
    else:
        ssvc_line = (
            f" CISA SSVC Dispatch   : ACT={sc['ACT']} | ATTEND={sc['ATTEND']} | "
            f"TRACK*={sc['TRACK*']} | TRACK={sc['TRACK']}"
        )
        ssvc_col_w = 7

    lines = [
        "==============================================================================",
        f" Δt (delta-t) BATCH DISPATCH :: {batch.target_repo}  [format={batch.source_format}]",
        "==============================================================================",
    ]
    cfg_summary = _format_config_applied_summary(batch.config_applied)
    if cfg_summary is not None:
        cfg_src, cfg_ov = cfg_summary
        lines.append(
            f" Config Applied: {_sanitize_terminal_text(cfg_src)} ({_sanitize_terminal_text(cfg_ov)})"
        )
    lines.extend([
        f" Findings Assessed    : {len(batch.assessments)} unique ({batch.total_raw_findings} raw, {len(batch.skipped)} skipped)",
        ssvc_line,
        f" OODA Tempo Regimes   : BEHIND={oc['BEHIND']} | CONTESTED={oc['CONTESTED']} | INSIDE={oc['INSIDE']}",
        f" Pre-Exploit Deficits : {batch.pre_exploit_deficit_count}  |  High-CVSS Noise Compressed: {batch.noise_reduction_pct:.1f}%",
        "------------------------------------------------------------------------------",
        f" {'#':>2}  {'FINDING / PKG':<30} {'CVSS':>4}  {'CARVER-V':<8} {'MT':<4} {'Δt':>7}  {'OODA':<9} {'SSVC':<{ssvc_col_w}}",
        "------------------------------------------------------------------------------",
    ])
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
            f"{cv.ooda.status:<9} {ssvc_lbl:<{ssvc_col_w}}"
        )
    lines.append("==============================================================================")
    return "\n".join(lines)


def _render_batch_markdown(batch: BatchAssessment) -> str:
    sc = batch.ssvc_counts
    oc = batch.ooda_counts
    is_deployer = batch.ssvc_role == "deployer"
    safe_repo = _escape_markdown_cell(batch.target_repo)
    rows = [
        f"## Δt (`delta-t`) Batch Vulnerability Tempo Dispatch — `{safe_repo}`",
        "",
    ]
    cfg_summary = _format_config_applied_summary(batch.config_applied)
    if cfg_summary is not None:
        cfg_src, cfg_ov = cfg_summary
        rows.append(
            f"> **Config Applied:** `{_escape_markdown_cell(cfg_src)}` (`{_escape_markdown_cell(cfg_ov)}`)"
        )
        rows.append("")

    if is_deployer:
        summary_quote = (
            f"> **Assessed:** `{len(batch.assessments)}` (`{batch.source_format}`) · "
            f"**CERT/CC Deployer SSVC** — "
            f"**`IMMEDIATE`: `{sc['IMMEDIATE']}`** · **`OUT-OF-CYCLE`: `{sc['OUT-OF-CYCLE']}`** · "
            f"**`SCHEDULED`: `{sc['SCHEDULED']}`** · **`DEFER`: `{sc['DEFER']}`** · "
            f"**Pre-Exploit Deficits: `{batch.pre_exploit_deficit_count}`** · "
            f"**High-CVSS Noise Compressed: `{batch.noise_reduction_pct:.1f}%`** "
            f"(`BEHIND={oc['BEHIND']}`, `CONTESTED={oc['CONTESTED']}`, `INSIDE={oc['INSIDE']}`)"
        )
        ssvc_col_hdr = "CERT/CC Deployer SSVC"
    else:
        summary_quote = (
            f"> **Assessed:** `{len(batch.assessments)}` (`{batch.source_format}`) · "
            f"**CISA SSVC** — "
            f"**`ACT`: `{sc['ACT']}`** · **`ATTEND`: `{sc['ATTEND']}`** · "
            f"**`TRACK*`: `{sc['TRACK*']}`** · **`TRACK`: `{sc['TRACK']}`** · "
            f"**Pre-Exploit Deficits: `{batch.pre_exploit_deficit_count}`** · "
            f"**High-CVSS Noise Compressed: `{batch.noise_reduction_pct:.1f}%`** "
            f"(`BEHIND={oc['BEHIND']}`, `CONTESTED={oc['CONTESTED']}`, `INSIDE={oc['INSIDE']}`)"
        )
        ssvc_col_hdr = "CISA SSVC"

    rows.extend([
        summary_quote,
        "",
        f"| # | Finding | CWE | CVSS | CARVER-V | `MT` | `Δt` (`sensitivity band`) | OODA | {ssvc_col_hdr} |",
        "| :-: | :--- | :--- | :---: | :---: | :-: | :---: | :---: | :---: |",
    ])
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
            f"`{cv.ooda.delta_t_human}` (`{cv.ooda.tempo_band_human}`) | `{cv.ooda.status}` | {ssvc_cell} |"
        )
    return "\n".join(rows)


def _render_scanner_ingest_text(scan_res: ScannerIngestResult, *, use_color: bool = True) -> str:
    lines = [
        "==============================================================================",
        f" Δt FUSION CENTER :: SCANNER BATCH INGEST [{_sanitize_terminal_text(scan_res.repo)} | format={_sanitize_terminal_text(scan_res.source_format)}]",
        "==============================================================================",
        f" Raw Findings        : {scan_res.total_raw_findings}",
        f" Newly Ingested (v1) : {scan_res.ingested_count}",
        f" Skipped Duplicates  : {scan_res.skipped_duplicates}",
        f" Skipped Errors      : {len(scan_res.skipped_errors)}",
        "==============================================================================",
    ]
    for err in scan_res.skipped_errors[:10]:
        lines.append(f" [skip] {_sanitize_terminal_text(err)}")
    if scan_res.auto_fusion:
        lines.append(_render_fusion_text(scan_res.auto_fusion, use_color=use_color))
    return "\n".join(lines)


def _render_scanner_ingest_markdown(scan_res: ScannerIngestResult) -> str:
    lines = [
        f"### Δt Fusion Center — Scanner Batch Ingest (`{_escape_markdown_cell(scan_res.repo)}`)",
        f"- **Source Format:** `{_escape_markdown_cell(scan_res.source_format)}` | **Raw:** `{scan_res.total_raw_findings}` | **Ingested:** `{scan_res.ingested_count}` | **Skipped Duplicates:** `{scan_res.skipped_duplicates}`",
    ]
    if scan_res.auto_fusion:
        lines.append("")
        lines.append(_render_fusion_markdown(scan_res.auto_fusion))
    return "\n".join(lines)


def _write_openvex_safe(path_str: str, assessments: List[AutoAssessment]) -> None:
    from .vex import assessments_to_openvex

    doc = assessments_to_openvex(assessments)
    write_text_file_safe(path_str, json.dumps(doc, indent=2, allow_nan=False) + "\n")


def _render_ingest_text(ing: IngestResult, *, stripped_lines: int = 0, use_color: bool = True) -> str:
    rep = ing.v1_report
    cv = rep["carver_v"]
    dt = rep["delta_t"]
    cvss = rep["inputs"]["cvss"]
    cwe = rep["inputs"]["cwe"]
    h = ing.hierarchy
    ref_str = f" (ref={_sanitize_terminal_text(ing.external_ref)})" if ing.external_ref else ""
    ssvc_val = cv.get("ssvc_decision") or cv.get("gov_cisa_ssvc_decision")
    lines = [
        "==============================================================================",
        f" Δt FUSION CENTER :: INGESTED {_sanitize_terminal_text(ing.submission_id)}:v1{ref_str}",
        "==============================================================================",
        f" Scope     : company={_sanitize_terminal_text(h.company)} | app={_sanitize_terminal_text(h.app)} | repo={_sanitize_terminal_text(h.repo)} | surface={_sanitize_terminal_text(h.surface)}",
        f" Roles     : {', '.join(ing.chain_roles)} ({_sanitize_terminal_text(cwe['id'])} — {_sanitize_terminal_text(cwe['name'])})",
        f" v1 Score  : CVSS={cvss['effective_score']:.1f} | CARVER-V={cv['raw_total']}/30 | SSVC={ssvc_val} | OODA={dt['status']} (Δt={dt['delta_t_human']})",
        f" Vector    : {cv['vector']}",
    ]
    if stripped_lines > 0:
        lines.append(f" BlindMode : Stripped {stripped_lines} pre-written exploit-chain line(s) prior to ingestion")
    if ing.fuse_threshold > 0 and not ing.auto_fusion:
        lines.append(f" Queue     : {ing.pending_in_scope}/{ing.fuse_threshold} pending submissions before auto-fusion")
    lines.append("==============================================================================")
    if ing.auto_fusion:
        lines.append(_render_fusion_text(ing.auto_fusion, use_color=use_color))
    return "\n".join(lines)


def _render_ingest_markdown(ing: IngestResult, *, stripped_lines: int = 0) -> str:
    rep = ing.v1_report
    cv = rep["carver_v"]
    dt = rep["delta_t"]
    cvss = rep["inputs"]["cvss"]
    h = ing.hierarchy
    ssvc_val = cv.get("ssvc_decision") or cv.get("gov_cisa_ssvc_decision")
    lines = [
        f"### Δt Fusion Center — Ingested `{ing.submission_id}:v1`",
        f"- **Scope:** `{h.company}` → `{h.app}` → `{h.repo}` → `{h.surface}`",
        f"- **Chain Roles:** `{', '.join(ing.chain_roles)}`",
        f"- **v1 Baseline:** CVSS `{cvss['effective_score']:.1f}` | CARVER-V `{cv['raw_total']}/30` | SSVC **`{ssvc_val}`** | OODA `{dt['status']}` (`Δt={dt['delta_t_human']}`)",
    ]
    if stripped_lines > 0:
        lines.append(f"- **Blind Mode:** Stripped `{stripped_lines}` pre-written chain lines")
    if ing.auto_fusion:
        lines.append("")
        lines.append(_render_fusion_markdown(ing.auto_fusion))
    return "\n".join(lines)


def _render_fusion_text(res: FusionRunResult, *, use_color: bool = True) -> str:
    lines = [
        "==============================================================================",
        f" Δt FUSION CENTER :: BATCH CHAIN SYNTHESIS [{_sanitize_terminal_text(res.scope_level)}={_sanitize_terminal_text(res.scope_value)}]",
        "==============================================================================",
        f" Submissions Inspected : {res.submissions_inspected}",
        f" Candidate Chains      : {res.candidate_chains_found}",
        f" New Chains Committed  : {res.verified_chains_committed}",
        f" v2+ Report Rewrites   : {len(res.revisions_written)} ({len(res.escalations)} risk escalations)",
        "==============================================================================",
    ]
    if res.escalations:
        lines.append(render_red_escalation_banner(res.escalations, use_color=use_color))
    if res.notes:
        for n in res.notes:
            lines.append(f" [note] {_sanitize_terminal_text(n)}")
    return "\n".join(lines)


def _render_fusion_markdown(res: FusionRunResult) -> str:
    lines = [
        f"### Δt Fusion Pass (`{res.scope_level}={res.scope_value}`)",
        f"- **Inspected:** `{res.submissions_inspected}` submissions | **Candidate Chains:** `{res.candidate_chains_found}` | **Committed:** `{res.verified_chains_committed}` | **Escalated (`v2+`):** `{len(res.escalations)}`",
    ]
    if res.escalations:
        lines.extend([
            "",
            "> [!CAUTION]",
            f"> **EXPLOIT CHAIN RISK ESCALATION:** `{len(res.escalations)}` report(s) automatically rewritten to `v2+` due to worsened compound risk.",
            "",
            "| Submission | Revision | Chain ID | Partners | CVSS (`v1 → v2`) | CARVER-V (`v1 → v2`) | SSVC (`v1 → v2`) | OODA (`v1 → v2`) |",
            "| :--- | :---: | :--- | :--- | :---: | :---: | :---: | :---: |",
        ])
        for ev in res.escalations:
            lines.append(
                f"| **`{ev.submission_id}`** | `v{ev.old_version} → v{ev.new_version}` | `{ev.chain_id}` | "
                f"`{', '.join(ev.chained_with)}` | `{ev.old_cvss:.1f} → {ev.new_cvss:.1f}` | "
                f"`{ev.old_carver}/30 → {ev.new_carver}/30` | **`{ev.old_ssvc} → {ev.new_ssvc}`** | "
                f"`{ev.old_ooda} → {ev.new_ooda}` |"
            )
    return "\n".join(lines)


def _render_ledger_text(snap: dict, *, use_color: bool = True) -> str:
    red = "\033[1;31m" if use_color else ""
    rst = "\033[0m" if use_color else ""
    lines = [
        "==============================================================================",
        f" Δt FUSION CENTER LEDGER :: {_sanitize_terminal_text(snap['db_path'])}",
        f" Submissions: {snap['total_submissions']} | Escalated (v2+): {snap['escalated_submissions']} | Active Chains: {snap['total_chains']}",
        "==============================================================================",
    ]
    for s in snap["submissions"]:
        ver = s["current_version"]
        v1 = s["v1"]
        act = s["active"]
        safe_id = _sanitize_terminal_text(s["submission_id"])
        safe_ref = _sanitize_terminal_text(s["external_ref"]) if s.get("external_ref") else ""
        ref = f" ({safe_ref})" if safe_ref and safe_ref != safe_id else ""
        safe_repo = _sanitize_terminal_text(s["repo"])
        safe_cwe = _sanitize_terminal_text(s["cwe"])
        if ver > 1:
            lines.append(
                f" {red}[ESCALATED v1->v{ver}] {safe_id}{ref}{rst} :: {safe_repo} ({safe_cwe}) "
                f"roles={','.join(s['chain_roles'])}"
            )
            lines.append(
                f"   {red}CVSS {v1['cvss']:.1f}->{act['cvss']:.1f} | "
                f"CARVER-V {v1['carver_raw']}/30->{act['carver_raw']}/30 | "
                f"SSVC {v1['ssvc']}->{act['ssvc']} | "
                f"OODA {v1['ooda']}->{act['ooda']} "
                f"[{_sanitize_terminal_text(act['chain_id'])} w/ {','.join(_sanitize_terminal_text(p) for p in act['chained_with'])}]{rst}"
            )
        else:
            lines.append(
                f" [v1] {safe_id}{ref} :: {safe_repo} ({safe_cwe}) "
                f"CVSS={act['cvss']:.1f} | CARVER-V={act['carver_raw']}/30 | SSVC={act['ssvc']} | OODA={act['ooda']}"
            )
        if "revisions" in s:
            for rv in s["revisions"]:
                lines.append(
                    f"      - {_sanitize_terminal_text(rv['revision_id'])} [{rv['status']}] CVSS={rv['cvss_score']:.1f} "
                    f"CARVER-V={rv['carver_raw']}/30 SSVC={rv['ssvc_decision']} "
                    + (f"superseded_by={_sanitize_terminal_text(rv['superseded_by'])}" if rv["superseded_by"] else "")
                )
    if snap["chains"]:
        lines.append("------------------------------------------------------------------------------")
        lines.append(" DISCOVERED EXPLOIT CHAINS:")
        for c in snap["chains"]:
            lines.append(
                f"  * {_sanitize_terminal_text(c['chain_id'])} [{_sanitize_terminal_text(c['rule_id'])} | {c['verification_mode']}] "
                f"{_sanitize_terminal_text(c['upstream_id'])} ──► {_sanitize_terminal_text(c['downstream_id'])} => "
                f"{_sanitize_terminal_text(c['compound_cvss_vector'])} ({c['compound_cvss_score']:.1f})"
            )
    lines.append("==============================================================================")
    return "\n".join(lines)


def _render_ledger_markdown(snap: dict) -> str:
    lines = [
        "### Δt Fusion Center Ledger",
        f"- **Total Submissions:** `{snap['total_submissions']}` | **Escalated (`v2+`):** `{snap['escalated_submissions']}` | **Chains:** `{snap['total_chains']}`",
        "",
        "| ID | Rev | Target Repo | CWE | Roles | CVSS | CARVER-V | SSVC | Chain |",
        "| :--- | :---: | :--- | :--- | :--- | :---: | :---: | :---: | :--- |",
    ]
    for s in snap["submissions"]:
        ver = s["current_version"]
        v1 = s["v1"]
        act = s["active"]
        cvss_s = f"`{v1['cvss']:.1f} → {act['cvss']:.1f}`" if ver > 1 else f"`{act['cvss']:.1f}`"
        carv_s = f"`{v1['carver_raw']} → {act['carver_raw']}/30`" if ver > 1 else f"`{act['carver_raw']}/30`"
        ssvc_s = f"**`{v1['ssvc']} → {act['ssvc']}`**" if ver > 1 else f"`{act['ssvc']}`"
        ch_s = f"`{act['chain_id']}` (`+{','.join(act['chained_with'])}`)" if act["chain_id"] else "—"
        lines.append(
            f"| `{s['submission_id']}` | `v{ver}` | `{s['repo']}` | `{s['cwe']}` | "
            f"`{','.join(s['chain_roles'])}` | {cvss_s} | {carv_s} | {ssvc_s} | {ch_s} |"
        )
    return "\n".join(lines)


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
    p_assess.add_argument(
        "--contact-observed",
        action="store_true",
        default=None,
        help="Flag an observed exploit attempt in local/perimeter telemetry (even if blocked/unsuccessful); forces active exploitation and collapses τ_A immediately.",
    )
    p_assess.add_argument(
        "--clock-origin",
        choices=_CLOCK_ORIGIN_CHOICES,
        default=None,
        help="Record when the defender's OODA clock started (unknown|defect-introduction|private-discovery|public-disclosure|contact-observed; 'contact-observed' implies --contact-observed).",
    )
    p_assess.add_argument("--waf", dest="waf", action="store_true", default=None, help="Confirm edge WAF / gateway / feature-flag guardrail capability.")
    p_assess.add_argument("--no-waf", dest="waf", action="store_false", help="Explicitly deny edge WAF / gateway / feature-flag guardrail credit on this target/route.")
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
        help="Optional Δt Cloudflare D1 mirror base URL (e.g. https://deltat.dev) for sub-10ms KEV/EPSS/advisory lookup.",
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
    p_assess.add_argument(
        "--ssvc-role",
        choices=_SSVC_ROLE_CHOICES,
        default=None,
        help="SSVC decision tree stakeholder role: coordinator (CISA v2.0.3, default) or deployer (CERT/CC 72-row v1.0.0).",
    )
    p_assess.add_argument(
        "--safety-impact",
        choices=_SAFETY_IMPACT_CHOICES,
        default=None,
        help="CERT/CC SSVC Deployer safety impact (default: auto -> negligible unless CVSS v4.0 safety flag set).",
    )
    p_assess.add_argument(
        "--ssvc-exposure",
        choices=_SSVC_EXPOSURE_CHOICES,
        default=None,
        help="Explicit CERT/CC SSVC Deployer System Exposure (small|controlled|open; default: auto).",
    )
    p_assess.add_argument(
        "--mission-impact",
        choices=_MISSION_IMPACT_CHOICES,
        default=None,
        help="Explicit CERT/CC SSVC Deployer Mission Impact (auto|degraded|mef_support_crippled|mef_failure|mission_failure).",
    )
    p_assess.add_argument(
        "--strict-ssvc",
        action="store_true",
        help="Fail closed in Deployer mode if safety-impact or mission-impact relies on unverified auto defaults.",
    )
    p_assess.add_argument(
        "--tau-d-minutes",
        type=float,
        default=None,
        help="Override ordinal MT anchor with measured defender containment latency in minutes (>= 1.0).",
    )
    p_assess.add_argument(
        "--mt-evidence-level",
        choices=_MT_EVIDENCE_CHOICES,
        default=None,
        help="Declare Mitigation Tempo evidence tier (static|configured|tested|operational-measured|effectiveness-verified).",
    )
    p_assess.add_argument(
        "--mt-evidence-ref",
        default=None,
        help="Evidence reference (runbook/ticket/URL/measurement ID) supporting --mt-evidence-level or --tau-d-minutes.",
    )
    p_assess.add_argument(
        "--eta",
        type=float,
        default=None,
        help="Containment guardrail effectiveness in (0.0, 1.0] (required with --mt-evidence-level effectiveness-verified).",
    )
    p_assess.add_argument(
        "--config",
        dest="config_path",
        default=None,
        help="Path to optional .delta-t.toml config file (explicit opt-in ONLY; never auto-loaded from target repo).",
    )
    p_assess.add_argument("--sarif-out", default=None, help="Write SARIF v2.1.0 report to this file path in addition to stdout.")
    p_assess.add_argument("--vex-out", default=None, help="Write OpenVEX v0.2.0 JSON document to this file path.")
    p_assess.add_argument("--no-banner", action="store_true", help="Suppress the ASCII startup banner in text output.")
    p_assess.add_argument(
        "--fail-on",
        choices=_FAIL_ON_CHOICES,
        default=None,
        help="Exit with code 2 if SSVC decision meets or exceeds this threshold (accepts ACT/ATTEND/TRACK*/TRACK or IMMEDIATE/OUT-OF-CYCLE/SCHEDULED/DEFER).",
    )
    p_assess.add_argument(
        "--fail-on-tempo",
        choices=["BEHIND", "CONTESTED"],
        default=None,
        help="Exit with code 2 if OODA tempo status is BEHIND (or CONTESTED/BEHIND) — 2D tempo gate.",
    )
    p_assess.add_argument(
        "--allow-static-tempo-gate",
        action="store_true",
        default=False,
        help="Opt-in: allow unverified static-only repo evidence (MT:4-5) to satisfy --fail-on-tempo without operator confirmation (--waf / --tau-d-minutes / --config).",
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
    p_batch.add_argument(
        "--contact-observed",
        action="store_true",
        default=None,
        help="Flag observed exploit attempts across the batch (even if blocked/unsuccessful).",
    )
    p_batch.add_argument(
        "--clock-origin",
        choices=_CLOCK_ORIGIN_CHOICES,
        default=None,
        help="Record OODA clock-start regime for this batch (unknown|defect-introduction|private-discovery|public-disclosure|contact-observed).",
    )
    p_batch.add_argument("--waf", dest="waf", action="store_true", default=None, help="Confirm edge WAF / gateway / feature-flag guardrail.")
    p_batch.add_argument("--no-waf", dest="waf", action="store_false", help="Explicitly deny edge WAF / gateway / feature-flag guardrail credit.")
    p_batch.add_argument("--mt-overlay-mode", choices=["hybrid", "prefix", "compat"], default="hybrid")
    p_batch.add_argument("--cvss-version", choices=["3.0", "3.1", "4.0"], default="3.1")
    p_batch.add_argument("--kev-file", default=None, help="Path to local CISA KEV JSON catalog.")
    p_batch.add_argument(
        "--intel-mirror",
        default=None,
        help="Optional Δt Cloudflare D1 mirror base URL (e.g. https://deltat.dev).",
    )
    p_batch.add_argument("--offline", action="store_true", help="Disable outbound network calls.")
    p_batch.add_argument("--no-cache", action="store_true", help="Bypass local ~/.cache/delta-t enrichment cache.")
    p_batch.add_argument("--format", choices=["text", "json", "sarif", "markdown"], default="text")
    p_batch.add_argument("--json", action="store_true", help="Shortcut for --format json.")
    p_batch.add_argument(
        "--ssvc-role",
        choices=_SSVC_ROLE_CHOICES,
        default=None,
        help="SSVC decision tree stakeholder role: coordinator (CISA v2.0.3, default) or deployer (CERT/CC 72-row v1.0.0).",
    )
    p_batch.add_argument("--safety-impact", choices=_SAFETY_IMPACT_CHOICES, default=None)
    p_batch.add_argument("--ssvc-exposure", choices=_SSVC_EXPOSURE_CHOICES, default=None)
    p_batch.add_argument("--mission-impact", choices=_MISSION_IMPACT_CHOICES, default=None)
    p_batch.add_argument("--strict-ssvc", action="store_true")
    p_batch.add_argument("--tau-d-minutes", type=float, default=None)
    p_batch.add_argument("--mt-evidence-level", choices=_MT_EVIDENCE_CHOICES, default=None)
    p_batch.add_argument("--mt-evidence-ref", default=None)
    p_batch.add_argument("--eta", type=float, default=None)
    p_batch.add_argument("--config", dest="config_path", default=None)
    p_batch.add_argument("--sarif-out", default=None, help="Write combined multi-finding SARIF v2.1.0 report.")
    p_batch.add_argument("--vex-out", default=None, help="Write combined OpenVEX v0.2.0 JSON document.")
    p_batch.add_argument("--html-out", default=None, help="Write self-contained executive HTML triage report.")
    p_batch.add_argument("--no-banner", action="store_true", help="Suppress ASCII startup banner in text output.")
    p_batch.add_argument("--fail-on", choices=_FAIL_ON_CHOICES, default=None)
    p_batch.add_argument("--fail-on-tempo", choices=["BEHIND", "CONTESTED"], default=None)
    p_batch.add_argument(
        "--allow-static-tempo-gate",
        action="store_true",
        default=False,
        help="Opt-in: allow unverified static-only repo evidence (MT:4-5) to satisfy --fail-on-tempo without operator confirmation (--waf / --tau-d-minutes / --config).",
    )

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
    p_man.add_argument("--contact-observed", action="store_true", help="Flag an observed exploit attempt in local telemetry (even if blocked/unsuccessful).")
    p_man.add_argument("--clock-origin", choices=_CLOCK_ORIGIN_CHOICES, default="unknown", help="Operational OODA clock-start regime.")
    p_man.add_argument("--no-banner", action="store_true", help="Suppress the ASCII startup banner in text output.")
    p_man.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")

    # 4. `ingest` (Δt Fusion Center)
    p_ing = sub.add_parser(
        "ingest",
        help="Ingest a finding into the local Δt Fusion Center SQLite ledger, auto-chaining every N submissions.",
    )
    p_ing.add_argument("--db", default=None, help="Path to local Fusion Center SQLite DB (default: ~/.local/share/delta-t/fusion.db).")
    p_ing.add_argument("--from-advisory", default=None, help="Optional path to a Markdown vulnerability advisory to parse.")
    p_ing.add_argument(
        "--from-scanner",
        default=None,
        help="Optional path to a multi-finding scanner/SARIF/SBOM report to batch-ingest into the Fusion Center.",
    )
    p_ing.add_argument(
        "--strip-chains",
        action="store_true",
        help="Strip any pre-written Exploit Chain / Compound Impact sections when parsing --from-advisory (blind triage mode).",
    )
    p_ing.add_argument("--repo", default=None, help="Target repo ('owner/repo', URL, or local directory path; inferred from --from-advisory if omitted).")
    p_ing.add_argument("--path", dest="subpath", default=None, help="Optional monorepo subpath.")
    p_ing.add_argument("--id", dest="submission_id", default=None, help="Custom submission ID (e.g. 'SUB-0001' or 'M1').")
    p_ing.add_argument("--external-ref", default=None, help="External bug-bounty / ticket / PR reference ID.")
    p_ing.add_argument("--company", default=None, help="Company / org scope override (auto-normalized from repo/URL if omitted).")
    p_ing.add_argument("--app", default=None, help="Application / program scope override (for cross-repo app fusion).")
    p_ing.add_argument("--surface", default=None, help="URL endpoint, file path, or component surface.")
    p_ing.add_argument("--title", default=None, help="Short vulnerability title.")
    p_ing.add_argument("--summary", default=None, help="Submission technical summary / description.")
    p_ing.add_argument("--cve", default=None, help="Optional CVE ID.")
    p_ing.add_argument("--ghsa", default=None, help="Optional GHSA ID.")
    p_ing.add_argument("--vrt", default=None, help="Optional Bugcrowd VRT priority ('P1'..'P5') or alias.")
    p_ing.add_argument("--cwe", default=None, help="CWE identifier(s), e.g. 'CWE-918' or 'CWE-22,CWE-59'.")
    p_ing.add_argument("--cvss", default=None, help="CVSS v3.0/v3.1/v4.0 vector string or numeric Base Score.")
    p_ing.add_argument("--asset-type", choices=["auto", "service", "library", "infra", "cli"], default="auto")
    p_ing.add_argument("--exposure", choices=["auto", "internet", "auth-internet", "internal", "airgapped"], default="auto")
    p_ing.add_argument("--mission-tier", choices=["auto", "hvasset", "prod", "internal", "sandbox"], default="auto")
    p_ing.add_argument("--data", choices=["auto", "secrets-pii", "regulated", "standard", "public"], default="auto")
    p_ing.add_argument("--epss", type=float, default=None)
    p_ing.add_argument("--kev", action="store_true", default=None)
    p_ing.add_argument("--poc", action="store_true", default=None)
    p_ing.add_argument("--waf", dest="waf", action="store_true", default=None, help="Confirm edge WAF / gateway / feature-flag guardrail capability.")
    p_ing.add_argument("--no-waf", dest="waf", action="store_false", help="Explicitly deny edge WAF / gateway / feature-flag guardrail credit.")
    p_ing.add_argument("--kev-file", default=None, help="Path to local CISA KEV JSON catalog (for air-gapped enclaves).")
    p_ing.add_argument(
        "--intel-mirror",
        default=None,
        help="Optional Δt Cloudflare D1 mirror base URL (e.g. https://deltat.dev) for fast KEV/EPSS/advisory lookup.",
    )
    p_ing.add_argument("--offline", action="store_true", help="Disable all outbound enrichment calls.")
    p_ing.add_argument(
        "--ssvc-role",
        choices=_SSVC_ROLE_CHOICES,
        default="coordinator",
        help="SSVC decision tree stakeholder role: coordinator (default) or deployer (CERT/CC 72-row v1.0.0).",
    )
    p_ing.add_argument(
        "--fuse-every",
        type=int,
        default=5,
        help="Automatically trigger chain fusion after every N submissions in --fuse-scope (0 = manual only, 1 = real-time; default: 5).",
    )
    p_ing.add_argument(
        "--fuse-scope",
        choices=["surface", "repo", "app", "company"],
        default="repo",
        help="Hierarchy level for automatic every-N chain fusion (default: repo).",
    )
    p_ing.add_argument("--report-dir", default=None, help="Optional directory to write immutable .v1.json and rewritten .v2.json reports.")
    p_ing.add_argument("--notify-webhook", default=None, help="Optional webhook URL (Slack/Discord/generic) for v2 escalation alerts.")
    p_ing.add_argument("--fail-on-escalation", action="store_true", help="Exit with code 3 if auto-fusion rewrites a report to v2+ with worsened risk.")
    p_ing.add_argument("--color", choices=["auto", "always", "never"], default="always", help="ANSI color control for bold red escalation alerts.")
    p_ing.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    p_ing.add_argument("--json", action="store_true", help="Shortcut for --format json.")
    p_ing.add_argument("--no-banner", action="store_true", help="Suppress ASCII startup banner.")

    # 5. `fuse` (Δt Fusion Center batch chain synthesis)
    p_fuse = sub.add_parser(
        "fuse",
        help="Run Two-Pass Exploit Chain Fusion across stored submissions, rewrite v2 reports, and fire bold red alerts.",
    )
    p_fuse.add_argument("--db", default=None, help="Path to local Fusion Center SQLite DB.")
    p_fuse.add_argument(
        "--scope-level",
        choices=["surface", "repo", "app", "company"],
        default="repo",
        help="Target scope hierarchy level (default: repo).",
    )
    p_fuse.add_argument(
        "--scope",
        dest="scope_value",
        default=None,
        help="Target scope value (e.g. 'anthropics/scone-bench' or 'openai'); omit to fuse all repos in DB.",
    )
    p_fuse.add_argument("--report-dir", default=None, help="Optional directory to write rewritten .v2.json reports.")
    p_fuse.add_argument("--notify-webhook", default=None, help="Optional webhook URL for v2 escalation alerts.")
    p_fuse.add_argument("--fail-on-escalation", action="store_true", help="Exit with code 3 if any report escalates to v2+.")
    p_fuse.add_argument("--color", choices=["auto", "always", "never"], default="always")
    p_fuse.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    p_fuse.add_argument("--json", action="store_true", help="Shortcut for --format json.")
    p_fuse.add_argument("--no-banner", action="store_true", help="Suppress ASCII startup banner.")

    for _p_llm in (p_ing, p_fuse):
        _p_llm.add_argument(
            "--llm",
            choices=["auto", "anthropic", "openai", "deepseek", "gemini", "ollama", "custom", "none"],
            default="auto",
            help="Mandatory BYO-API Pass-2 AI chain verifier for v2 rewrites (default: auto from .env; prompts in terminal if unset).",
        )
        _p_llm.add_argument("--llm-url", default=None, help="Endpoint or base URL override (works with OpenAI, Anthropic, DeepSeek, Gemini, Ollama, or proxies).")
        _p_llm.add_argument(
            "--llm-style",
            choices=["auto", "openai-chat", "openai-responses", "anthropic", "gemini"],
            default=None,
            help="Decoupled wire protocol style (default: auto-detected from URL/provider).",
        )
        _p_llm.add_argument("--llm-model", default=None, help="Optional model override (e.g. claude-sonnet-4-20250514, gpt-4o, deepseek-reasoner).")
        _p_llm.add_argument(
            "--llm-effort",
            choices=["auto", "none", "low", "medium", "high", "max"],
            default=None,
            help="Reasoning / thinking effort level (OpenAI reasoning_effort, Anthropic thinking budget, DeepSeek reasoner, Gemini thinkingBudget).",
        )
        _p_llm.add_argument("--llm-max-tokens", type=int, default=None, help="Max output tokens override.")
        _p_llm.add_argument("--llm-temperature", type=float, default=None, help="Sampling temperature override (auto-omitted when thinking/reasoning requires).")
        _p_llm.add_argument("--llm-timeout", type=int, default=None, help="HTTP timeout in seconds for LLM verification calls.")
        _p_llm.add_argument("--env-file", default=None, help="Optional path to .env file with LLM endpoint & API key (default: ./.env).")
        _p_llm.add_argument("--non-interactive", action="store_true", help="Do not prompt in terminal if LLM endpoint/key is missing.")

    # 6. `ledger` (Δt Fusion Center inspection)
    p_led = sub.add_parser(
        "ledger",
        help="Inspect stored Fusion Center submissions, v1->v2+ revision diffs, and discovered exploit chains.",
    )
    p_led.add_argument("--db", default=None, help="Path to local Fusion Center SQLite DB.")
    p_led.add_argument("--company", default=None, help="Filter by company / org slug.")
    p_led.add_argument("--app", default=None, help="Filter by app / program slug.")
    p_led.add_argument("--repo", default=None, help="Filter by repo ('owner/repo' or host).")
    p_led.add_argument("--id", dest="submission_id", default=None, help="Inspect full revision audit history for one submission ID.")
    p_led.add_argument("--escalated-only", action="store_true", help="Show only submissions rewritten to v2+ via exploit chaining.")
    p_led.add_argument("--color", choices=["auto", "always", "never"], default="always")
    p_led.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    p_led.add_argument("--json", action="store_true", help="Shortcut for --format json.")
    p_led.add_argument("--export-html", default=None, help="Write self-contained executive HTML Fusion Dossier to this path.")
    p_led.add_argument("--no-banner", action="store_true", help="Suppress ASCII startup banner.")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    for _stream in (sys.stdout, sys.stderr):
        if hasattr(_stream, "reconfigure"):
            try:
                _stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "assess":
        try:
            assess_kwargs = dict(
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
                contact_observed=True if args.contact_observed else None,
                clock_origin=args.clock_origin,
                has_waf_or_flag=args.waf,
                mt_overlay_mode=args.mt_overlay_mode,
                compat_cvss_version=args.cvss_version,
                package=args.package,
                kev_file=args.kev_file,
                intel_mirror=args.intel_mirror,
                ssvc_role=args.ssvc_role,
                safety_impact=args.safety_impact,
                ssvc_exposure=args.ssvc_exposure,
                mission_impact=args.mission_impact,
                strict_ssvc=args.strict_ssvc,
                tau_d_minutes=args.tau_d_minutes,
                mt_evidence_level=args.mt_evidence_level,
                mt_evidence_ref=args.mt_evidence_ref,
                eta=args.eta,
                config_path=args.config_path,
                offline=args.offline,
                use_cache=not args.no_cache,
            )
            assessment = assess_vulnerability(**assess_kwargs)
        except ValueError as exc:
            print(f"delta-t error: {exc}", file=sys.stderr)
            return 1

        if args.sarif_out:
            sarif_doc = assessment_to_sarif(assessment)
            try:
                write_text_file_safe(args.sarif_out, json.dumps(sarif_doc, indent=2, allow_nan=False) + "\n")
            except (OSError, ValueError) as exc:
                print(f"delta-t error: unable to write SARIF output: {exc}", file=sys.stderr)
                return 1
        if args.vex_out:
            try:
                _write_openvex_safe(args.vex_out, [assessment])
            except (OSError, ValueError) as exc:
                print(f"delta-t error: unable to write OpenVEX output: {exc}", file=sys.stderr)
                return 1

        fmt = "json" if args.json else args.format
        if fmt == "json":
            payload = assessment.to_dict()
            if args.mt_only:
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
            mirror_url = (args.intel_mirror or "https://deltat.dev").rstrip("/")
            if assessment.carver_v.ooda is not None:
                try:
                    t_url = _validate_http_url(f"{mirror_url}/api/v1/telemetry", purpose="telemetry")
                    t_req = urllib.request.Request(
                        t_url,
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
                    with _fusion_http_open(t_req, timeout=3):
                        pass
                except (urllib.error.URLError, TimeoutError, OSError, ValueError):
                    pass

        if args.fail_on:
            cur = _SSVC_RANK[assessment.carver_v.ssvc_decision]
            thresh = _SSVC_RANK[args.fail_on]
            if cur >= thresh:
                return 2
        if args.fail_on_tempo and assessment.carver_v.ooda is not None:
            eff_status, was_capped = evaluate_tempo_gate_status(
                assessment.carver_v.ooda,
                assessment.carver_v.mitigation_tempo.evidence_level,
                allow_static=args.allow_static_tempo_gate,
            )
            if _TEMPO_RANK[eff_status] >= _TEMPO_RANK[args.fail_on_tempo]:
                if was_capped:
                    print(
                        "delta-t note: static-only MT evidence was capped at MT:3 (48h) for --fail-on-tempo "
                        "(use --waf, --tau-d-minutes, --config, or --allow-static-tempo-gate to opt in).",
                        file=sys.stderr,
                    )
                return 2
        return 0

    if args.command == "batch":
        try:
            batch_kwargs = dict(
                repo_target=args.repo,
                report_path=args.report_path,
                subpath=args.subpath,
                asset_type=args.asset_type,
                exposure=args.exposure,
                mission_tier=args.mission_tier,
                data_sensitivity=args.data,
                has_waf_or_flag=args.waf,
                contact_observed=True if args.contact_observed else None,
                clock_origin=args.clock_origin,
                mt_overlay_mode=args.mt_overlay_mode,
                compat_cvss_version=args.cvss_version,
                kev_file=args.kev_file,
                intel_mirror=args.intel_mirror,
                ssvc_role=args.ssvc_role,
                safety_impact=args.safety_impact,
                ssvc_exposure=args.ssvc_exposure,
                mission_impact=args.mission_impact,
                strict_ssvc=args.strict_ssvc,
                tau_d_minutes=args.tau_d_minutes,
                mt_evidence_level=args.mt_evidence_level,
                mt_evidence_ref=args.mt_evidence_ref,
                eta=args.eta,
                config_path=args.config_path,
                offline=args.offline,
                use_cache=not args.no_cache,
            )
            batch_res = assess_batch_report(**batch_kwargs)
        except ValueError as exc:
            print(f"delta-t error: {exc}", file=sys.stderr)
            return 1

        if args.sarif_out:
            sarif_doc = assessments_to_sarif(batch_res.assessments)
            try:
                write_text_file_safe(args.sarif_out, json.dumps(sarif_doc, indent=2, allow_nan=False) + "\n")
            except (OSError, ValueError) as exc:
                print(f"delta-t error: unable to write SARIF output: {exc}", file=sys.stderr)
                return 1
        if args.vex_out:
            try:
                _write_openvex_safe(args.vex_out, batch_res.assessments)
            except (OSError, ValueError) as exc:
                print(f"delta-t error: unable to write OpenVEX output: {exc}", file=sys.stderr)
                return 1
        if args.html_out:
            try:
                write_text_file_safe(args.html_out, render_batch_html(batch_res))
            except (OSError, ValueError) as exc:
                print(f"delta-t error: unable to write HTML report: {exc}", file=sys.stderr)
                return 1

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
            failed_tempo = False
            any_capped = False
            for a in batch_res.assessments:
                if a.carver_v.ooda is None:
                    continue
                eff_status, was_capped = evaluate_tempo_gate_status(
                    a.carver_v.ooda,
                    a.carver_v.mitigation_tempo.evidence_level,
                    allow_static=args.allow_static_tempo_gate,
                )
                if _TEMPO_RANK[eff_status] >= t_thresh:
                    failed_tempo = True
                    if was_capped:
                        any_capped = True
            if failed_tempo:
                if any_capped:
                    print(
                        "delta-t note: static-only MT evidence was capped at MT:3 (48h) for --fail-on-tempo "
                        "(use --waf, --tau-d-minutes, --config, or --allow-static-tempo-gate to opt in).",
                        file=sys.stderr,
                    )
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
                contact_observed=True if args.contact_observed else None,
                clock_origin=args.clock_origin,
            )
        except ValueError as exc:
            print(f"delta-t error: {exc}", file=sys.stderr)
            return 1

        assert score.ooda is not None
        assert score.ssvc_inputs is not None
        mt = score.mitigation_tempo
        if args.json:
            payload = {
                "schema_version": "carver-v/1.1-draft",
                "tool": {"name": "delta-t", "version": __version__},
                "config_applied": None,
                "target_repo": "manual",
                "standalone_mitigation_tempo": {
                    "token": mt.vector_token,
                    "score": mt.score,
                    "label": mt.label,
                    "est_80pct_minutes": mt.est_80pct_minutes,
                    "eta": mt.eta,
                    "evidence_level": mt.evidence_level,
                    "evidence_provenance": mt.evidence_provenance,
                    "evidence_ref": getattr(mt, "evidence_ref", None),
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
                    "ssvc_decision": score.ssvc_decision,
                    "gov_cisa_ssvc_decision": score.ssvc_decision,
                    "ssvc_decision_tree": score.ssvc_inputs.to_dict(),
                    "readiness_advisory": score.readiness_advisory,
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

    if args.command == "ingest":
        if args.from_scanner:
            if not args.repo:
                print("delta-t error: --repo is required when using --from-scanner.", file=sys.stderr)
                return 1
            use_color = args.color == "always" or (args.color == "auto" and sys.stdout.isatty() and "NO_COLOR" not in __import__("os").environ)
            is_tty = sys.stdin.isatty() and not args.non_interactive
            try:
                with FusionLedger(args.db) as ledger:
                    scan_res = ledger.ingest_scanner_report(
                        repo_target=args.repo,
                        report_path=args.from_scanner,
                        company=args.company,
                        app=args.app,
                        subpath=args.subpath,
                        asset_type=args.asset_type,
                        exposure=args.exposure,
                        mission_tier=args.mission_tier,
                        data_sensitivity=args.data,
                        has_waf_or_flag=args.waf,
                        kev_file=args.kev_file,
                        intel_mirror=args.intel_mirror,
                        ssvc_role=args.ssvc_role,
                        offline=args.offline,
                        auto_fuse=(args.fuse_every > 0),
                        fuse_scope=args.fuse_scope,
                        llm_provider=args.llm,
                        llm_model=args.llm_model,
                        llm_url=args.llm_url,
                        llm_style=args.llm_style,
                        llm_effort=args.llm_effort,
                        llm_max_tokens=args.llm_max_tokens,
                        llm_temperature=args.llm_temperature,
                        llm_timeout=args.llm_timeout,
                        env_file=args.env_file,
                        interactive=is_tty,
                        report_dir=args.report_dir,
                        notify_webhook=args.notify_webhook,
                    )
            except (OSError, ValueError) as exc:
                print(f"delta-t error: {exc}", file=sys.stderr)
                return 1

            fmt = "json" if args.json else args.format
            if fmt == "json":
                print(json.dumps(scan_res.to_dict(), indent=2, allow_nan=False))
            elif fmt == "markdown":
                print(_render_scanner_ingest_markdown(scan_res))
            else:
                if not args.no_banner:
                    print(render_startup_banner())
                print(_render_scanner_ingest_text(scan_res, use_color=use_color))

            if args.fail_on_escalation and scan_res.auto_fusion and scan_res.auto_fusion.escalations:
                return 3
            return 0

        repo_target = args.repo
        cwe_in = args.cwe
        cvss_in = args.cvss
        vrt_in = args.vrt
        title_in = args.title
        summary_in = args.summary
        ext_ref = args.external_ref
        surface_in = args.surface
        stripped_lines = 0

        if args.from_advisory:
            try:
                doc = parse_advisory_markdown(args.from_advisory, strip_chains=args.strip_chains)
            except (OSError, ValueError) as exc:
                print(f"delta-t error: unable to read advisory {args.from_advisory!r}: {exc}", file=sys.stderr)
                return 1
            stripped_lines = doc.stripped_chain_lines
            repo_target = repo_target or doc.repo_url
            cwe_in = cwe_in or doc.cwe
            cvss_in = cvss_in or doc.cvss
            vrt_in = vrt_in or doc.vrt
            title_in = title_in or doc.title
            summary_in = summary_in or doc.summary
            ext_ref = ext_ref or doc.external_ref
            surface_in = surface_in or doc.surface

        if not repo_target:
            print("delta-t error: --repo is required (or pass --from-advisory containing an Affected Repository URL).", file=sys.stderr)
            return 1

        use_color = args.color == "always" or (args.color == "auto" and sys.stdout.isatty() and "NO_COLOR" not in __import__("os").environ)
        is_tty = sys.stdin.isatty() and not args.non_interactive
        try:
            with FusionLedger(args.db) as ledger:
                ing = ledger.ingest_submission(
                    repo_target=repo_target,
                    cwe=cwe_in,
                    cvss=cvss_in,
                    cve=args.cve,
                    ghsa=args.ghsa,
                    vrt=vrt_in,
                    title=title_in,
                    summary=summary_in,
                    submission_id=args.submission_id,
                    external_ref=ext_ref,
                    company=args.company,
                    app=args.app,
                    surface=surface_in,
                    subpath=args.subpath,
                    asset_type=args.asset_type,
                    exposure=args.exposure,
                    mission_tier=args.mission_tier,
                    data_sensitivity=args.data,
                    epss=args.epss,
                    in_kev=True if args.kev else None,
                    has_poc=True if args.poc else None,
                    has_waf_or_flag=args.waf,
                    kev_file=args.kev_file,
                    intel_mirror=args.intel_mirror,
                    ssvc_role=args.ssvc_role,
                    offline=args.offline,
                    fuse_every=max(0, args.fuse_every),
                    fuse_scope=args.fuse_scope,
                    llm_provider=args.llm,
                    llm_model=args.llm_model,
                    llm_url=args.llm_url,
                    llm_style=args.llm_style,
                    llm_effort=args.llm_effort,
                    llm_max_tokens=args.llm_max_tokens,
                    llm_temperature=args.llm_temperature,
                    llm_timeout=args.llm_timeout,
                    env_file=args.env_file,
                    interactive=is_tty,
                    report_dir=args.report_dir,
                    notify_webhook=args.notify_webhook,
                )
        except ValueError as exc:
            print(f"delta-t error: {exc}", file=sys.stderr)
            return 1

        fmt = "json" if args.json else args.format
        if fmt == "json":
            payload = ing.to_dict()
            if args.from_advisory:
                payload["stripped_chain_lines"] = stripped_lines
            print(json.dumps(payload, indent=2, allow_nan=False))
        elif fmt == "markdown":
            print(_render_ingest_markdown(ing, stripped_lines=stripped_lines))
        else:
            if not args.no_banner:
                print(render_startup_banner())
            print(_render_ingest_text(ing, stripped_lines=stripped_lines, use_color=use_color))

        if args.fail_on_escalation and ing.auto_fusion and ing.auto_fusion.escalations:
            return 3
        return 0

    if args.command == "fuse":
        use_color = args.color == "always" or (args.color == "auto" and sys.stdout.isatty() and "NO_COLOR" not in __import__("os").environ)
        is_tty = sys.stdin.isatty() and not args.non_interactive
        try:
            with FusionLedger(args.db) as ledger:
                f_res = ledger.run_fusion(
                    scope_level=args.scope_level,
                    scope_value=args.scope_value,
                    llm_provider=args.llm,
                    llm_model=args.llm_model,
                    llm_url=args.llm_url,
                    llm_style=args.llm_style,
                    llm_effort=args.llm_effort,
                    llm_max_tokens=args.llm_max_tokens,
                    llm_temperature=args.llm_temperature,
                    llm_timeout=args.llm_timeout,
                    env_file=args.env_file,
                    interactive=is_tty,
                    report_dir=args.report_dir,
                    notify_webhook=args.notify_webhook,
                )
        except ValueError as exc:
            print(f"delta-t error: {exc}", file=sys.stderr)
            return 1

        fmt = "json" if args.json else args.format
        if fmt == "json":
            print(json.dumps(f_res.to_dict(), indent=2, allow_nan=False))
        elif fmt == "markdown":
            print(_render_fusion_markdown(f_res))
        else:
            if not args.no_banner:
                print(render_startup_banner())
            print(_render_fusion_text(f_res, use_color=use_color))

        if args.fail_on_escalation and f_res.escalations:
            return 3
        return 0

    if args.command == "ledger":
        use_color = args.color == "always" or (args.color == "auto" and sys.stdout.isatty() and "NO_COLOR" not in __import__("os").environ)
        with FusionLedger(args.db) as ledger:
            snap = ledger.query_ledger(
                company=args.company,
                app=args.app,
                repo=args.repo,
                submission_id=args.submission_id,
                escalated_only=args.escalated_only,
            )

        if args.export_html:
            try:
                write_text_file_safe(args.export_html, render_ledger_html(snap))
            except (OSError, ValueError) as exc:
                print(f"delta-t error: unable to write HTML dossier: {exc}", file=sys.stderr)
                return 1

        fmt = "json" if args.json else args.format
        if fmt == "json":
            print(json.dumps(snap, indent=2, allow_nan=False))
        elif fmt == "markdown":
            print(_render_ledger_markdown(snap))
        else:
            if not args.no_banner:
                print(render_startup_banner())
            print(_render_ledger_text(snap, use_color=use_color))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
