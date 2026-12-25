"""CVSS v3.0 / v3.1 / v4.0 vector & numeric score parser (zero dependencies)."""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Dict, Optional


@dataclass
class ParsedCVSS:
    raw: str
    version: str  # "3.0", "3.1", "4.0", or "numeric"
    base_score: float
    metrics: Dict[str, str] = field(default_factory=dict)
    attack_vector: str = "N"        # N, A, L, P
    attack_complexity: str = "L"    # L, H
    attack_requirements: str = "N"  # N, P (v4.0)
    privileges_required: str = "N"  # N, L, H
    user_interaction: str = "N"     # N, R, P, A
    scope_changed: bool = False
    conf_impact: str = "H"          # H, L, N
    integ_impact: str = "H"         # H, L, N
    avail_impact: str = "H"         # H, L, N
    automatable: Optional[str] = None  # Y, N (v4.0 supplemental)


def _roundup_cvss3(val: float) -> float:
    int_input = round(val * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def _compute_cvss3_base(m: Dict[str, str], version: str) -> float:
    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}.get(m.get("AV", "N"), 0.85)
    ac = {"L": 0.77, "H": 0.44}.get(m.get("AC", "L"), 0.77)
    scope_changed = m.get("S", "U") == "C"
    pr_map_u = {"N": 0.85, "L": 0.62, "H": 0.27}
    pr_map_c = {"N": 0.85, "L": 0.68, "H": 0.50}
    pr = (pr_map_c if scope_changed else pr_map_u).get(m.get("PR", "N"), 0.85)
    ui = {"N": 0.85, "R": 0.62}.get(m.get("UI", "N"), 0.85)

    c = {"H": 0.56, "L": 0.22, "N": 0.0}.get(m.get("C", "N"), 0.0)
    i = {"H": 0.56, "L": 0.22, "N": 0.0}.get(m.get("I", "N"), 0.0)
    a = {"H": 0.56, "L": 0.22, "N": 0.0}.get(m.get("A", "N"), 0.0)

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if iss <= 0.0:
        return 0.0

    if not scope_changed:
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * pow(max(0.0, iss - 0.02), 15)

    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0.0:
        return 0.0

    raw = (1.08 * (impact + exploitability)) if scope_changed else (impact + exploitability)
    return _roundup_cvss3(min(raw, 10.0))


def _estimate_cvss4_base(m: Dict[str, str]) -> float:
    """Fast deterministic approximation of CVSS v4.0 base severity (0.0-10.0)."""
    vc = {"H": 0.56, "L": 0.22, "N": 0.0}.get(m.get("VC", "N"), 0.0)
    vi = {"H": 0.56, "L": 0.22, "N": 0.0}.get(m.get("VI", "N"), 0.0)
    va = {"H": 0.56, "L": 0.22, "N": 0.0}.get(m.get("VA", "N"), 0.0)
    sc = {"H": 0.35, "L": 0.14, "N": 0.0}.get(m.get("SC", "N"), 0.0)
    si = {"H": 0.35, "L": 0.14, "N": 0.0}.get(m.get("SI", "N"), 0.0)
    sa = {"H": 0.35, "L": 0.14, "N": 0.0}.get(m.get("SA", "N"), 0.0)

    if max(vc, vi, va, sc, si, sa) == 0.0:
        return 0.0

    base = 10.0
    av_pen = {"N": 0.0, "A": 0.8, "L": 1.3, "P": 2.4}.get(m.get("AV", "N"), 0.0)
    ac_pen = {"L": 0.0, "H": 1.1}.get(m.get("AC", "L"), 0.0)
    at_pen = {"N": 0.0, "P": 0.8}.get(m.get("AT", "N"), 0.0)
    pr_pen = {"N": 0.0, "L": 0.8, "H": 1.7}.get(m.get("PR", "N"), 0.0)
    ui_pen = {"N": 0.0, "P": 0.6, "A": 1.2}.get(m.get("UI", "N"), 0.0)

    vuln_impact = (vc + vi + va) / 1.68  # 0..1
    sub_impact = (sc + si + sa) / 1.05   # 0..1
    impact_pen = (1.0 - vuln_impact) * 3.8
    sub_bonus = sub_impact * 0.9

    score = base - av_pen - ac_pen - at_pen - pr_pen - ui_pen - impact_pen + sub_bonus
    return round(max(0.1, min(10.0, score)), 1)


def parse_cvss(cvss_input: Optional[str]) -> ParsedCVSS:
    """Parse CVSS:3.0, CVSS:3.1, CVSS:4.0 vectors, bare metric strings, or numeric 0-10 scores."""
    if not cvss_input:
        return ParsedCVSS(raw="7.5", version="numeric", base_score=7.5)

    text = str(cvss_input).strip()

    # Numeric score (e.g. "9.8" or "8")
    try:
        num = float(text)
        if not (0.0 <= num <= 10.0):
            raise ValueError(f"Numeric CVSS score must be in [0.0, 10.0], got {num}")
        av = "N" if num >= 7.0 else ("L" if num >= 4.0 else "P")
        ac = "L" if num >= 6.5 else "H"
        pr = "N" if num >= 7.5 else ("L" if num >= 5.0 else "H")
        ui = "N" if num >= 7.0 else "R"
        imp = "H" if num >= 7.0 else ("L" if num >= 4.0 else "N")
        return ParsedCVSS(
            raw=text,
            version="numeric",
            base_score=round(num, 1),
            attack_vector=av,
            attack_complexity=ac,
            privileges_required=pr,
            user_interaction=ui,
            scope_changed=(num >= 9.0),
            conf_impact=imp,
            integ_impact=imp,
            avail_impact=imp,
        )
    except ValueError as exc:
        if "must be in" in str(exc):
            raise

    parts = [p.strip() for p in text.split("/") if p.strip()]
    version = "3.1"
    metrics: Dict[str, str] = {}

    for part in parts:
        if ":" not in part:
            continue
        k, v = part.split(":", 1)
        ku, vu = k.strip().upper(), v.strip().upper()
        if ku == "CVSS":
            version = vu
        else:
            metrics[ku] = vu

    if version.startswith("4"):
        base_score = _estimate_cvss4_base(metrics)
        sub_changed = any(metrics.get(k, "N") in ("H", "L") for k in ("SC", "SI", "SA"))
        return ParsedCVSS(
            raw=text,
            version="4.0",
            base_score=base_score,
            metrics=metrics,
            attack_vector=metrics.get("AV", "N"),
            attack_complexity=metrics.get("AC", "L"),
            attack_requirements=metrics.get("AT", "N"),
            privileges_required=metrics.get("PR", "N"),
            user_interaction=metrics.get("UI", "N"),
            scope_changed=sub_changed,
            conf_impact=metrics.get("VC", "N"),
            integ_impact=metrics.get("VI", "N"),
            avail_impact=metrics.get("VA", "N"),
            automatable=metrics.get("AU"),
        )

    base_score = _compute_cvss3_base(metrics, version)
    return ParsedCVSS(
        raw=text,
        version="3.0" if version.startswith("3.0") else "3.1",
        base_score=base_score,
        metrics=metrics,
        attack_vector=metrics.get("AV", "N"),
        attack_complexity=metrics.get("AC", "L"),
        privileges_required=metrics.get("PR", "N"),
        user_interaction=metrics.get("UI", "N"),
        scope_changed=(metrics.get("S", "U") == "C"),
        conf_impact=metrics.get("C", "N"),
        integ_impact=metrics.get("I", "N"),
        avail_impact=metrics.get("A", "N"),
    )
