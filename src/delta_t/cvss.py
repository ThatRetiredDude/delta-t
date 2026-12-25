"""Exact CVSS v3.0 / v3.1 / v4.0 vector & numeric score parser (zero dependencies).

Implements:
- Official FIRST.org CVSS v3.0 & v3.1 Base (plus Temporal/Environmental extraction)
- Exact FIRST.org CVSS v4.0 MacroVector (EQ1-EQ6) lookup & max-severity distance scoring
- Numeric-only CVSS Base Score (CBS) handling without fabricating unknown CIA/AV metrics
- Strict vector validation and idempotent standalone Mitigation Tempo (MT) suffix attachment
"""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal, ROUND_CEILING, ROUND_HALF_UP
from fractions import Fraction
import math
import re
from typing import Dict, List, Optional, Tuple

from .cvss4_tables import CVSS4_LOOKUP, CVSS4_MAX_COMPOSED, CVSS4_MAX_SEVERITY

_CVSS3_BASE_VALID: Dict[str, Tuple[str, ...]] = {
    "AV": ("N", "A", "L", "P"),
    "AC": ("L", "H"),
    "PR": ("N", "L", "H"),
    "UI": ("N", "R"),
    "S": ("U", "C"),
    "C": ("N", "L", "H"),
    "I": ("N", "L", "H"),
    "A": ("N", "L", "H"),
}

_CVSS3_OPT_VALID: Dict[str, Tuple[str, ...]] = {
    "E": ("X", "U", "P", "F", "H"),
    "RL": ("X", "O", "T", "W", "U"),
    "RC": ("X", "U", "R", "C"),
    "CR": ("X", "L", "M", "H"),
    "IR": ("X", "L", "M", "H"),
    "AR": ("X", "L", "M", "H"),
    "MAV": ("X", "N", "A", "L", "P"),
    "MAC": ("X", "L", "H"),
    "MPR": ("X", "N", "L", "H"),
    "MUI": ("X", "N", "R"),
    "MS": ("X", "U", "C"),
    "MC": ("X", "N", "L", "H"),
    "MI": ("X", "N", "L", "H"),
    "MA": ("X", "N", "L", "H"),
}

_CVSS4_BASE_VALID: Dict[str, Tuple[str, ...]] = {
    "AV": ("N", "A", "L", "P"),
    "AC": ("L", "H"),
    "AT": ("N", "P"),
    "PR": ("N", "L", "H"),
    "UI": ("N", "P", "A"),
    "VC": ("H", "L", "N"),
    "VI": ("H", "L", "N"),
    "VA": ("H", "L", "N"),
    "SC": ("H", "L", "N"),
    "SI": ("H", "L", "N"),
    "SA": ("H", "L", "N"),
}

_CVSS4_OPT_VALID: Dict[str, Tuple[str, ...]] = {
    "E": ("X", "A", "P", "U"),
    "CR": ("X", "H", "M", "L"),
    "IR": ("X", "H", "M", "L"),
    "AR": ("X", "H", "M", "L"),
    "MAV": ("X", "N", "A", "L", "P"),
    "MAC": ("X", "L", "H"),
    "MAT": ("X", "N", "P"),
    "MPR": ("X", "N", "L", "H"),
    "MUI": ("X", "N", "P", "A"),
    "MVC": ("X", "H", "L", "N"),
    "MVI": ("X", "H", "L", "N"),
    "MVA": ("X", "H", "L", "N"),
    "MSC": ("X", "H", "L", "N"),
    "MSI": ("X", "S", "H", "L", "N"),
    "MSA": ("X", "S", "H", "L", "N"),
    "S": ("X", "N", "P"),
    "AU": ("X", "N", "Y"),
    "R": ("X", "A", "U", "I"),
    "V": ("X", "D", "C"),
    "RE": ("X", "L", "M", "H"),
    "U": ("X", "Clear", "Green", "Amber", "Red"),
}

_CVSS4_U_CANON: Dict[str, str] = {
    "X": "X",
    "CLEAR": "Clear",
    "GREEN": "Green",
    "AMBER": "Amber",
    "RED": "Red",
}

_CVSS3_ENV_KEYS: Tuple[str, ...] = (
    "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA",
)

_CVSS4_LEVELS: Dict[str, Dict[str, int]] = {
    "AV": {"N": 0, "A": 1, "L": 2, "P": 3},
    "PR": {"N": 0, "L": 1, "H": 2},
    "UI": {"N": 0, "P": 1, "A": 2},
    "AC": {"L": 0, "H": 1},
    "AT": {"N": 0, "P": 1},
    "VC": {"H": 0, "L": 1, "N": 2},
    "VI": {"H": 0, "L": 1, "N": 2},
    "VA": {"H": 0, "L": 1, "N": 2},
    "SC": {"H": 1, "L": 2, "N": 3},
    "SI": {"S": 0, "H": 1, "L": 2, "N": 3},
    "SA": {"S": 0, "H": 1, "L": 2, "N": 3},
    "CR": {"H": 0, "M": 1, "L": 2},
    "IR": {"H": 0, "M": 1, "L": 2},
    "AR": {"H": 0, "M": 1, "L": 2},
}


@dataclass
class ParsedCVSS:
    raw: str
    canonical_vector: Optional[str]  # Clean vector without trailing /MT:*; None for numeric-only CBS
    version: str                     # "3.0", "3.1", "4.0", or "numeric"
    base_score: float                # Pure Base score (0.0..10.0)
    effective_score: float           # Overall CVSS score (including Threat/Temporal/Env if present)
    metrics_known: bool = True       # False for bare numeric CBS scores (prevents synthetic CIA fabrication)
    metrics: Dict[str, str] = field(default_factory=dict)
    macro_vector: Optional[str] = None
    # Normalized fields (None when metrics_known is False)
    attack_vector: Optional[str] = None        # N, A, L, P
    attack_complexity: Optional[str] = None    # L, H
    attack_requirements: Optional[str] = None  # N, P (v4.0)
    privileges_required: Optional[str] = None  # N, L, H
    user_interaction: Optional[str] = None     # N, R (v3), P/A (v4)
    scope_changed: bool = False                # v3 S:C OR v4 SC/SI/SA in {H, S}
    subsequent_any: bool = False               # v4 any SC/SI/SA != N (including L)
    subsequent_high: bool = False              # v4 any SC/SI/SA in {H, S}
    conf_impact: Optional[str] = None          # H, L, N
    integ_impact: Optional[str] = None         # H, L, N
    avail_impact: Optional[str] = None         # H, L, N
    # Threat / Temporal & Supplemental signals
    exploit_maturity: Optional[str] = None     # "A" (attacked/high/functional), "P" (poc), "U" (unreported)
    automatable: Optional[str] = None          # Y, N (v4.0 AU)
    recovery: Optional[str] = None             # A, U, I (v4.0 R)
    safety_impact: bool = False                # v4.0 S:P or MSI:S or MSA:S
    response_effort: Optional[str] = None      # L, M, H (v4.0 RE)
    value_density: Optional[str] = None        # D, C (v4.0 V)
    existing_mt: Optional[int] = None          # Parsed if input already carried /MT:<1-5>


def _roundup_cvss31(val: float) -> float:
    int_input = round(val * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def _roundup_cvss30(val: float) -> float:
    # Remove IEEE-754 binary float overshoot (e.g. 10.0 * 0.92 == 9.200000000000001)
    # while preserving exact CVSS v3.0 ceiling semantics at 1 decimal place (SA2-01).
    dec = Decimal(f"{val:.10f}")
    return float(dec.quantize(Decimal("0.1"), rounding=ROUND_CEILING))


def _round_half_up_1dp(val: float) -> float:
    clamped = max(Decimal("0.0"), min(Decimal("10.0"), Decimal(str(val))))
    return float(clamped.quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


def _round_fraction_half_up_1dp(val: Fraction) -> float:
    clamped = max(Fraction(0), min(Fraction(10), val))
    scaled = clamped * 10
    q, rem = divmod(scaled.numerator, scaled.denominator)
    if 2 * rem >= scaled.denominator:
        q += 1
    dec = (Decimal(q) / Decimal(10)).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)
    return float(dec)


def _compute_cvss3_scores(m: Dict[str, str], version: str) -> Tuple[float, float]:
    roundup = _roundup_cvss30 if version == "3.0" else _roundup_cvss31

    av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
    ac_map = {"L": 0.77, "H": 0.44}
    ui_map = {"N": 0.85, "R": 0.62}
    cia_map = {"H": 0.56, "L": 0.22, "N": 0.0}

    av = av_map[m["AV"]]
    ac = ac_map[m["AC"]]
    scope_changed = m["S"] == "C"
    pr_map = {"N": 0.85, "L": 0.68, "H": 0.50} if scope_changed else {"N": 0.85, "L": 0.62, "H": 0.27}
    pr = pr_map[m["PR"]]
    ui = ui_map[m["UI"]]

    c = cia_map[m["C"]]
    i = cia_map[m["I"]]
    a = cia_map[m["A"]]

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if iss <= 0.0:
        base_score = 0.0
    else:
        if not scope_changed:
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * pow(max(0.0, iss - 0.02), 15)

        exploitability = 8.22 * av * ac * pr * ui
        if impact <= 0.0:
            base_score = 0.0
        else:
            raw = (1.08 * (impact + exploitability)) if scope_changed else (impact + exploitability)
            base_score = roundup(min(raw, 10.0))

    # Temporal multipliers (used by both Temporal and Environmental formulas)
    e_mult = {"X": 1.0, "H": 1.0, "F": 0.97, "P": 0.94, "U": 0.91}.get(m.get("E", "X"), 1.0)
    rl_mult = {"X": 1.0, "U": 1.0, "W": 0.97, "T": 0.96, "O": 0.95}.get(m.get("RL", "X"), 1.0)
    rc_mult = {"X": 1.0, "C": 1.0, "R": 0.96, "U": 0.92}.get(m.get("RC", "X"), 1.0)

    # FIRST.org CVSS v3.0 / v3.1 Environmental scoring when any M*/CR/IR/AR != X
    has_env = any(m.get(k, "X") != "X" for k in _CVSS3_ENV_KEYS)
    if has_env:
        req_map = {"X": 1.0, "M": 1.0, "L": 0.5, "H": 1.5}
        cr = req_map[m.get("CR", "X")]
        ir = req_map[m.get("IR", "X")]
        ar = req_map[m.get("AR", "X")]

        ms_val = m["MS"] if m.get("MS", "X") != "X" else m["S"]
        mod_scope_changed = ms_val == "C"
        mav_val = m["MAV"] if m.get("MAV", "X") != "X" else m["AV"]
        mac_val = m["MAC"] if m.get("MAC", "X") != "X" else m["AC"]
        mpr_val = m["MPR"] if m.get("MPR", "X") != "X" else m["PR"]
        mui_val = m["MUI"] if m.get("MUI", "X") != "X" else m["UI"]
        mc_val = m["MC"] if m.get("MC", "X") != "X" else m["C"]
        mi_val = m["MI"] if m.get("MI", "X") != "X" else m["I"]
        ma_val = m["MA"] if m.get("MA", "X") != "X" else m["A"]

        mav = av_map[mav_val]
        mac = ac_map[mac_val]
        mpr_map = {"N": 0.85, "L": 0.68, "H": 0.50} if mod_scope_changed else {"N": 0.85, "L": 0.62, "H": 0.27}
        mpr = mpr_map[mpr_val]
        mui = ui_map[mui_val]
        mc = cia_map[mc_val]
        mi = cia_map[mi_val]
        ma = cia_map[ma_val]

        miss = min(1.0 - ((1.0 - cr * mc) * (1.0 - ir * mi) * (1.0 - ar * ma)), 0.915)
        if miss <= 0.0:
            effective = 0.0
        else:
            if not mod_scope_changed:
                mod_impact = 6.42 * miss
            elif version == "3.0":
                mod_impact = 7.52 * (miss - 0.029) - 3.25 * pow(miss - 0.02, 15)
            else:
                mod_impact = 7.52 * (miss - 0.029) - 3.25 * pow(miss * 0.9731 - 0.02, 13)

            if mod_impact <= 0.0:
                effective = 0.0
            else:
                mod_exploitability = 8.22 * mav * mac * mpr * mui
                mod_raw = (
                    1.08 * (mod_impact + mod_exploitability)
                    if mod_scope_changed
                    else (mod_impact + mod_exploitability)
                )
                mod_base_rounded = roundup(min(mod_raw, 10.0))
                if version == "3.0":
                    dec_prod = (
                        Decimal(str(mod_base_rounded))
                        * Decimal(str(e_mult))
                        * Decimal(str(rl_mult))
                        * Decimal(str(rc_mult))
                    )
                    effective = float(dec_prod.quantize(Decimal("0.1"), rounding=ROUND_CEILING))
                else:
                    effective = roundup(mod_base_rounded * e_mult * rl_mult * rc_mult)
    elif (e_mult, rl_mult, rc_mult) != (1.0, 1.0, 1.0):
        if version == "3.0":
            dec_prod = (
                Decimal(str(base_score))
                * Decimal(str(e_mult))
                * Decimal(str(rl_mult))
                * Decimal(str(rc_mult))
            )
            effective = float(dec_prod.quantize(Decimal("0.1"), rounding=ROUND_CEILING))
        else:
            effective = roundup(base_score * e_mult * rl_mult * rc_mult)
    else:
        effective = base_score

    return base_score, effective


def _cvss4_m(selected: Dict[str, str], metric: str) -> str:
    val = selected.get(metric, "X")
    if metric == "E" and val == "X":
        return "A"
    if metric in ("CR", "IR", "AR") and val == "X":
        return "H"
    mod_key = "M" + metric
    if mod_key in selected and selected[mod_key] != "X":
        return selected[mod_key]
    return val


def _cvss4_macro_vector(selected: Dict[str, str]) -> str:
    av = _cvss4_m(selected, "AV")
    pr = _cvss4_m(selected, "PR")
    ui = _cvss4_m(selected, "UI")
    if av == "N" and pr == "N" and ui == "N":
        eq1 = "0"
    elif (av == "N" or pr == "N" or ui == "N") and av != "P":
        eq1 = "1"
    else:
        eq1 = "2"

    ac = _cvss4_m(selected, "AC")
    at = _cvss4_m(selected, "AT")
    eq2 = "0" if (ac == "L" and at == "N") else "1"

    vc = _cvss4_m(selected, "VC")
    vi = _cvss4_m(selected, "VI")
    va = _cvss4_m(selected, "VA")
    if vc == "H" and vi == "H":
        eq3 = "0"
    elif vc == "H" or vi == "H" or va == "H":
        eq3 = "1"
    else:
        eq3 = "2"

    msi = _cvss4_m(selected, "MSI")
    msa = _cvss4_m(selected, "MSA")
    sc = _cvss4_m(selected, "SC")
    si = _cvss4_m(selected, "SI")
    sa = _cvss4_m(selected, "SA")
    if msi == "S" or msa == "S":
        eq4 = "0"
    elif sc == "H" or si == "H" or sa == "H":
        eq4 = "1"
    else:
        eq4 = "2"

    e = _cvss4_m(selected, "E")
    eq5 = {"A": "0", "P": "1", "U": "2"}[e]

    cr = _cvss4_m(selected, "CR")
    ir = _cvss4_m(selected, "IR")
    ar = _cvss4_m(selected, "AR")
    if (cr == "H" and vc == "H") or (ir == "H" and vi == "H") or (ar == "H" and va == "H"):
        eq6 = "0"
    else:
        eq6 = "1"

    return f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6}"


def _extract_max_vec_dict(vec_str: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for tok in vec_str.split("/"):
        if ":" in tok:
            k, v = tok.split(":", 1)
            out[k] = v
    return out


def _compute_cvss4_score(selected: Dict[str, str]) -> Tuple[float, str]:
    """Exact FIRST.org CVSS v4.0 MacroVector score computation."""
    macro = _cvss4_macro_vector(selected)
    if all(_cvss4_m(selected, k) == "N" for k in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0, macro

    value = CVSS4_LOOKUP[macro]
    eq1, eq2, eq3, eq4, eq5, eq6 = (int(ch) for ch in macro)

    eq1_next = f"{eq1 + 1}{eq2}{eq3}{eq4}{eq5}{eq6}"
    eq2_next = f"{eq1}{eq2 + 1}{eq3}{eq4}{eq5}{eq6}"
    eq4_next = f"{eq1}{eq2}{eq3}{eq4 + 1}{eq5}{eq6}"
    eq5_next = f"{eq1}{eq2}{eq3}{eq4}{eq5 + 1}{eq6}"

    score_eq1_lower = CVSS4_LOOKUP.get(eq1_next)
    score_eq2_lower = CVSS4_LOOKUP.get(eq2_next)
    score_eq4_lower = CVSS4_LOOKUP.get(eq4_next)
    score_eq5_lower = CVSS4_LOOKUP.get(eq5_next)

    if eq3 == 0 and eq6 == 0:
        left = CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
        right = CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
        if left is not None and right is not None:
            score_eq36_lower: Optional[float] = max(left, right)
        else:
            score_eq36_lower = left if left is not None else right
    elif eq3 == 1 and eq6 == 0:
        score_eq36_lower = CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
    elif (eq3 == 0 and eq6 == 1) or (eq3 == 1 and eq6 == 1):
        score_eq36_lower = CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
    else:
        score_eq36_lower = CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6 + 1}")

    eq1_maxes = CVSS4_MAX_COMPOSED["eq1"][eq1]
    eq2_maxes = CVSS4_MAX_COMPOSED["eq2"][eq2]
    eq36_maxes = CVSS4_MAX_COMPOSED["eq3"][eq3][eq6]  # type: ignore[index]
    eq4_maxes = CVSS4_MAX_COMPOSED["eq4"][eq4]
    eq5_maxes = CVSS4_MAX_COMPOSED["eq5"][eq5]

    dists: Dict[str, int] = {}
    found = False
    for m1 in eq1_maxes:  # type: ignore[union-attr]
        for m2 in eq2_maxes:  # type: ignore[union-attr]
            for m36 in eq36_maxes:  # type: ignore[union-attr]
                for m4 in eq4_maxes:  # type: ignore[union-attr]
                    for m5 in eq5_maxes:  # type: ignore[union-attr]
                        max_map = _extract_max_vec_dict(m1 + m2 + m36 + m4 + m5)
                        cur_dists: Dict[str, int] = {}
                        ok = True
                        for key, lvl_map in _CVSS4_LEVELS.items():
                            diff = lvl_map[_cvss4_m(selected, key)] - lvl_map[max_map[key]]
                            if diff < 0:
                                ok = False
                                break
                            cur_dists[key] = diff
                        if ok:
                            dists = cur_dists
                            found = True
                            break
                    if found:
                        break
                if found:
                    break
            if found:
                break
        if found:
            break

    if not found:
        return _round_half_up_1dp(value), macro

    # Exact rational arithmetic eliminates IEEE-754 float-tie rounding errors (e.g. 8.55 -> 8.6)
    d_eq1 = dists["AV"] + dists["PR"] + dists["UI"]
    d_eq2 = dists["AC"] + dists["AT"]
    d_eq36 = dists["VC"] + dists["VI"] + dists["VA"] + dists["CR"] + dists["IR"] + dists["AR"]
    d_eq4 = dists["SC"] + dists["SI"] + dists["SA"]

    ms_eq1 = int(CVSS4_MAX_SEVERITY["eq1"][eq1])  # type: ignore[arg-type]
    ms_eq2 = int(CVSS4_MAX_SEVERITY["eq2"][eq2])  # type: ignore[arg-type]
    ms_eq36 = int(CVSS4_MAX_SEVERITY["eq3eq6"][eq3][eq6])  # type: ignore[index]
    ms_eq4 = int(CVSS4_MAX_SEVERITY["eq4"][eq4])  # type: ignore[arg-type]

    val_frac = Fraction(str(value))
    n_existing = 0
    norm_sum = Fraction(0)

    if score_eq1_lower is not None:
        n_existing += 1
        norm_sum += (val_frac - Fraction(str(score_eq1_lower))) * Fraction(d_eq1, ms_eq1)
    if score_eq2_lower is not None:
        n_existing += 1
        norm_sum += (val_frac - Fraction(str(score_eq2_lower))) * Fraction(d_eq2, ms_eq2)
    if score_eq36_lower is not None:
        n_existing += 1
        norm_sum += (val_frac - Fraction(str(score_eq36_lower))) * Fraction(d_eq36, ms_eq36)
    if score_eq4_lower is not None:
        n_existing += 1
        norm_sum += (val_frac - Fraction(str(score_eq4_lower))) * Fraction(d_eq4, ms_eq4)
    if score_eq5_lower is not None:
        n_existing += 1
        # EQ5 distance is always 0

    mean_distance = (norm_sum / n_existing) if n_existing > 0 else Fraction(0)
    return _round_fraction_half_up_1dp(val_frac - mean_distance), macro


def strip_mt_token(vector: str) -> Tuple[str, Optional[int]]:
    """Strip any trailing or embedded /MT:<1-5> token from a CVSS vector string."""
    parts = [p.strip() for p in vector.strip().strip("/").split("/") if p.strip()]
    kept: List[str] = []
    found_mt: Optional[int] = None
    for part in parts:
        m = re.fullmatch(r"MT:([1-5])", part, flags=re.IGNORECASE)
        if m:
            found_mt = int(m.group(1))
        else:
            kept.append(part)
    return "/".join(kept), found_mt


def format_mt_overlay(
    parsed: ParsedCVSS,
    mt_score: int,
    *,
    mode: str = "hybrid",
    compat_cvss_version: str = "3.1",
) -> Tuple[Optional[str], str]:
    """Build (cvss_plus_mt_vector, mt_overlay) for real vectors or numeric CBS scores.

    Modes (only affect numeric-only CBS inputs; real CVSS vectors always preserve their exact version):
      - hybrid (default): cvss_plus_mt_vector=None, mt_overlay='CBS:<score>/MT:<mt>'
      - prefix:           both 'CBS:<score>/MT:<mt>'
      - compat:           both 'CVSS:<compat_cvss_version>/CBS:<score>/MT:<mt>'
    """
    if not (1 <= mt_score <= 5):
        raise ValueError(f"MT score must be 1..5, got {mt_score}")
    if mode not in ("hybrid", "prefix", "compat"):
        raise ValueError(f"mt_overlay_mode must be hybrid|prefix|compat, got {mode!r}")
    if compat_cvss_version not in ("3.0", "3.1", "4.0"):
        raise ValueError(f"compat_cvss_version must be 3.0|3.1|4.0, got {compat_cvss_version!r}")

    if parsed.canonical_vector:
        clean, _ = strip_mt_token(parsed.canonical_vector)
        combined = f"{clean}/MT:{mt_score}"
        return combined, combined

    cbs_token = f"CBS:{parsed.base_score:.1f}/MT:{mt_score}"
    if mode == "hybrid":
        return None, cbs_token
    if mode == "prefix":
        return cbs_token, cbs_token
    compat_token = f"CVSS:{compat_cvss_version}/{cbs_token}"
    return compat_token, compat_token


def parse_cvss(cvss_input: Optional[str]) -> ParsedCVSS:
    """Strictly parse CVSS:3.0, CVSS:3.1, CVSS:4.0 vectors, CBS:<score>, compat CBS, or numeric 0.0-10.0 scores."""
    if cvss_input is None or not str(cvss_input).strip():
        raise ValueError("CVSS input cannot be empty; provide a CVSS v3.0/v3.1/v4.0 vector or 0.0-10.0 score.")

    raw_text = str(cvss_input).strip()

    # Reject empty segments (e.g. // or leading/trailing /)
    if "//" in raw_text or raw_text.startswith("/") or raw_text.endswith("/"):
        raise ValueError(f"Malformed CVSS vector (empty path segment): {raw_text!r}")

    raw_parts = raw_text.split("/")
    if any(not p.strip() for p in raw_parts):
        raise ValueError(f"Malformed CVSS vector (empty token): {raw_text!r}")

    # Validate MT tokens strictly: trailing-only, no duplicates, value 1..5 (SA-07, SA2-05)
    mt_indices: List[int] = []
    for idx, p in enumerate(raw_parts):
        if re.match(r"^MT:", p.strip(), flags=re.IGNORECASE):
            if not re.fullmatch(r"MT:[1-5]", p.strip(), flags=re.IGNORECASE):
                raise ValueError(f"Invalid MT token {p!r}; expected MT:1..MT:5")
            mt_indices.append(idx)
    if len(mt_indices) > 1:
        raise ValueError(f"Duplicate MT token in CVSS vector: {raw_text!r}")
    if mt_indices and mt_indices[0] != len(raw_parts) - 1:
        raise ValueError(f"MT token must appear only as a trailing suffix: {raw_text!r}")
    if mt_indices and len(raw_parts) == 1:
        raise ValueError(f"Bare MT token without CVSS vector or score: {raw_text!r}")

    clean_text, existing_mt = strip_mt_token(raw_text)

    # Support bare numeric "8.8", "CBS:8.8", and compat round-trip "CVSS:(3.0|3.1|4.0)/CBS:8.8(/MT:x)"
    cbs_match = re.fullmatch(
        r"(?:CVSS:(?:3\.0|3\.1|4\.0)/CBS:|CBS:)?(\d+(?:\.\d+)?)",
        clean_text,
        flags=re.IGNORECASE,
    )
    if cbs_match:
        num = float(cbs_match.group(1))
        if not (math.isfinite(num) and 0.0 <= num <= 10.0):
            raise ValueError(f"Numeric CVSS score must be in [0.0, 10.0], got {num}")
        score = _round_half_up_1dp(num)
        return ParsedCVSS(
            raw=raw_text,
            canonical_vector=None,
            version="numeric",
            base_score=score,
            effective_score=score,
            metrics_known=False,
            existing_mt=existing_mt,
        )

    parts = [p.strip() for p in clean_text.split("/")]
    if not parts or any(":" not in p for p in parts):
        raise ValueError(f"Invalid CVSS vector syntax: {raw_text!r}")

    version: Optional[str] = None
    metrics: Dict[str, str] = {}
    canonical_parts: List[str] = []

    for idx, part in enumerate(parts):
        k, v = part.split(":", 1)
        ku, vu = k.strip().upper(), v.strip().upper()
        if not ku or not vu:
            raise ValueError(f"Malformed CVSS metric token {part!r} in {raw_text!r}")
        if ku == "CVSS":
            if idx != 0 or version is not None:
                raise ValueError(f"CVSS version prefix must appear only once at index 0: {raw_text!r}")
            version = vu
            canonical_parts.append(f"CVSS:{vu}")
        else:
            if ku in metrics:
                raise ValueError(f"Duplicate CVSS metric {ku!r} in {raw_text!r}")
            metrics[ku] = vu
            canonical_parts.append(f"{ku}:{vu}")

    # Infer version for bare metric vectors without CVSS: prefix
    if version is None:
        if any(k in metrics for k in ("AT", "VC", "VI", "VA", "SC", "SI", "SA")):
            version = "4.0"
        else:
            version = "3.1"
        canonical_parts.insert(0, f"CVSS:{version}")

    if version not in ("3.0", "3.1", "4.0"):
        raise ValueError(f"Unsupported CVSS version {version!r}; supported versions are 3.0, 3.1, 4.0.")

    # Preserve official FIRST.org Title Case for CVSS 4.0 U: (Clear/Green/Amber/Red)
    if version == "4.0" and "U" in metrics:
        u_canon = _CVSS4_U_CANON.get(metrics["U"])
        if u_canon is not None:
            metrics["U"] = u_canon
            canonical_parts = [
                f"U:{u_canon}" if p.startswith("U:") else p
                for p in canonical_parts
            ]

    canonical_vector = "/".join(canonical_parts)

    if version == "4.0":
        missing = [k for k in _CVSS4_BASE_VALID if k not in metrics]
        if missing:
            raise ValueError(f"CVSS 4.0 vector missing mandatory base metrics: {', '.join(missing)}")
        for k, v in metrics.items():
            allowed = _CVSS4_BASE_VALID.get(k) or _CVSS4_OPT_VALID.get(k)
            if allowed is None:
                raise ValueError(f"Unknown CVSS 4.0 metric {k!r}")
            if v not in allowed:
                raise ValueError(f"Invalid CVSS 4.0 value {k}:{v}; allowed: {', '.join(allowed)}")

        base_only = {k: metrics[k] for k in _CVSS4_BASE_VALID}
        base_score, _ = _compute_cvss4_score(base_only)
        eff_score, macro = _compute_cvss4_score(metrics)

        sc = _cvss4_m(metrics, "SC")
        si = _cvss4_m(metrics, "SI")
        sa = _cvss4_m(metrics, "SA")
        sub_any = any(x != "N" for x in (sc, si, sa))
        # Align v4.0 with v3.x S:C: pure availability SA:H stays partial unless Safety (MSI:S/MSA:S) (SA2-04)
        sub_high = (sc == "H") or (si in ("H", "S")) or (sa == "S")
        safety = (
            metrics.get("S") == "P"
            or metrics.get("MSI") == "S"
            or metrics.get("MSA") == "S"
        )
        e_raw = metrics.get("E")
        exp_mat = e_raw if e_raw in ("A", "P", "U") else None
        au_raw = metrics.get("AU")
        rec_raw = metrics.get("R")
        re_raw = metrics.get("RE")
        v_raw = metrics.get("V")

        return ParsedCVSS(
            raw=raw_text,
            canonical_vector=canonical_vector,
            version="4.0",
            base_score=base_score,
            effective_score=eff_score,
            metrics_known=True,
            metrics=metrics,
            macro_vector=macro,
            attack_vector=_cvss4_m(metrics, "AV"),
            attack_complexity=_cvss4_m(metrics, "AC"),
            attack_requirements=_cvss4_m(metrics, "AT"),
            privileges_required=_cvss4_m(metrics, "PR"),
            user_interaction=_cvss4_m(metrics, "UI"),
            scope_changed=sub_high,
            subsequent_any=sub_any,
            subsequent_high=sub_high,
            conf_impact=_cvss4_m(metrics, "VC"),
            integ_impact=_cvss4_m(metrics, "VI"),
            avail_impact=_cvss4_m(metrics, "VA"),
            exploit_maturity=exp_mat,
            automatable=au_raw if au_raw in ("Y", "N") else None,
            recovery=rec_raw if rec_raw in ("A", "U", "I") else None,
            safety_impact=safety,
            response_effort=re_raw if re_raw in ("L", "M", "H") else None,
            value_density=v_raw if v_raw in ("D", "C") else None,
            existing_mt=existing_mt,
        )

    # CVSS 3.0 / 3.1
    missing = [k for k in _CVSS3_BASE_VALID if k not in metrics]
    if missing:
        raise ValueError(f"CVSS {version} vector missing mandatory base metrics: {', '.join(missing)}")
    for k, v in metrics.items():
        allowed = _CVSS3_BASE_VALID.get(k) or _CVSS3_OPT_VALID.get(k)
        if allowed is None:
            raise ValueError(f"Unknown CVSS {version} metric {k!r}")
        if v not in allowed:
            raise ValueError(f"Invalid CVSS {version} value {k}:{v}; allowed: {', '.join(allowed)}")

    base_score, eff_score = _compute_cvss3_scores(metrics, version)

    def _m3(key: str) -> str:
        mod = metrics.get("M" + key, "X")
        return mod if mod != "X" else metrics[key]

    e3 = metrics.get("E", "X")
    exp_mat3 = {"H": "A", "F": "A", "P": "P", "U": "U"}.get(e3)
    sc3 = _m3("S") == "C"
    mc3 = _m3("C")
    mi3 = _m3("I")
    sub_high3 = sc3 and (mc3 == "H" or mi3 == "H")

    return ParsedCVSS(
        raw=raw_text,
        canonical_vector=canonical_vector,
        version=version,
        base_score=base_score,
        effective_score=eff_score,
        metrics_known=True,
        metrics=metrics,
        attack_vector=_m3("AV"),
        attack_complexity=_m3("AC"),
        attack_requirements="N",
        privileges_required=_m3("PR"),
        user_interaction=_m3("UI"),
        scope_changed=sc3,
        subsequent_any=sc3,
        subsequent_high=sub_high3,
        conf_impact=mc3,
        integ_impact=mi3,
        avail_impact=_m3("A"),
        exploit_maturity=exp_mat3,
        existing_mt=existing_mt,
    )
