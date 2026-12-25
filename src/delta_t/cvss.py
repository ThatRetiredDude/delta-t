"""Exact CVSS v3.0 / v3.1 / v4.0 vector & numeric score parser (zero dependencies).

Implements:
- Official FIRST.org CVSS v3.0 & v3.1 Base (plus Temporal/Environmental extraction)
- Exact FIRST.org CVSS v4.0 MacroVector (EQ1-EQ6) lookup & max-severity distance scoring
- Numeric-only CVSS Base Score (CBS) handling without fabricating unknown CIA/AV metrics
- Strict vector validation and idempotent standalone Mitigation Tempo (MT) suffix attachment
"""

from __future__ import annotations

from dataclasses import dataclass, field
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
    "U": ("X", "CLEAR", "GREEN", "AMBER", "RED"),
}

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
    return math.ceil(val * 10.0) / 10.0


def _round_half_up_1dp(val: float) -> float:
    clamped = max(0.0, min(10.0, val))
    return math.floor(clamped * 10.0 + 0.5) / 10.0


def _compute_cvss3_scores(m: Dict[str, str], version: str) -> Tuple[float, float]:
    roundup = _roundup_cvss30 if version == "3.0" else _roundup_cvss31

    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}[m["AV"]]
    ac = {"L": 0.77, "H": 0.44}[m["AC"]]
    scope_changed = m["S"] == "C"
    pr_map = {"N": 0.85, "L": 0.68, "H": 0.50} if scope_changed else {"N": 0.85, "L": 0.62, "H": 0.27}
    pr = pr_map[m["PR"]]
    ui = {"N": 0.85, "R": 0.62}[m["UI"]]

    c = {"H": 0.56, "L": 0.22, "N": 0.0}[m["C"]]
    i = {"H": 0.56, "L": 0.22, "N": 0.0}[m["I"]]
    a = {"H": 0.56, "L": 0.22, "N": 0.0}[m["A"]]

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if iss <= 0.0:
        return 0.0, 0.0

    if not scope_changed:
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * pow(max(0.0, iss - 0.02), 15)

    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0.0:
        return 0.0, 0.0

    raw = (1.08 * (impact + exploitability)) if scope_changed else (impact + exploitability)
    base_score = roundup(min(raw, 10.0))

    # Temporal adjustment if E / RL / RC supplied
    e_mult = {"X": 1.0, "H": 1.0, "F": 0.97, "P": 0.94, "U": 0.91}.get(m.get("E", "X"), 1.0)
    rl_mult = {"X": 1.0, "U": 1.0, "W": 0.97, "T": 0.96, "O": 0.95}.get(m.get("RL", "X"), 1.0)
    rc_mult = {"X": 1.0, "C": 1.0, "R": 0.96, "U": 0.92}.get(m.get("RC", "X"), 1.0)
    if (e_mult, rl_mult, rc_mult) != (1.0, 1.0, 1.0):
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

    # Integer distances / integer max_severity (exact cancellation of step=0.1 avoids float noise)
    d_eq1 = dists["AV"] + dists["PR"] + dists["UI"]
    d_eq2 = dists["AC"] + dists["AT"]
    d_eq36 = dists["VC"] + dists["VI"] + dists["VA"] + dists["CR"] + dists["IR"] + dists["AR"]
    d_eq4 = dists["SC"] + dists["SI"] + dists["SA"]

    ms_eq1 = int(CVSS4_MAX_SEVERITY["eq1"][eq1])  # type: ignore[arg-type]
    ms_eq2 = int(CVSS4_MAX_SEVERITY["eq2"][eq2])  # type: ignore[arg-type]
    ms_eq36 = int(CVSS4_MAX_SEVERITY["eq3eq6"][eq3][eq6])  # type: ignore[index]
    ms_eq4 = int(CVSS4_MAX_SEVERITY["eq4"][eq4])  # type: ignore[arg-type]

    n_existing = 0
    norm_sum = 0.0

    if score_eq1_lower is not None:
        n_existing += 1
        norm_sum += (value - score_eq1_lower) * (d_eq1 / ms_eq1)
    if score_eq2_lower is not None:
        n_existing += 1
        norm_sum += (value - score_eq2_lower) * (d_eq2 / ms_eq2)
    if score_eq36_lower is not None:
        n_existing += 1
        norm_sum += (value - score_eq36_lower) * (d_eq36 / ms_eq36)
    if score_eq4_lower is not None:
        n_existing += 1
        norm_sum += (value - score_eq4_lower) * (d_eq4 / ms_eq4)
    if score_eq5_lower is not None:
        n_existing += 1
        # EQ5 distance is always 0

    mean_distance = (norm_sum / n_existing) if n_existing > 0 else 0.0
    return _round_half_up_1dp(value - mean_distance), macro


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
    """Strictly parse CVSS:3.0, CVSS:3.1, CVSS:4.0 vectors, CBS:<score>, or numeric 0.0-10.0 scores."""
    if cvss_input is None or not str(cvss_input).strip():
        raise ValueError("CVSS input cannot be empty; provide a CVSS v3.0/v3.1/v4.0 vector or 0.0-10.0 score.")

    raw_text = str(cvss_input).strip()
    clean_text, existing_mt = strip_mt_token(raw_text)

    # Support CBS:8.8 or bare numeric "8.8"
    cbs_match = re.fullmatch(r"(?:CBS:)?(\d+(?:\.\d+)?)", clean_text, flags=re.IGNORECASE)
    if cbs_match:
        num = float(cbs_match.group(1))
        if not (0.0 <= num <= 10.0):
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

    parts = [p.strip() for p in clean_text.split("/") if p.strip()]
    if not parts or any(":" not in p for p in parts):
        raise ValueError(f"Invalid CVSS vector syntax: {raw_text!r}")

    version: Optional[str] = None
    metrics: Dict[str, str] = {}
    canonical_parts: List[str] = []

    for part in parts:
        k, v = part.split(":", 1)
        ku, vu = k.strip().upper(), v.strip().upper()
        if not ku or not vu:
            raise ValueError(f"Malformed CVSS metric token {part!r} in {raw_text!r}")
        if ku == "CVSS":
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
        sub_high = any(x in ("H", "S") for x in (sc, si, sa))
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
        subsequent_high=sc3,
        conf_impact=_m3("C"),
        integ_impact=_m3("I"),
        avail_impact=_m3("A"),
        exploit_maturity=exp_mat3,
        existing_mt=existing_mt,
    )
