"""Automated CARVER-V + Mitigation Tempo synthesizer combining Repo Telemetry + CWE + CVSS + Context."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .cvss import ParsedCVSS, parse_cvss
from .cwe import CWEProfile, get_cwe_profile
from .model import CarverVScore, MitigationTempo
from .repo_intel import RepoTelemetry, collect_repo_telemetry


def _clamp(val: int, lo: int = 1, hi: int = 5) -> int:
    return max(lo, min(hi, int(round(val))))


@dataclass
class AutoAssessment:
    repo: RepoTelemetry
    cwe: CWEProfile
    cvss: ParsedCVSS
    carver_v: CarverVScore
    standalone_cvss_with_mt: str
    rationale: Dict[str, str] = field(default_factory=dict)
    extra_factors: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        cv = self.carver_v
        mt = cv.mitigation_tempo
        return {
            "target_repo": self.repo.full_name,
            "visibility": "public" if self.repo.is_public else "private",
            "traffic_source": self.repo.traffic_source,
            "traffic_metrics": {
                "stars": self.repo.stars,
                "forks": self.repo.forks,
                "watchers": self.repo.watchers,
                "views_14d": self.repo.views_14d,
                "unique_visitors_14d": self.repo.unique_visitors_14d,
                "clones_14d": self.repo.clones_14d,
                "unique_cloners_14d": self.repo.unique_cloners_14d,
                "reach_index": self.repo.network_dependents_signal,
            },
            "inputs": {
                "cwe": {"id": self.cwe.cwe_id, "name": self.cwe.name, "family": self.cwe.family},
                "cvss": {
                    "raw": self.cvss.raw,
                    "version": self.cvss.version,
                    "base_score": self.cvss.base_score,
                },
                "extra_factors": self.extra_factors,
            },
            "standalone_mitigation_tempo": {
                "token": mt.vector_token,
                "score": mt.score,
                "label": mt.label,
                "est_80pct_minutes": mt.est_80pct_minutes,
                "cvss_plus_mt_vector": self.standalone_cvss_with_mt,
                "recommended_80pct_action": mt.recommended_80pct_action,
            },
            "carver_v": {
                "vector": cv.vector_string,
                "raw_total": cv.raw_total,
                "max_total": 30,
                "normalized_10": cv.normalized_index,
                "axes": {
                    "C_criticality": cv.criticality,
                    "A_accessibility": cv.accessibility,
                    "R_recuperability": cv.recuperability,
                    "V_vulnerability": cv.vulnerability,
                    "E_effect": cv.effect,
                    "Rz_recognizability": cv.recognizability,
                    "MT_mitigation_tempo": mt.score,
                },
                "priority_tier": cv.priority_tier,
                "gov_cisa_ssvc_decision": cv.ssvc_decision,
                "recommended_sla": cv.bod_22_01_sla,
                "ooda_tempo_status": cv.ooda_advantage,
            },
            "rationale": self.rationale,
        }


def assess_vulnerability(
    *,
    repo_target: str,
    cwe: str,
    cvss: str,
    exposure: str = "auto",        # auto, internet, auth-internet, internal, airgapped
    mission_tier: str = "auto",    # auto, hvasset (Gov HVA / FISMA High), prod, internal, sandbox
    data_sensitivity: str = "auto",# auto, secrets-pii, regulated, standard, public
    epss: Optional[float] = None,  # 0.0 .. 1.0
    in_kev: bool = False,          # CISA Known Exploited Vulnerabilities catalog
    has_poc: bool = False,         # Deterministic PoC / replayable exploit attached
    has_waf_or_flag: Optional[bool] = None,  # Override whether an edge WAF / feature flag exists
    github_token: Optional[str] = None,
) -> AutoAssessment:
    """Automatically compute CARVER-V + Mitigation Tempo from repo telemetry, traffic, CWE, and CVSS."""
    tel = collect_repo_telemetry(repo_target, github_token=github_token)
    cwe_prof = get_cwe_profile(cwe)
    cvss_parsed = parse_cvss(cvss)
    rationale: Dict[str, str] = {}

    # --- 1. CRITICALITY (C) ---
    c_score = 2
    c_reasons: List[str] = []
    if mission_tier == "hvasset":
        c_score = 5
        c_reasons.append("Gov High-Value Asset (HVA / FISMA High) designation")
    elif mission_tier == "prod":
        c_score = 4
        c_reasons.append("Production mission tier")
    elif mission_tier == "sandbox":
        c_score = 1
        c_reasons.append("Sandbox/non-production tier")
    else:
        if tel.crown_jewel_markers:
            c_score = max(c_score, min(5, 2 + len(tel.crown_jewel_markers)))
            c_reasons.append(f"Crown-jewel codebase paths detected ({', '.join(tel.crown_jewel_markers)})")
        if tel.network_dependents_signal >= 500:
            c_score = max(c_score, 5)
            c_reasons.append(f"High ecosystem traffic/reach signal ({tel.network_dependents_signal})")
        elif tel.network_dependents_signal >= 50:
            c_score = max(c_score, 4)
            c_reasons.append(f"Active downstream traffic/reach signal ({tel.network_dependents_signal})")
        elif tel.is_public:
            c_score = max(c_score, 3)
            c_reasons.append("Publicly distributed software repository")

    if data_sensitivity in ("secrets-pii", "regulated"):
        c_score = max(c_score, 5 if data_sensitivity == "secrets-pii" else 4)
        c_reasons.append(f"Data sensitivity={data_sensitivity}")
    if in_kev:
        c_score = max(c_score, 5)
        c_reasons.append("Listed in CISA KEV")
    c_score = _clamp(c_score)
    rationale["C_criticality"] = "; ".join(c_reasons) or "Baseline repository criticality"

    # --- 2. ACCESSIBILITY (A) ---
    av_base = {"N": 5, "A": 3, "L": 2, "P": 1}.get(cvss_parsed.attack_vector, 4)
    a_reasons = [f"CVSS Attack Vector={cvss_parsed.attack_vector}"]
    if cvss_parsed.privileges_required == "H":
        av_base -= 1
        a_reasons.append("High privileges required (-1)")
    if cvss_parsed.user_interaction in ("R", "A"):
        av_base -= 1
        a_reasons.append("User interaction required (-1)")

    if exposure == "internet":
        av_base = max(av_base, 5 if cvss_parsed.privileges_required == "N" else 4)
        a_reasons.append("Confirmed internet-facing ingress")
    elif exposure == "auth-internet":
        av_base = min(av_base, 4)
        a_reasons.append("Authenticated internet ingress")
    elif exposure == "internal":
        av_base = min(av_base, 3)
        a_reasons.append("Internal segmented network")
    elif exposure == "airgapped":
        av_base = 1
        a_reasons.append("Air-gapped enclave")
    a_score = _clamp(av_base)
    rationale["A_accessibility"] = "; ".join(a_reasons)

    # --- 3. RECUPERABILITY (R) [5 = hardest/impossible to undo, e.g. exfiltrated keys/PII] ---
    r_score = cwe_prof.recuperability_floor
    r_reasons = [f"{cwe_prof.cwe_id} ({cwe_prof.name}) baseline irreversibility={r_score}"]
    if cvss_parsed.conf_impact == "H" and cvss_parsed.integ_impact == "H":
        r_score = max(r_score, 5)
        r_reasons.append("High Confidentiality + High Integrity loss (irreversible state/data burn)")
    elif cvss_parsed.conf_impact == "H":
        r_score = max(r_score, 4)
        r_reasons.append("High Confidentiality impact (exfiltrated data cannot be un-leaked)")
    elif (
        cvss_parsed.avail_impact == "H"
        and cvss_parsed.conf_impact == "N"
        and cvss_parsed.integ_impact == "N"
    ):
        r_score = min(r_score, 2)
        r_reasons.append("Availability-only impact (stateless restart/rate-limit recovery)")
    if data_sensitivity == "secrets-pii":
        r_score = 5
        r_reasons.append("Secrets/PII exposure forces full credential/identity rotation")
    r_score = _clamp(r_score)
    rationale["R_recuperability"] = "; ".join(r_reasons)

    # --- 4. VULNERABILITY / WEAPONIZATION VELOCITY (V) ---
    v_score = cwe_prof.weaponization_prior
    v_reasons = [f"{cwe_prof.cwe_id} agent-weaponization prior={v_score}"]
    if cvss_parsed.attack_complexity == "H" or cvss_parsed.attack_requirements == "P":
        v_score -= 1
        v_reasons.append("High attack complexity / preconditions (-1)")
    if cvss_parsed.automatable == "Y":
        v_score = max(v_score, 5)
        v_reasons.append("CVSS 4.0 Automatable=Yes")
    if has_poc or in_kev:
        v_score = 5
        v_reasons.append("Deterministic PoC / active KEV exploitation confirmed")
    if epss is not None and epss >= 0.5:
        v_score = max(v_score, 5)
        v_reasons.append(f"High EPSS exploitation probability ({epss:.2f})")
    elif epss is not None and epss >= 0.15:
        v_score = max(v_score, 4)
        v_reasons.append(f"Elevated EPSS probability ({epss:.2f})")
    v_score = _clamp(v_score)
    rationale["V_vulnerability"] = "; ".join(v_reasons)

    # --- 5. EFFECT / BLAST RADIUS (E) ---
    e_score = cwe_prof.effect_floor
    e_reasons = [f"{cwe_prof.cwe_id} blast floor={e_score}"]
    if cvss_parsed.scope_changed:
        e_score = max(e_score, 5)
        e_reasons.append("CVSS Scope/Subsequent-System Changed (cross-boundary pivot)")
    # Repo traffic & clone velocity amplify downstream supply-chain blast radius
    clones = tel.clones_14d or 0
    views = tel.views_14d or 0
    if clones >= 200 or tel.forks >= 100 or tel.stars >= 500:
        e_score = max(e_score, 5)
        e_reasons.append(
            f"High downstream supply-chain blast radius (stars={tel.stars}, forks={tel.forks}, 14d_clones={clones})"
        )
    elif clones >= 30 or views >= 250 or tel.forks >= 15 or tel.stars >= 25:
        e_score = max(e_score, 4)
        e_reasons.append(
            f"Active downstream usage/traffic amplification (stars={tel.stars}, forks={tel.forks}, 14d_views={views}, 14d_clones={clones})"
        )
    e_score = _clamp(e_score)
    rationale["E_effect"] = "; ".join(e_reasons)

    # --- 6. RECOGNIZABILITY / MACHINE DISCOVERABILITY (Rz) ---
    rz_score = cwe_prof.recognizability_prior
    rz_reasons = [f"{cwe_prof.cwe_id} scanner/LLM pattern recognizability={rz_score}"]
    if tel.is_public:
        rz_score = max(rz_score, 4)
        rz_reasons.append("Public source repo (adversary LLM agents can audit AST directly)")
        if views >= 100 or clones >= 25 or tel.stars >= 20:
            rz_score = max(rz_score, 5)
            rz_reasons.append("Active public repo traffic/visibility accelerates automated discovery")
    else:
        rz_score = max(1, rz_score - 1)
        rz_reasons.append("Private source repo reduces white-box agent visibility (-1)")
    if in_kev or (epss is not None and epss >= 0.3):
        rz_score = 5
        rz_reasons.append("Publicly fingerprinted across threat feeds")
    rz_score = _clamp(rz_score)
    rationale["Rz_recognizability"] = "; ".join(rz_reasons)

    # --- 7. MITIGATION TEMPO (MT) — Standalone & Integrated Defender OODA Speed ---
    edge_ready = has_waf_or_flag if has_waf_or_flag is not None else tel.has_waf_or_edge_config
    mt_points = 2  # Baseline manual engineering release
    mt_reasons: List[str] = []

    if tel.has_ci_workflows:
        mt_points += 1
        mt_reasons.append("Automated CI workflows present (+1)")
    if tel.has_automated_tests:
        mt_points += 1
        mt_reasons.append("Automated test suite enables fast regression-checked 80% patch (+1)")
    if edge_ready:
        mt_points += 1
        mt_reasons.append("Edge WAF / gateway / feature-flag guardrail capability detected (+1)")
    if tel.days_since_last_push <= 14:
        mt_reasons.append(f"Warm deployment pipeline (last push {tel.days_since_last_push}d ago)")
    elif tel.days_since_last_push > 180:
        mt_points -= 1
        mt_reasons.append(f"Cold repo ({tel.days_since_last_push}d since last push, -1 release friction)")

    if cwe_prof.family == "memory-safety" and not edge_ready:
        mt_points = min(mt_points, 3)
        mt_reasons.append("Binary/memory-safety rebuild required without edge filter cap")

    mt_score = _clamp(mt_points)
    est_minutes_map = {5: 15, 4: 120, 3: 1440, 2: 10080, 1: 43200}
    guardrail_type = (
        "autonomous-edge-or-ci-guardrail"
        if mt_score == 5
        else ("rapid-ci-hotfix" if mt_score == 4 else "standard-engineering-patch")
    )
    rationale["MT_mitigation_tempo"] = "; ".join(mt_reasons) or "Baseline manual patch cycle"

    tempo = MitigationTempo(
        score=mt_score,
        est_80pct_minutes=est_minutes_map[mt_score],
        guardrail_type=guardrail_type,
        recommended_80pct_action=cwe_prof.fast_guardrail_hint,
    )
    carver_score = CarverVScore(
        criticality=c_score,
        accessibility=a_score,
        recuperability=r_score,
        vulnerability=v_score,
        effect=e_score,
        recognizability=rz_score,
        mitigation_tempo=tempo,
    )

    cvss_base_vec = (
        cvss_parsed.raw
        if cvss_parsed.version != "numeric"
        else f"CVSS:3.1/SCORE:{cvss_parsed.base_score}"
    )
    standalone_vec = tempo.attach_to_cvss(cvss_base_vec)

    return AutoAssessment(
        repo=tel,
        cwe=cwe_prof,
        cvss=cvss_parsed,
        carver_v=carver_score,
        standalone_cvss_with_mt=standalone_vec,
        rationale=rationale,
        extra_factors={
            "exposure": exposure,
            "mission_tier": mission_tier,
            "data_sensitivity": data_sensitivity,
            "epss": epss,
            "in_kev": in_kev,
            "has_poc": has_poc,
            "has_waf_or_flag": edge_ready,
        },
    )
