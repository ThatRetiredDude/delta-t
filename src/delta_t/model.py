"""Core Δt (delta-t) + CARVER-V / Mitigation Tempo (MT) model, clock math, and CISA SSVC decision tree.

Implements the unified operational time algorithm:
  - τ_D (Defender time constant, minutes to 80% containment guardrail from MT 1..5)
  - τ_A (Adversary time constant, log-interpolated minutes to exploit from A, V, Rz + KEV/PoC)
  - Δt  = τ_A − τ_D (Clock margin in minutes; positive = guardrail lands before exploit)
  - ρ   = τ_A / τ_D (Dimensionless OODA dominance ratio; ρ >= 1.5 = inside adversary loop)
  - λ_A = -ln(1 - EPSS) / 43200 min (Exact survival hazard rate when EPSS is available)
  - η   = 0.80 (Containment guardrail efficiency -> closed-form 14d BOD 22-01 risk reduction)
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Any, Dict, List, Optional, Tuple

from .cvss import strip_mt_token

# Calibrated Mitigation Tempo (MT) -> Defender time constant τ_D in minutes
MT_TAU_D_MINUTES: Dict[int, int] = {
    5: 15,      # < 15m autonomous zero-human-gate guardrail
    4: 240,     # < 4h rapid CI/CD canary hotfix
    3: 2880,    # 48h (24-72h) standard engineering release
    2: 14400,   # 10d (1-2wk) heavy dependency / multi-service refactor
    1: 43200,   # 30d+ architectural / protocol / firmware redesign
}

# Matching log-time ladder for Adversary tempo T_A in [1.0, 5.0] -> τ_A in minutes
_ADVERSARY_LADDER: Tuple[Tuple[float, float], ...] = (
    (1.0, 43200.0),  # 30d
    (2.0, 14400.0),  # 10d
    (3.0, 2880.0),   # 48h
    (4.0, 240.0),    # 4h
    (5.0, 60.0),     # 1h (active KEV compresses further to 30m)
)

MT_LABELS: Dict[int, str] = {
    5: "AUTONOMOUS (<15m zero-human-gate guardrail / feature-flag / WAF / IAM clamp)",
    4: "RAPID (<4h hotfix via automated CI/CD & canary rollout)",
    3: "STANDARD (24-72h engineering patch & review cycle)",
    2: "HEAVY (1-2wk coordinated dependency / multi-service refactor)",
    1: "ARCHITECTURAL (>30d protocol, firmware, or hardware redesign)",
}

BOD_22_01_MINUTES = 14 * 1440  # 20,160 minutes (14 days)
EPSS_HORIZON_MINUTES = 30 * 1440  # 43,200 minutes (30 days)


@dataclass(frozen=True)
class AuditEntry:
    """Single auditable, deterministic scoring rule firing."""

    rule_id: str
    signal: str
    effect: str
    source: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "signal": self.signal,
            "effect": self.effect,
            "source": self.source,
        }


@dataclass(frozen=True)
class SSVCInputs:
    """True 4-factor CISA SSVC Deployer Decision Tree inputs."""

    exploitation: str       # "active" | "poc" | "none"
    automatable: str        # "yes" | "no"
    technical_impact: str   # "total" | "partial"
    mission_wellbeing: str  # "high" | "medium" | "low"

    def evaluate(self) -> str:
        """Evaluate CISA SSVC Deployer Decision Tree -> ACT | ATTEND | TRACK* | TRACK."""
        exp = self.exploitation
        auto = self.automatable
        tech = self.technical_impact
        miss = self.mission_wellbeing

        if miss == "low":
            if exp == "active" and auto == "yes" and tech == "total":
                return "ATTEND"
            if exp == "active":
                return "TRACK*"
            return "TRACK"

        if exp == "active":
            if miss == "high":
                if auto == "no" and tech == "partial":
                    return "ATTEND"
                return "ACT"
            # miss == "medium"
            if auto == "yes" and tech == "total":
                return "ACT"
            return "ATTEND"

        if exp == "poc":
            if miss == "high" and tech == "total":
                return "ATTEND"
            if miss == "high" or (auto == "yes" and tech == "total"):
                return "TRACK*"
            return "TRACK"

        # exp == "none"
        if miss == "high" and auto == "yes" and tech == "total":
            return "ATTEND"
        if miss == "high" and tech == "total":
            return "TRACK*"
        return "TRACK"

    def to_dict(self) -> Dict[str, str]:
        return {
            "exploitation": self.exploitation,
            "automatable": self.automatable,
            "technical_impact": self.technical_impact,
            "mission_wellbeing": self.mission_wellbeing,
            "decision": self.evaluate(),
        }


@dataclass(frozen=True)
class OODATempoMetrics:
    """Unified clock-time & survival-analysis OODA metrics (τ_D, τ_A, Δt, ρ, λ_A, η)."""

    tau_d_minutes: float
    tau_a_minutes: float
    delta_t_minutes: float                 # Δt = τ_A - τ_D
    rho: float                             # ρ  = τ_A / τ_D
    log10_rho: float                       # log10(ρ)
    eta: float                             # Guardrail efficiency (default 0.80)
    status: str                            # INSIDE | CONTESTED | BEHIND
    summary: str
    # Survival-analysis fields (populated when EPSS is available)
    lambda_per_day: Optional[float] = None
    p_breach_14d_unmitigated: Optional[float] = None
    p_breach_pre_guardrail: Optional[float] = None
    p_breach_14d_guarded: Optional[float] = None
    relative_14d_risk_reduction: Optional[float] = None

    @property
    def delta_t_human(self) -> str:
        return format_duration_signed(self.delta_t_minutes)

    @property
    def tau_d_human(self) -> str:
        return format_duration(self.tau_d_minutes)

    @property
    def tau_a_human(self) -> str:
        return format_duration(self.tau_a_minutes)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "tau_d_minutes": round(self.tau_d_minutes, 1),
            "tau_d_human": self.tau_d_human,
            "tau_a_minutes": round(self.tau_a_minutes, 1),
            "tau_a_human": self.tau_a_human,
            "delta_t_minutes": round(self.delta_t_minutes, 1),
            "delta_t_human": self.delta_t_human,
            "rho": round(self.rho, 3),
            "log10_rho": round(self.log10_rho, 3),
            "eta": self.eta,
            "status": self.status,
            "summary": self.summary,
        }
        if self.lambda_per_day is not None:
            out["survival"] = {
                "lambda_per_day": round(self.lambda_per_day, 6),
                "p_breach_14d_unmitigated": round(self.p_breach_14d_unmitigated or 0.0, 5),
                "p_breach_pre_guardrail": round(self.p_breach_pre_guardrail or 0.0, 5),
                "p_breach_14d_guarded": round(self.p_breach_14d_guarded or 0.0, 5),
                "relative_14d_risk_reduction": round(self.relative_14d_risk_reduction or 0.0, 4),
            }
        return out


def format_duration(minutes: float) -> str:
    m = abs(minutes)
    if m < 60:
        return f"{int(round(m))}m"
    if m < 48 * 60:
        hours = m / 60.0
        return f"{hours:.1f}h" if hours % 1 >= 0.05 else f"{int(round(hours))}h"
    days = m / 1440.0
    return f"{days:.1f}d" if days % 1 >= 0.05 else f"{int(round(days))}d"


def format_duration_signed(minutes: float) -> str:
    sign = "+" if minutes >= 0 else "-"
    return f"{sign}{format_duration(minutes)}"


def _interp_adversary_tau_a(
    accessibility: int,
    vulnerability: int,
    recognizability: int,
    *,
    in_kev: bool = False,
    has_poc: bool = False,
    exploit_maturity: Optional[str] = None,
) -> float:
    t_a = (accessibility + vulnerability + recognizability) / 3.0
    # Air-gapped / physical reachability physically constrains remote adversary tempo
    if accessibility == 1:
        cap = 3.0 if (in_kev or exploit_maturity == "A") else 2.0
        t_a = min(t_a, cap)
    elif accessibility == 2:
        cap = 3.5 if (in_kev or exploit_maturity == "A") else 2.8
        t_a = min(t_a, cap)

    t_a = max(1.0, min(5.0, t_a))

    # Log-linear interpolation across _ADVERSARY_LADDER
    tau_a = _ADVERSARY_LADDER[-1][1]
    for idx in range(len(_ADVERSARY_LADDER) - 1):
        x0, y0 = _ADVERSARY_LADDER[idx]
        x1, y1 = _ADVERSARY_LADDER[idx + 1]
        if x0 <= t_a <= x1:
            frac = (t_a - x0) / (x1 - x0)
            log_y = math.log10(y0) + frac * (math.log10(y1) - math.log10(y0))
            tau_a = 10.0 ** log_y
            break

    if (in_kev or exploit_maturity == "A") and accessibility >= 4:
        tau_a = min(tau_a, 30.0)
    elif (has_poc or exploit_maturity == "P") and accessibility >= 4:
        tau_a = min(tau_a, 120.0)

    return round(tau_a, 1)


def compute_ooda_metrics(
    *,
    mt_score: int,
    tau_d_minutes: Optional[float],
    accessibility: int,
    vulnerability: int,
    recognizability: int,
    in_kev: bool = False,
    has_poc: bool = False,
    exploit_maturity: Optional[str] = None,
    epss: Optional[float] = None,
    eta: float = 0.80,
) -> OODATempoMetrics:
    tau_d = float(tau_d_minutes if tau_d_minutes is not None else MT_TAU_D_MINUTES[mt_score])
    tau_a = _interp_adversary_tau_a(
        accessibility,
        vulnerability,
        recognizability,
        in_kev=in_kev,
        has_poc=has_poc,
        exploit_maturity=exploit_maturity,
    )
    delta_t = tau_a - tau_d
    rho = tau_a / max(tau_d, 1.0)
    log10_rho = math.log10(max(rho, 1e-6))

    if rho >= 1.5:
        status = "INSIDE"
        summary = (
            f"DEFENDER INSIDE ADVERSARY LOOP "
            f"(Δt={format_duration_signed(delta_t)}, ρ={rho:.2f}x faster)"
        )
    elif rho >= 0.67:
        status = "CONTESTED"
        summary = (
            f"CONTESTED TEMPO "
            f"(Δt={format_duration_signed(delta_t)}, ρ={rho:.2f}x — deploy 80% guardrail immediately)"
        )
    else:
        status = "BEHIND"
        summary = (
            f"ADVERSARY INSIDE DEFENDER LOOP "
            f"(Δt={format_duration_signed(delta_t)}, ρ={rho:.2f}x — automate/isolate now)"
        )

    lambda_per_day: Optional[float] = None
    p_14d: Optional[float] = None
    p_pre: Optional[float] = None
    p_guarded: Optional[float] = None
    rel_red: Optional[float] = None

    if epss is not None:
        clamped_p = min(max(float(epss), 0.0), 0.999999)
        if clamped_p == 0.0:
            lambda_per_min = 0.0
        else:
            lambda_per_min = -math.log(1.0 - clamped_p) / float(EPSS_HORIZON_MINUTES)
        lambda_per_day = lambda_per_min * 1440.0
        p_14d = 1.0 - math.exp(-lambda_per_min * BOD_22_01_MINUTES)
        p_pre = 1.0 - math.exp(-lambda_per_min * tau_d)
        eff_min = min(tau_d, float(BOD_22_01_MINUTES)) + (1.0 - eta) * max(0.0, float(BOD_22_01_MINUTES) - tau_d)
        p_guarded = 1.0 - math.exp(-lambda_per_min * eff_min)
        rel_red = ((p_14d - p_guarded) / p_14d) if p_14d > 0 else 0.0

    return OODATempoMetrics(
        tau_d_minutes=tau_d,
        tau_a_minutes=tau_a,
        delta_t_minutes=delta_t,
        rho=rho,
        log10_rho=log10_rho,
        eta=eta,
        status=status,
        summary=summary,
        lambda_per_day=lambda_per_day,
        p_breach_14d_unmitigated=p_14d,
        p_breach_pre_guardrail=p_pre,
        p_breach_14d_guarded=p_guarded,
        relative_14d_risk_reduction=rel_red,
    )


@dataclass
class MitigationTempo:
    """Standalone Mitigation Tempo (MT) overlay compatible with CVSS 3.0/3.1/4.0, EPSS, and CISA SSVC."""

    score: int                       # 1..5 (5 = fastest 80% mitigation)
    est_80pct_minutes: int           # τ_D: Estimated minutes to ship an 80% containment guardrail
    guardrail_type: str              # e.g. "autonomous-guardrail", "rapid-ci-hotfix", "standard-patch"
    recommended_80pct_action: str
    matched_guardrails: Tuple[str, ...] = ()
    eta: float = 0.80

    def __post_init__(self) -> None:
        if not (1 <= self.score <= 5):
            raise ValueError(f"MitigationTempo score must be 1..5, got {self.score}")
        if self.est_80pct_minutes <= 0:
            raise ValueError(f"est_80pct_minutes must be > 0, got {self.est_80pct_minutes}")

    @property
    def vector_token(self) -> str:
        return f"MT:{self.score}"

    @property
    def label(self) -> str:
        return MT_LABELS[self.score]

    def attach_to_cvss(self, cvss_vector: str) -> str:
        """Idempotently append standalone Mitigation Tempo (MT) onto an existing CVSS v3.x/v4.0 vector."""
        clean, _ = strip_mt_token(cvss_vector)
        return f"{clean}/{self.vector_token}"


@dataclass
class CarverVScore:
    """Full CARVER-V (6 axes, 1..5 each -> 6..30) + Mitigation Tempo (MT 1..5) + Δt OODA record."""

    criticality: int       # C: Crown-jewel / mission criticality
    accessibility: int     # A: Attack surface reachability
    recuperability: int    # R: Irreversibility / recovery friction (5 = irreversible exfil / key burn)
    vulnerability: int     # V: Weaponization velocity / agent-exploitability
    effect: int            # E: Cascade & downstream blast radius
    recognizability: int   # Rz: Machine-speed discoverability
    mitigation_tempo: MitigationTempo
    ssvc_inputs: Optional[SSVCInputs] = None
    ooda: Optional[OODATempoMetrics] = None

    def __post_init__(self) -> None:
        for field_name in (
            "criticality",
            "accessibility",
            "recuperability",
            "vulnerability",
            "effect",
            "recognizability",
        ):
            val = getattr(self, field_name)
            if not (1 <= val <= 5):
                raise ValueError(f"{field_name} must be in 1..5, got {val}")

        if self.ssvc_inputs is None:
            self.ssvc_inputs = self._infer_default_ssvc_inputs()
        if self.ooda is None:
            self.ooda = compute_ooda_metrics(
                mt_score=self.mitigation_tempo.score,
                tau_d_minutes=self.mitigation_tempo.est_80pct_minutes,
                accessibility=self.accessibility,
                vulnerability=self.vulnerability,
                recognizability=self.recognizability,
                in_kev=(self.vulnerability == 5 and self.recognizability == 5 and self.accessibility >= 4),
                eta=self.mitigation_tempo.eta,
            )

    def _infer_default_ssvc_inputs(self) -> SSVCInputs:
        # Used by direct `manual` scoring where live threat-feed booleans aren't provided
        exp = "active" if self.vulnerability >= 5 else ("poc" if self.vulnerability == 4 else "none")
        auto = "yes" if (self.accessibility >= 4 and self.vulnerability >= 4 and self.recognizability >= 4) else "no"
        tech = "total" if (self.recuperability >= 5 or (self.recuperability >= 4 and self.effect >= 4)) else "partial"
        miss = "high" if self.criticality >= 5 else ("medium" if self.criticality >= 3 else "low")
        return SSVCInputs(exp, auto, tech, miss)

    @property
    def raw_total(self) -> int:
        """Classic CARVER sum in [6, 30]."""
        return (
            self.criticality
            + self.accessibility
            + self.recuperability
            + self.vulnerability
            + self.effect
            + self.recognizability
        )

    @property
    def normalized_index(self) -> float:
        """Normalized 0.0 - 10.0 target attractiveness index for side-by-side comparison with CVSS."""
        return round(((self.raw_total - 6) / 24.0) * 10.0, 1)

    @property
    def ssvc_decision(self) -> str:
        """True 4-factor CISA SSVC Deployer Decision (ACT | ATTEND | TRACK* | TRACK)."""
        assert self.ssvc_inputs is not None
        return self.ssvc_inputs.evaluate()

    @property
    def priority_tier(self) -> str:
        ssvc = self.ssvc_decision
        if ssvc == "ACT":
            return "TIER-1: IMMEDIATE CONTAINMENT (ACT)"
        if ssvc == "ATTEND":
            return "TIER-2: RAPID 80% GUARDRAIL (ATTEND)"
        if ssvc == "TRACK*":
            return "TIER-3: SCHEDULED SPRINT PATCH (TRACK*)"
        return "TIER-4: BACKLOG / BATCH HARDENING (TRACK)"

    @property
    def operational_dispatch(self) -> str:
        """2D Threat x Mitigation Tempo dispatch action (SSVC x MT)."""
        ssvc = self.ssvc_decision
        mt = self.mitigation_tempo.score
        if ssvc == "ACT":
            if mt == 5:
                return "EXECUTE AUTONOMOUS 80% GUARDRAIL NOW (<15m); SCHEDULE 100% FIX <24h"
            if mt == 4:
                return "TRIGGER RAPID CI/CD CANARY HOTFIX (<4h); MONITOR EXPLOIT TELEMETRY"
            if mt == 3:
                return "EMERGENCY OUT-OF-BAND CONTAINMENT (<24h); EXPEDITE PATCH <72h"
            return "ESCALATE IMMEDIATELY: ISOLATE SERVICE / DEPLOY COMPENSATING CONTROL (MT TOO SLOW FOR ACTIVE THREAT)"
        if ssvc == "ATTEND":
            if mt >= 4:
                return "SHIP 80% GUARDRAIL IN <4h; LAND FULL FIX <72h"
            if mt == 3:
                return "PRIORITIZE HOTFIX WITHIN 7d (BEATS BOD 22-01 14d WINDOW)"
            return "ADD INTERIM COMPENSATING CONTROL <72h WHILE SCHEDULING REFACTOR <14d"
        if ssvc == "TRACK*":
            if mt == 5:
                return "OPPORTUNISTIC 15m GUARDRAIL RECOMMENDED; FULL PATCH NEXT SPRINT (<14d)"
            return "SCHEDULE FIX IN CURRENT SPRINT (<14d)"
        return "QUEUE IN STANDARD HARDENING BACKLOG (<30-90d)"

    @property
    def bod_22_01_sla(self) -> str:
        """Operational SLA consistent with MT time constants and CISA BOD 22-01."""
        ssvc = self.ssvc_decision
        mt = self.mitigation_tempo.score
        if ssvc == "ACT":
            if mt == 5:
                return "80% Guardrail < 15 min | Full Patch < 24h"
            if mt == 4:
                return "80% Guardrail < 4h | Full Patch < 24h"
            if mt == 3:
                return "Emergency Containment < 24h | Full Patch < 72h"
            return "Immediate Isolation / Compensating Control < 4h | Expedite Redesign"
        if ssvc == "ATTEND":
            if mt == 5:
                return "80% Guardrail < 15 min | Full Patch < 72h"
            if mt == 4:
                return "80% Guardrail < 4h | Full Patch < 72h"
            if mt == 3:
                return "Mitigate < 7d (Beats CISA BOD 22-01 14d ceiling)"
            return "Compensating Control < 72h | Full Fix < 14d (BOD 22-01)"
        if ssvc == "TRACK*":
            return "Patch < 14d (Standard Sprint)"
        return "Batch Remediation < 30-90d"

    @property
    def ooda_advantage(self) -> str:
        assert self.ooda is not None
        return self.ooda.summary

    @property
    def vector_string(self) -> str:
        return (
            f"CARVER-V:1.0/C:{self.criticality}/A:{self.accessibility}"
            f"/R:{self.recuperability}/V:{self.vulnerability}"
            f"/E:{self.effect}/Rz:{self.recognizability}/{self.mitigation_tempo.vector_token}"
        )


def evaluate_manual(
    *,
    c: int,
    a: int,
    r: int,
    v: int,
    e: int,
    rz: int,
    mt: int,
    est_80pct_minutes: Optional[int] = None,
    guardrail_type: str = "manual-override",
    recommended_80pct_action: str = "Ship 80% containment guardrail immediately; iterate 100% refactor next sprint.",
    epss: Optional[float] = None,
    in_kev: bool = False,
    has_poc: bool = False,
    mission_tier: Optional[str] = None,
) -> CarverVScore:
    tau_d = est_80pct_minutes if est_80pct_minutes is not None else MT_TAU_D_MINUTES[mt]
    tempo = MitigationTempo(
        score=mt,
        est_80pct_minutes=tau_d,
        guardrail_type=guardrail_type,
        recommended_80pct_action=recommended_80pct_action,
    )
    ssvc_inputs: Optional[SSVCInputs] = None
    if in_kev or has_poc or epss is not None or mission_tier is not None:
        exp = (
            "active"
            if (in_kev or (epss is not None and epss >= 0.70))
            else ("poc" if (has_poc or (epss is not None and epss >= 0.15)) else "none")
        )
        auto = "yes" if (a >= 4 and v >= 4 and rz >= 4) else "no"
        tech = "total" if (r >= 5 or (r >= 4 and e >= 4)) else "partial"
        if mission_tier == "hvasset":
            miss = "high"
        elif mission_tier == "sandbox":
            miss = "low"
        else:
            miss = "high" if c >= 5 else ("medium" if c >= 3 else "low")
        ssvc_inputs = SSVCInputs(exp, auto, tech, miss)

    ooda = compute_ooda_metrics(
        mt_score=mt,
        tau_d_minutes=tau_d,
        accessibility=a,
        vulnerability=v,
        recognizability=rz,
        in_kev=in_kev or (ssvc_inputs is None and v == 5 and rz == 5 and a >= 4),
        has_poc=has_poc,
        epss=epss,
    )
    return CarverVScore(
        criticality=c,
        accessibility=a,
        recuperability=r,
        vulnerability=v,
        effect=e,
        recognizability=rz,
        mitigation_tempo=tempo,
        ssvc_inputs=ssvc_inputs,
        ooda=ooda,
    )
