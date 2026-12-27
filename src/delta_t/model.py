"""Core Δt (delta-t) + CARVER-V / Mitigation Tempo (MT) model, clock math, and CISA SSVC decision tree.

Model Provenance & Assumptions (explicitly disclosed):
  - τ_D (Defender time constant) maps Mitigation Tempo MT 1..5 via hand-authored ordinal anchors
    in MT_TAU_D_MINUTES (15m, 4h, 48h, 10d, 30d), NOT empirically fitted org deployment distributions.
  - τ_A (Adversary time constant) maps T_A = mean(A, V, Rz) via log-linear interpolation across
    hand-authored anchors in _ADVERSARY_LADDER (30d..1h) plus KEV/Ransomware/PoC caps (15m/30m/120m).
    Across all discrete (A, V, Rz) and override states, the model produces 18 distinct τ_A values
    and 86 distinct Δt values — an ordinal operational tempo index rendered in time units, not
    stopwatch-precision exploitation prediction.
  - tempo_band_min/max are deterministic telemetry-completeness sensitivity spreads
    (±25% / ±40% / ±60%), NOT statistically calibrated percentiles.
  - p_exploitation_activity_14d_* converts FIRST.org EPSS via constant-hazard
    λ_A = -ln(1 - EPSS) / 30d. EPSS estimates population-level observed exploitation
    activity, NOT asset-specific successful breach probability.
  - Precedence: SSVC is the single primary remediation action; pre_exploit_tempo_deficit is a
    secondary Readiness Advisory (never contradicting the primary SSVC SLA).
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Any, Dict, Optional, Tuple

from .cvss import strip_mt_token

# Calibrated Mitigation Tempo (MT) -> Defender time constant τ_D in minutes
MT_TAU_D_MINUTES: Dict[int, int] = {
    5: 15,      # < 15m autonomous zero-human-gate guardrail
    4: 240,     # < 4h rapid CI/CD canary hotfix
    3: 2880,    # 48h (24-72h) standard engineering release
    2: 14400,   # 10d (1-2wk) heavy dependency / multi-service refactor
    1: 43200,   # 30d+ architectural / protocol / firmware redesign
}

# 5-tier Mitigation Tempo evidence hierarchy (v0.4.0)
MT_EVIDENCE_LEVELS: Tuple[str, ...] = (
    "static",
    "configured",
    "tested",
    "operational-measured",
    "effectiveness-verified",
)

# Evidence provenance distinguishing static repo inspection from operator assertions (v0.4.3)
MT_EVIDENCE_PROVENANCE: Tuple[str, ...] = (
    "static_analysis",
    "operator_asserted",
)

STATIC_TEMPO_GATE_FLOOR_MT: int = 3  # 2,880m (48h) floor for --fail-on-tempo when evidence_level == "static"

# Operational OODA clock-start regimes (DOCTRINE.md / v0.4.4)
CLOCK_ORIGIN_VALUES: Tuple[str, ...] = (
    "unknown",
    "defect-introduction",
    "private-discovery",
    "public-disclosure",
    "contact-observed",
)


def normalize_clock_origin(raw: Optional[str]) -> str:
    """Normalize operational OODA clock-origin regime (fail-closed on unknown values)."""
    if raw is None:
        return "unknown"
    if not isinstance(raw, str):
        raise ValueError(
            f"Invalid clock_origin {raw!r}; expected one of {', '.join(CLOCK_ORIGIN_VALUES)}"
        )
    key = raw.strip().lower().replace("_", "-").replace(" ", "-")
    if not key:
        return "unknown"
    if key not in CLOCK_ORIGIN_VALUES:
        raise ValueError(
            f"Invalid clock_origin {raw!r}; expected one of {', '.join(CLOCK_ORIGIN_VALUES)}"
        )
    return key

# Matching log-time ladder for Adversary tempo T_A in [1.0, 5.0] -> τ_A in minutes
_ADVERSARY_LADDER: Tuple[Tuple[float, float], ...] = (
    (1.0, 43200.0),  # 30d
    (2.0, 14400.0),  # 10d
    (3.0, 2880.0),   # 48h
    (4.0, 240.0),    # 4h
    (5.0, 60.0),     # 1h (active KEV compresses further to 30m)
)

# Named adversary velocity override caps (minutes), pinned by regression tests
_KEV_RANSOMWARE_CAP_MIN: float = 15.0
_KEV_ACTIVE_CAP_MIN: float = 30.0
_POC_CAP_MIN: float = 120.0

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


# Official 36-row CISA SSVC Coordinator Decision Tree
# Source: https://raw.githubusercontent.com/CERTCC/SSVC/d65fa668eb51c63a090b2b2c4dfa975338b2475a/data/json/decision_tables/cisa/cisa_coordinator_2_0_3.json
# License: MIT (SEI)-style (CERTCC/SSVC data/)
# Key: (exploitation, automatable, technical_impact, mission_wellbeing) -> ACT | ATTEND | TRACK* | TRACK
CISA_SSVC_TABLE: Dict[Tuple[str, str, str, str], str] = {
    # Exploitation = none
    ("none", "no", "partial", "low"): "TRACK",
    ("none", "no", "partial", "medium"): "TRACK",
    ("none", "no", "partial", "high"): "TRACK",
    ("none", "no", "total", "low"): "TRACK",
    ("none", "no", "total", "medium"): "TRACK",
    ("none", "no", "total", "high"): "TRACK*",
    ("none", "yes", "partial", "low"): "TRACK",
    ("none", "yes", "partial", "medium"): "TRACK",
    ("none", "yes", "partial", "high"): "ATTEND",
    ("none", "yes", "total", "low"): "TRACK",
    ("none", "yes", "total", "medium"): "TRACK",
    ("none", "yes", "total", "high"): "ATTEND",
    # Exploitation = poc
    ("poc", "no", "partial", "low"): "TRACK",
    ("poc", "no", "partial", "medium"): "TRACK",
    ("poc", "no", "partial", "high"): "TRACK*",
    ("poc", "no", "total", "low"): "TRACK",
    ("poc", "no", "total", "medium"): "TRACK*",
    ("poc", "no", "total", "high"): "ATTEND",
    ("poc", "yes", "partial", "low"): "TRACK",
    ("poc", "yes", "partial", "medium"): "TRACK",
    ("poc", "yes", "partial", "high"): "ATTEND",
    ("poc", "yes", "total", "low"): "TRACK",
    ("poc", "yes", "total", "medium"): "TRACK*",
    ("poc", "yes", "total", "high"): "ATTEND",
    # Exploitation = active
    ("active", "no", "partial", "low"): "TRACK",
    ("active", "no", "partial", "medium"): "TRACK",
    ("active", "no", "partial", "high"): "ATTEND",
    ("active", "no", "total", "low"): "TRACK",
    ("active", "no", "total", "medium"): "ATTEND",
    ("active", "no", "total", "high"): "ACT",
    ("active", "yes", "partial", "low"): "ATTEND",
    ("active", "yes", "partial", "medium"): "ATTEND",
    ("active", "yes", "partial", "high"): "ACT",
    ("active", "yes", "total", "low"): "ATTEND",
    ("active", "yes", "total", "medium"): "ACT",
    ("active", "yes", "total", "high"): "ACT",
}


# Official 16-row CERT/CC Human Impact Composite Decision Table (ssvc:HI:2.0.2)
# Source: https://raw.githubusercontent.com/CERTCC/SSVC/d65fa668eb51c63a090b2b2c4dfa975338b2475a/data/json/decision_tables/ssvc/human_impact_1_0_0.json
# Key: (safety_impact, mission_impact) -> low | medium | high | very high
CERTCC_HUMAN_IMPACT_TABLE: Dict[Tuple[str, str], str] = {
    ("negligible", "degraded"): "low",
    ("negligible", "mef_support_crippled"): "low",
    ("negligible", "mef_failure"): "medium",
    ("negligible", "mission_failure"): "very high",
    ("marginal", "degraded"): "low",
    ("marginal", "mef_support_crippled"): "low",
    ("marginal", "mef_failure"): "medium",
    ("marginal", "mission_failure"): "very high",
    ("critical", "degraded"): "medium",
    ("critical", "mef_support_crippled"): "high",
    ("critical", "mef_failure"): "high",
    ("critical", "mission_failure"): "very high",
    ("catastrophic", "degraded"): "very high",
    ("catastrophic", "mef_support_crippled"): "very high",
    ("catastrophic", "mef_failure"): "very high",
    ("catastrophic", "mission_failure"): "very high",
}


# Official 72-row CERT/CC Deployer Patch Application Priority Decision Table (v1.0.0)
# Source: https://raw.githubusercontent.com/CERTCC/SSVC/d65fa668eb51c63a090b2b2c4dfa975338b2475a/data/json/decision_tables/ssvc/deployer_patch_application_priority_1_0_0.json
# Key: (exploitation, exposure, automatable, human_impact) -> DEFER | SCHEDULED | OUT-OF-CYCLE | IMMEDIATE
CERTCC_DEPLOYER_TABLE: Dict[Tuple[str, str, str, str], str] = {
    ("none", "small", "no", "low"): "DEFER",
    ("none", "small", "no", "medium"): "DEFER",
    ("none", "small", "no", "high"): "SCHEDULED",
    ("none", "small", "no", "very high"): "SCHEDULED",
    ("none", "small", "yes", "low"): "DEFER",
    ("none", "small", "yes", "medium"): "SCHEDULED",
    ("none", "small", "yes", "high"): "SCHEDULED",
    ("none", "small", "yes", "very high"): "SCHEDULED",
    ("none", "controlled", "no", "low"): "DEFER",
    ("none", "controlled", "no", "medium"): "SCHEDULED",
    ("none", "controlled", "no", "high"): "SCHEDULED",
    ("none", "controlled", "no", "very high"): "SCHEDULED",
    ("none", "controlled", "yes", "low"): "SCHEDULED",
    ("none", "controlled", "yes", "medium"): "SCHEDULED",
    ("none", "controlled", "yes", "high"): "SCHEDULED",
    ("none", "controlled", "yes", "very high"): "SCHEDULED",
    ("none", "open", "no", "low"): "DEFER",
    ("none", "open", "no", "medium"): "SCHEDULED",
    ("none", "open", "no", "high"): "SCHEDULED",
    ("none", "open", "no", "very high"): "SCHEDULED",
    ("none", "open", "yes", "low"): "SCHEDULED",
    ("none", "open", "yes", "medium"): "SCHEDULED",
    ("none", "open", "yes", "high"): "SCHEDULED",
    ("none", "open", "yes", "very high"): "OUT-OF-CYCLE",
    ("poc", "small", "no", "low"): "DEFER",
    ("poc", "small", "no", "medium"): "SCHEDULED",
    ("poc", "small", "no", "high"): "SCHEDULED",
    ("poc", "small", "no", "very high"): "SCHEDULED",
    ("poc", "small", "yes", "low"): "SCHEDULED",
    ("poc", "small", "yes", "medium"): "SCHEDULED",
    ("poc", "small", "yes", "high"): "SCHEDULED",
    ("poc", "small", "yes", "very high"): "SCHEDULED",
    ("poc", "controlled", "no", "low"): "DEFER",
    ("poc", "controlled", "no", "medium"): "SCHEDULED",
    ("poc", "controlled", "no", "high"): "SCHEDULED",
    ("poc", "controlled", "no", "very high"): "SCHEDULED",
    ("poc", "controlled", "yes", "low"): "SCHEDULED",
    ("poc", "controlled", "yes", "medium"): "SCHEDULED",
    ("poc", "controlled", "yes", "high"): "SCHEDULED",
    ("poc", "controlled", "yes", "very high"): "OUT-OF-CYCLE",
    ("poc", "open", "no", "low"): "SCHEDULED",
    ("poc", "open", "no", "medium"): "SCHEDULED",
    ("poc", "open", "no", "high"): "SCHEDULED",
    ("poc", "open", "no", "very high"): "OUT-OF-CYCLE",
    ("poc", "open", "yes", "low"): "SCHEDULED",
    ("poc", "open", "yes", "medium"): "SCHEDULED",
    ("poc", "open", "yes", "high"): "OUT-OF-CYCLE",
    ("poc", "open", "yes", "very high"): "OUT-OF-CYCLE",
    ("active", "small", "no", "low"): "SCHEDULED",
    ("active", "small", "no", "medium"): "SCHEDULED",
    ("active", "small", "no", "high"): "OUT-OF-CYCLE",
    ("active", "small", "no", "very high"): "OUT-OF-CYCLE",
    ("active", "small", "yes", "low"): "SCHEDULED",
    ("active", "small", "yes", "medium"): "OUT-OF-CYCLE",
    ("active", "small", "yes", "high"): "OUT-OF-CYCLE",
    ("active", "small", "yes", "very high"): "OUT-OF-CYCLE",
    ("active", "controlled", "no", "low"): "SCHEDULED",
    ("active", "controlled", "no", "medium"): "SCHEDULED",
    ("active", "controlled", "no", "high"): "OUT-OF-CYCLE",
    ("active", "controlled", "no", "very high"): "OUT-OF-CYCLE",
    ("active", "controlled", "yes", "low"): "OUT-OF-CYCLE",
    ("active", "controlled", "yes", "medium"): "OUT-OF-CYCLE",
    ("active", "controlled", "yes", "high"): "OUT-OF-CYCLE",
    ("active", "controlled", "yes", "very high"): "OUT-OF-CYCLE",
    ("active", "open", "no", "low"): "SCHEDULED",
    ("active", "open", "no", "medium"): "OUT-OF-CYCLE",
    ("active", "open", "no", "high"): "OUT-OF-CYCLE",
    ("active", "open", "no", "very high"): "IMMEDIATE",
    ("active", "open", "yes", "low"): "OUT-OF-CYCLE",
    ("active", "open", "yes", "medium"): "OUT-OF-CYCLE",
    ("active", "open", "yes", "high"): "IMMEDIATE",
    ("active", "open", "yes", "very high"): "IMMEDIATE",
}


SSVC_ROLE_TREES: Dict[str, Tuple[str, Dict[Tuple[str, str, str, str], str]]] = {
    "coordinator": ("cisa_coordinator_2_0_3", CISA_SSVC_TABLE),
    "deployer": ("certcc_deployer_1_0_0", CERTCC_DEPLOYER_TABLE),
}

# Cross-role --fail-on / ranking compatibility mapping (SPEC.md §6)
SSVC_DECISION_RANK: Dict[str, int] = {
    "TRACK": 1,
    "DEFER": 1,
    "TRACK*": 2,
    "SCHEDULED": 2,
    "ATTEND": 3,
    "OUT-OF-CYCLE": 3,
    "ACT": 4,
    "IMMEDIATE": 4,
}

SSVC_COORDINATOR_EQUIVALENT: Dict[str, str] = {
    "TRACK": "TRACK",
    "TRACK*": "TRACK*",
    "ATTEND": "ATTEND",
    "ACT": "ACT",
    "DEFER": "TRACK",
    "SCHEDULED": "TRACK*",
    "OUT-OF-CYCLE": "ATTEND",
    "IMMEDIATE": "ACT",
}

SAFETY_IMPACT_ALIASES: Dict[str, str] = {
    "none": "negligible",
    "negligible": "negligible",
    "minor": "marginal",
    "marginal": "marginal",
    "major": "critical",
    "critical": "critical",
    "catastrophic": "catastrophic",
}

DEPLOYER_MISSION_IMPACTS: Tuple[str, ...] = (
    "degraded",
    "mef_support_crippled",
    "mef_failure",
    "mission_failure",
)


def normalize_safety_impact(raw: Optional[str]) -> str:
    key = (raw or "none").strip().lower()
    if key not in SAFETY_IMPACT_ALIASES:
        raise ValueError(
            f"Invalid safety_impact {raw!r}; expected none|negligible|minor|marginal|major|critical|catastrophic"
        )
    return SAFETY_IMPACT_ALIASES[key]


def normalize_mission_impact(raw: str) -> str:
    """Normalize CERT/CC Deployer Mission Impact (accepting underscores or spaces)."""
    if not isinstance(raw, str):
        raise ValueError(
            f"Invalid mission_impact {raw!r}; expected one of {', '.join(DEPLOYER_MISSION_IMPACTS)}"
        )
    key = "_".join(raw.strip().lower().split())
    if key not in DEPLOYER_MISSION_IMPACTS:
        raise ValueError(
            f"Invalid mission_impact {raw!r}; expected one of {', '.join(DEPLOYER_MISSION_IMPACTS)}"
        )
    return key


def evaluate_human_impact(safety_impact: str, mission_impact: str) -> str:
    """Evaluate official 16-row CERT/CC Human Impact composite table (ssvc:HI:2.0.2)."""
    si = normalize_safety_impact(safety_impact)
    mi = normalize_mission_impact(mission_impact)
    key = (si, mi)
    if key not in CERTCC_HUMAN_IMPACT_TABLE:
        raise ValueError(f"Invalid CERT/CC Human Impact inputs: {key!r}")
    return CERTCC_HUMAN_IMPACT_TABLE[key]


@dataclass(frozen=True)
class SSVCInputs:
    """SSVC decision tree inputs supporting official CISA Coordinator v2.0.3 and CERT/CC Deployer v1.0.0."""

    exploitation: str       # "active" | "poc" | "none"
    automatable: str        # "yes" | "no"
    technical_impact: str = "partial"   # Coordinator: "total" | "partial"
    mission_wellbeing: str = "medium"   # Coordinator: "high" | "medium" | "low"
    role: str = "coordinator"           # "coordinator" | "deployer"
    # Authentic CERT/CC Deployer v1.0.0 inputs (Exposure + Human Impact composite)
    exposure: Optional[str] = None          # "small" | "controlled" | "open"
    safety_impact: Optional[str] = None     # "negligible" | "marginal" | "critical" | "catastrophic"
    mission_impact: Optional[str] = None    # "degraded" | "mef_support_crippled" | "mef_failure" | "mission_failure"
    human_impact: Optional[str] = None      # "low" | "medium" | "high" | "very high" (computed if omitted)
    input_provenance: Optional[Dict[str, str]] = None

    def _resolved_deployer_fields(self) -> Tuple[str, str, str, str]:
        exp_sys = (self.exposure or "open").strip().lower()
        if exp_sys not in ("small", "controlled", "open"):
            raise ValueError(f"Invalid SSVC Deployer exposure {exp_sys!r}; expected small|controlled|open")
        si = normalize_safety_impact(self.safety_impact or "negligible")
        if self.mission_impact:
            mi = normalize_mission_impact(self.mission_impact)
        else:
            # Explicit conservative fallback if caller constructs SSVCInputs directly without mission_impact
            mi = {"low": "degraded", "medium": "mef_support_crippled", "high": "mef_failure"}.get(
                self.mission_wellbeing, "degraded"
            )
        hi = (self.human_impact.strip().lower() if self.human_impact else evaluate_human_impact(si, mi))
        return exp_sys, si, mi, hi

    def evaluate(self) -> str:
        """Evaluate official SSVC Decision Tree -> ACT/ATTEND/TRACK*/TRACK (coordinator) or IMMEDIATE/OUT-OF-CYCLE/SCHEDULED/DEFER (deployer)."""
        if self.role not in SSVC_ROLE_TREES:
            raise ValueError(
                f"Invalid SSVC role {self.role!r}; expected 'coordinator' or 'deployer'"
            )
        _, table = SSVC_ROLE_TREES[self.role]
        if self.role == "deployer":
            exp_sys, _, _, hi = self._resolved_deployer_fields()
            key = (self.exploitation, exp_sys, self.automatable, hi)
        else:
            key = (self.exploitation, self.automatable, self.technical_impact, self.mission_wellbeing)
        if key not in table:
            raise ValueError(f"Invalid SSVC input combination for role={self.role!r}: {key!r}")
        return table[key]

    def to_dict(self) -> Dict[str, Any]:
        if self.role not in SSVC_ROLE_TREES:
            raise ValueError(
                f"Invalid SSVC role {self.role!r}; expected 'coordinator' or 'deployer'"
            )
        tree_id, _ = SSVC_ROLE_TREES[self.role]
        dec = self.evaluate()
        if self.role == "deployer":
            exp_sys, si, mi, hi = self._resolved_deployer_fields()
            out: Dict[str, Any] = {
                "role": self.role,
                "tree_id": tree_id,
                "exploitation": self.exploitation,
                "exposure": exp_sys,
                "automatable": self.automatable,
                "safety_impact": si,
                "mission_impact": mi,
                "human_impact": hi,
                "human_impact_tree_id": "certcc_human_impact_1_0_0",
                "decision": dec,
                "coordinator_equivalent": SSVC_COORDINATOR_EQUIVALENT[dec],
            }
        else:
            out = {
                "role": self.role,
                "tree_id": tree_id,
                "exploitation": self.exploitation,
                "automatable": self.automatable,
                "technical_impact": self.technical_impact,
                "mission_wellbeing": self.mission_wellbeing,
                "decision": dec,
            }
        if self.input_provenance is not None:
            out["input_provenance"] = dict(self.input_provenance)
        return out


@dataclass(frozen=True)
class OODATempoMetrics:
    """Unified ordinal tempo & constant-hazard EPSS OODA metrics (τ_D, τ_A, Δt, ρ, λ_A, η)."""

    tau_d_minutes: float
    tau_a_minutes: float
    delta_t_minutes: float                 # Δt = τ_A - τ_D
    rho: float                             # ρ  = τ_A / τ_D
    log10_rho: float                       # log10(ρ)
    eta: float                             # Guardrail efficiency assumption (default 0.80)
    status: str                            # INSIDE | CONTESTED | BEHIND
    summary: str
    # Deterministic telemetry-completeness sensitivity bounds (not calibrated statistical percentiles)
    tempo_band_min_minutes: float = 0.0
    tempo_band_max_minutes: float = 0.0
    telemetry_confidence: str = "high"     # high | medium | low
    kev_ransomware: bool = False
    contact_observed: bool = False
    clock_origin: str = "unknown"          # unknown | defect-introduction | private-discovery | public-disclosure | contact-observed
    adversary_tempo_index: float = 0.0     # Underlying ordinal T_A = mean(A, V, Rz) in [1.0, 5.0]
    # Constant-hazard FIRST EPSS population exploitation-activity prior (not asset-specific breach probability)
    lambda_per_day: Optional[float] = None
    p_exploitation_activity_14d_unmitigated: Optional[float] = None
    p_exploitation_activity_pre_guardrail: Optional[float] = None
    p_exploitation_activity_14d_guarded: Optional[float] = None
    modeled_14d_exposure_reduction: Optional[float] = None

    @property
    def tempo_band_min_human(self) -> str:
        return format_duration_signed(self.tempo_band_min_minutes)

    @property
    def tempo_band_max_human(self) -> str:
        return format_duration_signed(self.tempo_band_max_minutes)

    @property
    def tempo_band_human(self) -> str:
        return f"[{self.tempo_band_min_human} .. {self.tempo_band_max_human}]"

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
        band_min = round(self.tempo_band_min_minutes, 1)
        band_max = round(self.tempo_band_max_minutes, 1)
        out: Dict[str, Any] = {
            "tau_d_minutes": round(self.tau_d_minutes, 1),
            "tau_d_human": self.tau_d_human,
            "tau_a_minutes": round(self.tau_a_minutes, 1),
            "tau_a_human": self.tau_a_human,
            "adversary_tempo_index": round(self.adversary_tempo_index, 2),
            "delta_t_minutes": round(self.delta_t_minutes, 1),
            "delta_t_human": self.delta_t_human,
            "tempo_band_min_minutes": band_min,
            "tempo_band_max_minutes": band_max,
            "tempo_band_human": self.tempo_band_human,
            "telemetry_confidence": self.telemetry_confidence,
            "kev_ransomware": self.kev_ransomware,
            "contact_observed": self.contact_observed,
            "clock_origin": self.clock_origin,
            "rho": round(self.rho, 3),
            "log10_rho": round(self.log10_rho, 3),
            "eta": self.eta,
            "status": self.status,
            "summary": self.summary,
        }
        if self.p_exploitation_activity_14d_unmitigated is not None:
            p_unmit = round(self.p_exploitation_activity_14d_unmitigated, 5)
            p_pre = round(self.p_exploitation_activity_pre_guardrail or 0.0, 5)
            p_guard = round(self.p_exploitation_activity_14d_guarded or 0.0, 5)
            rel_red = round(self.modeled_14d_exposure_reduction or 0.0, 4)
            out["survival"] = {
                "lambda_per_day": round(self.lambda_per_day, 6) if self.lambda_per_day is not None else None,
                "p_exploitation_activity_14d_unmitigated": p_unmit,
                "p_exploitation_activity_pre_guardrail": p_pre,
                "p_exploitation_activity_14d_guarded": p_guard,
                "modeled_14d_exposure_reduction": rel_red,
                "assumption_note": "Constant-hazard FIRST EPSS population-level exploitation-activity prior; not an asset-specific breach probability.",
            }
        return out


def format_duration(minutes: float) -> str:
    m = abs(minutes)
    if round(m) < 60:
        return f"{int(round(m))}m"
    hours = m / 60.0
    hours_1dp = round(hours, 1)
    if hours_1dp < 48.0:
        if hours_1dp.is_integer():
            return f"{int(hours_1dp)}h"
        return f"{hours_1dp:.1f}h"
    days = m / 1440.0
    days_1dp = round(days, 1)
    if days_1dp.is_integer():
        return f"{int(days_1dp)}d"
    return f"{days_1dp:.1f}d"


def format_duration_signed(minutes: float) -> str:
    sign = "+" if minutes >= 0 else "-"
    return f"{sign}{format_duration(minutes)}"


def _interp_adversary_tau_a(
    accessibility: int,
    vulnerability: int,
    recognizability: int,
    *,
    in_kev: bool = False,
    kev_ransomware: bool = False,
    has_poc: bool = False,
    contact_observed: bool = False,
    exploit_maturity: Optional[str] = None,
) -> float:
    t_a = (accessibility + vulnerability + recognizability) / 3.0
    # Air-gapped / physical reachability physically constrains remote adversary tempo
    if accessibility == 1:
        cap = 3.0 if (in_kev or contact_observed or exploit_maturity == "A") else 2.0
        t_a = min(t_a, cap)
    elif accessibility == 2:
        cap = 3.5 if (in_kev or contact_observed or exploit_maturity == "A") else 2.8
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

    if contact_observed:
        # Observed exploit attempt (even if blocked/unsuccessful) proves weaponization & active
        # targeting are already complete, collapsing remaining adversary time immediately.
        if accessibility >= 4:
            tau_a = min(tau_a, _KEV_RANSOMWARE_CAP_MIN)
        elif accessibility == 3:
            tau_a = min(tau_a, _KEV_ACTIVE_CAP_MIN)
        else:
            tau_a = min(tau_a, _ADVERSARY_LADDER[-1][1])
    elif kev_ransomware and accessibility >= 4:
        tau_a = min(tau_a, _KEV_RANSOMWARE_CAP_MIN)
    elif kev_ransomware and accessibility == 3:
        tau_a = min(tau_a, _KEV_ACTIVE_CAP_MIN)
    elif (in_kev or exploit_maturity == "A") and accessibility >= 4:
        tau_a = min(tau_a, _KEV_ACTIVE_CAP_MIN)
    elif (has_poc or exploit_maturity == "P") and accessibility >= 4:
        tau_a = min(tau_a, _POC_CAP_MIN)

    return round(tau_a, 1)


_CONFIDENCE_SPREAD = {"high": 0.25, "medium": 0.40, "low": 0.60}


def compute_ooda_metrics(
    *,
    mt_score: int,
    tau_d_minutes: Optional[float],
    accessibility: int,
    vulnerability: int,
    recognizability: int,
    in_kev: bool = False,
    kev_ransomware: bool = False,
    has_poc: bool = False,
    contact_observed: bool = False,
    clock_origin: str = "unknown",
    exploit_maturity: Optional[str] = None,
    epss: Optional[float] = None,
    eta: float = 0.80,
    telemetry_confidence: str = "high",
) -> OODATempoMetrics:
    norm_origin = normalize_clock_origin(clock_origin)
    eff_contact = bool(contact_observed) or (norm_origin == "contact-observed")
    if eff_contact and norm_origin == "unknown":
        norm_origin = "contact-observed"
    tau_d = float(tau_d_minutes if tau_d_minutes is not None else MT_TAU_D_MINUTES[mt_score])
    if not (math.isfinite(tau_d) and tau_d > 0.0):
        raise ValueError(f"tau_d_minutes must be finite and > 0, got {tau_d!r}")
    if epss is not None:
        epss_f = float(epss)
        if not (math.isfinite(epss_f) and 0.0 <= epss_f <= 1.0):
            raise ValueError(f"EPSS probability must be finite and in [0.0, 1.0], got {epss!r}")
    else:
        epss_f = None

    tau_a = _interp_adversary_tau_a(
        accessibility,
        vulnerability,
        recognizability,
        in_kev=in_kev,
        kev_ransomware=kev_ransomware,
        has_poc=has_poc,
        contact_observed=eff_contact,
        exploit_maturity=exploit_maturity,
    )
    delta_t = tau_a - tau_d
    conf_norm = (telemetry_confidence or "high").lower()
    spread = _CONFIDENCE_SPREAD.get(conf_norm, 0.40)
    band_min = (tau_a * (1.0 - spread)) - (tau_d * (1.0 + spread))
    band_max = (tau_a * (1.0 + spread)) - (tau_d * max(0.20, 1.0 - spread))
    rho = tau_a / tau_d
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

    if epss_f is not None:
        if epss_f == 1.0:
            # Analytic limit as EPSS -> 1.0: hazard rate diverges (null in JSON), breach prob = 1.0
            lambda_per_day = None
            p_14d = 1.0
            p_pre = 1.0
            p_guarded = 1.0
            rel_red = 0.0
        elif epss_f == 0.0:
            lambda_per_day = 0.0
            p_14d = 0.0
            p_pre = 0.0
            p_guarded = 0.0
            rel_red = 0.0
        else:
            lambda_per_min = -math.log(1.0 - epss_f) / float(EPSS_HORIZON_MINUTES)
            lambda_per_day = lambda_per_min * 1440.0
            p_14d = 1.0 - math.exp(-lambda_per_min * BOD_22_01_MINUTES)
            p_pre = 1.0 - math.exp(-lambda_per_min * min(tau_d, float(BOD_22_01_MINUTES)))
            eff_min = min(tau_d, float(BOD_22_01_MINUTES)) + (1.0 - eta) * max(0.0, float(BOD_22_01_MINUTES) - tau_d)
            p_guarded = 1.0 - math.exp(-lambda_per_min * eff_min)
            rel_red = ((p_14d - p_guarded) / p_14d) if p_14d > 0 else 0.0

    t_a_index = round((accessibility + vulnerability + recognizability) / 3.0, 2)
    return OODATempoMetrics(
        tau_d_minutes=tau_d,
        tau_a_minutes=tau_a,
        delta_t_minutes=delta_t,
        rho=rho,
        log10_rho=log10_rho,
        eta=eta,
        status=status,
        summary=summary,
        tempo_band_min_minutes=band_min,
        tempo_band_max_minutes=band_max,
        telemetry_confidence=conf_norm if conf_norm in _CONFIDENCE_SPREAD else "medium",
        kev_ransomware=bool(kev_ransomware),
        contact_observed=eff_contact,
        clock_origin=norm_origin,
        adversary_tempo_index=t_a_index,
        lambda_per_day=lambda_per_day,
        p_exploitation_activity_14d_unmitigated=p_14d,
        p_exploitation_activity_pre_guardrail=p_pre,
        p_exploitation_activity_14d_guarded=p_guarded,
        modeled_14d_exposure_reduction=rel_red,
    )


def evaluate_tempo_gate_status(
    ooda: OODATempoMetrics,
    evidence_level: str,
    *,
    allow_static: bool = False,
) -> Tuple[str, bool]:
    """Evaluate OODA tempo regime for CI --fail-on-tempo gates.

    When evidence_level == 'static' and allow_static is False, clamps effective tau_d
    to at least MT:3 (2880m) so unverified static repo files cannot bypass tempo gates.
    Returns (effective_status, was_static_capped).
    """
    if evidence_level == "static" and not allow_static:
        floor_tau_d = float(MT_TAU_D_MINUTES[STATIC_TEMPO_GATE_FLOOR_MT])
        gate_tau_d = max(float(ooda.tau_d_minutes), floor_tau_d)
        was_capped = gate_tau_d > float(ooda.tau_d_minutes)
        rho = float(ooda.tau_a_minutes) / gate_tau_d
        status = "INSIDE" if rho >= 1.5 else ("CONTESTED" if rho >= 0.67 else "BEHIND")
        return status, was_capped
    return ooda.status, False


@dataclass
class MitigationTempo:
    """Standalone Mitigation Tempo (MT) overlay compatible with CVSS 3.0/3.1/4.0, EPSS, and SSVC."""

    score: int                       # 1..5 (5 = fastest 80% mitigation)
    est_80pct_minutes: float         # τ_D: Estimated/measured minutes to ship containment guardrail
    guardrail_type: str              # e.g. "autonomous-guardrail", "rapid-ci-hotfix", "standard-patch"
    recommended_80pct_action: str
    matched_guardrails: Tuple[str, ...] = ()
    eta: float = 0.80
    evidence_level: str = "static"   # static | configured | tested | operational-measured | effectiveness-verified
    evidence_ref: Optional[str] = None
    evidence_provenance: str = "static_analysis"  # static_analysis | operator_asserted

    def __post_init__(self) -> None:
        if not (1 <= self.score <= 5):
            raise ValueError(f"MitigationTempo score must be 1..5, got {self.score}")
        if not (math.isfinite(float(self.est_80pct_minutes)) and float(self.est_80pct_minutes) > 0):
            raise ValueError(f"est_80pct_minutes must be finite and > 0, got {self.est_80pct_minutes}")
        if self.evidence_level not in MT_EVIDENCE_LEVELS:
            raise ValueError(
                f"Invalid evidence_level {self.evidence_level!r}; expected one of {', '.join(MT_EVIDENCE_LEVELS)}"
            )
        if self.evidence_provenance not in MT_EVIDENCE_PROVENANCE:
            raise ValueError(
                f"Invalid evidence_provenance {self.evidence_provenance!r}; "
                f"expected one of {', '.join(MT_EVIDENCE_PROVENANCE)}"
            )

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
                in_kev=False,
                eta=self.mitigation_tempo.eta,
            )

    def _infer_default_ssvc_inputs(self) -> SSVCInputs:
        # Used by direct `manual` scoring where live threat-feed booleans aren't provided
        exp = "active" if self.vulnerability >= 5 else ("poc" if self.vulnerability == 4 else "none")
        auto = "yes" if (self.accessibility >= 4 and self.vulnerability >= 4 and self.recognizability >= 4) else "no"
        tech = "total" if (self.recuperability >= 5 or (self.effect >= 5 and self.recuperability >= 4)) else "partial"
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
        """True 4-factor CISA SSVC Coordinator/Federal Decision (ACT | ATTEND | TRACK* | TRACK)."""
        assert self.ssvc_inputs is not None
        return self.ssvc_inputs.evaluate()

    @property
    def pre_exploit_tempo_deficit(self) -> bool:
        """True when SSVC is TRACK/TRACK* (or DEFER/SCHEDULED) today, yet defender OODA speed is severely overrun (ρ <= 0.25x) on a reachable non-sandbox asset."""
        if self.ooda is None:
            return False
        equiv = SSVC_COORDINATOR_EQUIVALENT.get(self.ssvc_decision, self.ssvc_decision)
        return (
            equiv in ("TRACK", "TRACK*")
            and self.ooda.status == "BEHIND"
            and self.ooda.rho <= 0.25
            and self.accessibility >= 4
            and self.criticality >= 3
        )

    @property
    def readiness_advisory(self) -> Optional[str]:
        """Secondary readiness advisory (never overrides primary SSVC remediation action)."""
        if not self.pre_exploit_tempo_deficit:
            return None
        return (
            "READINESS ADVISORY — PRE-EXPLOIT TEMPO DEFICIT (ρ<=0.25x on reachable MT:1-2 asset): "
            "Primary SSVC action still governs patch scheduling; consider staging an 80% guardrail "
            "or CI automation proactively before a public PoC emerges."
        )

    @property
    def priority_tier(self) -> str:
        raw = self.ssvc_decision
        ssvc = SSVC_COORDINATOR_EQUIVALENT.get(raw, raw)
        if ssvc == "ACT":
            return f"TIER-1: IMMEDIATE CONTAINMENT ({raw})"
        if ssvc == "ATTEND":
            return f"TIER-2: RAPID 80% GUARDRAIL ({raw})"
        if ssvc == "TRACK*":
            return f"TIER-3: SCHEDULED SPRINT PATCH ({raw})"
        return f"TIER-4: BACKLOG / BATCH HARDENING ({raw})"

    @property
    def operational_dispatch(self) -> str:
        """Primary remediation dispatch driven unambiguously by SSVC x MT (secondary readiness surfaced via readiness_advisory)."""
        ssvc = SSVC_COORDINATOR_EQUIVALENT.get(self.ssvc_decision, self.ssvc_decision)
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
            if mt == 2:
                return "ADD INTERIM COMPENSATING CONTROL <72h WHILE SCHEDULING REFACTOR <14d"
            return "DEPLOY INTERIM ISOLATION / COMPENSATING CONTROL <72h WHILE SCHEDULING ARCHITECTURAL REDESIGN (>30d)"
        if ssvc == "TRACK*":
            if mt == 5:
                return "OPPORTUNISTIC 15m GUARDRAIL RECOMMENDED; FULL PATCH NEXT SPRINT (<14d)"
            return "SCHEDULE FIX IN CURRENT SPRINT (<14d)"
        return "QUEUE IN STANDARD HARDENING BACKLOG (<30-90d)"

    @property
    def bod_22_01_sla(self) -> str:
        """Operational SLA consistent with MT time constants and CISA BOD 22-01."""
        ssvc = SSVC_COORDINATOR_EQUIVALENT.get(self.ssvc_decision, self.ssvc_decision)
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
            if mt == 2:
                return "Compensating Control < 72h | Full Fix < 14d (BOD 22-01)"
            return "Interim Isolation / Compensating Control < 72h | Architectural Redesign (>30d)"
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
    contact_observed: Optional[bool] = None,
    clock_origin: Optional[str] = None,
    mission_tier: Optional[str] = None,
) -> CarverVScore:
    if epss is not None:
        epss_f = float(epss)
        if not (math.isfinite(epss_f) and 0.0 <= epss_f <= 1.0):
            raise ValueError(f"EPSS probability must be finite and in [0.0, 1.0], got {epss!r}")
    else:
        epss_f = None

    norm_origin = normalize_clock_origin(clock_origin)
    if norm_origin == "contact-observed" and contact_observed is False:
        raise ValueError(
            "Conflicting inputs: clock_origin='contact-observed' cannot be combined with contact_observed=False"
        )
    eff_contact = bool(contact_observed) or (norm_origin == "contact-observed")
    if eff_contact and norm_origin == "unknown":
        norm_origin = "contact-observed"

    tau_d = est_80pct_minutes if est_80pct_minutes is not None else MT_TAU_D_MINUTES[mt]
    tempo = MitigationTempo(
        score=mt,
        est_80pct_minutes=tau_d,
        guardrail_type=guardrail_type,
        recommended_80pct_action=recommended_80pct_action,
        evidence_provenance="operator_asserted",
    )

    if eff_contact or in_kev or (epss_f is not None and epss_f >= 0.70):
        exp = "active"
    elif has_poc or (epss_f is not None and epss_f >= 0.15):
        exp = "poc"
    elif epss_f is not None:
        exp = "none"
    else:
        exp = "active" if v >= 5 else ("poc" if v == 4 else "none")

    auto = "yes" if (a >= 4 and v >= 4 and rz >= 4) else "no"
    tech = "total" if (r >= 5 or (e >= 5 and r >= 4)) else "partial"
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
        in_kev=in_kev,
        has_poc=has_poc,
        contact_observed=eff_contact,
        clock_origin=norm_origin,
        epss=epss_f,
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
