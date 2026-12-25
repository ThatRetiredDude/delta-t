"""Core CARVER-V + Mitigation Tempo (MT) specification, vector serialization, and gov/CISA mapping."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict


MT_LABELS: Dict[int, str] = {
    5: "AUTONOMOUS (<15m zero-human-gate guardrail / auto-PR / feature-flag / WAF)",
    4: "RAPID (<4h hotfix via automated CI/CD & canary rollout)",
    3: "STANDARD (<24-72h engineering patch & review cycle)",
    2: "HEAVY (1-2wk coordinated dependency / multi-service refactor)",
    1: "ARCHITECTURAL (>30d protocol, firmware, or hardware redesign)",
}


@dataclass
class MitigationTempo:
    """Standalone Mitigation Tempo (MT) overlay compatible with CVSS 3.1/4.0, EPSS, and CISA SSVC."""

    score: int                  # 1..5 (5 = fastest 80% mitigation)
    est_80pct_minutes: int      # Estimated minutes to ship an 80% containment guardrail
    guardrail_type: str         # e.g. "auto-ci-hotfix", "edge-waf-or-flag", "manual-release"
    recommended_80pct_action: str

    def __post_init__(self) -> None:
        if not (1 <= self.score <= 5):
            raise ValueError(f"MitigationTempo score must be 1..5, got {self.score}")

    @property
    def vector_token(self) -> str:
        return f"MT:{self.score}"

    @property
    def label(self) -> str:
        return MT_LABELS[self.score]

    def attach_to_cvss(self, cvss_vector: str) -> str:
        """Append standalone Mitigation Tempo (MT) directly onto an existing CVSS v3.x/v4.0 vector."""
        clean = cvss_vector.strip().rstrip("/")
        return f"{clean}/{self.vector_token}"


@dataclass
class CarverVScore:
    """Full CARVER-V (6 axes, 1..5 each -> 6..30) + Mitigation Tempo (MT 1..5) operational triage record."""

    criticality: int       # C: Crown-jewel / mission criticality
    accessibility: int     # A: Attack surface reachability
    recuperability: int    # R: Irreversibility / recovery friction (5 = irreversible exfil / key burn)
    vulnerability: int     # V: Weaponization velocity / agent-exploitability
    effect: int            # E: Cascade & downstream ecosystem blast radius
    recognizability: int   # Rz: Machine-speed discoverability
    mitigation_tempo: MitigationTempo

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
    def priority_tier(self) -> str:
        total = self.raw_total
        if total >= 25:
            return "TIER-1: IMMEDIATE MACHINE CONTAINMENT"
        if total >= 20:
            return "TIER-2: RAPID 80% GUARDRAIL"
        if total >= 14:
            return "TIER-3: SCHEDULED SPRINT PATCH"
        return "TIER-4: BACKLOG / BATCH HARDENING"

    @property
    def ssvc_decision(self) -> str:
        """Government / CISA SSVC alignment (Act, Attend, Track*, Track)."""
        total = self.raw_total
        if total >= 24 or (total >= 21 and self.accessibility >= 4 and self.vulnerability >= 4):
            return "ACT"
        if total >= 18:
            return "ATTEND"
        if total >= 13:
            return "TRACK*"
        return "TRACK"

    @property
    def bod_22_01_sla(self) -> str:
        """Recommended operational SLA outpacing CISA BOD 22-01 static 14-day windows using OODA tempo."""
        ssvc = self.ssvc_decision
        mt = self.mitigation_tempo.score
        if ssvc == "ACT":
            if mt >= 4:
                return "80% Guardrail < 60 min | Full Patch < 24h"
            return "Emergency Containment < 4h | Full Patch < 72h"
        if ssvc == "ATTEND":
            if mt >= 4:
                return "80% Guardrail < 4h | Full Patch < 72h"
            return "Mitigate < 7d (Beats CISA BOD 22-01 14d ceiling)"
        if ssvc == "TRACK*":
            return "Patch < 14d (Standard Sprint)"
        return "Batch Remediation < 30-90d"

    @property
    def ooda_advantage(self) -> str:
        """Compare defender Mitigation Tempo (MT) against attacker discovery+weaponization tempo."""
        attacker_tempo = (self.recognizability + self.vulnerability + self.accessibility) / 3.0
        delta = self.mitigation_tempo.score - attacker_tempo
        if delta >= 0.5:
            return f"DEFENDER INSIDE ADVERSARY LOOP (+{delta:.1f} tempo advantage)"
        if delta >= -0.5:
            return f"CONTESTED TEMPO ({delta:+.1f} parity — deploy 80% guardrail immediately)"
        return f"ADVERSARY INSIDE DEFENDER LOOP ({delta:+.1f} tempo deficit — automate CI/guardrails now)"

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
    est_80pct_minutes: int = 30,
    guardrail_type: str = "manual-override",
    recommended_80pct_action: str = "Ship 80% containment guardrail immediately; iterate 100% refactor next sprint.",
) -> CarverVScore:
    tempo = MitigationTempo(
        score=mt,
        est_80pct_minutes=est_80pct_minutes,
        guardrail_type=guardrail_type,
        recommended_80pct_action=recommended_80pct_action,
    )
    return CarverVScore(
        criticality=c,
        accessibility=a,
        recuperability=r,
        vulnerability=v,
        effect=e,
        recognizability=rz,
        mitigation_tempo=tempo,
    )
