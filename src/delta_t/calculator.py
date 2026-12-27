"""Automated Δt + CARVER-V/MT synthesizer combining Repo Telemetry, AST Inspection, Intel, CWE, and CVSS."""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

from ._version import __version__
from .code_inspector import _is_sample_or_cookbook_name, normalize_dep_tokens
from .config import DeltaTConfig, load_delta_t_config, validate_evidence_ref
from .cvss import ParsedCVSS, format_mt_overlay, parse_cvss
from .cwe import CWEProfile, get_cwe_profile
from .intel import AdvisoryIntel, enrich_advisory
from .vrt import VRTProfile, resolve_vrt
from .model import (
    AuditEntry,
    CarverVScore,
    MT_EVIDENCE_LEVELS,
    MT_TAU_D_MINUTES,
    MitigationTempo,
    SSVCInputs,
    compute_ooda_metrics,
    evaluate_human_impact,
    normalize_clock_origin,
    normalize_mission_impact,
    normalize_safety_impact,
)
from .repo_intel import RepoTelemetry, collect_repo_telemetry


def _clamp(val: int, lo: int = 1, hi: int = 5) -> int:
    return max(lo, min(hi, int(round(val))))


def _parse_package_override(pkg_str: Optional[str]) -> Optional[Tuple[str, str]]:
    if not pkg_str:
        return None
    if ":" not in pkg_str:
        raise ValueError(f"Package override must be 'ecosystem:name' (e.g. 'pypi:requests'), got {pkg_str!r}")
    eco, name = pkg_str.split(":", 1)
    return eco.strip().lower(), name.strip()


@dataclass
class AutoAssessment:
    repo: RepoTelemetry
    cwe: CWEProfile
    cvss: ParsedCVSS
    carver_v: CarverVScore
    standalone_cvss_with_mt: Optional[str]   # None in hybrid mode for numeric-only CBS scores
    mt_overlay: str                          # Always populated (full vector/MT:x or CBS:x/MT:y)
    mt_overlay_mode: str                     # hybrid | prefix | compat
    asset_archetype: str                     # service | library | infra | cli | unknown
    advisory: Optional[AdvisoryIntel] = None
    audit_trail: Dict[str, List[AuditEntry]] = field(default_factory=dict)
    rationale: Dict[str, str] = field(default_factory=dict)
    extra_factors: Dict[str, Any] = field(default_factory=dict)
    config_applied: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        cv = self.carver_v
        mt = cv.mitigation_tempo
        assert cv.ooda is not None
        assert cv.ssvc_inputs is not None

        traffic_metrics: Dict[str, Any] = {
            "stars": self.repo.stars,
            "forks": self.repo.forks,
            "watchers": self.repo.watchers,
            "views_14d": self.repo.views_14d,
            "unique_visitors_14d": self.repo.unique_visitors_14d,
            "clones_14d": self.repo.clones_14d,
            "unique_cloners_14d": self.repo.unique_cloners_14d,
            "reach_index": self.repo.network_dependents_signal,
            "days_since_last_push": self.repo.days_since_last_push,
            "days_since_last_release": self.repo.days_since_last_release,
            "releases_90d": self.repo.releases_90d,
        }
        if self.repo.registry is not None:
            traffic_metrics["package_registry"] = {
                "ecosystem": self.repo.registry.ecosystem,
                "package": self.repo.registry.package_name,
                "downloads_30d": self.repo.registry.downloads_30d,
                "total_downloads": self.repo.registry.total_downloads,
                "source": self.repo.registry.source,
            }

        advisory_block: Optional[Dict[str, Any]] = None
        if self.advisory and (self.advisory.cve_id or self.advisory.ghsa_id):
            advisory_block = {
                "cve_id": self.advisory.cve_id,
                "ghsa_id": self.advisory.ghsa_id,
                "summary": self.advisory.summary,
                "cvss_source": self.advisory.cvss_source,
                "epss": self.advisory.epss,
                "epss_percentile": self.advisory.epss_percentile,
                "epss_date": self.advisory.epss_date,
                "in_kev": self.advisory.in_kev,
                "kev_due_date": self.advisory.kev_due_date,
                "kev_ransomware": self.advisory.kev_ransomware,
                "poc_reference_count": len(self.advisory.poc_references),
                "sources_consulted": self.advisory.sources_consulted,
            }

        return {
            "schema_version": "carver-v/1.1-draft",
            "tool": {"name": "delta-t", "version": __version__},
            "config_applied": self.config_applied,
            "target_repo": self.repo.full_name,
            "scoped_path": self.repo.inspection.scoped_path,
            "asset_archetype": self.asset_archetype,
            "visibility": self.repo.visibility,
            "telemetry_confidence": self.repo.telemetry_confidence,
            "traffic_source": self.repo.traffic_source,
            "traffic_metrics": traffic_metrics,
            "code_inspection": {
                "files_scanned": self.repo.inspection.files_scanned,
                "has_ci_workflows": self.repo.has_ci_workflows,
                "has_ci_test_execution": self.repo.has_ci_test_execution,
                "has_cd_deploy_pipeline": self.repo.has_cd_deploy_pipeline,
                "has_verified_tests": self.repo.has_automated_tests,
                "verified_guardrails": sorted(self.repo.verified_guardrail_classes),
                "guardrail_evidence": self.repo.inspection.guardrail_evidence,
                "crown_jewel_markers": self.repo.crown_jewel_markers,
                "crown_jewel_evidence": self.repo.inspection.crown_jewel_evidence,
            },
            "advisory": advisory_block,
            "inputs": {
                "cwe": {
                    "id": self.cwe.cwe_id,
                    "name": self.cwe.name,
                    "family": self.cwe.family,
                    "member_cwes": list(self.cwe.member_cwes),
                    "guardrail_classes": list(self.cwe.guardrail_classes),
                },
                "cvss": {
                    "raw": self.cvss.raw,
                    "canonical_vector": self.cvss.canonical_vector,
                    "version": self.cvss.version,
                    "base_score": self.cvss.base_score,
                    "effective_score": self.cvss.effective_score,
                    "macro_vector": self.cvss.macro_vector,
                    "metrics_known": self.cvss.metrics_known,
                },
                "extra_factors": self.extra_factors,
            },
            "standalone_mitigation_tempo": {
                "token": mt.vector_token,
                "score": mt.score,
                "label": mt.label,
                "est_80pct_minutes": mt.est_80pct_minutes,
                "eta": mt.eta,
                "evidence_level": mt.evidence_level,
                "evidence_provenance": mt.evidence_provenance,
                "evidence_ref": mt.evidence_ref,
                "overlay_mode": self.mt_overlay_mode,
                "cvss_plus_mt_vector": self.standalone_cvss_with_mt,
                "mt_overlay": self.mt_overlay,
                "matched_guardrails": list(mt.matched_guardrails),
                "recommended_80pct_action": mt.recommended_80pct_action,
            },
            "delta_t": cv.ooda.to_dict(),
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
                "ssvc_decision": cv.ssvc_decision,
                "gov_cisa_ssvc_decision": cv.ssvc_decision if cv.ssvc_inputs.role == "coordinator" else None,
                "ssvc_decision_tree": cv.ssvc_inputs.to_dict(),
                "pre_exploit_tempo_deficit": cv.pre_exploit_tempo_deficit,
                "readiness_advisory": cv.readiness_advisory,
                "operational_dispatch": cv.operational_dispatch,
                "recommended_sla": cv.bod_22_01_sla,
                "ooda_tempo_status": cv.ooda_advantage,
            },
            "audit_trail": {
                axis: [entry.to_dict() for entry in entries]
                for axis, entries in self.audit_trail.items()
            },
            "rationale": self.rationale,
            "notes": list(self.repo.notes) + (list(self.advisory.notes) if self.advisory else []),
        }


def assess_vulnerability(
    *,
    repo_target: str,
    cwe: Union[str, Sequence[str], None] = None,
    cvss: Optional[str] = None,
    cve: Optional[str] = None,
    ghsa: Optional[str] = None,
    vrt: Optional[str] = None,             # Optional Bugcrowd VRT tier ('P1'..'P5') or VRT ID
    subpath: Optional[str] = None,
    asset_type: str = "auto",              # auto, service, library, infra, cli
    exposure: str = "auto",                # auto, internet, auth-internet, internal, airgapped
    mission_tier: str = "auto",            # auto, hvasset, prod, internal, sandbox
    data_sensitivity: str = "auto",        # auto, secrets-pii, regulated, standard, public
    epss: Optional[float] = None,          # 0.0 .. 1.0
    epss_percentile: Optional[float] = None,
    in_kev: Optional[bool] = None,         # None = use advisory intel (default False)
    kev_ransomware: Optional[bool] = None, # None = use advisory intel (default False)
    has_poc: Optional[bool] = None,        # None = use advisory intel (default False)
    contact_observed: Optional[bool] = None,  # Operator-observed exploit attempt (even if blocked/unsuccessful)
    clock_origin: Optional[str] = None,    # unknown | defect-introduction | private-discovery | public-disclosure | contact-observed
    has_waf_or_flag: Optional[bool] = None,# Explicit override for edge/flag guardrail
    mt_overlay_mode: str = "hybrid",       # hybrid | prefix | compat
    compat_cvss_version: str = "3.1",      # 3.0 | 3.1 | 4.0 (used only in compat mode for numeric CBS)
    package: Optional[str] = None,         # Optional "ecosystem:name" override (e.g. "pypi:requests")
    github_token: Optional[str] = None,
    nvd_api_key: Optional[str] = None,
    kev_file: Optional[str] = None,
    intel_mirror: Optional[str] = None,
    ssvc_role: Optional[str] = None,        # None -> config or "coordinator" | "deployer"
    safety_impact: Optional[str] = None,    # None -> config or "auto" | none|negligible|minor|marginal|major|critical|catastrophic
    ssvc_exposure: Optional[str] = None,    # None -> config or "auto" | small | controlled | open
    mission_impact: Optional[str] = None,   # None -> config or "auto" | degraded|mef_support_crippled|mef_failure|mission_failure
    strict_ssvc: bool = False,              # Require explicit Deployer safety_impact & mission_impact when True
    tau_d_minutes: Optional[float] = None,  # Explicit measured defender containment latency override (minutes, >= 1.0)
    mt_evidence_level: Optional[str] = None,  # static | configured | tested | operational-measured | effectiveness-verified
    mt_evidence_ref: Optional[str] = None,  # Evidence reference backing measured/verified MT claims (<=256 chars)
    eta: Optional[float] = None,            # Guardrail efficiency assumption in (0.0, 1.0] (default 0.80)
    config_path: Optional[str] = None,      # Explicit .delta-t.toml path (NEVER auto-loaded from scanned repo!)
    tau_d_ladder: Optional[Dict[int, float]] = None,  # Optional custom MT 1..5 -> minutes anchor overrides
    offline: bool = False,
    use_cache: bool = True,
    precollected_repo: Optional[RepoTelemetry] = None,
) -> AutoAssessment:
    """Compute Δt + CARVER-V/MT with line-by-line auditability, anti-gaming invariants, and live enrichment."""
    # Security invariant (P0-1): NEVER auto-load .delta-t.toml from untrusted scanned repositories!
    cfg: DeltaTConfig = load_delta_t_config(config_path=config_path)

    # Explicit caller arguments ALWAYS override --config values (None sentinels mean omitted)
    eff_ssvc_role = ssvc_role if ssvc_role is not None else (cfg.ssvc_role or "coordinator")
    eff_safety = safety_impact if safety_impact is not None else (cfg.safety_impact or "auto")
    eff_ssvc_exp = ssvc_exposure if ssvc_exposure is not None else (cfg.ssvc_exposure or "auto")
    eff_mission_impact = mission_impact if mission_impact is not None else (cfg.mission_impact or "auto")
    eff_tau_d_override = tau_d_minutes if tau_d_minutes is not None else cfg.tau_d_minutes
    eff_evidence_override = mt_evidence_level if mt_evidence_level is not None else cfg.mt_evidence_level
    eff_evidence_ref_raw = mt_evidence_ref if mt_evidence_ref is not None else cfg.mt_evidence_ref
    eff_ladder: Dict[int, float] = {**cfg.tau_d_ladder, **(tau_d_ladder or {})}
    eta_explicit = (eta is not None) or (cfg.eta is not None)
    eff_eta_raw: Any = eta if eta is not None else (cfg.eta if cfg.eta is not None else 0.80)

    if epss is not None:
        epss_f = float(epss)
        if not (math.isfinite(epss_f) and 0.0 <= epss_f <= 1.0):
            raise ValueError(f"EPSS probability must be finite and in [0.0, 1.0], got {epss!r}")
    if eff_tau_d_override is not None:
        if isinstance(eff_tau_d_override, bool) or not isinstance(eff_tau_d_override, (int, float)):
            raise ValueError(f"tau_d_minutes must be finite and in [1.0, 525600.0], got {eff_tau_d_override!r}")
        td_f = float(eff_tau_d_override)
        if not (math.isfinite(td_f) and 1.0 <= td_f <= 525600.0):
            raise ValueError(f"tau_d_minutes must be finite and in [1.0, 525600.0], got {eff_tau_d_override!r}")
        eff_tau_d_override = td_f
    for tier_k, tier_v in list(eff_ladder.items()):
        if isinstance(tier_k, bool) or not isinstance(tier_k, int) or not (1 <= tier_k <= 5):
            raise ValueError(f"Invalid tau_d_ladder tier key {tier_k!r}; expected integer 1..5")
        if isinstance(tier_v, bool) or not isinstance(tier_v, (int, float)):
            raise ValueError(f"tau_d_ladder[{tier_k}] must be finite and in [1.0, 525600.0], got {tier_v!r}")
        tv_f = float(tier_v)
        if not (math.isfinite(tv_f) and 1.0 <= tv_f <= 525600.0):
            raise ValueError(f"tau_d_ladder[{tier_k}] must be finite and in [1.0, 525600.0], got {tier_v!r}")
        eff_ladder[tier_k] = tv_f
    if isinstance(eff_eta_raw, bool) or not isinstance(eff_eta_raw, (int, float)):
        raise ValueError(f"eta must be finite and in (0.0, 1.0], got {eff_eta_raw!r}")
    eff_eta = float(eff_eta_raw)
    if not (math.isfinite(eff_eta) and 0.0 < eff_eta <= 1.0):
        raise ValueError(f"eta must be finite and in (0.0, 1.0], got {eff_eta_raw!r}")

    eff_evidence_ref: Optional[str] = None
    if eff_evidence_ref_raw is not None:
        eff_evidence_ref = validate_evidence_ref(eff_evidence_ref_raw, "mt_evidence_ref")

    if eff_evidence_override is not None and eff_evidence_override not in MT_EVIDENCE_LEVELS:
        raise ValueError(
            f"Invalid mt_evidence_level: {eff_evidence_override!r} (expected one of {', '.join(MT_EVIDENCE_LEVELS)})"
        )
    if eff_evidence_override == "effectiveness-verified" and (not eta_explicit or not eff_evidence_ref):
        raise ValueError(
            "mt_evidence_level='effectiveness-verified' requires both explicit eta and non-empty mt_evidence_ref"
        )
    if asset_type not in ("auto", "service", "library", "infra", "cli"):
        raise ValueError(f"Invalid asset_type: {asset_type!r}")
    if exposure not in ("auto", "internet", "auth-internet", "internal", "airgapped"):
        raise ValueError(f"Invalid exposure: {exposure!r}")
    if mission_tier not in ("auto", "hvasset", "prod", "internal", "sandbox"):
        raise ValueError(f"Invalid mission_tier: {mission_tier!r}")
    if data_sensitivity not in ("auto", "secrets-pii", "regulated", "standard", "public"):
        raise ValueError(f"Invalid data_sensitivity: {data_sensitivity!r}")
    if eff_ssvc_role not in ("coordinator", "deployer"):
        raise ValueError(f"Invalid ssvc_role: {eff_ssvc_role!r} (expected 'coordinator' or 'deployer')")
    if eff_ssvc_exp not in ("auto", "small", "controlled", "open"):
        raise ValueError(f"Invalid ssvc_exposure: {eff_ssvc_exp!r} (expected 'auto', 'small', 'controlled', or 'open')")
    if eff_safety != "auto":
        normalize_safety_impact(eff_safety)
    if eff_mission_impact != "auto":
        eff_mission_impact = normalize_mission_impact(eff_mission_impact)
    if contact_observed is not None and not isinstance(contact_observed, bool):
        raise ValueError(f"contact_observed must be a boolean or None, got {contact_observed!r}")
    effective_clock_origin = normalize_clock_origin(clock_origin)
    if effective_clock_origin == "contact-observed" and contact_observed is False:
        raise ValueError(
            "Conflicting inputs: clock_origin='contact-observed' cannot be combined with contact_observed=False"
        )
    effective_contact = bool(contact_observed) or (effective_clock_origin == "contact-observed")
    if effective_contact and effective_clock_origin == "unknown":
        effective_clock_origin = "contact-observed"
    ssvc_role = eff_ssvc_role
    safety_impact = eff_safety
    ssvc_exposure = eff_ssvc_exp
    mission_impact = eff_mission_impact

    vrt_prof: Optional[VRTProfile] = resolve_vrt(vrt) if vrt else None

    # 0. Advisory auto-enrichment (--cve / --ghsa)
    advisory: Optional[AdvisoryIntel] = None
    if cve or ghsa:
        advisory = enrich_advisory(
            cve=cve,
            ghsa=ghsa,
            github_token=github_token,
            nvd_api_key=nvd_api_key,
            kev_file=kev_file,
            intel_mirror=intel_mirror,
            offline=offline,
            use_cache=use_cache,
        )

    # Resolve effective CWE, CVSS, EPSS, KEV, PoC (explicit caller flags override advisory intel, then VRT defaults)
    effective_cwe_input: Union[str, Sequence[str], None] = cwe
    if not effective_cwe_input and advisory and advisory.cwes:
        effective_cwe_input = advisory.cwes
    if not effective_cwe_input and vrt_prof:
        effective_cwe_input = vrt_prof.default_cwe

    effective_cvss_input: Optional[str] = cvss
    if not effective_cvss_input and advisory:
        if advisory.cvss_vector:
            effective_cvss_input = advisory.cvss_vector
        elif advisory.cvss_score is not None:
            effective_cvss_input = str(advisory.cvss_score)
    if not effective_cvss_input and vrt_prof:
        effective_cvss_input = vrt_prof.default_cvss_v40 if compat_cvss_version == "4.0" else vrt_prof.default_cvss_v31
    if not effective_cvss_input:
        raise ValueError(
            "CVSS score/vector is required (provide --cvss directly, --vrt, or --cve/--ghsa with reachable advisory data)."
        )

    effective_epss: Optional[float]
    if epss is not None:
        effective_epss = float(epss)
    elif advisory and advisory.epss is not None:
        effective_epss = advisory.epss
    elif vrt_prof:
        effective_epss = vrt_prof.baseline_epss
    else:
        effective_epss = None

    effective_epss_pct = (
        float(epss_percentile)
        if epss_percentile is not None
        else (advisory.epss_percentile if advisory else None)
    )
    effective_kev = bool(in_kev) if in_kev is not None else bool(advisory.in_kev if advisory else False)
    effective_ransomware = (
        bool(kev_ransomware)
        if kev_ransomware is not None
        else bool(advisory and str(advisory.kev_ransomware or "").lower() == "known")
    )
    if has_poc is not None:
        effective_poc = bool(has_poc)
    elif advisory is not None:
        effective_poc = bool(advisory.has_poc_reference)
    elif vrt_prof is not None:
        effective_poc = vrt_prof.default_has_poc
    else:
        effective_poc = False

    pkg_override = _parse_package_override(package)
    tel = (
        precollected_repo
        if precollected_repo is not None
        else collect_repo_telemetry(
            repo_target,
            subpath=subpath,
            github_token=github_token,
            package_override=pkg_override,
            advisory_packages=advisory.affected_packages if advisory else None,
            offline=offline,
            use_cache=use_cache,
        )
    )
    cwe_prof = get_cwe_profile(effective_cwe_input)
    cvss_parsed = parse_cvss(effective_cvss_input)

    archetype = tel.inspection.detected_archetype if asset_type == "auto" else asset_type
    audit: Dict[str, List[AuditEntry]] = {
        "C_criticality": [],
        "A_accessibility": [],
        "R_recuperability": [],
        "V_vulnerability": [],
        "E_effect": [],
        "Rz_recognizability": [],
        "MT_mitigation_tempo": [],
        "SSVC": [],
    }

    def _log(axis: str, rule_id: str, signal: str, effect: str, source: str) -> None:
        audit[axis].append(AuditEntry(rule_id=rule_id, signal=signal, effect=effect, source=source))

    # --- 1. CRITICALITY (C) ---
    c_score = 2
    if mission_tier == "hvasset":
        c_score = 5
        _log("C_criticality", "C-HVA", "Federal High-Value Asset (HVA / FISMA High)", "set=5", "context")
    elif mission_tier == "prod":
        c_score = 4
        _log("C_criticality", "C-PROD", "Production mission tier", "set=4", "context")
    elif mission_tier == "internal":
        c_score = 3
        _log("C_criticality", "C-INT", "Internal operational tier", "set=3", "context")
    elif mission_tier == "sandbox":
        c_score = 1
        _log("C_criticality", "C-SANDBOX", "Sandbox / non-production tier", "set=1", "context")
    else:
        _log("C_criticality", "C-BASE", "Baseline repository criticality", "base=2", "default")

    if mission_tier != "sandbox":
        if tel.crown_jewel_markers:
            cj_target = min(5, 2 + len(tel.crown_jewel_markers))
            if cj_target > c_score:
                c_score = cj_target
            _log(
                "C_criticality",
                "C-CROWN",
                f"Verified crown-jewel domains: {', '.join(tel.crown_jewel_markers)}",
                f"floor={cj_target}",
                "code-inspection",
            )
        # Registry adoption elevates criticality for distributed libraries (not meme stars!)
        if tel.registry is not None:
            dl = tel.registry.downloads_30d
            if dl >= 1_000_000:
                c_score = max(c_score, 5)
                _log("C_criticality", "C-REG-HIGH", f"{tel.registry.ecosystem}:{tel.registry.package_name} {dl:,} 30d downloads", "floor=5", tel.registry.source)
            elif dl >= 50_000:
                c_score = max(c_score, 4)
                _log("C_criticality", "C-REG-MED", f"{tel.registry.ecosystem}:{tel.registry.package_name} {dl:,} 30d downloads", "floor=4", tel.registry.source)
        elif archetype == "library" and ((tel.clones_14d or 0) >= 200 or (tel.forks or 0) >= 100):
            c_score = max(c_score, 4)
            _log("C_criticality", "C-LIB-REACH", f"Library downstream adoption (forks={tel.forks}, 14d_clones={tel.clones_14d})", "floor=4", tel.traffic_source)
        elif mission_tier == "auto" and tel.visibility == "public" and archetype == "library":
            c_score = max(c_score, 3)
            _log("C_criticality", "C-PUB-LIB", "Publicly distributed library", "floor=3", "github-metadata")

        if data_sensitivity == "secrets-pii":
            c_score = 5
            _log("C_criticality", "C-DATA-PII", "Secrets / PII data classification", "set=5", "context")
        elif data_sensitivity == "regulated":
            c_score = max(c_score, 4)
            _log("C_criticality", "C-DATA-REG", "Regulated data classification", "floor=4", "context")

        # Sample / cookbook / tutorial / demo repo dampening when mission_tier is auto and data isn't explicitly secrets-pii/regulated
        is_sample_repo = tel.inspection.is_sample_or_cookbook or _is_sample_or_cookbook_name(tel.full_name.split("/")[-1])
        if (
            mission_tier == "auto"
            and is_sample_repo
            and data_sensitivity not in ("secrets-pii", "regulated")
            and not cvss_parsed.safety_impact
        ):
            if c_score > 3:
                c_score = 3
            _log(
                "C_criticality",
                "C-SAMPLE-REPO-DAMPEN",
                f"Sample/cookbook/demo repository ({tel.full_name}) dampens auto criticality to <=3 (override with --mission-tier prod|hvasset)",
                "cap=3",
                "invariant",
            )

        if cvss_parsed.safety_impact:
            c_score = 5
            _log("C_criticality", "C-SAFETY", "CVSS 4.0 Safety impact (S:P / MSI:S / MSA:S)", "set=5", "cvss")
    else:
        # Sandbox invariant: never exceeds C=2, even if KEV or public stars
        if data_sensitivity == "secrets-pii":
            c_score = 2
            _log("C_criticality", "C-SANDBOX-PII", "Secrets/PII reported in sandbox (capped at 2; verify isolation)", "cap=2", "context")
        if cvss_parsed.safety_impact:
            c_score = 5
            _log("C_criticality", "C-SAFETY-OVERRIDE", "Physical safety impact overrides sandbox cap", "set=5", "cvss")

    c_score = _clamp(c_score)

    # --- 2. ACCESSIBILITY (A) ---
    if cvss_parsed.metrics_known and cvss_parsed.attack_vector:
        a_score = {"N": 5, "A": 3, "L": 2, "P": 1}[cvss_parsed.attack_vector]
        _log("A_accessibility", "A-CVSS-AV", f"CVSS Attack Vector={cvss_parsed.attack_vector}", f"base={a_score}", "cvss")
        if cvss_parsed.privileges_required == "H":
            a_score -= 1
            _log("A_accessibility", "A-CVSS-PRH", "High privileges required (PR:H)", "-1", "cvss")
        elif cvss_parsed.privileges_required == "L" and cvss_parsed.user_interaction in ("R", "A"):
            a_score -= 1
            _log("A_accessibility", "A-CVSS-PRL-UI", "Low privileges + active/required user interaction compound barrier", "-1", "cvss")
        if cvss_parsed.user_interaction in ("R", "A"):
            a_score -= 1
            _log("A_accessibility", "A-CVSS-UI", f"User interaction required (UI:{cvss_parsed.user_interaction})", "-1", "cvss")
        elif cvss_parsed.user_interaction == "P":
            a_score -= 1
            _log("A_accessibility", "A-CVSS-UIP", "Passive user interaction required (CVSS 4.0 UI:P)", "-1", "cvss")
    else:
        # Numeric CBS fallback: do not fabricate AV:N; use neutral severity-band estimate
        a_score = 4 if cvss_parsed.base_score >= 8.0 else (3 if cvss_parsed.base_score >= 4.0 else 2)
        _log("A_accessibility", "A-CBS-EST", f"Numeric-only CBS={cvss_parsed.base_score} (AV unknown)", f"base={a_score}", "cvss-numeric")

    if exposure == "airgapped":
        a_score = 1
        _log("A_accessibility", "A-EXP-AIRGAP", "Air-gapped enclave deployment", "set=1", "context")
    elif exposure == "internal":
        a_score = min(a_score, 3)
        _log("A_accessibility", "A-EXP-INT", "Internal segmented network", "cap=3", "context")
    elif exposure == "auth-internet":
        a_score = min(a_score, 4)
        _log("A_accessibility", "A-EXP-AUTH", "Authenticated internet ingress", "cap=4", "context")
    elif exposure == "internet":
        # Anti-gaming invariant: internet host exposure NEVER promotes Local/Physical AV or overrides PR/UI barriers!
        if cvss_parsed.metrics_known and cvss_parsed.attack_vector in ("L", "P"):
            max_local = 2 if cvss_parsed.attack_vector == "L" else 1
            a_score = min(a_score, max_local)
            _log(
                "A_accessibility",
                "A-INV-LOCAL",
                f"Internet host cannot promote AV:{cvss_parsed.attack_vector} to network-remote",
                f"cap={max_local}",
                "invariant",
            )
        elif cvss_parsed.metrics_known and cvss_parsed.attack_vector == "A":
            a_score = min(a_score, 3)
            _log("A_accessibility", "A-INV-ADJ", "Adjacent-network AV:A capped at 3 despite internet host", "cap=3", "invariant")
        elif cvss_parsed.metrics_known:
            _log(
                "A_accessibility",
                "A-EXP-INET",
                "Confirmed internet-facing network ingress (preserving CVSS PR/UI barriers)",
                "verified",
                "context",
            )
        else:
            a_score = max(a_score, 5)
            _log("A_accessibility", "A-EXP-INET", "Confirmed internet-facing network ingress (numeric CBS)", "floor=5", "context")

    # Dependency reachability & devDependency / test-only pruning (0.3.0)
    dev_dep_only_pruned = False
    target_pkgs: List[Tuple[str, str]] = []
    if pkg_override:
        target_pkgs.append(pkg_override)
    elif advisory and advisory.affected_packages:
        target_pkgs.extend(advisory.affected_packages)

    if target_pkgs and tel.inspection.files_scanned > 0 and tel.traffic_source == "local-filesystem-only":
        own_pkg_tokens: Set[str] = normalize_dep_tokens(tel.full_name.split("/")[-1])
        for _, own_name in tel.inspection.detected_packages:
            own_pkg_tokens.update(normalize_dep_tokens(own_name))

        cand_tokens: Set[str] = set()
        cand_ecos: Set[str] = set()
        cand_labels: List[str] = []
        for eco, pname in target_pkgs:
            ptoks = normalize_dep_tokens(pname)
            if ptoks and not (ptoks & own_pkg_tokens):
                cand_tokens.update(ptoks)
                cand_ecos.add(eco.lower())
                if pname not in cand_labels:
                    cand_labels.append(pname)

        if cand_tokens:
            in_runtime_deps = bool(cand_tokens & tel.inspection.runtime_dependencies)
            in_dev_only_deps = bool(cand_tokens & tel.inspection.dev_only_dependencies) and not in_runtime_deps
            in_runtime_imps = bool(cand_tokens & tel.inspection.runtime_imports)
            in_test_only_imps = bool(cand_tokens & tel.inspection.test_only_imports) and not in_runtime_imps and not in_runtime_deps

            pkg_lbl = ", ".join(cand_labels[:2])
            if in_dev_only_deps or in_test_only_imps:
                dev_dep_only_pruned = True
                a_score = min(a_score, 2)
                _log(
                    "A_accessibility",
                    "A-DEV-DEP-ONLY",
                    f"Affected package ({pkg_lbl}) confined to devDependencies / test-only imports",
                    "cap=2",
                    "reachability",
                )
            elif (
                not in_runtime_imps
                and (in_runtime_deps or bool(pkg_override))
                and bool(cand_ecos & tel.inspection.ecosystems_scanned)
                and len(tel.inspection.runtime_imports) > 0
            ):
                a_score = min(a_score, max(1, a_score - 1), 3)
                _log(
                    "A_accessibility",
                    "A-PKG-UNIMPORTED",
                    f"Affected package ({pkg_lbl}) has no direct import in scanned runtime source",
                    "-1 (cap=3)",
                    "reachability",
                )

    a_score = _clamp(a_score)

    # --- 3. RECUPERABILITY (R) [5 = irreversible exfil / burned keys; 1 = stateless restart] ---
    r_score = cwe_prof.recuperability_floor
    _log("R_recuperability", "R-CWE", f"{cwe_prof.cwe_id} ({cwe_prof.name}) irreversibility floor", f"base={r_score}", "cwe")

    zero_impact_cvss = (
        cvss_parsed.metrics_known
        and cvss_parsed.base_score == 0.0
        and not cvss_parsed.safety_impact
    )
    low_only_impact_cvss = (
        cvss_parsed.metrics_known
        and cvss_parsed.base_score > 0.0
        and cvss_parsed.conf_impact != "H"
        and cvss_parsed.integ_impact != "H"
        and cvss_parsed.avail_impact != "H"
        and not cvss_parsed.subsequent_high
        and not cvss_parsed.safety_impact
        and not (effective_kev or effective_contact or cvss_parsed.exploit_maturity == "A")
    )
    avail_only_cvss = (
        cvss_parsed.metrics_known
        and cvss_parsed.avail_impact == "H"
        and cvss_parsed.conf_impact == "N"
        and cvss_parsed.integ_impact == "N"
    )
    if cvss_parsed.metrics_known:
        if zero_impact_cvss:
            r_score = 1
            _log("R_recuperability", "R-CVSS-ZERO", "Zero CVSS CIA / subsequent-system impact (informational / no state loss)", "set=1", "cvss")
        elif cvss_parsed.conf_impact == "H" and cvss_parsed.integ_impact == "H":
            r_score = max(r_score, 5)
            _log("R_recuperability", "R-CVSS-CIH", "High Confidentiality + High Integrity loss (irreversible state/data burn)", "floor=5", "cvss")
        elif cvss_parsed.conf_impact == "H":
            r_score = max(r_score, 4)
            _log("R_recuperability", "R-CVSS-CH", "High Confidentiality impact (exfiltrated data cannot be un-leaked)", "floor=4", "cvss")
        elif avail_only_cvss:
            r_score = min(r_score, 2)
            _log("R_recuperability", "R-CVSS-AVAIL", "Availability-only impact (stateless restart / rate-limit recovery)", "cap=2", "cvss")
        elif low_only_impact_cvss and cvss_parsed.conf_impact == "N" and r_score > 2:
            r_score = 2
            _log("R_recuperability", "R-CVSS-LOW-NOCONF", "Low non-confidentiality CVSS impact (no data exfiltration)", "cap=2", "cvss")
        elif low_only_impact_cvss and r_score > 3:
            r_score = 3
            _log("R_recuperability", "R-CVSS-LOW-CIA", "Low-only CVSS CIA metrics constrain baseline irreversibility", "cap=3", "cvss")
    else:
        _log("R_recuperability", "R-CBS-PRESERVE", "Numeric-only CBS preserves CWE recuperability without fabricating CIA", "no-change", "invariant")

    # CVSS v4.0 native Supplemental Recovery (R: A/U/I)
    if cvss_parsed.recovery == "I":
        r_score = 5
        _log("R_recuperability", "R-CVSS4-RI", "CVSS 4.0 Recovery=Irrecoverable (R:I)", "set=5", "cvss4")
    elif cvss_parsed.recovery == "U":
        r_score = max(r_score, 3)
        _log("R_recuperability", "R-CVSS4-RU", "CVSS 4.0 Recovery=User-assisted (R:U)", "floor=3", "cvss4")
    elif cvss_parsed.recovery == "A" and data_sensitivity != "secrets-pii" and cvss_parsed.conf_impact != "H":
        r_score = min(r_score, 2)
        _log("R_recuperability", "R-CVSS4-RA", "CVSS 4.0 Recovery=Automatic (R:A)", "cap=2", "cvss4")

    if (
        data_sensitivity == "secrets-pii"
        and not cwe_prof.is_availability_only
        and not avail_only_cvss
        and not zero_impact_cvss
        and not (cvss_parsed.metrics_known and cvss_parsed.conf_impact == "N" and cvss_parsed.integ_impact == "N")
    ):
        r_score = 5
        _log("R_recuperability", "R-DATA-PII", "Secrets/PII compromise requires full credential/identity rotation", "set=5", "context")

    r_score = _clamp(r_score)

    # --- 4. VULNERABILITY / WEAPONIZATION VELOCITY (V) ---
    v_score = cwe_prof.weaponization_prior
    _log("V_vulnerability", "V-CWE", f"{cwe_prof.cwe_id} agent-weaponization prior", f"base={v_score}", "cwe")

    if cvss_parsed.metrics_known and (cvss_parsed.attack_complexity == "H" or cvss_parsed.attack_requirements == "P"):
        v_score -= 1
        _log("V_vulnerability", "V-CVSS-COMPLEX", "High attack complexity (AC:H) or preconditions (AT:P)", "-1", "cvss")

    if cvss_parsed.automatable == "Y":
        v_score = max(v_score, 5)
        _log("V_vulnerability", "V-CVSS4-AUY", "CVSS 4.0 Automatable=Yes (AU:Y)", "floor=5", "cvss4")
    elif cvss_parsed.automatable == "N" and not (effective_kev or effective_poc or effective_contact):
        v_score -= 1
        _log("V_vulnerability", "V-CVSS4-AUN", "CVSS 4.0 Automatable=No (AU:N)", "-1", "cvss4")

    if effective_contact:
        v_score = 5
        _log(
            "V_vulnerability",
            "V-CONTACT-OBSERVED",
            "Observed exploit attempt in local/perimeter telemetry (contact — even if blocked/unsuccessful) confirms active weaponization",
            "set=5",
            "operator-telemetry",
        )
    if effective_ransomware:
        v_score = 5
        _log("V_vulnerability", "V-KEV-RANSOMWARE", "Confirmed CISA KEV ransomware campaign weaponization", "set=5", "cisa-kev")
    elif effective_kev or cvss_parsed.exploit_maturity == "A":
        v_score = 5
        _log("V_vulnerability", "V-ACTIVE", "Active exploitation confirmed (CISA KEV or CVSS E:A)", "set=5", "threat-intel")
    elif effective_poc or cvss_parsed.exploit_maturity == "P":
        has_poc_friction = (
            cvss_parsed.metrics_known
            and (
                cvss_parsed.attack_complexity == "H"
                or cvss_parsed.attack_requirements == "P"
                or cvss_parsed.user_interaction in ("R", "A")
            )
        )
        if low_only_impact_cvss and has_poc_friction:
            poc_floor = 3
        elif has_poc_friction or low_only_impact_cvss:
            poc_floor = 4
        else:
            poc_floor = 5
        v_score = max(v_score, poc_floor)
        _log("V_vulnerability", "V-POC", "Deterministic PoC / exploit reference confirmed", f"floor={poc_floor}", "threat-intel")

    if effective_epss is not None:
        if effective_epss >= 0.50:
            v_score = max(v_score, 5)
            _log("V_vulnerability", "V-EPSS-HIGH", f"High EPSS exploitation probability ({effective_epss:.4f})", "floor=5", "first-epss")
        elif effective_epss >= 0.15:
            v_score = max(v_score, 4)
            _log("V_vulnerability", "V-EPSS-ELEV", f"Elevated EPSS probability ({effective_epss:.4f})", "floor=4", "first-epss")
        elif effective_epss_pct is not None and effective_epss_pct >= 0.95 and effective_epss >= 0.03:
            v_score = max(v_score, 4)
            _log("V_vulnerability", "V-EPSS-PCT95", f"Top-5% global EPSS percentile ({effective_epss_pct:.1%})", "floor=4", "first-epss")
        elif effective_epss < 0.01 and not (effective_kev or effective_poc or effective_contact or cvss_parsed.exploit_maturity in ("A", "P")):
            v_score -= 1
            _log("V_vulnerability", "V-EPSS-LOW", f"Very low EPSS exploitation probability ({effective_epss:.4f})", "-1", "first-epss")

    if zero_impact_cvss and not (effective_kev or effective_poc or effective_contact or cvss_parsed.exploit_maturity in ("A", "P")):
        v_score = 1
        _log("V_vulnerability", "V-CVSS-ZERO", "Zero CVSS exploitable CIA impact (base_score=0.0)", "set=1", "cvss")

    v_score = _clamp(v_score)

    # --- 5. EFFECT / BLAST RADIUS (E) ---
    e_score = cwe_prof.effect_floor
    _log("E_effect", "E-CWE", f"{cwe_prof.cwe_id} blast-radius floor", f"base={e_score}", "cwe")
    if zero_impact_cvss:
        e_score = 1
        _log("E_effect", "E-CVSS-ZERO", "Zero CVSS CIA / subsequent-system impact (no technical blast radius)", "set=1", "cvss")
    elif low_only_impact_cvss and e_score > 3:
        e_score = 3
        _log("E_effect", "E-CVSS-LOW-CIA", "Low-only CVSS CIA metrics constrain baseline technical blast radius", "cap=3", "cvss")

    # Mission & Data blast radius (Anti-gaming invariant: Private Federal HVA >= Meme Repo!)
    if mission_tier == "hvasset":
        hva_floor = 5 if (data_sensitivity == "secrets-pii" or not cwe_prof.is_availability_only) else 4
        e_score = max(e_score, hva_floor)
        _log("E_effect", "E-HVA", "Federal HVA mission-critical operational blast radius", f"floor={hva_floor}", "context")
    elif mission_tier == "prod" and data_sensitivity in ("secrets-pii", "regulated"):
        e_score = max(e_score, 4)
        _log("E_effect", "E-PROD-DATA", f"Production service handling {data_sensitivity} data", "floor=4", "context")
    elif mission_tier == "sandbox":
        sb_cap = 3 if data_sensitivity == "secrets-pii" else 2
        e_score = min(e_score, sb_cap)
        _log("E_effect", "E-SANDBOX", "Sandbox deployment constrains operational blast radius", f"cap={sb_cap}", "context")

    if cvss_parsed.safety_impact:
        e_score = 5
        _log("E_effect", "E-SAFETY", "CVSS 4.0 Safety impact", "set=5", "cvss4")
    elif cvss_parsed.subsequent_high and mission_tier != "sandbox":
        e_score = max(e_score, 5)
        _log("E_effect", "E-SCOPE", "CVSS High-Impact Scope / High-Subsequent-System change (cross-boundary pivot)", "floor=5", "cvss")
    elif cvss_parsed.subsequent_any and not cvss_parsed.subsequent_high and mission_tier != "sandbox":
        e_score = min(4, max(e_score, e_score + 1))
        _log("E_effect", "E-SUB-LOW", "CVSS Low-Impact Scope / Subsequent-System impact (SC/SI/SA:L or S:C with C/I<H)", "+1 (max 4)", "cvss")

    # Ecosystem supply-chain fan-out (verified registry downloads for E=5; unverified forks capped <= 4)
    if mission_tier != "sandbox":
        if tel.registry is not None:
            dl = tel.registry.downloads_30d
            if dl >= 1_000_000:
                e_score = max(e_score, 5)
                _log("E_effect", "E-REG-HIGH", f"Massive supply-chain reach ({tel.registry.package_name}: {dl:,} 30d downloads)", "floor=5", tel.registry.source)
            elif dl >= 50_000:
                e_score = max(e_score, 4)
                _log("E_effect", "E-REG-MED", f"Significant supply-chain reach ({tel.registry.package_name}: {dl:,} 30d downloads)", "floor=4", tel.registry.source)
        elif archetype in ("library", "infra", "cli", "unknown"):
            clones = tel.clones_14d or 0
            forks = tel.forks or 0
            if clones >= 200 or forks >= 100:
                e_score = max(e_score, 4)
                _log("E_effect", "E-SUPPLY-HIGH", f"High downstream clone/fork fan-out without verified registry downloads (forks={forks}, 14d_clones={clones})", "floor=4", tel.traffic_source)
            elif clones >= 30 or forks >= 15:
                e_score = max(e_score, 3)
                _log("E_effect", "E-SUPPLY-MED", f"Active downstream clone/fork fan-out (forks={forks}, 14d_clones={clones})", "floor=3", tel.traffic_source)

    if zero_impact_cvss:
        e_score = 1
    elif dev_dep_only_pruned and not cvss_parsed.safety_impact:
        e_score = min(e_score, 2)
        _log("E_effect", "E-DEV-DEP-ONLY", "Dev/test-only dependency constrains production blast radius", "cap=2", "reachability")
    e_score = _clamp(e_score)

    # --- 6. RECOGNIZABILITY / MACHINE DISCOVERABILITY (Rz) ---
    rz_score = cwe_prof.recognizability_prior
    _log("Rz_recognizability", "RZ-CWE", f"{cwe_prof.cwe_id} scanner/LLM pattern recognizability", f"base={rz_score}", "cwe")

    if tel.visibility == "public":
        rz_score = max(rz_score, 4)
        _log("Rz_recognizability", "RZ-PUBLIC", "Confirmed public source repo (adversary LLM/AST auditability)", "floor=4", "github-metadata")
        if (tel.clones_14d or 0) >= 25 or (tel.views_14d or 0) >= 100 or (tel.registry is not None and tel.registry.downloads_30d >= 50_000):
            rz_score = 5
            _log("Rz_recognizability", "RZ-TRAFFIC", "High public visibility/download velocity accelerates discovery", "set=5", tel.traffic_source)
    elif tel.visibility == "private":
        rz_score = max(1, rz_score - 1)
        _log("Rz_recognizability", "RZ-PRIVATE", "Private repo limits white-box adversary AST visibility", "-1", "github-metadata")
    else:
        _log("Rz_recognizability", "RZ-VIS-UNK", "Repository visibility unknown (local/offline); no public inflation applied", "no-change", "invariant")

    if effective_contact:
        rz_score = 5
        _log(
            "Rz_recognizability",
            "RZ-CONTACT-OBSERVED",
            "Observed exploit attempt confirms active targeting and target recognizability (contact — even if blocked/unsuccessful)",
            "set=5",
            "operator-telemetry",
        )
    if effective_ransomware:
        rz_score = 5
        _log("Rz_recognizability", "RZ-RANSOMWARE", "Active ransomware campaign exploitation cataloged in CISA KEV", "set=5", "cisa-kev")
    elif effective_kev or (effective_epss is not None and effective_epss >= 0.30):
        rz_score = 5
        _log("Rz_recognizability", "RZ-FEED", "Publicly fingerprinted across active threat feeds (KEV / high EPSS)", "set=5", "threat-intel")

    rz_score = _clamp(rz_score)

    # --- 7. MITIGATION TEMPO (MT) — Verified Anti-Gaming Defender OODA Speed ---
    mt_points = 2
    _log("MT_mitigation_tempo", "MT-BASE", "Baseline manual engineering patch & release cycle", "base=2", "default")

    if tel.has_ci_test_execution:
        mt_points += 1
        ev = "; ".join(tel.inspection.ci_evidence[:2]) or "verified test runner in CI"
        _log("MT_mitigation_tempo", "MT-CI-TESTS", f"CI workflow executes real tests ({ev})", "+1", "code-inspection")
    elif tel.has_ci_workflows:
        _log("MT_mitigation_tempo", "MT-CI-NO-TESTS", "CI workflows present but no verified test runner command found", "+0", "code-inspection")

    if tel.has_automated_tests:
        mt_points += 1
        ev = ", ".join(tel.inspection.test_evidence[:2])
        _log("MT_mitigation_tempo", "MT-TESTS", f"Verified automated test suite ({ev})", "+1", "code-inspection")

    # Determine verified CWE-compatible fast containment guardrails
    observed_guards = set(tel.verified_guardrail_classes)
    if has_waf_or_flag is True:
        observed_guards.update({"edge-waf", "feature-flag", "gateway-auth", "rate-limit"})
        _log("MT_mitigation_tempo", "MT-WAF-OVERRIDE", "Operator confirmed edge WAF / feature-flag capability (--waf)", "declared", "context")
    elif has_waf_or_flag is False:
        observed_guards.difference_update({"edge-waf", "feature-flag", "gateway-auth", "rate-limit"})

    cwe_fast_guards = set(cwe_prof.guardrail_classes) - {"code-rebuild-only"}
    matched_guards = sorted(observed_guards & cwe_fast_guards)

    if matched_guards:
        mt_points += 1
        ev_items: List[str] = []
        for g in matched_guards:
            ev_items.extend(tel.inspection.guardrail_evidence.get(g, [g])[:1])
        _log(
            "MT_mitigation_tempo",
            "MT-GUARDRAIL",
            f"CWE-compatible 80% guardrail primitive verified ({', '.join(matched_guards)}: {'; '.join(ev_items[:3])})",
            "+1",
            "code-inspection",
        )
    elif observed_guards and cwe_fast_guards:
        _log(
            "MT_mitigation_tempo",
            "MT-GUARD-MISMATCH",
            f"Detected {', '.join(sorted(observed_guards))}, but {cwe_prof.cwe_id} requires {', '.join(sorted(cwe_fast_guards))}",
            "+0",
            "invariant",
        )

    # Bonus note for verified CD deploy automation (can recover +1 if tests exist & CI test runner undetected remotely)
    if tel.has_cd_deploy_pipeline:
        _log("MT_mitigation_tempo", "MT-CD", "Automated CD/release pipeline detected", "verified", "code-inspection")

    # Release / push pipeline warmth (never fabricates '7d' when unknown!)
    if tel.days_since_last_push is not None:
        if tel.days_since_last_push > 180:
            mt_points -= 1
            _log("MT_mitigation_tempo", "MT-COLD", f"Cold repository ({tel.days_since_last_push}d since last push)", "-1", "git-velocity")
        elif tel.days_since_last_push <= 14:
            _log("MT_mitigation_tempo", "MT-WARM", f"Active commit pipeline ({tel.days_since_last_push}d since last push)", "verified", "git-velocity")
    else:
        _log("MT_mitigation_tempo", "MT-RECENCY-UNK", "Last push recency unavailable (no adjustment)", "+0", "telemetry")

    # Hard feasibility caps (RT-05 & SA-10)
    if "code-rebuild-only" in cwe_prof.guardrail_classes:
        if cwe_prof.family == "memory-safety":
            if has_waf_or_flag is not True:
                mt_points = min(mt_points, 3)
                _log(
                    "MT_mitigation_tempo",
                    "MT-CAP-MEM",
                    f"Memory-safety {cwe_prof.cwe_id} requires source rebuild unless operator confirms feature-flag on affected path (--waf)",
                    "cap=3",
                    "invariant",
                )
        elif cwe_prof.guardrail_classes == ("code-rebuild-only",) or not matched_guards:
            mt_points = min(mt_points, 3)
            _log(
                "MT_mitigation_tempo",
                "MT-CAP-REBUILD",
                f"{cwe_prof.cwe_id} requires source rebuild/redeploy without a verified compatible guardrail",
                "cap=3",
                "invariant",
            )

    if cvss_parsed.response_effort == "H":
        mt_points = min(mt_points, 3)
        _log("MT_mitigation_tempo", "MT-CVSS4-REH", "CVSS 4.0 Provider Response Effort=High (RE:H)", "cap=3", "cvss4")

    mt_score = _clamp(mt_points)
    resolved_tau_d: float = float(MT_TAU_D_MINUTES[mt_score])
    has_custom_tau_d = False
    if eff_tau_d_override is not None:
        resolved_tau_d = float(eff_tau_d_override)
        has_custom_tau_d = True
        _log(
            "MT_mitigation_tempo",
            "MT-OPERATIONAL-TAU-D",
            f"Operator defender latency override (--tau-d-minutes / --config): {resolved_tau_d:g}m",
            f"tau_d={resolved_tau_d:g}m",
            "operator",
        )
    elif mt_score in eff_ladder:
        resolved_tau_d = float(eff_ladder[mt_score])
        has_custom_tau_d = True
        _log(
            "MT_mitigation_tempo",
            "MT-CONFIG-LADDER",
            f"Custom config tau_d_ladder[MT:{mt_score}] anchor: {resolved_tau_d:g}m",
            f"tau_d={resolved_tau_d:g}m",
            "config",
        )

    if eff_evidence_override is not None:
        resolved_evidence = eff_evidence_override
        ref_note = f" (ref={eff_evidence_ref})" if eff_evidence_ref else ""
        _log(
            "MT_mitigation_tempo",
            "MT-EVIDENCE-DECLARED",
            f"Operator-declared MT evidence tier: {resolved_evidence}{ref_note}",
            f"evidence={resolved_evidence}",
            "operator",
        )
        if resolved_evidence == "operational-measured" and not eff_evidence_ref:
            _log(
                "MT_mitigation_tempo",
                "MT-EVIDENCE-UNREFERENCED",
                "operational-measured declared without --mt-evidence-ref / mt_evidence_ref; attach a runbook or incident metric reference for auditability",
                "note",
                "audit",
            )
    elif has_custom_tau_d:
        if eff_evidence_ref:
            resolved_evidence = "operational-measured"
            _log(
                "MT_mitigation_tempo",
                "MT-EVIDENCE-MEASURED",
                f"Timing override backed by evidence reference ({eff_evidence_ref})",
                "evidence=operational-measured",
                "operator",
            )
        else:
            resolved_evidence = "configured"
            _log(
                "MT_mitigation_tempo",
                "MT-TAU-D-OPERATOR-ESTIMATE",
                "Unreferenced timing override treated as operator-configured until an evidence reference (--mt-evidence-ref / mt_evidence_ref) is provided",
                "evidence=configured",
                "operator",
            )
    elif has_waf_or_flag is True:
        resolved_evidence = "configured"
    else:
        # ChatGPT 4A: Pure static repo inspection (even with CI + generic unit tests + guardrail imports)
        # MUST cap at "static" because static files cannot verify live deployment or guardrail efficacy.
        resolved_evidence = "static"
        if matched_guards and tel.has_ci_test_execution and tel.has_automated_tests:
            _log(
                "MT_mitigation_tempo",
                "MT-EVIDENCE-STATIC-CAP",
                "Static repo inspection + generic CI tests cap evidence at 'static' (supply --waf, --mt-evidence-level, or --tau-d-minutes + --mt-evidence-ref for higher tiers)",
                "evidence=static",
                "invariant",
            )

    resolved_evidence_provenance = (
        "static_analysis" if resolved_evidence == "static" else "operator_asserted"
    )
    tau_d_minutes_eff: float = resolved_tau_d
    guardrail_type = {
        5: "autonomous-guardrail",
        4: "rapid-ci-hotfix",
        3: "standard-engineering-patch",
        2: "heavy-refactor",
        1: "architectural-redesign",
    }[mt_score]

    # --- 8. TRUE SSVC 4-FACTOR DECISION TREE + PER-FACTOR PROVENANCE ---
    if effective_contact:
        ssvc_exp = "active"
        exploitation_source = "operator_contact_observed"
        _log(
            "SSVC",
            "SSVC-EXP-CONTACT-OBSERVED",
            "Operator-observed exploit attempt (even if blocked/unsuccessful) confirms Exploitation=active without waiting for CISA KEV",
            "exploitation=active",
            "operator-telemetry",
        )
    elif effective_kev:
        ssvc_exp = "active"
        exploitation_source = "cisa_kev"
    elif cvss_parsed.exploit_maturity == "A":
        ssvc_exp = "active"
        exploitation_source = "cvss_exploit_maturity"
    elif effective_epss is not None and effective_epss >= 0.70:
        ssvc_exp = "active"
        exploitation_source = "epss_inferred"
        _log(
            "SSVC",
            "SSVC-EXP-EPSS-INFERRED",
            f"EPSS={effective_epss:.4f} (>=0.70) inferred Exploitation=active (population prior, not confirmed active exploitation)",
            "exploitation=active",
            "epss_inferred",
        )
    elif effective_poc:
        ssvc_exp = "poc"
        exploitation_source = "confirmed_poc"
    elif cvss_parsed.exploit_maturity == "P":
        ssvc_exp = "poc"
        exploitation_source = "cvss_exploit_maturity"
    elif effective_epss is not None and effective_epss >= 0.15:
        ssvc_exp = "poc"
        exploitation_source = "epss_inferred"
        _log(
            "SSVC",
            "SSVC-EXP-EPSS-INFERRED",
            f"EPSS={effective_epss:.4f} (>=0.15) inferred Exploitation=poc (population prior, not confirmed PoC)",
            "exploitation=poc",
            "epss_inferred",
        )
    else:
        ssvc_exp = "none"
        exploitation_source = "default_none"

    if cvss_parsed.automatable == "N":
        ssvc_auto = "no"
        automatable_source = "cvss4_au"
    elif cvss_parsed.automatable == "Y":
        ssvc_auto = "yes"
        automatable_source = "cvss4_au"
    else:
        ssvc_auto = "yes" if (a_score >= 4 and v_score >= 4 and rz_score >= 4) else "no"
        automatable_source = "carver_inferred"

    if (
        (cvss_parsed.metrics_known and cvss_parsed.conf_impact == "H" and cvss_parsed.integ_impact == "H")
        or cvss_parsed.subsequent_high
    ):
        ssvc_tech = "total"
        technical_impact_source = "cvss_cia_inferred"
    elif r_score >= 5 or (e_score >= 5 and r_score >= 4):
        ssvc_tech = "total"
        technical_impact_source = "carver_inferred"
    else:
        ssvc_tech = "partial"
        technical_impact_source = "cvss_cia_inferred" if cvss_parsed.metrics_known else "carver_inferred"

    if mission_tier == "sandbox" and not cvss_parsed.safety_impact:
        ssvc_miss = "low"
        mission_wellbeing_source = "mission_tier_inferred"
    elif mission_tier == "hvasset":
        ssvc_miss = "high"
        mission_wellbeing_source = "mission_tier_inferred"
    elif cvss_parsed.safety_impact:
        ssvc_miss = "high"
        mission_wellbeing_source = "cvss4_safety_inferred"
    elif c_score >= 5:
        ssvc_miss = "high"
        mission_wellbeing_source = "carver_c_inferred"
    elif c_score >= 3:
        ssvc_miss = "medium"
        mission_wellbeing_source = "carver_c_inferred"
    else:
        ssvc_miss = "low"
        mission_wellbeing_source = "carver_c_inferred"

    # Strict SSVC enforcement for safety-sensitive Deployer runs (ChatGPT 2C/2D)
    if strict_ssvc and ssvc_role == "deployer":
        missing_strict: List[str] = []
        if safety_impact == "auto" and not cvss_parsed.safety_impact:
            missing_strict.append("--safety-impact")
        if mission_impact == "auto":
            missing_strict.append("--mission-impact")
        if missing_strict:
            raise ValueError(
                f"strict_ssvc=True for ssvc_role='deployer' requires explicit {', '.join(missing_strict)} "
                "(cannot rely on unverified 'auto' defaults in safety-sensitive environments)"
            )

    # Authentic CERT/CC Deployer v1.0.0 inputs (System Exposure + 16-row Human Impact composite)
    # ChatGPT 2B: explicit --exposure represents system deployment exposure and is NOT silently downgraded by CVSS AV:L/AV:A.
    if ssvc_exposure != "auto":
        deployer_exp = ssvc_exposure
        exposure_source = "operator_explicit"
        _log("SSVC", "SSVC-EXP-EXPLICIT", f"Explicit --ssvc-exposure={deployer_exp}", f"exposure={deployer_exp}", "operator")
    elif exposure != "auto":
        exposure_source = "system_exposure_flag"
        if exposure == "airgapped":
            deployer_exp = "small"
            _log("SSVC", "SSVC-EXP-SMALL", "Explicit exposure=airgapped -> Deployer Exposure=small", "exposure=small", "context")
        elif exposure == "internal":
            deployer_exp = "controlled"
            _log("SSVC", "SSVC-EXP-CTRL", "Explicit exposure=internal -> Deployer Exposure=controlled", "exposure=controlled", "context")
        else:
            # Conservative default: both 'internet' and 'auth-internet' map to 'open' (public self-signup web apps are open;
            # closed-enrollment SSO apps should pass --ssvc-exposure controlled explicitly).
            deployer_exp = "open"
            _log(
                "SSVC",
                "SSVC-EXP-OPEN",
                f"Explicit exposure={exposure} -> Deployer Exposure=open (override with --ssvc-exposure controlled if closed-enrollment)",
                "exposure=open",
                "context",
            )
    elif cvss_parsed.metrics_known and cvss_parsed.attack_vector in ("P", "L", "A", "N"):
        exposure_source = "cvss_av_inferred"
        if cvss_parsed.attack_vector == "P":
            deployer_exp = "small"
            _log("SSVC", "SSVC-EXP-AV-INFERRED", "exposure=auto with CVSS AV:P -> inferred Deployer Exposure=small", "exposure=small", "cvss")
        elif cvss_parsed.attack_vector in ("L", "A"):
            deployer_exp = "controlled"
            _log(
                "SSVC",
                "SSVC-EXP-AV-INFERRED",
                f"exposure=auto with CVSS AV:{cvss_parsed.attack_vector} -> inferred Deployer Exposure=controlled",
                "exposure=controlled",
                "cvss",
            )
        else:
            deployer_exp = "open"
            _log("SSVC", "SSVC-EXP-AV-INFERRED", "exposure=auto with CVSS AV:N -> inferred Deployer Exposure=open", "exposure=open", "cvss")
    else:
        deployer_exp = "open"
        exposure_source = "default_open"
        _log(
            "SSVC",
            "SSVC-EXP-OPEN",
            "exposure=auto with unknown CVSS AV -> conservative default Deployer Exposure=open",
            "exposure=open",
            "default",
        )

    if safety_impact != "auto":
        deployer_safety = normalize_safety_impact(safety_impact)
        safety_impact_source = "operator_explicit"
        _log("SSVC", "SSVC-SI-EXPLICIT", f"Explicit --safety-impact={safety_impact} -> {deployer_safety}", f"SI={deployer_safety}", "operator")
    elif cvss_parsed.safety_impact:
        deployer_safety = "critical"
        safety_impact_source = "cvss4_safety_assumed_critical"
        _log(
            "SSVC",
            "SSVC-SI-CVSS4",
            "CVSS v4.0 Safety metric (S:P / MSI:S / MSA:S) mapped to SI=critical (project assumption, not a CERT/CC rule; override with --safety-impact)",
            "SI=critical",
            "cvss4",
        )
    else:
        deployer_safety = "negligible"
        safety_impact_source = "default_negligible_unverified"
        _log(
            "SSVC",
            "SSVC-SI-DEFAULT",
            "Unverified default safety assumption (no --safety-impact or CVSS safety flag) -> SI=negligible",
            "SI=negligible",
            "default",
        )

    if mission_impact != "auto":
        deployer_mission = normalize_mission_impact(mission_impact)
        mission_impact_source = "operator_explicit"
        _log("SSVC", "SSVC-MI-EXPLICIT", f"Explicit --mission-impact={deployer_mission}", f"MI={deployer_mission}", "operator")
    elif mission_tier == "hvasset":
        deployer_mission = "mef_failure"
        mission_impact_source = "mission_tier_inferred"
    elif mission_tier == "prod":
        deployer_mission = "mef_support_crippled"
        mission_impact_source = "mission_tier_inferred"
    elif mission_tier in ("sandbox", "internal"):
        deployer_mission = "degraded"
        mission_impact_source = "mission_tier_inferred"
    else:
        deployer_mission = "mef_failure" if c_score >= 5 else ("mef_support_crippled" if c_score >= 3 else "degraded")
        mission_impact_source = "carver_c_inferred"

    deployer_hi = evaluate_human_impact(deployer_safety, deployer_mission)
    _log(
        "SSVC",
        "SSVC-HI-COMPOSITE",
        f"CERT/CC human_impact_1_0_0(SI={deployer_safety}, MI={deployer_mission}) -> HI={deployer_hi}",
        f"HI={deployer_hi}",
        "certcc",
    )

    if ssvc_role == "deployer":
        ssvc_provenance: Dict[str, str] = {
            "exploitation_source": exploitation_source,
            "exposure_source": exposure_source,
            "automatable_source": automatable_source,
            "safety_impact_source": safety_impact_source,
            "mission_impact_source": mission_impact_source,
            "human_impact_source": "certcc_human_impact_1_0_0",
        }
    else:
        ssvc_provenance = {
            "exploitation_source": exploitation_source,
            "automatable_source": automatable_source,
            "technical_impact_source": technical_impact_source,
            "mission_wellbeing_source": mission_wellbeing_source,
        }

    ssvc_inputs = SSVCInputs(
        exploitation=ssvc_exp,
        automatable=ssvc_auto,
        technical_impact=ssvc_tech,
        mission_wellbeing=ssvc_miss,
        role=ssvc_role,
        exposure=deployer_exp,
        safety_impact=deployer_safety,
        mission_impact=deployer_mission,
        human_impact=deployer_hi,
        input_provenance=ssvc_provenance,
    )

    # --- 9. UNIFIED Δt / ρ / λ_A / η OODA METRICS ---
    ooda = compute_ooda_metrics(
        mt_score=mt_score,
        tau_d_minutes=tau_d_minutes_eff,
        accessibility=a_score,
        vulnerability=v_score,
        recognizability=rz_score,
        in_kev=effective_kev,
        kev_ransomware=effective_ransomware,
        has_poc=effective_poc,
        contact_observed=effective_contact,
        clock_origin=effective_clock_origin,
        exploit_maturity=cvss_parsed.exploit_maturity,
        epss=effective_epss,
        eta=eff_eta,
        telemetry_confidence=tel.telemetry_confidence,
    )

    tempo = MitigationTempo(
        score=mt_score,
        est_80pct_minutes=int(round(tau_d_minutes_eff)) if float(tau_d_minutes_eff).is_integer() else round(tau_d_minutes_eff, 1),
        guardrail_type=guardrail_type,
        recommended_80pct_action=cwe_prof.fast_guardrail_hint,
        matched_guardrails=tuple(matched_guards),
        eta=eff_eta,
        evidence_level=resolved_evidence,
        evidence_ref=eff_evidence_ref,
        evidence_provenance=resolved_evidence_provenance,
    )
    carver_score = CarverVScore(
        criticality=c_score,
        accessibility=a_score,
        recuperability=r_score,
        vulnerability=v_score,
        effect=e_score,
        recognizability=rz_score,
        mitigation_tempo=tempo,
        ssvc_inputs=ssvc_inputs,
        ooda=ooda,
    )

    standalone_vec, mt_overlay = format_mt_overlay(
        cvss_parsed,
        mt_score,
        mode=mt_overlay_mode,
        compat_cvss_version=compat_cvss_version,
    )

    rationale = {
        axis: "; ".join(f"{e.signal} [{e.effect}]" for e in entries)
        for axis, entries in audit.items()
    }
    config_applied: Optional[Dict[str, Any]] = (
        {"source_path": cfg.source_path, "overrides": cfg.active_overrides()}
        if cfg.source_path
        else None
    )

    return AutoAssessment(
        repo=tel,
        cwe=cwe_prof,
        cvss=cvss_parsed,
        carver_v=carver_score,
        standalone_cvss_with_mt=standalone_vec,
        mt_overlay=mt_overlay,
        mt_overlay_mode=mt_overlay_mode,
        asset_archetype=archetype,
        advisory=advisory,
        audit_trail=audit,
        rationale=rationale,
        extra_factors={
            "cve": advisory.cve_id if advisory else cve,
            "ghsa": advisory.ghsa_id if advisory else ghsa,
            "vrt": vrt_prof.to_dict() if vrt_prof else None,
            "package": package,
            "subpath": subpath,
            "asset_type": asset_type,
            "exposure": exposure,
            "mission_tier": mission_tier,
            "data_sensitivity": data_sensitivity,
            "epss": effective_epss,
            "epss_percentile": effective_epss_pct,
            "in_kev": effective_kev,
            "kev_ransomware": effective_ransomware,
            "has_poc": effective_poc,
            "contact_observed": effective_contact,
            "clock_origin": effective_clock_origin,
            "has_waf_or_flag": has_waf_or_flag,
            "ssvc_role": ssvc_role,
            "safety_impact": safety_impact,
            "ssvc_exposure": ssvc_exposure,
            "mission_impact": mission_impact,
            "strict_ssvc": strict_ssvc,
            "mt_evidence_level": resolved_evidence,
            "mt_evidence_ref": eff_evidence_ref,
            "eta": eff_eta,
            "tau_d_override_minutes": eff_tau_d_override,
            "config_source": cfg.source_path,
            "offline": offline,
        },
        config_applied=config_applied,
    )
