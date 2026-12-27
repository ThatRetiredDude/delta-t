# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 ThatRetiredDude
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Δt (delta-t) — Defender vs. Attacker Time Margin & CARVER-V/MT core package."""

from ._version import __version__
from .batch import BatchAssessment, assess_batch_report, parse_scanner_report
from .calculator import AutoAssessment, assess_vulnerability
from .code_inspector import CodeInspection, inspect_local_codebase
from .config import DeltaTConfig, load_delta_t_config
from .cvss import ParsedCVSS, format_mt_overlay, parse_cvss, strip_mt_token
from .cwe import CWEProfile, catalog_size, get_cwe_profile
from .fusion import (
    CandidateChain,
    EscalationEvent,
    FusionLedger,
    FusionRunResult,
    IngestResult,
    TargetHierarchy,
    classify_chain_roles,
    default_fusion_db_path,
    discover_candidate_chains,
    load_dotenv,
    normalize_target_hierarchy,
    parse_advisory_markdown,
    prompt_llm_credentials_interactive,
    render_red_escalation_banner,
)
from .intel import AdvisoryIntel, RegistryTelemetry, enrich_advisory, fetch_epss_batch, load_kev_index
from .model import (
    AuditEntry,
    CERTCC_DEPLOYER_TABLE,
    CERTCC_HUMAN_IMPACT_TABLE,
    CISA_SSVC_TABLE,
    CLOCK_ORIGIN_VALUES,
    CarverVScore,
    DEPLOYER_MISSION_IMPACTS,
    MT_EVIDENCE_LEVELS,
    MT_TAU_D_MINUTES,
    MitigationTempo,
    OODATempoMetrics,
    SSVCInputs,
    SSVC_COORDINATOR_EQUIVALENT,
    SSVC_DECISION_RANK,
    compute_ooda_metrics,
    evaluate_human_impact,
    evaluate_manual,
    normalize_clock_origin,
    normalize_mission_impact,
    normalize_safety_impact,
)
from .repo_intel import RepoTelemetry, collect_repo_telemetry
from .sarif import assessment_to_sarif, assessments_to_sarif
from .vex import OPENVEX_CONTEXT, assessments_to_openvex
from .vrt import VRTProfile, list_vrt_ids, resolve_vrt

__all__ = [
    "__version__",
    "AuditEntry",
    "AutoAssessment",
    "AdvisoryIntel",
    "BatchAssessment",
    "CERTCC_DEPLOYER_TABLE",
    "CERTCC_HUMAN_IMPACT_TABLE",
    "CISA_SSVC_TABLE",
    "CLOCK_ORIGIN_VALUES",
    "DEPLOYER_MISSION_IMPACTS",
    "DeltaTConfig",
    "MT_EVIDENCE_LEVELS",
    "SSVC_COORDINATOR_EQUIVALENT",
    "SSVC_DECISION_RANK",
    "evaluate_human_impact",
    "CandidateChain",
    "CarverVScore",
    "CodeInspection",
    "CWEProfile",
    "EscalationEvent",
    "FusionLedger",
    "FusionRunResult",
    "IngestResult",
    "MT_TAU_D_MINUTES",
    "MitigationTempo",
    "OODATempoMetrics",
    "OPENVEX_CONTEXT",
    "ParsedCVSS",
    "RegistryTelemetry",
    "RepoTelemetry",
    "SSVCInputs",
    "TargetHierarchy",
    "VRTProfile",
    "assess_batch_report",
    "assess_vulnerability",
    "assessment_to_sarif",
    "assessments_to_openvex",
    "assessments_to_sarif",
    "catalog_size",
    "classify_chain_roles",
    "collect_repo_telemetry",
    "compute_ooda_metrics",
    "default_fusion_db_path",
    "discover_candidate_chains",
    "enrich_advisory",
    "evaluate_manual",
    "fetch_epss_batch",
    "format_mt_overlay",
    "get_cwe_profile",
    "inspect_local_codebase",
    "list_vrt_ids",
    "load_delta_t_config",
    "load_dotenv",
    "load_kev_index",
    "normalize_clock_origin",
    "normalize_mission_impact",
    "normalize_safety_impact",
    "normalize_target_hierarchy",
    "parse_advisory_markdown",
    "parse_cvss",
    "parse_scanner_report",
    "prompt_llm_credentials_interactive",
    "render_red_escalation_banner",
    "resolve_vrt",
    "strip_mt_token",
]
