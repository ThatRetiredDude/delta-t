"""CARVER-V + Mitigation Tempo (CARVER-V/MT) core package."""

from .model import CarverVScore, MitigationTempo, evaluate_manual
from .cvss import ParsedCVSS, parse_cvss
from .cwe import CWEProfile, get_cwe_profile
from .repo_intel import RepoTelemetry, collect_repo_telemetry
from .calculator import AutoAssessment, assess_vulnerability

__version__ = "0.1.0"
__all__ = [
    "CarverVScore",
    "MitigationTempo",
    "ParsedCVSS",
    "parse_cvss",
    "CWEProfile",
    "get_cwe_profile",
    "RepoTelemetry",
    "collect_repo_telemetry",
    "AutoAssessment",
    "assess_vulnerability",
    "evaluate_manual",
]
