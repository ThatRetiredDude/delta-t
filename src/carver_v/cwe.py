"""CWE taxonomy knowledge base mapping CWE IDs to CARVER-V & 80%-mitigation priors."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Dict


@dataclass(frozen=True)
class CWEProfile:
    cwe_id: str
    name: str
    family: str
    recuperability_floor: int      # 1-5: How irreversible is compromise (exfil/key-leak/RCE = 4-5)
    weaponization_prior: int       # 1-5: How easily agents turn discovery into working exploit
    recognizability_prior: int     # 1-5: How fast scanners/LLM agents detect this pattern
    effect_floor: int              # 1-5: Lateral pivot / blast potential
    fast_guardrail_hint: str       # Concrete 80% mitigation strategy


_PROFILES: Dict[int, CWEProfile] = {
    78: CWEProfile("CWE-78", "OS Command Injection", "injection-rce", 5, 5, 5, 5,
                   "Clamp shell invocation to parameterized execve/argument array or block route via WAF/feature-flag"),
    77: CWEProfile("CWE-77", "Command Injection", "injection-rce", 5, 5, 5, 5,
                   "Eliminate shell interpolation; enforce strict allowlist filter at ingress"),
    94: CWEProfile("CWE-94", "Code Injection", "injection-rce", 5, 5, 5, 5,
                   "Disable dynamic eval/exec path or gate endpoint behind emergency feature flag"),
    502: CWEProfile("CWE-502", "Deserialization of Untrusted Data", "injection-rce", 5, 5, 4, 5,
                    "Switch parser to safe JSON/schema-only loader or reject untrusted serialized payloads at edge"),
    89: CWEProfile("CWE-89", "SQL Injection", "data-exfil", 5, 5, 5, 4,
                   "Bind query parameters immediately or deploy WAF SQLi rule + read-only DB role clamp"),
    918: CWEProfile("CWE-918", "Server-Side Request Forgery (SSRF)", "pivot-cloud", 5, 5, 4, 5,
                    "Block RFC1918/link-local/IMDS (169.254.169.254) in outbound HTTP dialer & enforce IMDSv2"),
    798: CWEProfile("CWE-798", "Use of Hard-coded Credentials", "secrets-auth", 5, 5, 5, 5,
                    "Revoke/rotate exposed credential immediately; Secrets rotation beats code refactor tempo"),
    287: CWEProfile("CWE-287", "Improper Authentication", "secrets-auth", 4, 5, 4, 5,
                    "Enforce upstream auth middleware / gateway policy on exposed route before refactoring auth logic"),
    306: CWEProfile("CWE-306", "Missing Authentication for Critical Function", "secrets-auth", 5, 5, 5, 5,
                    "Gate unauthenticated route behind gateway JWT/mTLS policy or disable route immediately"),
    862: CWEProfile("CWE-862", "Missing Authorization", "authz", 4, 4, 4, 4,
                    "Add deny-by-default tenant/role guard middleware at router layer"),
    863: CWEProfile("CWE-863", "Incorrect Authorization", "authz", 4, 4, 3, 4,
                    "Enforce strict object-ownership check in shared authorization decorator"),
    639: CWEProfile("CWE-639", "Authorization Bypass Through User-Controlled Key (IDOR)", "authz", 4, 5, 4, 3,
                    "Scope DB lookup by authenticated session tenant_id rather than request parameter alone"),
    22: CWEProfile("CWE-22", "Path Traversal", "filesystem", 4, 5, 5, 4,
                   "Canonicalize path with realpath() and assert prefix inside base directory"),
    434: CWEProfile("CWE-434", "Unrestricted Upload of File with Dangerous Type", "injection-rce", 5, 4, 4, 5,
                    "Move uploads to non-executable object storage bucket with strict Content-Disposition"),
    79: CWEProfile("CWE-79", "Cross-site Scripting (XSS)", "client-web", 3, 4, 5, 3,
                   "Deploy strict Content-Security-Policy (CSP) + context-aware output encoding"),
    352: CWEProfile("CWE-352", "Cross-Site Request Forgery (CSRF)", "client-web", 3, 4, 4, 3,
                    "Set SameSite=Lax/Strict cookies and require anti-CSRF header on state-changing routes"),
    787: CWEProfile("CWE-787", "Out-of-bounds Write", "memory-safety", 4, 3, 3, 4,
                    "Insert explicit bounds assertion / length clamp ahead of buffer write"),
    416: CWEProfile("CWE-416", "Use After Free", "memory-safety", 4, 3, 3, 4,
                    "Zero pointer / isolate unsafe path behind hardened allocator or feature toggle"),
    125: CWEProfile("CWE-125", "Out-of-bounds Read", "memory-safety", 4, 3, 3, 3,
                    "Add explicit index/length guard prior to slice/buffer read"),
    200: CWEProfile("CWE-200", "Exposure of Sensitive Information", "data-exfil", 5, 4, 4, 3,
                    "Strip sensitive fields at serializer/egress filter and rotate any leaked tokens"),
    327: CWEProfile("CWE-327", "Use of a Broken or Risky Cryptographic Algorithm", "crypto", 4, 2, 5, 3,
                    "Disable weak cipher suite in TLS/crypto config and re-issue affected tokens"),
    400: CWEProfile("CWE-400", "Uncontrolled Resource Consumption (DoS)", "availability", 1, 4, 4, 2,
                    "Apply edge rate-limit, payload size cap, and execution timeout"),
    1333: CWEProfile("CWE-1333", "Inefficient Regular Expression Complexity (ReDoS)", "availability", 1, 4, 5, 2,
                     "Cap input string length ahead of regex evaluation or switch to linear-time engine"),
}


def get_cwe_profile(cwe_input: str) -> CWEProfile:
    """Normalize 'CWE-89', '89', or unknown CWEs into a deterministic CWEProfile."""
    if not cwe_input:
        return CWEProfile(
            "CWE-UNKNOWN",
            "Unspecified Weakness",
            "generic",
            3,
            3,
            3,
            3,
            "Deploy edge guardrail / feature-flag clamp on affected code path while preparing full fix",
        )
    match = re.search(r"(\d+)", str(cwe_input))
    if not match:
        return CWEProfile(
            str(cwe_input).upper(),
            "Unrecognized Weakness Identifier",
            "generic",
            3,
            3,
            3,
            3,
            "Deploy edge guardrail / feature-flag clamp on affected code path while preparing full fix",
        )
    num = int(match.group(1))
    if num in _PROFILES:
        return _PROFILES[num]
    return CWEProfile(
        f"CWE-{num}",
        f"CWE-{num} (Standard Heuristic Profile)",
        "generic",
        3,
        3,
        3,
        3,
        "Gate vulnerable code path via input validation clamp, IAM restriction, or edge filter",
    )
