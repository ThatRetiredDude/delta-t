"""Bugcrowd Vulnerability Rating Taxonomy (VRT) P1-P5 & variant resolver (zero-dep stdlib).

Allows bug-bounty and pentest workflows to pass `--vrt P1..P5` or an official
Bugcrowd VRT category/variant identifier (e.g. `server_side_injection.sql_injection`,
`broken_access_control.idor`, `server_side_request_forgery_ssrf`) when no CVE exists yet.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Dict, List, Optional, Tuple


@dataclass(frozen=True)
class VRTProfile:
    vrt_id: str
    name: str
    priority: int               # 1..5 (P1 = Critical .. P5 = Informational)
    default_cwe: str
    default_cvss_v31: str
    default_cvss_v40: str
    baseline_epss: float
    default_has_poc: bool

    @property
    def tier(self) -> str:
        return f"P{self.priority}"

    def to_dict(self) -> Dict[str, object]:
        return {
            "vrt_id": self.vrt_id,
            "name": self.name,
            "priority": self.priority,
            "tier": self.tier,
            "default_cwe": self.default_cwe,
            "default_cvss_v31": self.default_cvss_v31,
            "default_cvss_v40": self.default_cvss_v40,
        }


def _v(
    vrt_id: str,
    name: str,
    prio: int,
    cwe: str,
    v31: str,
    v40: str,
    epss: Optional[float] = None,
    poc: Optional[bool] = None,
) -> Tuple[str, VRTProfile]:
    default_epss = {1: 0.15, 2: 0.04, 3: 0.008, 4: 0.002, 5: 0.0005}[prio]
    return (
        vrt_id,
        VRTProfile(
            vrt_id=vrt_id,
            name=name,
            priority=prio,
            default_cwe=cwe,
            default_cvss_v31=v31,
            default_cvss_v40=v40,
            baseline_epss=default_epss if epss is None else epss,
            default_has_poc=(prio == 1) if poc is None else poc,
        ),
    )


_TIER_PROFILES: Dict[int, VRTProfile] = {
    1: VRTProfile(
        "p1",
        "Bugcrowd VRT P1 (Critical Technical Impact)",
        1,
        "CWE-94",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        0.15,
        True,
    ),
    2: VRTProfile(
        "p2",
        "Bugcrowd VRT P2 (High Technical Impact)",
        2,
        "CWE-285",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        0.04,
        False,
    ),
    3: VRTProfile(
        "p3",
        "Bugcrowd VRT P3 (Medium Technical Impact)",
        3,
        "CWE-79",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
        0.008,
        False,
    ),
    4: VRTProfile(
        "p4",
        "Bugcrowd VRT P4 (Low Technical Impact)",
        4,
        "CWE-601",
        "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
        "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
        0.002,
        False,
    ),
    5: VRTProfile(
        "p5",
        "Bugcrowd VRT P5 (Informational / Defense-in-Depth)",
        5,
        "CWE-693",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
        0.0005,
        False,
    ),
}

_VRT_CATALOG: Dict[str, VRTProfile] = dict([
    # P1 Critical
    _v("server_side_injection.remote_code_execution_rce", "Server-Side Injection > Remote Code Execution (RCE)", 1, "CWE-78",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
    _v("server_side_injection.sql_injection", "Server-Side Injection > SQL Injection", 1, "CWE-89",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
    _v("server_side_injection.command_injection", "Server-Side Injection > Command Injection", 1, "CWE-78",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
    _v("server_side_injection.ssti", "Server-Side Injection > Server-Side Template Injection (SSTI)", 1, "CWE-1336",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
    _v("insecure_deserialization", "Insecure Deserialization", 1, "CWE-502",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
    _v("server_side_request_forgery_ssrf.internal_high_impact", "SSRF > Internal High Impact (Cloud Metadata / Pivot)", 1, "CWE-918",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N"),
    _v("broken_authentication_and_session_management.authentication_bypass", "Broken Auth > Authentication Bypass", 1, "CWE-287",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"),
    _v("xml_external_entity_injection_xxe", "XML External Entity Injection (XXE)", 1, "CWE-611",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:H/SC:N/SI:N/SA:N"),
    _v("sensitive_data_exposure.hardcoded_secrets", "Sensitive Data Exposure > Hardcoded Credentials / Keys", 1, "CWE-798",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"),

    # P2 High
    _v("broken_access_control.idor", "Broken Access Control > Insecure Direct Object Reference (IDOR)", 2, "CWE-639",
       "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"),
    _v("broken_access_control.privilege_escalation", "Broken Access Control > Privilege Escalation", 2, "CWE-269",
       "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
    _v("cross_site_scripting_xss.stored", "Cross-Site Scripting (XSS) > Stored", 2, "CWE-79",
       "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:H/VI:L/VA:N/SC:L/SI:L/SA:N"),
    _v("server_side_injection.file_inclusion_path_traversal", "Server-Side Injection > Path Traversal", 2, "CWE-22",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"),
    _v("server_side_injection.http_request_smuggling", "Server-Side Injection > HTTP Request Smuggling", 2, "CWE-444",
       "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N",
       "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:L/SI:L/SA:N"),
    _v("server_side_request_forgery_ssrf", "Server-Side Request Forgery (SSRF)", 2, "CWE-918",
       "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"),

    # P3 Medium
    _v("cross_site_scripting_xss.reflected", "Cross-Site Scripting (XSS) > Reflected", 3, "CWE-79",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N"),
    _v("cross_site_request_forgery_csrf", "Cross-Site Request Forgery (CSRF)", 3, "CWE-352",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N"),
    _v("application_level_denial_of_service_dos", "Application-Level Denial of Service (DoS)", 3, "CWE-400",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"),
    _v("broken_authentication_and_session_management.session_fixation", "Broken Auth > Session Fixation", 3, "CWE-384",
       "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N",
       "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:A/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N"),
    _v("server_security_misconfiguration.misconfigured_cors", "Server Security Misconfiguration > Misconfigured CORS", 3, "CWE-346",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"),

    # P4 Low
    _v("unvalidated_redirects_and_forwards.open_redirect", "Unvalidated Redirects and Forwards > Open Redirect", 4, "CWE-601",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N"),
    _v("clickjacking", "Clickjacking / UI Redressing", 4, "CWE-1021",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N"),
    _v("sensitive_data_exposure.visible_detailed_error_page", "Sensitive Data Exposure > Visible Detailed Error Page", 4, "CWE-209",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"),
    _v("csv_injection", "CSV / Formula Injection", 4, "CWE-1236",
       "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:N",
       "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:A/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"),

    # P5 Informational
    _v("lack_of_binary_hardening", "Lack of Binary Hardening", 5, "CWE-693",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"),
    _v("server_security_misconfiguration.missing_security_headers", "Server Security Misconfiguration > Missing Security Headers", 5, "CWE-693",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"),
    _v("broken_authentication_and_session_management.no_password_policy", "Broken Auth > Weak / Missing Password Policy", 5, "CWE-521",
       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"),
])

_ALIASES: Dict[str, str] = {
    "rce": "server_side_injection.remote_code_execution_rce",
    "sqli": "server_side_injection.sql_injection",
    "sql_injection": "server_side_injection.sql_injection",
    "cmdi": "server_side_injection.command_injection",
    "command_injection": "server_side_injection.command_injection",
    "ssti": "server_side_injection.ssti",
    "deserialization": "insecure_deserialization",
    "ssrf": "server_side_request_forgery_ssrf",
    "ssrf_internal": "server_side_request_forgery_ssrf.internal_high_impact",
    "auth_bypass": "broken_authentication_and_session_management.authentication_bypass",
    "xxe": "xml_external_entity_injection_xxe",
    "hardcoded_secrets": "sensitive_data_exposure.hardcoded_secrets",
    "idor": "broken_access_control.idor",
    "privesc": "broken_access_control.privilege_escalation",
    "stored_xss": "cross_site_scripting_xss.stored",
    "path_traversal": "server_side_injection.file_inclusion_path_traversal",
    "request_smuggling": "server_side_injection.http_request_smuggling",
    "reflected_xss": "cross_site_scripting_xss.reflected",
    "xss": "cross_site_scripting_xss.reflected",
    "csrf": "cross_site_request_forgery_csrf",
    "dos": "application_level_denial_of_service_dos",
    "session_fixation": "broken_authentication_and_session_management.session_fixation",
    "cors": "server_security_misconfiguration.misconfigured_cors",
    "open_redirect": "unvalidated_redirects_and_forwards.open_redirect",
}


def resolve_vrt(vrt_input: str) -> VRTProfile:
    """Resolve a Bugcrowd VRT priority tier ('P1'..'P5') or VRT ID/alias into a VRTProfile."""
    raw = (vrt_input or "").strip()
    if not raw:
        raise ValueError("Empty --vrt value; expected 'P1'..'P5' or a Bugcrowd VRT identifier (e.g. 'idor', 'sqli').")

    norm = raw.lower()
    if norm.startswith("vrt:"):
        norm = norm[4:].strip()

    m_tier = re.fullmatch(r"p?([1-5])", norm)
    if m_tier:
        return _TIER_PROFILES[int(m_tier.group(1))]

    # Normalize hyphens/spaces to underscores inside dot-separated segments
    norm_id = ".".join(re.sub(r"[-\s]+", "_", seg.strip()) for seg in norm.split(".") if seg.strip())
    if norm_id in _VRT_CATALOG:
        return _VRT_CATALOG[norm_id]
    if norm_id in _ALIASES:
        return _VRT_CATALOG[_ALIASES[norm_id]]

    # Suffix match (e.g. "sql_injection" or "open_redirect") or prefix match
    for key, prof in _VRT_CATALOG.items():
        if key.endswith(f".{norm_id}") or key.startswith(f"{norm_id}."):
            return prof

    valid_examples = "P1..P5, rce, sqli, ssrf, idor, stored_xss, reflected_xss, csrf, open_redirect, clickjacking"
    raise ValueError(f"Unrecognized Bugcrowd VRT identifier {vrt_input!r} (examples: {valid_examples})")


def list_vrt_ids() -> List[str]:
    return ["P1", "P2", "P3", "P4", "P5"] + sorted(_VRT_CATALOG.keys())
