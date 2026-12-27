# SPDX-License-Identifier: Apache-2.0
"""Target hierarchy normalization, advisory Markdown parsing, chain-role classification & Pass-1 catalyst discovery."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union
import urllib.parse

from ..cvss import ParsedCVSS, parse_cvss
from ..cwe import CWEProfile, _extract_cwe_numbers, get_cwe_profile
from .http_security import (
    _MAX_ADVISORY_BYTES,
    _detect_git_remote_owner_repo,
    _slug,
)

_UI4_ORDER = {"N": 0, "P": 1, "A": 2}
_UI3_ORDER = {"N": 0, "R": 1}
_CIA_ORDER = {"N": 0, "L": 1, "H": 2, "S": 3}


SSVC_RANK: Dict[str, int] = {
    "TRACK": 1, "DEFER": 1,
    "TRACK*": 2, "SCHEDULED": 2,
    "ATTEND": 3, "OUT-OF-CYCLE": 3,
    "ACT": 4, "IMMEDIATE": 4,
}
TEMPO_RANK: Dict[str, int] = {"INSIDE": 1, "CONTESTED": 2, "BEHIND": 3}

# Chain Role Taxonomy
ROLE_ENTRY_PIVOT = "ENTRY_PIVOT"
ROLE_GUARD_BYPASS = "GUARD_BYPASS"
ROLE_CREDENTIAL_LEAK = "CREDENTIAL_LEAK"
ROLE_TERMINAL_SINK = "TERMINAL_SINK"

_ENTRY_PIVOT_CWES: Set[int] = {
    79, 80, 93, 113, 290, 346, 348, 352, 441, 444, 601, 610, 918, 942, 1385,
}
_GUARD_BYPASS_CWES: Set[int] = {
    22, 23, 24, 35, 36, 59, 61, 73, 178, 184, 264, 276, 280, 281, 284, 285,
    287, 288, 294, 295, 303, 305, 306, 345, 347, 354, 358, 362, 367, 420,
    425, 436, 472, 602, 636, 639, 648, 668, 670, 693, 697, 706, 732, 807,
    862, 863, 926, 1220, 1390,
}
_CREDENTIAL_LEAK_CWES: Set[int] = {
    200, 201, 209, 212, 256, 259, 311, 312, 319, 320, 321, 359, 497, 522,
    532, 538, 539, 552, 591, 798, 922, 1188, 1392,
}
_TERMINAL_SINK_CWES: Set[int] = {
    15, 74, 77, 78, 88, 89, 90, 91, 94, 95, 96, 98, 119, 120, 121, 122, 124,
    129, 131, 134, 190, 250, 266, 269, 271, 272, 273, 415, 416, 426, 427,
    428, 434, 470, 489, 494, 502, 506, 611, 680, 749, 787, 788, 822, 824,
    825, 829, 843, 912, 913, 915, 917, 943, 1321, 1336,
}
_AMPLIFIABLE_DOS_SINK_CWES: Set[int] = {
    130, 400, 407, 409, 674, 770, 789, 835, 1333,
}

# Directed Catalyst Transitions: (upstream_role, downstream_role) -> (rule_id, human_label)
CATALYST_TRANSITIONS: Dict[Tuple[str, str], Tuple[str, str]] = {
    (ROLE_ENTRY_PIVOT, ROLE_CREDENTIAL_LEAK): (
        "CHAIN-PIVOT-TO-LEAK",
        "Network/Origin Entry Pivot drives Credential or Secret Disclosure",
    ),
    (ROLE_ENTRY_PIVOT, ROLE_TERMINAL_SINK): (
        "CHAIN-PIVOT-TO-SINK",
        "Network/Origin Entry Pivot bridges into Execution, PrivEsc, or Resource Sink",
    ),
    (ROLE_ENTRY_PIVOT, ROLE_GUARD_BYPASS): (
        "CHAIN-PIVOT-TO-BYPASS",
        "Network/Origin Entry Pivot unlocks AuthZ, Path, or Trust-Boundary Bypass",
    ),
    (ROLE_CREDENTIAL_LEAK, ROLE_TERMINAL_SINK): (
        "CHAIN-LEAK-TO-SINK",
        "Disclosed Credentials/Tokens authenticate Privileged Execution or PrivEsc Sink",
    ),
    (ROLE_CREDENTIAL_LEAK, ROLE_GUARD_BYPASS): (
        "CHAIN-LEAK-TO-BYPASS",
        "Disclosed Credentials/State defeat Downstream Access or Signature Guard",
    ),
    (ROLE_GUARD_BYPASS, ROLE_TERMINAL_SINK): (
        "CHAIN-BYPASS-TO-SINK",
        "Trust/Sandbox/AuthZ Bypass unlocks Privileged Execution, File Write, or PrivEsc Sink",
    ),
    (ROLE_GUARD_BYPASS, ROLE_CREDENTIAL_LEAK): (
        "CHAIN-BYPASS-TO-LEAK",
        "Trust/Path/Symlink Bypass exposes Confined Credentials or Privileged State",
    ),
    (ROLE_GUARD_BYPASS, ROLE_GUARD_BYPASS): (
        "CHAIN-MULTI-BYPASS",
        "Multi-Stage Guard/Sandbox Bypass crosses Nested Isolation Boundaries",
    ),
}

_AV_ORDER = {"N": 0, "A": 1, "L": 2, "P": 3}
_PR_ORDER = {"N": 0, "L": 1, "H": 2}


@dataclass(frozen=True)
class TargetHierarchy:
    company: str
    app: str
    repo: str
    surface: str

    def scope_value(self, scope_level: str) -> str:
        if scope_level == "company":
            return self.company
        if scope_level == "app":
            return f"{self.company}/{self.app}"
        if scope_level == "repo":
            return self.repo
        if scope_level == "surface":
            return f"{self.repo}:{self.surface}"
        raise ValueError(f"Unsupported scope_level: {scope_level!r}")

    def to_dict(self) -> Dict[str, str]:
        return {
            "company": self.company,
            "app": self.app,
            "repo": self.repo,
            "surface": self.surface,
        }


def normalize_target_hierarchy(
    repo_target: str,
    *,
    company: Optional[str] = None,
    app: Optional[str] = None,
    surface: Optional[str] = None,
) -> TargetHierarchy:
    """Normalize a GitHub repo, URL, HTTP endpoint, or local checkout into (company, app, repo, surface)."""
    raw = repo_target.strip()
    inferred_company: Optional[str] = None
    inferred_repo: Optional[str] = None
    inferred_surface: Optional[str] = None

    p = Path(raw)
    if p.exists():
        remote = _detect_git_remote_owner_repo(p)
        if remote:
            inferred_company, rname = remote
            inferred_repo = f"{inferred_company}/{rname}"
        else:
            rname = _slug(p.resolve().name)
            p_parent = _slug(p.resolve().parent.name)
            inferred_company = p_parent if p_parent not in ("", "repos", "scratch", "src", "tmp") else "local"
            inferred_repo = f"{inferred_company}/{rname}"
    elif raw.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(raw)
        host = (parsed.hostname or "unknown").lower()
        path_parts = [seg for seg in (parsed.path or "").split("/") if seg]
        if host in ("github.com", "gitlab.com", "bitbucket.org") and len(path_parts) >= 2:
            inferred_company = _slug(path_parts[0])
            rname = _slug(re.sub(r"\.git$", "", path_parts[1]))
            inferred_repo = f"{inferred_company}/{rname}"
            if len(path_parts) > 2:
                inferred_surface = "/" + "/".join(path_parts[2:])
        else:
            host_labels = host.split(".")
            inferred_company = _slug(host_labels[-2] if len(host_labels) >= 2 else host)
            inferred_repo = host
            if parsed.path and parsed.path != "/":
                inferred_surface = parsed.path
    elif "/" in raw and not raw.startswith("."):
        parts = [seg for seg in raw.split("/") if seg]
        inferred_company = _slug(parts[0])
        rname = _slug(parts[1]) if len(parts) >= 2 else _slug(parts[0])
        inferred_repo = f"{inferred_company}/{rname}"
        if len(parts) > 2:
            inferred_surface = "/".join(parts[2:])
    else:
        inferred_company = "local"
        inferred_repo = f"local/{_slug(raw)}"

    final_company = _slug(company) if company else (inferred_company or "local")
    final_repo = inferred_repo or f"{final_company}/{_slug(raw)}"
    if company and "/" in final_repo and not inferred_repo.startswith(("http",)):
        # Keep repo slug stable while honoring explicit company grouping
        pass
    repo_leaf = final_repo.split("/")[-1]
    final_app = _slug(app) if app else repo_leaf
    final_surface = (surface.strip() if surface else (inferred_surface or "*")) or "*"
    return TargetHierarchy(
        company=final_company,
        app=final_app,
        repo=final_repo,
        surface=final_surface,
    )


def classify_chain_roles(
    cwe_input: Union[str, Sequence[str], None],
    cvss: ParsedCVSS,
    cwe_profile: Optional[CWEProfile] = None,
) -> List[str]:
    """Deterministically classify a finding into 1+ exploit chain roles from CWE + CVSS."""
    nums = set(_extract_cwe_numbers(cwe_input))
    prof = cwe_profile or get_cwe_profile(cwe_input)
    roles: List[str] = []

    if (nums & _ENTRY_PIVOT_CWES) or prof.family == "pivot-cloud":
        roles.append(ROLE_ENTRY_PIVOT)
    elif prof.family == "client-web" and not (nums & {117, 451, 1021, 1236}):
        roles.append(ROLE_ENTRY_PIVOT)

    if (nums & _GUARD_BYPASS_CWES) or prof.family in ("authz", "filesystem", "concurrency"):
        roles.append(ROLE_GUARD_BYPASS)

    if (nums & _CREDENTIAL_LEAK_CWES) or (
        prof.family == "data-exfil"
        and cvss.conf_impact == "H"
        and cvss.integ_impact in (None, "N", "L")
    ):
        roles.append(ROLE_CREDENTIAL_LEAK)

    if (
        (nums & _TERMINAL_SINK_CWES)
        or prof.family in ("injection-rce", "supply-chain", "memory-safety")
        or (cvss.integ_impact == "H" and cvss.conf_impact == "H" and ROLE_ENTRY_PIVOT not in roles)
    ):
        roles.append(ROLE_TERMINAL_SINK)
    elif nums & _AMPLIFIABLE_DOS_SINK_CWES:
        roles.append(ROLE_TERMINAL_SINK)

    # Fallback heuristic from CVSS metrics when CWE is generic/uncataloged
    if not roles:
        if cvss.integ_impact == "H":
            roles.append(ROLE_TERMINAL_SINK)
        elif cvss.conf_impact == "H":
            roles.append(ROLE_CREDENTIAL_LEAK)
        elif cvss.scope_changed or cvss.subsequent_any:
            roles.append(ROLE_ENTRY_PIVOT)
        else:
            roles.append(ROLE_GUARD_BYPASS)

    return roles


@dataclass
class ParsedAdvisoryDoc:
    external_ref: Optional[str]
    title: str
    summary: str
    cwe: str
    cvss: Optional[str]
    vrt: Optional[str]
    repo_url: Optional[str]
    surface: Optional[str]
    stripped_chain_lines: int = 0


_CHAIN_HEADING_RE = re.compile(
    r"(?:Exploit\s+Chain|Compound\s+Impact|Chain\s+Analysis|Attack\s+Chain|Chaining)",
    re.I,
)
_CHAIN_INLINE_RE = re.compile(
    r"\b(?:Intra-Repo Chain|Cross-Repo Chain|CHAIN-[A-Z0-9-]+|Compound Severity)\b"
)


def parse_advisory_markdown(
    markdown_path: Union[str, Path],
    *,
    strip_chains: bool = False,
) -> ParsedAdvisoryDoc:
    """Parse a structured Markdown vulnerability advisory (with optional blind `--strip-chains` mode)."""
    path = Path(markdown_path)
    with path.open("rb") as fh:
        raw_bytes = fh.read(_MAX_ADVISORY_BYTES + 1)
    if len(raw_bytes) > _MAX_ADVISORY_BYTES:
        raise ValueError(f"Advisory file exceeds maximum allowed size ({_MAX_ADVISORY_BYTES} bytes): {path}")
    raw_text = raw_bytes.decode("utf-8", errors="replace")
    lines = raw_text.splitlines()

    kept_lines: List[str] = []
    stripped = 0
    in_chain_section = False
    chain_section_level = 6
    for line in lines:
        if strip_chains:
            # Linear O(n) heading detection (FUS-08 & FUS-13: zero ReDoS, handles H1-H6 + bold labels)
            l_stripped = line.lstrip()
            heading_level = 0
            if l_stripped.startswith("#"):
                hashes = len(l_stripped) - len(l_stripped.lstrip("#"))
                if 1 <= hashes <= 6 and (len(l_stripped) == hashes or l_stripped[hashes] in (" ", "\t")):
                    heading_level = hashes

            if heading_level > 0:
                heading_body = l_stripped[heading_level:].strip()
                if _CHAIN_HEADING_RE.search(heading_body):
                    in_chain_section = True
                    chain_section_level = heading_level
                    stripped += 1
                    continue
                if in_chain_section and heading_level <= chain_section_level:
                    in_chain_section = False
            elif in_chain_section:
                stripped += 1
                continue
            elif re.match(r"^\*\*\s*(?:Exploit\s+Chain|Compound\s+Impact|Chain\s+Analysis|Attack\s+Chain)\b", l_stripped, re.I):
                stripped += 1
                continue

            if _CHAIN_INLINE_RE.search(line):
                stripped += 1
                continue
        kept_lines.append(line)

    clean_text = "\n".join(kept_lines)

    # 1. Heading & ID
    ext_ref: Optional[str] = None
    title = path.stem
    for line in kept_lines:
        m_h = re.match(r"^#\s+(.+)$", line.strip())
        if m_h:
            heading = m_h.group(1).strip()
            m_id = re.match(r"^([A-Za-z]{1,4}\d+|CVE-\d{4}-\d+|GHSA-[a-z0-9-]+)\s*:\s*(.+)$", heading)
            if m_id:
                ext_ref = m_id.group(1).strip()
                title = m_id.group(2).strip()
            else:
                title = heading
            break
    if not ext_ref:
        parent_prefix = path.parent.name.split("-")[0]
        if re.match(r"^(?:[CHML]\d+|P[1-5])$", parent_prefix):
            ext_ref = parent_prefix

    # 2. CWEs
    cwe_matches: List[str] = []
    for line in kept_lines:
        if re.search(r"\bCWE\b", line, re.I):
            for cid in re.findall(r"CWE-\d+", line, re.I):
                up = cid.upper()
                if up not in cwe_matches:
                    cwe_matches.append(up)
    cwe_str = ",".join(cwe_matches) if cwe_matches else "CWE-UNKNOWN"

    # 3. CVSS vector
    m_cvss = re.search(r"(CVSS:(?:4\.0|3\.1|3\.0)/[A-Za-z0-9:/._-]+)", clean_text)
    cvss_str = m_cvss.group(1).rstrip("`).,; ") if m_cvss else None

    # 4. VRT tier
    vrt_str: Optional[str] = None
    m_vrt_line = re.search(r"\*\*VRT:\*\*\s*(.+)", clean_text)
    if m_vrt_line:
        m_p = re.search(r"\b(P[1-5])\b", m_vrt_line.group(1))
        if m_p:
            vrt_str = m_p.group(1)

    # 5. Repository URL
    repo_url: Optional[str] = None
    m_repo = re.search(r"\*\*Affected Repository:\*\*\s*(https?://[^\s)]+)", clean_text)
    if m_repo:
        repo_url = m_repo.group(1).strip()
    else:
        m_gh = re.search(r"(https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", clean_text)
        if m_gh:
            repo_url = m_gh.group(1)

    # 6. Surface / Affected Component or blob path
    surface: Optional[str] = None
    m_comp = re.search(r"\*\*Affected Component:\*\*\s*(.+)", clean_text)
    if m_comp:
        comp_raw = re.sub(r"`", "", m_comp.group(1)).strip()
        surface = comp_raw[:160]
    else:
        m_blob = re.search(r"/blob/[0-9a-f]{7,40}/([^\s)#]+)", clean_text)
        if m_blob:
            surface = m_blob.group(1)

    # 7. Concise summary extraction (Title Summary + Impact, chain-free)
    summary_chunks: List[str] = []
    cur_sec = ""
    for line in kept_lines:
        m_sec = re.match(r"^##\s+(.+)$", line.strip())
        if m_sec:
            cur_sec = m_sec.group(1).strip().lower()
            continue
        if any(k in cur_sec for k in ("title summary", "summary of findings", "impact")):
            s = line.strip()
            if s:
                summary_chunks.append(s)
    summary = " ".join(summary_chunks)[:1200] if summary_chunks else title

    return ParsedAdvisoryDoc(
        external_ref=ext_ref,
        title=title,
        summary=summary,
        cwe=cwe_str,
        cvss=cvss_str,
        vrt=vrt_str,
        repo_url=repo_url,
        surface=surface,
        stripped_chain_lines=stripped,
    )


def _to_cvss4_base_metrics(cvss: ParsedCVSS) -> Optional[Dict[str, str]]:
    """Project a CVSS v4.0 or v3.x ParsedCVSS onto canonical CVSS v4.0 11 base metrics."""
    if not cvss.metrics_known:
        return None
    if cvss.version == "4.0":
        return {k: cvss.metrics[k] for k in ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")}
    if cvss.version in ("3.0", "3.1"):
        m = cvss.metrics
        sc = "L" if m.get("S") == "C" else "N"
        if m.get("S") == "C" and m.get("C") == "H":
            sc = "H"
        si = "H" if (m.get("S") == "C" and m.get("I") == "H") else ("L" if m.get("S") == "C" else "N")
        sa = "H" if (m.get("S") == "C" and m.get("A") == "H") else ("L" if m.get("S") == "C" else "N")
        return {
            "AV": m["AV"],
            "AC": m["AC"],
            "AT": "P" if m["AC"] == "H" else "N",
            "PR": m["PR"],
            "UI": "P" if m["UI"] == "R" else "N",
            "VC": m["C"],
            "VI": m["I"],
            "VA": m["A"],
            "SC": sc,
            "SI": si,
            "SA": sa,
        }
    return None


def _max_cia(a: str, b: str) -> str:
    return a if _CIA_ORDER.get(a, 0) >= _CIA_ORDER.get(b, 0) else b


def _min_order(a: str, b: str, table: Dict[str, int]) -> str:
    return a if table.get(a, 99) <= table.get(b, 99) else b


def _max_order(a: str, b: str, table: Dict[str, int]) -> str:
    return a if table.get(a, 0) >= table.get(b, 0) else b


@dataclass
class SubmissionRecord:
    submission_id: str
    external_ref: Optional[str]
    company: str
    app: str
    repo: str
    repo_target: str
    surface: str
    title: str
    summary: str
    cwe_raw: str
    cvss_raw: Optional[str]
    vrt_raw: Optional[str]
    chain_roles: List[str]
    current_version: int
    active_report: Dict[str, Any]
    v1_report: Dict[str, Any]


@dataclass
class CandidateChain:
    chain_id: str
    scope_level: str
    scope_value: str
    upstream: SubmissionRecord
    downstream: SubmissionRecord
    upstream_role: str
    downstream_role: str
    rule_id: str
    rule_label: str
    compound_cwe: str
    compound_cvss_vector: str
    compound_cvss: ParsedCVSS
    deterministic_rationale: str
    preconditions_collapsed: List[str]
    verification_mode: str = "deterministic"
    llm_provider: Optional[str] = None
    confidence: float = 0.85
    attack_narrative: str = ""


_URL_OR_ORIGIN_PIVOT_CWES: Set[int] = {
    79, 80, 346, 352, 441, 444, 601, 610, 918, 942, 1385,
}


def _surface_tokens(rec: SubmissionRecord) -> Set[str]:
    """Extract normalized component/path stem tokens to detect module affinity vs disjoint SDK clients."""
    raw = f"{rec.surface} {rec.title}"
    stop = {
        "src", "lib", "pkg", "cmd", "internal", "core", "common", "utils", "helpers",
        "client", "server", "api", "app", "main", "index", "init", "test", "tests",
        "via", "and", "the", "for", "with", "from", "into", "missing", "improper",
        "unvalidated", "bypass", "bypasses", "arbitrary", "file", "files", "path",
    }
    toks = {
        t.lower()
        for t in re.findall(r"[A-Za-z][A-Za-z0-9_]{2,}", raw)
        if t.lower() not in stop
    }
    return toks


def _build_compound_cvss_vector(
    up_cvss: ParsedCVSS,
    down_cvss: ParsedCVSS,
    up_role: str,
    down_role: str,
    up_cwe_nums: Set[int],
    down_cwe_prof: CWEProfile,
) -> Tuple[Optional[str], List[str], List[str]]:
    """Mathematically compose upstream catalyst + downstream sink CVSS metrics without vibes.

    Returns (compound_vector, barrier_collapses, scope_propagations) keeping real barrier collapses
    strictly separate from post-hoc scope elevations so Low findings cannot hitchhike on SC/SI bumps.
    """
    barriers: List[str] = []
    propagations: List[str] = []

    # Anti-Gaming Invariant 1: A read-only filesystem/guard finding (VI:N / I:N) cannot directly drive
    # a write-dependent code/binary execution sink (e.g. CWE-426 untrusted search path / CWE-78 / CWE-94)
    up_is_readonly_fs = (
        up_role == ROLE_GUARD_BYPASS
        and bool(up_cwe_nums & {22, 23, 24, 35, 36, 59, 61, 73, 552})
        and up_cvss.integ_impact in (None, "N")
    )
    if up_is_readonly_fs and down_role == ROLE_TERMINAL_SINK:
        return None, barriers, propagations

    # Native CVSS v3.1 path when both inputs are v3.x
    if up_cvss.version in ("3.0", "3.1") and down_cvss.version in ("3.0", "3.1") and up_cvss.metrics_known and down_cvss.metrics_known:
        um, dm = up_cvss.metrics, down_cvss.metrics
        can_bridge_av = bool(up_cwe_nums & _URL_OR_ORIGIN_PIVOT_CWES) or (up_role == ROLE_ENTRY_PIVOT and um["AV"] == "N")
        av = _min_order(um["AV"], dm["AV"], _AV_ORDER) if can_bridge_av else dm["AV"]
        if av != dm["AV"]:
            barriers.append(f"AV:{dm['AV']}->{av} (bridged via {up_role})")
        pr = _min_order(um["PR"], dm["PR"], _PR_ORDER)
        if pr != dm["PR"]:
            barriers.append(f"PR:{dm['PR']}->{pr} (supplied via {up_role})")
        ac = "H" if (dm["AC"] == "H" and down_cwe_prof.family in ("memory-safety", "concurrency", "crypto")) else (
            "L" if (um["AC"] == "L" and bool(up_cwe_nums & _URL_OR_ORIGIN_PIVOT_CWES)) else dm["AC"]
        )
        if ac != dm["AC"]:
            barriers.append(f"AC:{dm['AC']}->{ac} (precondition satisfied by {up_role})")
        ui = _max_order(um["UI"], dm["UI"], _UI3_ORDER)
        c = _max_cia(um["C"], dm["C"])
        i = _max_cia(um["I"], dm["I"])
        a = _max_cia(um["A"], dm["A"])
        s = "C" if (
            um["S"] == "C"
            or dm["S"] == "C"
            or (barriers and ROLE_CREDENTIAL_LEAK in (up_role, down_role) and dm["C"] == "H")
            or (barriers and up_role == ROLE_GUARD_BYPASS and down_role == ROLE_TERMINAL_SINK and dm["I"] == "H")
        ) else "U"
        if s == "C" and dm["S"] == "U" and um["S"] == "U":
            propagations.append("S:U->C (cross-boundary chain pivot)")
        vec = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"
        return vec, barriers, propagations

    # Canonical CVSS v4.0 composition
    u4 = _to_cvss4_base_metrics(up_cvss)
    d4 = _to_cvss4_base_metrics(down_cvss)
    if not u4 or not d4:
        return None, barriers, propagations

    # Anti-Gaming Invariant 2: Only genuine remote network/origin pivots (SSRF, CSWSH, CORS, Open Redirect,
    # Missing Auth on remote listener) can bridge AV:L -> AV:N; an arbitrary HTTP header/CLI guard bug cannot.
    can_bridge_av = (
        u4["AV"] == "N"
        and (
            bool(up_cwe_nums & (_URL_OR_ORIGIN_PIVOT_CWES | {306, 287, 288}))
            or (up_role == ROLE_ENTRY_PIVOT and u4["VI"] == "H")
        )
    )
    av = _min_order(u4["AV"], d4["AV"], _AV_ORDER) if can_bridge_av else d4["AV"]
    if av != d4["AV"]:
        barriers.append(f"AV:{d4['AV']}->{av} (network/origin bridge via {up_role})")

    pr = _min_order(u4["PR"], d4["PR"], _PR_ORDER)
    if pr != d4["PR"]:
        barriers.append(f"PR:{d4['PR']}->{pr} (privilege/token satisfied via {up_role})")

    # Upstream catalyst collapses AT:P -> AT:N only when upstream has AT:N (and is not a Low AC:H outlier)
    # OR is an active URL/origin/SSRF redirector controlling the target endpoint
    can_satisfy_at = (u4["AT"] == "N" and u4["AC"] == "L") or bool(up_cwe_nums & _URL_OR_ORIGIN_PIVOT_CWES)
    if d4["AT"] == "P" and up_role in (ROLE_ENTRY_PIVOT, ROLE_GUARD_BYPASS, ROLE_CREDENTIAL_LEAK) and can_satisfy_at:
        at = "N"
    else:
        at = d4["AT"]
    if at != d4["AT"]:
        barriers.append(f"AT:{d4['AT']}->{at} (handoff precondition satisfied by {up_role})")

    if d4["AC"] == "H" and down_cwe_prof.family in ("memory-safety", "concurrency", "crypto"):
        ac = "H"
    elif d4["AC"] == "H" and can_satisfy_at and up_role in (ROLE_ENTRY_PIVOT, ROLE_GUARD_BYPASS) and u4["AC"] == "L":
        ac = "L"
    else:
        ac = d4["AC"]
    if ac != d4["AC"]:
        barriers.append(f"AC:{d4['AC']}->{ac}")

    # Both upstream trigger and downstream sink UI requirements apply unless upstream directly automates downstream
    ui = u4["UI"] if (up_role == ROLE_ENTRY_PIVOT and d4["UI"] == "N") else _max_order(u4["UI"], d4["UI"], _UI4_ORDER)

    vc = _max_cia(u4["VC"], d4["VC"])
    vi = _max_cia(u4["VI"], d4["VI"])
    va = _max_cia(u4["VA"], d4["VA"])
    sc = _max_cia(u4["SC"], d4["SC"])
    si = _max_cia(u4["SI"], d4["SI"])
    sa = _max_cia(u4["SA"], d4["SA"])

    # Cross-sphere propagation ONLY fires when a real barrier collapsed OR complementary High C + High I joined
    real_synergy = bool(barriers) or (
        (u4["VC"] == "H" and d4["VI"] == "H" and u4["VI"] != "H")
        or (u4["VI"] == "H" and d4["VC"] == "H" and u4["VC"] != "H")
    )
    if real_synergy:
        if (
            (up_role == ROLE_CREDENTIAL_LEAK and u4["VC"] == "H")
            or (down_role == ROLE_CREDENTIAL_LEAK and d4["VC"] == "H")
        ) and _CIA_ORDER[sc] < _CIA_ORDER["H"]:
            sc = "H"
            propagations.append("SC->H (harvested credentials pivot across trust boundary)")
        if (
            up_role == ROLE_GUARD_BYPASS
            and down_role in (ROLE_TERMINAL_SINK, ROLE_GUARD_BYPASS)
            and d4["VI"] == "H"
            and u4["VI"] == "H"
            and _CIA_ORDER[si] < _CIA_ORDER["H"]
        ):
            si = "H"
            propagations.append("SI->H (guard/sandbox escape propagates integrity impact to host/subsequent system)")

    vec = (
        f"CVSS:4.0/AV:{av}/AC:{ac}/AT:{at}/PR:{pr}/UI:{ui}/"
        f"VC:{vc}/VI:{vi}/VA:{va}/SC:{sc}/SI:{si}/SA:{sa}"
    )
    return vec, barriers, propagations


def discover_candidate_chains(
    records: Sequence[SubmissionRecord],
    *,
    scope_level: str,
    scope_value: str,
    only_involving_ids: Optional[Set[str]] = None,
) -> List[CandidateChain]:
    """Pass 1: 100% offline deterministic CWE Catalyst Graph chain discovery."""
    parsed_cache: Dict[str, Tuple[ParsedCVSS, CWEProfile, Set[int]]] = {}
    for rec in records:
        cvss_in = rec.cvss_raw or f"CBS:{rec.v1_report['inputs']['cvss']['base_score']}"
        pc = parse_cvss(cvss_in)
        cp = get_cwe_profile(rec.cwe_raw)
        cnums = set(_extract_cwe_numbers(rec.cwe_raw))
        parsed_cache[rec.submission_id] = (pc, cp, cnums)

    best_by_pair: Dict[Tuple[str, str], CandidateChain] = {}

    for up in records:
        up_cvss, up_prof, up_nums = parsed_cache[up.submission_id]
        for down in records:
            if up.submission_id == down.submission_id:
                continue
            if only_involving_ids and (
                up.submission_id not in only_involving_ids and down.submission_id not in only_involving_ids
            ):
                continue
            down_cvss, down_prof, down_nums = parsed_cache[down.submission_id]

            # Pure DoS sinks only chain when driven by an explicit ENTRY_PIVOT (e.g. SSRF/Authority redirect)
            down_is_pure_dos = bool(down_nums & _AMPLIFIABLE_DOS_SINK_CWES) and down_cvss.conf_impact in (None, "N") and down_cvss.integ_impact in (None, "N")

            for u_role in up.chain_roles:
                for d_role in down.chain_roles:
                    if (u_role, d_role) not in CATALYST_TRANSITIONS:
                        continue
                    if down_is_pure_dos and u_role != ROLE_ENTRY_PIVOT:
                        continue
                    # Prevent noisy GUARD_BYPASS -> GUARD_BYPASS self-family pairing unless complementary CIA/AV
                    if u_role == ROLE_GUARD_BYPASS and d_role == ROLE_GUARD_BYPASS:
                        complementary_cia = (
                            (up_cvss.integ_impact == "H" and down_cvss.conf_impact == "H")
                            or (up_cvss.conf_impact == "H" and down_cvss.integ_impact == "H")
                        )
                        complementary_av = (
                            up_cvss.attack_vector == "N" and down_cvss.attack_vector in ("L", "A")
                        )
                        if not (complementary_cia or complementary_av):
                            continue

                    # Prevent Low no-high-CIA hitchhikers (CVSS < 4.0) from free-riding EITHER upstream OR downstream
                    up_has_high_cia = "H" in (
                        up_cvss.conf_impact,
                        up_cvss.integ_impact,
                        up_cvss.avail_impact,
                    ) or up_cvss.subsequent_high
                    down_has_high_cia = "H" in (
                        down_cvss.conf_impact,
                        down_cvss.integ_impact,
                        down_cvss.avail_impact,
                    ) or down_cvss.subsequent_high
                    up_is_origin_pivot = bool(up_nums & _URL_OR_ORIGIN_PIVOT_CWES)

                    if up_cvss.effective_score < 4.0 and not up_has_high_cia and not up_is_origin_pivot:
                        continue
                    if down_cvss.effective_score < 4.0 and not down_has_high_cia and not (down_is_pure_dos and up_is_origin_pivot):
                        continue

                    rule_id, rule_label = CATALYST_TRANSITIONS[(u_role, d_role)]
                    comp_vec, barriers, propagations = _build_compound_cvss_vector(
                        up_cvss, down_cvss, u_role, d_role, up_nums, down_prof
                    )
                    if not comp_vec:
                        continue
                    comp_cvss = parse_cvss(comp_vec)
                    collapsed = barriers + propagations

                    # Anti-gaming synergy invariant:
                    # 1) Upstream MUST collapse a real precondition barrier (AV/PR/AT/AC) OR combine complementary High C + High I axes
                    #    (synthetic SC->H / SI->H alone can NEVER fabricate a chain!).
                    complementary_high_cia = (
                        (up_cvss.conf_impact == "H" and down_cvss.integ_impact == "H" and up_cvss.integ_impact != "H")
                        or (up_cvss.integ_impact == "H" and down_cvss.conf_impact == "H" and up_cvss.conf_impact != "H")
                    )
                    if not barriers and not complementary_high_cia:
                        continue
                    # 2) If either side is Low (< 4.0), require either shared component/surface tokens OR explicit URL/origin pivot collapsing >=2 barriers
                    if min(up_cvss.effective_score, down_cvss.effective_score) < 4.0:
                        shared_toks = _surface_tokens(up) & _surface_tokens(down)
                        if not shared_toks and len(barriers) < 2:
                            continue
                    # 3) Compound chain must strictly beat the maximum standalone finding, OR unlock a constrained high-CIA/SSRF sink via real barrier collapse
                    max_single = max(up_cvss.effective_score, down_cvss.effective_score)
                    unlocks_sink = bool(barriers) and (down_has_high_cia or bool(down_nums & _AMPLIFIABLE_DOS_SINK_CWES)) and comp_cvss.effective_score >= max_single - 0.1
                    if not (comp_cvss.effective_score > max_single or unlocks_sink):
                        continue

                    combined_cwes: List[str] = []
                    for raw_c in (up.cwe_raw, down.cwe_raw):
                        for n in _extract_cwe_numbers(raw_c):
                            tok = f"CWE-{n}"
                            if tok not in combined_cwes:
                                combined_cwes.append(tok)
                    comp_cwe_str = ",".join(combined_cwes) if combined_cwes else up.cwe_raw

                    digest = hashlib.sha256(
                        f"{scope_level}:{scope_value}:{up.submission_id}->{down.submission_id}".encode("utf-8")
                    ).hexdigest()[:8].upper()
                    chain_id = f"CHAIN-{digest}"

                    collapse_txt = "; ".join(collapsed) if collapsed else "complementary CIA impact composition"
                    rationale = (
                        f"[{rule_id}] {up.submission_id} ({u_role}: {up.cwe_raw}, CVSS {up_cvss.effective_score}) "
                        f"──► {down.submission_id} ({d_role}: {down.cwe_raw}, CVSS {down_cvss.effective_score}) | "
                        f"{collapse_txt} => Compound {comp_vec} ({comp_cvss.effective_score})"
                    )

                    cand = CandidateChain(
                        chain_id=chain_id,
                        scope_level=scope_level,
                        scope_value=scope_value,
                        upstream=up,
                        downstream=down,
                        upstream_role=u_role,
                        downstream_role=d_role,
                        rule_id=rule_id,
                        rule_label=rule_label,
                        compound_cwe=comp_cwe_str,
                        compound_cvss_vector=comp_vec,
                        compound_cvss=comp_cvss,
                        deterministic_rationale=rationale,
                        preconditions_collapsed=collapsed,
                        attack_narrative=rationale,
                    )

                    pair_key = tuple(sorted((up.submission_id, down.submission_id)))
                    prev = best_by_pair.get(pair_key)
                    if prev is None or (
                        cand.compound_cvss.effective_score,
                        len(cand.preconditions_collapsed),
                    ) > (
                        prev.compound_cvss.effective_score,
                        len(prev.preconditions_collapsed),
                    ):
                        best_by_pair[pair_key] = cand

    ranked = sorted(
        best_by_pair.values(),
        key=lambda c: (c.compound_cvss.effective_score, len(c.preconditions_collapsed)),
        reverse=True,
    )
    return ranked
