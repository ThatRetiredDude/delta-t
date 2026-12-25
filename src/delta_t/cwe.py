"""Expanded CWE taxonomy knowledge base with multi-CWE composition & guardrail feasibility classes."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Dict, Iterable, List, Sequence, Tuple, Union


# Guardrail primitive classes that can legitimately deliver an 80% containment guardrail:
#   "edge-waf"         : WAF / reverse proxy / API gateway request filtering
#   "gateway-auth"     : Upstream gateway JWT/mTLS/OIDC/route-block enforcement
#   "feature-flag"     : Runtime kill-switch / feature toggle disabling affected path
#   "iam-egress"       : Outbound egress policy / IMDSv2 / IAM least-privilege clamp
#   "secret-rotation"  : Immediate credential/key/token revocation & rotation
#   "app-middleware"   : Centralized router/serializer/middleware guard
#   "rate-limit"       : Edge rate limiting / payload size cap / timeout
#   "code-rebuild-only": Requires source patch & recompile/redeploy; WAF cannot reliably contain

@dataclass(frozen=True)
class CWEProfile:
    cwe_id: str
    name: str
    family: str
    recuperability_floor: int             # 1-5: Irreversibility of compromise (5 = key burn / exfil)
    weaponization_prior: int              # 1-5: Ease of machine-speed exploitation
    recognizability_prior: int            # 1-5: Speed of scanner/LLM discovery
    effect_floor: int                     # 1-5: Lateral pivot / blast floor
    guardrail_classes: Tuple[str, ...]    # Which containment mechanisms actually work for this CWE
    fast_guardrail_hint: str              # Concrete 80% mitigation strategy
    member_cwes: Tuple[str, ...] = ()     # Populated for multi-CWE composites

    @property
    def is_edge_mitigable(self) -> bool:
        return bool(set(self.guardrail_classes) & {"edge-waf", "gateway-auth", "rate-limit"})

    @property
    def is_availability_only(self) -> bool:
        return self.family == "availability"


def _p(
    num: int,
    name: str,
    family: str,
    r: int,
    v: int,
    rz: int,
    e: int,
    guards: Tuple[str, ...],
    hint: str,
) -> Tuple[int, CWEProfile]:
    cid = f"CWE-{num}"
    return num, CWEProfile(cid, name, family, r, v, rz, e, guards, hint, (cid,))


_PROFILES: Dict[int, CWEProfile] = dict([
    # --- Injection & RCE ---
    _p(78, "OS Command Injection", "injection-rce", 5, 5, 5, 5,
       ("edge-waf", "feature-flag", "app-middleware"),
       "Clamp shell invocation to execve argument array or block route via WAF / feature-flag kill switch"),
    _p(77, "Command Injection", "injection-rce", 5, 5, 5, 5,
       ("edge-waf", "feature-flag", "app-middleware"),
       "Eliminate shell interpolation; enforce strict allowlist filter at ingress or feature-flag route off"),
    _p(74, "Improper Neutralization of Special Elements in Output (Injection)", "injection-rce", 4, 4, 4, 4,
       ("edge-waf", "app-middleware", "feature-flag"),
       "Apply strict input allowlist filter at ingress / middleware ahead of downstream interpreter"),
    _p(94, "Code Injection", "injection-rce", 5, 5, 5, 5,
       ("edge-waf", "feature-flag", "app-middleware"),
       "Disable dynamic eval/exec path behind emergency feature flag or edge route block"),
    _p(95, "Eval Injection", "injection-rce", 5, 5, 5, 5,
       ("edge-waf", "feature-flag"),
       "Kill dynamic eval route via feature flag; replace with safe expression parser"),
    _p(96, "Static Code Injection", "injection-rce", 5, 4, 4, 5,
       ("feature-flag", "app-middleware"),
       "Lock template/code-gen endpoint behind feature flag and read-only filesystem"),
    _p(917, "Expression Language Injection (EL / OGNL / JNDI)", "injection-rce", 5, 5, 5, 5,
       ("edge-waf", "feature-flag", "iam-egress"),
       "Deploy WAF EL/JNDI payload block + outbound egress deny + disable expression evaluation lookup flag"),
    _p(1336, "Server-Side Template Injection (SSTI)", "injection-rce", 5, 5, 4, 5,
       ("edge-waf", "feature-flag", "app-middleware"),
       "Disable user-controlled template rendering via feature flag or sandboxed template engine"),
    _p(502, "Deserialization of Untrusted Data", "injection-rce", 5, 5, 4, 5,
       ("edge-waf", "feature-flag", "app-middleware"),
       "Reject untrusted serialized content-types at edge / feature-flag endpoint off; switch to safe JSON schema"),
    _p(434, "Unrestricted Upload of File with Dangerous Type", "injection-rce", 5, 4, 4, 5,
       ("edge-waf", "feature-flag", "app-middleware"),
       "Enforce strict MIME/extension allowlist at gateway and isolate uploads in non-executable object storage"),
    _p(98, "PHP Remote File Inclusion", "injection-rce", 5, 5, 5, 5,
       ("edge-waf", "iam-egress", "feature-flag"),
       "Disable allow_url_include and block remote file parameters at WAF/gateway"),
    _p(427, "Uncontrolled Search Path Element", "injection-rce", 4, 3, 3, 4,
       ("code-rebuild-only",),
       "Pin absolute trusted search paths and restrict write permissions on load directories"),
    _p(494, "Download of Code Without Integrity Check", "supply-chain", 5, 4, 4, 5,
       ("iam-egress", "feature-flag"),
       "Pin cryptographic digest/signature verification and restrict outbound artifact egress"),
    _p(506, "Embedded Malicious Code", "supply-chain", 5, 4, 4, 5,
       ("code-rebuild-only",),
       "Quarantine compromised build artifacts/packages immediately, revoke signing credentials, and rebuild from verified clean source"),

    # --- Data & Query Injection / XXE ---
    _p(89, "SQL Injection", "data-exfil", 5, 5, 5, 4,
       ("edge-waf", "app-middleware", "feature-flag"),
       "Bind query parameters immediately or deploy WAF SQLi rule + read-only DB role clamp"),
    _p(90, "LDAP Injection", "data-exfil", 4, 4, 4, 4,
       ("edge-waf", "app-middleware"),
       "Escape LDAP filter metacharacters in middleware and filter LDAP payloads at ingress"),
    _p(943, "NoSQL / Data Query Logic Injection", "data-exfil", 5, 4, 4, 4,
       ("edge-waf", "app-middleware", "feature-flag"),
       "Reject operator keys ($ne/$where) in JSON middleware schema validator"),
    _p(611, "Improper Restriction of XML External Entity Reference (XXE)", "data-exfil", 5, 5, 5, 4,
       ("edge-waf", "feature-flag", "iam-egress"),
       "Block DOCTYPE/ENTITY payloads at WAF, disable DTDs in XML parser, and restrict outbound egress"),
    _p(200, "Exposure of Sensitive Information", "data-exfil", 5, 4, 4, 3,
       ("app-middleware", "feature-flag", "secret-rotation"),
       "Strip sensitive fields at egress/serializer middleware and rotate any exposed tokens"),
    _p(532, "Insertion of Sensitive Information into Log File", "data-exfil", 4, 3, 4, 3,
       ("app-middleware", "secret-rotation"),
       "Deploy log scrubbing filter on structured logger and rotate leaked secrets"),
    _p(312, "Cleartext Storage of Sensitive Information", "data-exfil", 5, 3, 4, 3,
       ("secret-rotation", "code-rebuild-only"),
       "Enable envelope encryption/KMS storage, purge cleartext records, and rotate exposed credentials"),
    _p(319, "Cleartext Transmission of Sensitive Information", "data-exfil", 4, 3, 4, 3,
       ("gateway-auth", "edge-waf"),
       "Enforce HTTPS/TLS 1.3 redirect and HSTS at ingress gateway immediately"),

    # --- Cloud Pivot & SSRF ---
    _p(918, "Server-Side Request Forgery (SSRF)", "pivot-cloud", 5, 5, 4, 5,
       ("iam-egress", "feature-flag", "app-middleware"),
       "Block RFC1918/link-local/IMDS (169.254.169.254) in egress firewall/dialer & enforce IMDSv2"),
    _p(601, "URL Redirection to Untrusted Site (Open Redirect)", "client-web", 2, 4, 5, 2,
       ("edge-waf", "app-middleware"),
       "Enforce strict allowlist of relative/trusted redirect hosts in gateway or router middleware"),

    # --- Secrets, Authentication & Authorization ---
    _p(798, "Use of Hard-coded Credentials", "secrets-auth", 5, 5, 5, 5,
       ("secret-rotation", "gateway-auth"),
       "Revoke and rotate exposed credential immediately; credential rotation outpaces code refactor"),
    _p(287, "Improper Authentication", "secrets-auth", 4, 5, 4, 5,
       ("gateway-auth", "feature-flag", "app-middleware"),
       "Enforce upstream gateway JWT/mTLS/SSO policy on exposed route before refactoring auth logic"),
    _p(288, "Authentication Bypass Using an Alternate Path", "secrets-auth", 5, 5, 4, 5,
       ("gateway-auth", "edge-waf", "feature-flag"),
       "Block alternate/debug path at ingress gateway and enforce unified upstream auth middleware"),
    _p(290, "Authentication Bypass by Spoofing", "secrets-auth", 4, 4, 4, 4,
       ("gateway-auth", "app-middleware"),
       "Strip untrusted forwarded identity headers at ingress proxy and require signed mTLS/JWT"),
    _p(306, "Missing Authentication for Critical Function", "secrets-auth", 5, 5, 5, 5,
       ("gateway-auth", "edge-waf", "feature-flag"),
       "Gate unauthenticated route behind gateway JWT/mTLS policy or disable route via feature flag"),
    _p(307, "Improper Restriction of Excessive Authentication Attempts", "secrets-auth", 3, 4, 5, 3,
       ("rate-limit", "edge-waf"),
       "Deploy edge rate-limiting / IP throttling and lockout policy on auth endpoint"),
    _p(347, "Improper Verification of Cryptographic Signature", "secrets-auth", 5, 4, 4, 5,
       ("gateway-auth", "app-middleware", "feature-flag"),
       "Reject unsigned/alg:none tokens at gateway JWKS verifier and pin allowed signature algorithms"),
    _p(295, "Improper Certificate Validation", "secrets-auth", 4, 3, 4, 4,
       ("code-rebuild-only", "iam-egress"),
       "Re-enable strict TLS chain/hostname verification and restrict egress to pinned trust store"),
    _p(384, "Session Fixation", "secrets-auth", 4, 4, 4, 3,
       ("app-middleware", "gateway-auth"),
       "Regenerate session identifier on privilege boundary in shared auth middleware"),
    _p(613, "Insufficient Session Expiration", "secrets-auth", 3, 3, 4, 3,
       ("gateway-auth", "app-middleware"),
       "Lower token/session TTL at IdP/gateway and revoke active sessions"),
    _p(862, "Missing Authorization", "authz", 4, 4, 4, 4,
       ("gateway-auth", "app-middleware", "feature-flag"),
       "Add deny-by-default tenant/role guard middleware or gateway route policy"),
    _p(863, "Incorrect Authorization", "authz", 4, 4, 3, 4,
       ("app-middleware", "feature-flag"),
       "Enforce strict object-ownership check in shared authorization decorator or gate route via flag"),
    _p(284, "Improper Access Control", "authz", 4, 4, 4, 4,
       ("gateway-auth", "app-middleware", "feature-flag"),
       "Apply deny-by-default policy rule at gateway or central RBAC middleware"),
    _p(269, "Improper Privilege Management", "authz", 5, 4, 3, 5,
       ("iam-egress", "app-middleware", "code-rebuild-only"),
       "Clamp IAM/RBAC role permissions to least privilege and disable privilege-elevation path"),
    _p(276, "Incorrect Default Permissions", "authz", 4, 4, 4, 4,
       ("iam-egress", "app-middleware"),
       "Tighten file/bucket/IAM ACLs immediately via IaC/policy clamp"),
    _p(639, "Authorization Bypass Through User-Controlled Key (IDOR)", "authz", 4, 5, 4, 3,
       ("app-middleware", "feature-flag"),
       "Scope DB lookup by authenticated session tenant_id in shared data-access guard"),
    _p(732, "Incorrect Permission Assignment for Critical Resource", "authz", 4, 4, 4, 4,
       ("iam-egress",),
       "Restrict resource ACL/chmod/IAM policy to owner/service principal immediately"),

    # --- Filesystem & Path ---
    _p(22, "Path Traversal", "filesystem", 4, 5, 5, 4,
       ("edge-waf", "app-middleware", "feature-flag"),
       "Block traversal sequences at WAF and canonicalize path with realpath() inside base directory"),
    _p(23, "Relative Path Traversal", "filesystem", 4, 5, 5, 4,
       ("edge-waf", "app-middleware"),
       "Reject '..' path segments at ingress and enforce canonical prefix check"),
    _p(59, "Improper Link Resolution Before File Access (Symlink)", "filesystem", 4, 3, 3, 4,
       ("code-rebuild-only",),
       "Open files with O_NOFOLLOW / safe root-confined descriptors and restrict writeable dirs"),

    # --- Client-Side & Web Protocol ---
    _p(79, "Cross-site Scripting (XSS)", "client-web", 3, 4, 5, 3,
       ("edge-waf", "app-middleware"),
       "Deploy strict Content-Security-Policy (CSP) header at edge + context-aware output encoding"),
    _p(352, "Cross-Site Request Forgery (CSRF)", "client-web", 3, 4, 4, 3,
       ("edge-waf", "app-middleware"),
       "Enforce SameSite=Lax/Strict cookies and anti-CSRF header check at gateway/middleware"),
    _p(444, "HTTP Request Smuggling", "client-web", 4, 4, 4, 5,
       ("edge-waf", "gateway-auth"),
       "Enforce strict HTTP/1.1 framing normalization or HTTP/2 end-to-end at ingress proxy"),
    _p(1321, "Improperly Controlled Modification of Object Prototype Attributes (Prototype Pollution)", "injection-rce", 4, 4, 4, 4,
       ("edge-waf", "app-middleware", "feature-flag"),
       "Strip __proto__/constructor/prototype keys in ingress JSON validator middleware"),
    _p(20, "Improper Input Validation", "input-validation", 3, 4, 4, 3,
       ("edge-waf", "app-middleware", "rate-limit"),
       "Enforce strict JSON/request schema validation and length/type bounds at ingress middleware"),

    # --- Memory Safety & Low-Level ---
    _p(787, "Out-of-bounds Write", "memory-safety", 4, 3, 3, 4,
       ("code-rebuild-only", "feature-flag"),
       "Insert explicit bounds assertion / length clamp ahead of buffer write or disable parser path via flag"),
    _p(416, "Use After Free", "memory-safety", 4, 3, 3, 4,
       ("code-rebuild-only", "feature-flag"),
       "Isolate unsafe path behind feature toggle / hardened allocator while shipping memory-safe fix"),
    _p(125, "Out-of-bounds Read", "memory-safety", 4, 3, 3, 3,
       ("code-rebuild-only", "feature-flag"),
       "Add explicit index/length guard prior to slice/buffer read"),
    _p(119, "Improper Restriction of Operations within Bounds of a Memory Buffer", "memory-safety", 4, 3, 3, 4,
       ("code-rebuild-only", "feature-flag"),
       "Enforce strict payload size cap / bounds check and recompile with ASLR/CFI/stack protector"),
    _p(120, "Buffer Copy without Checking Size of Input (Classic Buffer Overflow)", "memory-safety", 4, 4, 4, 4,
       ("code-rebuild-only", "rate-limit"),
       "Cap input length upstream if network-exposed and replace unbounded copy with bounded length API"),
    _p(190, "Integer Overflow or Wraparound", "memory-safety", 4, 3, 3, 4,
       ("code-rebuild-only", "feature-flag"),
       "Add checked-arithmetic / upper-bound clamp on untrusted numeric dimensions before allocation"),
    _p(476, "NULL Pointer Dereference", "availability", 1, 3, 4, 2,
       ("rate-limit", "code-rebuild-only"),
       "Guard nullable pointer dereference and ensure worker supervisor auto-restarts crashed tasks"),
    _p(843, "Access of Resource Using Incompatible Type (Type Confusion)", "memory-safety", 4, 3, 3, 4,
       ("code-rebuild-only", "feature-flag"),
       "Disable vulnerable parser/feature path via toggle and enforce strict runtime type validation"),

    # --- Concurrency & Logic ---
    _p(362, "Concurrent Execution using Shared Resource with Improper Synchronization (Race Condition)", "concurrency", 4, 3, 3, 4,
       ("rate-limit", "feature-flag", "code-rebuild-only"),
       "Serialize critical state transition with idempotency lock / edge concurrency cap"),
    _p(367, "Time-of-check Time-of-use (TOCTOU) Race Condition", "concurrency", 4, 3, 3, 4,
       ("code-rebuild-only", "feature-flag"),
       "Switch to atomic handle/transaction operations and gate concurrent access"),

    # --- Cryptography ---
    _p(327, "Use of a Broken or Risky Cryptographic Algorithm", "crypto", 4, 2, 5, 3,
       ("code-rebuild-only", "secret-rotation"),
       "Disable weak cipher suite in TLS/crypto config and re-issue affected tokens/keys"),
    _p(328, "Use of Weak Hash", "crypto", 4, 3, 5, 3,
       ("code-rebuild-only", "secret-rotation"),
       "Migrate password/signature hash to Argon2id/SHA-256+ and force credential rotation"),
    _p(330, "Use of Insufficiently Random Values", "crypto", 4, 3, 4, 4,
       ("code-rebuild-only", "secret-rotation"),
       "Switch token generator to CSPRNG and invalidate previously issued predictable tokens"),

    # --- Availability / Resource Exhaustion ---
    _p(400, "Uncontrolled Resource Consumption (DoS)", "availability", 1, 4, 4, 2,
       ("rate-limit", "edge-waf", "app-middleware"),
       "Apply edge rate-limit, payload size cap, and execution timeout"),
    _p(770, "Allocation of Resources Without Limits or Throttling", "availability", 1, 4, 4, 2,
       ("rate-limit", "edge-waf", "app-middleware"),
       "Enforce per-tenant quota, request body limit, and edge rate limiting"),
    _p(1333, "Inefficient Regular Expression Complexity (ReDoS)", "availability", 1, 4, 5, 2,
       ("rate-limit", "edge-waf", "app-middleware"),
       "Cap input string length ahead of regex evaluation at edge/middleware or switch to linear-time regex"),
    _p(674, "Uncontrolled Recursion", "availability", 1, 4, 4, 2,
       ("rate-limit", "edge-waf", "app-middleware"),
       "Enforce max JSON/AST nesting depth limit at ingress parser"),
])


def _extract_cwe_numbers(cwe_input: Union[str, Sequence[str], None]) -> List[int]:
    if not cwe_input:
        return []
    raw_items: Iterable[str] = [cwe_input] if isinstance(cwe_input, str) else cwe_input
    seen: List[int] = []
    for item in raw_items:
        for token in re.split(r"[\s,;]+", str(item).strip()):
            if not token:
                continue
            m = re.search(r"(\d+)", token)
            if m:
                num = int(m.group(1))
                if num not in seen:
                    seen.append(num)
    return seen


def get_cwe_profile(cwe_input: Union[str, Sequence[str], None]) -> CWEProfile:
    """Resolve one or more CWE identifiers into a deterministic single or composite CWEProfile."""
    nums = _extract_cwe_numbers(cwe_input)
    if not nums:
        return CWEProfile(
            "CWE-UNKNOWN",
            "Unspecified Weakness",
            "generic",
            3,
            3,
            3,
            3,
            ("feature-flag", "app-middleware"),
            "Gate vulnerable code path via feature-flag, input validation clamp, or IAM restriction",
            (),
        )

    resolved: List[CWEProfile] = []
    cataloged: List[CWEProfile] = []
    for num in nums:
        if num in _PROFILES:
            prof = _PROFILES[num]
            resolved.append(prof)
            cataloged.append(prof)
        else:
            cid = f"CWE-{num}"
            resolved.append(
                CWEProfile(
                    cid,
                    f"{cid} (Standard Heuristic Profile)",
                    "generic",
                    3,
                    3,
                    3,
                    3,
                    ("feature-flag", "app-middleware"),
                    "Gate vulnerable code path via input validation clamp, IAM restriction, or feature toggle",
                    (cid,),
                )
            )

    if len(resolved) == 1:
        return resolved[0]

    # Multi-CWE composition: prefer cataloged CWE profiles over uncataloged generic fallbacks (RT-12)
    scoring_pool = cataloged if cataloged else resolved
    primary = max(
        scoring_pool,
        key=lambda p: (p.recuperability_floor + p.weaponization_prior + p.effect_floor, p.recognizability_prior),
    )
    # Guardrails: intersect across scoring_pool if non-empty, else take primary's guardrail classes
    common_guards = set(scoring_pool[0].guardrail_classes)
    for prof in scoring_pool[1:]:
        common_guards &= set(prof.guardrail_classes)
    guards = tuple(sorted(common_guards)) if common_guards else primary.guardrail_classes

    return CWEProfile(
        cwe_id=primary.cwe_id,
        name=f"{primary.name} (+{len(resolved) - 1} related)",
        family=primary.family,
        recuperability_floor=max(p.recuperability_floor for p in scoring_pool),
        weaponization_prior=max(p.weaponization_prior for p in scoring_pool),
        recognizability_prior=max(p.recognizability_prior for p in scoring_pool),
        effect_floor=max(p.effect_floor for p in scoring_pool),
        guardrail_classes=guards,
        fast_guardrail_hint=primary.fast_guardrail_hint,
        member_cwes=tuple(p.cwe_id for p in resolved),
    )


def catalog_size() -> int:
    return len(_PROFILES)
