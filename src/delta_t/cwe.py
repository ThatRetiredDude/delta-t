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

    # --- Extended KEV, MITRE Top 25 & Bugcrowd VRT Coverage (0.3.0) ---
    # Memory Safety & Pointer/Buffer Corruption
    _p(121, "Stack-based Buffer Overflow", "memory-safety", 4, 4, 3, 5,
       ("code-rebuild-only", "feature-flag"),
       "Cap untrusted input frame size at ingress and rebuild with stack canaries / bounds checks"),
    _p(122, "Heap-based Buffer Overflow", "memory-safety", 4, 4, 3, 5,
       ("code-rebuild-only", "feature-flag"),
       "Clamp allocation/copy length ahead of heap write or disable parser path via feature flag"),
    _p(124, "Buffer Underwrite ('Buffer Underflow')", "memory-safety", 4, 3, 3, 4,
       ("code-rebuild-only", "feature-flag"),
       "Guard negative/underflow indices prior to buffer write and rebuild"),
    _p(126, "Buffer Over-read", "memory-safety", 4, 3, 3, 3,
       ("code-rebuild-only", "feature-flag"),
       "Enforce explicit slice/read length bounds prior to memory copy"),
    _p(129, "Improper Validation of Array Index", "memory-safety", 4, 3, 3, 4,
       ("code-rebuild-only", "feature-flag"),
       "Add explicit non-negative upper-bound array index validation"),
    _p(131, "Incorrect Calculation of Buffer Size", "memory-safety", 4, 3, 3, 4,
       ("code-rebuild-only", "feature-flag"),
       "Use checked size multiplication before allocation and redeploy patched binary"),
    _p(134, "Use of Externally-Controlled Format String", "injection-rce", 5, 4, 4, 5,
       ("code-rebuild-only", "edge-waf", "feature-flag"),
       "Block format specifiers (%n/%s/%x) at ingress and pass constant format literal"),
    _p(191, "Integer Underflow (Wrap or Wraparound)", "memory-safety", 4, 3, 3, 4,
       ("code-rebuild-only", "feature-flag"),
       "Enforce checked subtraction / minimum floor before size calculation"),
    _p(193, "Off-by-one Error", "memory-safety", 4, 3, 3, 4,
       ("code-rebuild-only", "feature-flag"),
       "Fix boundary comparison (< vs <=) and rebuild"),
    _p(415, "Double Free", "memory-safety", 4, 4, 3, 4,
       ("code-rebuild-only", "feature-flag"),
       "Disable affected parser/feature toggle and patch ownership lifecycle to prevent duplicate free"),
    _p(788, "Access of Memory Location After End of Buffer", "memory-safety", 4, 3, 3, 4,
       ("code-rebuild-only", "feature-flag"),
       "Add explicit buffer end boundary check and redeploy"),
    _p(822, "Untrusted Pointer Dereference", "memory-safety", 4, 3, 3, 4,
       ("code-rebuild-only", "feature-flag"),
       "Eliminate user-influenced pointer offsets and rebuild"),
    _p(824, "Access of Uninitialized Pointer", "memory-safety", 4, 3, 3, 4,
       ("code-rebuild-only", "feature-flag"),
       "Zero-initialize pointer storage on declaration/allocation and rebuild"),
    _p(825, "Expired Pointer Dereference", "memory-safety", 4, 3, 3, 4,
       ("code-rebuild-only", "feature-flag"),
       "Nullify handles after release and isolate unsafe path via feature flag"),
    _p(908, "Use of Uninitialized Resource", "memory-safety", 3, 3, 3, 3,
       ("code-rebuild-only", "feature-flag"),
       "Zero-initialize structs/buffers before read or serialization"),

    # Injection, Reflection, Dynamic Code & Supply Chain
    _p(88, "Improper Neutralization of Argument Delimiters in a Command ('Argument Injection')", "injection-rce", 5, 5, 4, 5,
       ("edge-waf", "app-middleware", "feature-flag"),
       "Prepend '--' end-of-options delimiter, reject leading '-' args in middleware, or gate route via flag"),
    _p(91, "XML Injection (aka Blind XPath Injection)", "data-exfil", 4, 4, 4, 4,
       ("edge-waf", "app-middleware", "feature-flag"),
       "Parameterize XPath/XML queries and filter XPath metacharacters at WAF/middleware"),
    _p(93, "Improper Neutralization of CRLF Sequences ('CRLF Injection')", "client-web", 3, 4, 5, 3,
       ("edge-waf", "app-middleware"),
       "Strip CR/LF characters from header and redirect values at ingress proxy"),
    _p(113, "Improper Neutralization of CRLF Sequences in HTTP Headers ('HTTP Response Splitting')", "client-web", 3, 4, 5, 4,
       ("edge-waf", "gateway-auth", "app-middleware"),
       "Enforce strict HTTP header value sanitization at reverse proxy / framework middleware"),
    _p(116, "Improper Encoding or Escaping of Output", "client-web", 3, 3, 4, 3,
       ("edge-waf", "app-middleware"),
       "Apply context-aware output encoding and strict CSP header at ingress"),
    _p(158, "Improper Neutralization of Null Byte or NUL Character", "input-validation", 4, 4, 4, 4,
       ("edge-waf", "app-middleware"),
       "Reject embedded NUL (%00 / \\x00) bytes at WAF and ingress validator"),
    _p(470, "Use of Externally-Controlled Input to Select Classes or Code ('Unsafe Reflection')", "injection-rce", 5, 5, 4, 5,
       ("edge-waf", "app-middleware", "feature-flag"),
       "Enforce strict class/handler allowlist in dispatcher middleware or disable route via feature flag"),
    _p(749, "Exposed Dangerous Method or Function", "injection-rce", 5, 5, 4, 5,
       ("gateway-auth", "edge-waf", "feature-flag"),
       "Block administrative/debug RPC method at API gateway or kill-switch via feature flag"),
    _p(829, "Inclusion of Functionality from Untrusted Control Sphere", "supply-chain", 5, 4, 4, 5,
       ("iam-egress", "edge-waf", "feature-flag"),
       "Enforce SRI hashes / strict CSP script-src and block untrusted external origins"),
    _p(912, "Hidden Functionality (Backdoor)", "supply-chain", 5, 5, 3, 5,
       ("code-rebuild-only", "iam-egress"),
       "Isolate host egress immediately, quarantine artifact, rotate secrets, and rebuild from audited source"),
    _p(913, "Improper Control of Dynamically-Managed Code Resources", "injection-rce", 5, 4, 4, 5,
       ("feature-flag", "app-middleware"),
       "Disable dynamic code/module loading path via feature flag"),
    _p(1236, "Improper Neutralization of Formula Elements in a CSV File", "client-web", 3, 3, 4, 2,
       ("app-middleware",),
       "Prefix leading '=', '+', '-', '@' cells with tab/apostrophe in CSV export serializer"),

    # Filesystem, Path & Resource Exposure
    _p(24, "Path Traversal: '../filedir'", "filesystem", 4, 5, 5, 4,
       ("edge-waf", "app-middleware", "feature-flag"),
       "Block '../' traversal patterns at WAF and enforce canonical root-prefix check"),
    _p(36, "Absolute Path Traversal", "filesystem", 4, 5, 5, 4,
       ("edge-waf", "app-middleware", "feature-flag"),
       "Reject leading '/' or drive prefixes in file args at ingress and confine to base dir"),
    _p(73, "External Control of File Name or Path", "filesystem", 4, 5, 4, 4,
       ("edge-waf", "app-middleware", "feature-flag"),
       "Map user input through server-side file ID allowlist instead of raw path concatenation"),
    _p(425, "Direct Request ('Forced Browsing')", "authz", 4, 4, 5, 3,
       ("gateway-auth", "edge-waf", "app-middleware"),
       "Gate static/unindexed routes behind upstream gateway auth and deny-by-default routing"),
    _p(426, "Untrusted Search Path", "injection-rce", 4, 3, 3, 4,
       ("code-rebuild-only",),
       "Hardcode absolute trusted binary/DLL paths and lock directory ACLs"),
    _p(428, "Unquoted Search Path or Element", "injection-rce", 4, 3, 4, 4,
       ("code-rebuild-only",),
       "Quote executable service paths and restrict write ACLs on parent directories"),
    _p(552, "Files or Directories Accessible to External Parties", "data-exfil", 4, 5, 5, 4,
       ("edge-waf", "gateway-auth", "iam-egress"),
       "Block exposed paths (.git/.env/backups) at edge proxy and lock storage bucket ACLs"),
    _p(610, "Externally Controlled Reference to a Resource in Another Sphere", "pivot-cloud", 4, 4, 4, 4,
       ("iam-egress", "app-middleware", "feature-flag"),
       "Restrict outbound resource fetches to allowlisted domains and block internal/RFC1918 targets"),
    _p(668, "Exposure of Resource to Wrong Sphere", "authz", 4, 4, 4, 4,
       ("gateway-auth", "iam-egress", "app-middleware"),
       "Bind service/resource to private interface or gateway policy and revoke public ACL"),
    _p(669, "Incorrect Resource Transfer Between Spheres", "data-exfil", 4, 4, 4, 4,
       ("iam-egress", "edge-waf"),
       "Block unauthorized zone/data transfer at network/egress policy"),
    _p(706, "Use of Incorrectly-Resolved Name or Reference", "filesystem", 4, 4, 4, 4,
       ("app-middleware", "edge-waf"),
       "Canonicalize resource identifiers before authorization and lookup"),

    # Authentication, Credentials, Sessions & Access Control
    _p(250, "Execution with Unnecessary Privileges", "authz", 5, 3, 3, 5,
       ("iam-egress", "code-rebuild-only"),
       "Drop container/process capabilities and clamp IAM execution role to least privilege"),
    _p(259, "Use of Hard-coded Password", "secrets-auth", 5, 5, 5, 5,
       ("secret-rotation", "gateway-auth"),
       "Disable/rotate hardcoded account immediately and enforce upstream gateway SSO/mTLS"),
    _p(264, "Permissions, Privileges, and Access Controls", "authz", 4, 4, 4, 4,
       ("gateway-auth", "iam-egress", "app-middleware"),
       "Enforce least-privilege RBAC/IAM guard at gateway or central middleware"),
    _p(273, "Improper Check for Dropped Privileges", "authz", 5, 3, 3, 5,
       ("code-rebuild-only",),
       "Verify setuid/setgid return codes and run service under unprivileged UID"),
    _p(281, "Improper Preservation of Permissions", "authz", 4, 3, 3, 4,
       ("iam-egress", "code-rebuild-only"),
       "Enforce restrictive umask/ACL defaults across file/resource copies"),
    _p(285, "Improper Authorization", "authz", 4, 4, 4, 4,
       ("gateway-auth", "app-middleware", "feature-flag"),
       "Enforce central RBAC/tenant policy check at gateway or route middleware"),
    _p(303, "Incorrect Implementation of Authentication Algorithm", "secrets-auth", 5, 4, 4, 5,
       ("gateway-auth", "feature-flag"),
       "Front route with verified IdP/gateway OIDC/JWT validation while patching custom auth"),
    _p(305, "Authentication Bypass by Primary Weakness", "secrets-auth", 5, 5, 4, 5,
       ("gateway-auth", "edge-waf", "feature-flag"),
       "Enforce upstream gateway authentication / mTLS or disable vulnerable auth flow via flag"),
    _p(321, "Use of Hard-coded Cryptographic Key", "secrets-auth", 5, 5, 5, 5,
       ("secret-rotation", "gateway-auth"),
       "Revoke/rotate signing & encryption keys immediately and migrate key load to KMS/Vault"),
    _p(345, "Insufficient Verification of Data Authenticity", "secrets-auth", 4, 4, 4, 4,
       ("gateway-auth", "app-middleware"),
       "Require HMAC/digital-signature verification on inbound state/payloads"),
    _p(346, "Origin Validation Error", "client-web", 4, 4, 4, 4,
       ("edge-waf", "gateway-auth", "app-middleware"),
       "Pin exact CORS/Origin allowlist at API gateway (never reflect arbitrary Origin with credentials)"),
    _p(354, "Improper Validation of Integrity Check Value", "secrets-auth", 4, 3, 3, 4,
       ("app-middleware", "code-rebuild-only"),
       "Enforce constant-time MAC/digest verification before processing payload"),
    _p(441, "Unintended Proxy or Intermediary ('Confused Deputy')", "pivot-cloud", 5, 4, 4, 5,
       ("iam-egress", "gateway-auth", "app-middleware"),
       "Block internal/IMDS destinations in egress policy and scope downstream tokens per audience"),
    _p(521, "Weak Password Requirements", "secrets-auth", 3, 3, 4, 3,
       ("gateway-auth", "rate-limit"),
       "Enforce MFA / SSO at IdP and apply strict auth rate limiting"),
    _p(522, "Insufficiently Protected Credentials", "secrets-auth", 5, 4, 4, 4,
       ("secret-rotation", "gateway-auth"),
       "Rotate exposed credentials immediately, enforce TLS + Vault/KMS storage"),
    _p(539, "Use of Persistent Cookies Containing Sensitive Information", "secrets-auth", 4, 3, 4, 3,
       ("app-middleware", "secret-rotation"),
       "Set Vary: Cookie / Cache-Control: private,no-store at proxy, strip secrets from cookies, and rotate session keys"),
    _p(591, "Sensitive Data Storage in Improperly Locked Memory", "data-exfil", 4, 2, 3, 3,
       ("code-rebuild-only", "secret-rotation"),
       "Lock/zeroize key material buffers and rotate sensitive keys"),
    _p(640, "Weak Password Recovery Mechanism for Forgotten Password", "secrets-auth", 4, 4, 4, 4,
       ("rate-limit", "feature-flag", "app-middleware"),
       "Disable or rate-limit password reset endpoint and invalidate outstanding reset tokens"),
    _p(693, "Protection Mechanism Failure", "secrets-auth", 4, 4, 4, 4,
       ("edge-waf", "gateway-auth", "feature-flag"),
       "Re-assert defense-in-depth control at upstream WAF/gateway while repairing bypassed guard"),
    _p(807, "Reliance on Untrusted Inputs in a Security Decision", "authz", 5, 5, 4, 5,
       ("gateway-auth", "app-middleware"),
       "Strip client-supplied role/auth headers at ingress and derive identity solely from verified session"),
    _p(922, "Insecure Storage of Sensitive Information", "data-exfil", 4, 3, 4, 3,
       ("secret-rotation", "iam-egress"),
       "Encrypt stored data via KMS, lock storage ACLs, and rotate affected secrets"),
    _p(1188, "Initialization of a Resource with an Insecure Default", "secrets-auth", 4, 5, 5, 4,
       ("gateway-auth", "secret-rotation", "iam-egress"),
       "Rotate/disable default credentials or insecure default flags via config clamp immediately"),
    _p(1220, "Insufficient Granularity of Access Control", "authz", 4, 3, 3, 4,
       ("gateway-auth", "iam-egress", "app-middleware"),
       "Split broad role/scope into least-privilege route guards at gateway/IAM"),
    _p(1390, "Weak Authentication", "secrets-auth", 5, 5, 4, 5,
       ("gateway-auth", "rate-limit", "feature-flag"),
       "Front endpoint with gateway OIDC/mTLS/MFA and revoke weak credentials"),

    # Cryptography & Side Channels
    _p(203, "Observable Discrepancy (Side-Channel / Enumeration)", "data-exfil", 3, 3, 4, 2,
       ("rate-limit", "app-middleware"),
       "Normalize response messages/status codes and apply rate limiting to prevent enumeration"),
    _p(204, "Observable Response Discrepancy", "data-exfil", 3, 3, 4, 2,
       ("rate-limit", "app-middleware"),
       "Return uniform error responses and throttle oracle probes at edge"),
    _p(208, "Observable Timing Discrepancy", "crypto", 4, 2, 3, 3,
       ("rate-limit", "code-rebuild-only"),
       "Switch secret comparison to hmac.compare_digest / constant-time primitive and rate-limit probes"),
    _p(209, "Generation of Error Message Containing Sensitive Information", "data-exfil", 3, 3, 5, 2,
       ("edge-waf", "app-middleware"),
       "Disable debug tracebacks and mask 5xx error bodies at reverse proxy / exception middleware"),
    _p(311, "Missing Encryption of Sensitive Data", "data-exfil", 4, 3, 4, 3,
       ("gateway-auth", "secret-rotation"),
       "Enforce TLS in transit + KMS encryption at rest and rotate exposed secrets"),
    _p(323, "Reusing a Nonce, Key Pair in Encryption", "crypto", 5, 3, 3, 4,
       ("secret-rotation", "code-rebuild-only"),
       "Rotate compromised key immediately and switch to nonce-misuse-resistant AEAD / CSPRNG nonces"),
    _p(326, "Inadequate Encryption Strength", "crypto", 4, 3, 4, 3,
       ("gateway-auth", "secret-rotation", "code-rebuild-only"),
       "Enforce TLS 1.2+/AES-256-GCM/RSA-2048+ at gateway and rotate weak keys"),
    _p(459, "Incomplete Cleanup", "data-exfil", 3, 2, 3, 3,
       ("code-rebuild-only", "secret-rotation"),
       "Purge residual temp files/key material and rotate any persisted secrets"),
    _p(1240, "Use of a Cryptographic Primitive with a Risky Implementation", "crypto", 4, 2, 3, 3,
       ("code-rebuild-only", "secret-rotation"),
       "Replace custom/non-standard crypto primitive with vetted stdlib/FIPS library and rotate keys"),
    _p(1300, "Improper Protection of Physical Side Channels", "crypto", 4, 2, 2, 3,
       ("code-rebuild-only",),
       "Deploy constant-time/masked implementation and restrict physical access"),

    # Web / UI / Validation / Protocol
    _p(16, "Configuration", "secrets-auth", 3, 4, 5, 3,
       ("edge-waf", "gateway-auth", "iam-egress"),
       "Harden security configuration headers/ACLs via IaC or gateway policy immediately"),
    _p(80, "Improper Neutralization of Script-Related HTML Tags in a Web Page (Basic XSS)", "client-web", 3, 4, 5, 3,
       ("edge-waf", "app-middleware"),
       "Deploy strict CSP header at edge and escape HTML output"),
    _p(184, "Incomplete List of Disallowed Inputs", "input-validation", 4, 4, 4, 4,
       ("edge-waf", "app-middleware"),
       "Replace denylist check with strict positive allowlist in ingress validator"),
    _p(420, "Unprotected Alternate Channel", "secrets-auth", 4, 4, 4, 4,
       ("edge-waf", "gateway-auth", "iam-egress"),
       "Block legacy/debug/management port or alternate API path at firewall/gateway"),
    _p(436, "Interpretation Conflict", "client-web", 4, 4, 3, 4,
       ("edge-waf", "app-middleware"),
       "Normalize canonical path/header/MIME parsing at upstream proxy before routing"),
    _p(451, "User Interface (UI) Misrepresentation of Critical Information", "client-web", 2, 3, 4, 2,
       ("edge-waf", "app-middleware"),
       "Enforce X-Frame-Options: DENY and CSP frame-ancestors 'none' at edge"),
    _p(648, "Incorrect Use of Privileged APIs", "authz", 4, 4, 3, 4,
       ("feature-flag", "app-middleware"),
       "Gate privileged API bridge behind origin/permission check or disable via feature flag"),
    _p(665, "Improper Initialization", "input-validation", 4, 3, 3, 4,
       ("code-rebuild-only", "feature-flag"),
       "Enforce fail-closed default initialization before handling requests"),
    _p(697, "Incorrect Comparison", "input-validation", 4, 4, 3, 4,
       ("app-middleware", "feature-flag"),
       "Enforce strict typed comparison / canonical normalization in auth/validation check"),
    _p(1021, "Improper Restriction of Rendered UI Layers or Frames (Clickjacking)", "client-web", 2, 3, 5, 2,
       ("edge-waf", "app-middleware"),
       "Set CSP frame-ancestors 'self'/'none' and X-Frame-Options: DENY at edge proxy"),
    _p(1284, "Improper Validation of Specified Quantity in Input", "input-validation", 3, 4, 4, 3,
       ("rate-limit", "app-middleware", "edge-waf"),
       "Enforce positive integer bounds and max batch/quantity cap in request schema validator"),
    _p(1287, "Improper Validation of Specified Type of Input", "input-validation", 4, 4, 4, 4,
       ("edge-waf", "app-middleware"),
       "Reject non-conforming JSON/parameter types in strict ingress schema middleware"),

    # Availability, Resource Leaks & Exception Handling
    _p(248, "Uncaught Exception", "availability", 1, 4, 4, 2,
       ("app-middleware", "rate-limit"),
       "Wrap request boundary in top-level exception guard and cap malformed input at edge"),
    _p(369, "Divide By Zero", "availability", 1, 3, 4, 2,
       ("app-middleware", "code-rebuild-only"),
       "Validate non-zero divisor on untrusted input before arithmetic"),
    _p(399, "Resource Management Errors", "availability", 2, 3, 3, 3,
       ("rate-limit", "code-rebuild-only"),
       "Apply connection/memory quotas + edge rate limits while patching resource lifecycle"),
    _p(401, "Missing Release of Memory after Effective Lifetime (Memory Leak)", "availability", 1, 3, 3, 2,
       ("rate-limit", "code-rebuild-only"),
       "Enforce worker memory recycling limits + request rate caps while fixing leak"),
    _p(404, "Improper Resource Shutdown or Release", "availability", 1, 3, 3, 2,
       ("rate-limit", "app-middleware"),
       "Enforce socket/handle timeouts and edge concurrency limits"),
    _p(407, "Inefficient Algorithmic Complexity", "availability", 1, 4, 4, 2,
       ("rate-limit", "edge-waf", "app-middleware"),
       "Cap request payload cardinality/size at ingress and enforce handler timeout"),
    _p(409, "Improper Handling of Highly Compressed Data (Data Amplification / Zip Bomb)", "availability", 1, 4, 4, 2,
       ("rate-limit", "app-middleware", "edge-waf"),
       "Enforce strict decompression byte/ratio ceiling before streaming archive/body"),
    _p(617, "Reachable Assertion", "availability", 1, 4, 4, 2,
       ("edge-waf", "rate-limit", "code-rebuild-only"),
       "Filter triggering malformed input at ingress and replace crash assertion with error return"),
    _p(667, "Improper Locking", "concurrency", 2, 3, 3, 3,
       ("rate-limit", "code-rebuild-only"),
       "Throttle concurrent requests on contested route and fix lock acquisition ordering"),
    _p(703, "Improper Check or Handling of Exceptional Conditions", "availability", 2, 3, 3, 2,
       ("app-middleware", "rate-limit"),
       "Fail closed in top-level error middleware and throttle malformed requests"),
    _p(754, "Improper Check for Unusual or Exceptional Conditions", "availability", 2, 3, 3, 3,
       ("app-middleware", "rate-limit"),
       "Add explicit precondition guard on edge-case inputs and rate-limit route"),
    _p(755, "Improper Handling of Exceptional Conditions", "availability", 2, 3, 3, 3,
       ("app-middleware", "rate-limit"),
       "Ensure exception handlers fail closed without leaking state or crashing process"),
    _p(772, "Missing Release of Resource after Effective Lifetime", "availability", 1, 3, 3, 2,
       ("rate-limit", "code-rebuild-only"),
       "Enforce descriptor/connection pool timeouts and rate limits"),
    _p(835, "Loop with Unreachable Exit Condition ('Infinite Loop')", "availability", 1, 4, 4, 2,
       ("rate-limit", "edge-waf", "code-rebuild-only"),
       "Enforce request timeout + max iteration budget and block triggering payload at edge"),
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
