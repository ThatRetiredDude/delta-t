# SPDX-License-Identifier: Apache-2.0
"""Content- & AST-aware codebase inspector for Mitigation Tempo (MT) and crown-jewel precision.

Replaces naive filename-substring heuristics with bounded, deterministic inspection of:
- CI/CD workflow YAML executable `run:` / `script:` / `uses:` steps (immune to comments & echo)
- Verified non-empty test definitions (Python AST, JS/TS/Go/Rust/JVM test bodies)
- Comment- and string-stripped mitigation primitives mapped to CWE guardrail classes:
    edge-waf, rate-limit, gateway-auth, feature-flag, iam-egress, secret-rotation, app-middleware
- Code/IaC-confirmed & word-boundary crown-jewel markers (monorepo --path & symlink-escape safe)
- Asset archetype detection (service vs. library vs. infra vs. cli) & package manifest extraction
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Dict, List, Optional, Set, Tuple

_SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    "target",
    "__pycache__",
    "vendor",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".next",
    ".nuxt",
    "coverage",
}

_NON_PROD_DIRS = {
    "examples",
    "example",
    "bench",
    "benchmarks",
    "benchmark",
    "evals",
    "eval",
    "fixtures",
    "fixture",
    "demos",
    "demo",
    "samples",
    "sample",
    "docs",
    "doc",
    "errors",
    "storybook",
    "stories",
    "testdata",
}

_TEST_DIR_NAMES = {
    "test",
    "tests",
    "__tests__",
    "spec",
    "specs",
    "e2e",
    "integration-tests",
    "turbopack-tests",
}

_DOC_EXTENSIONS = {
    ".md", ".mdx", ".rst", ".txt", ".adoc", ".pdf",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".lock",
}
_CODE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
    ".go", ".rs", ".java", ".kt", ".rb", ".php", ".cs",
    ".c", ".cc", ".cpp", ".h", ".hpp",
}
_CONFIG_EXTENSIONS = {
    ".tf", ".tfvars", ".hcl", ".yaml", ".yml", ".json", ".toml",
    ".conf", ".cfg", ".ini", ".vcl", ".jsonc",
}
_C_STYLE_EXTENSIONS = {
    ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
    ".go", ".rs", ".java", ".kt", ".php", ".cs",
    ".c", ".cc", ".cpp", ".h", ".hpp",
}

_MAX_FILES = 1500
_MAX_READ_BYTES = 131072

# --- Workflow command patterns (real test & deploy steps, not lint/stale/echo) ---
_CI_TEST_CMD = re.compile(
    r"^(?:"
    r"py\.?test|"
    r"python3?(?:\.\d+)?\s+-m\s+(?:unittest|pytest)|"
    r"(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?test|"
    r"vitest|jest|mocha|"
    r"go\s+test|"
    r"cargo\s+(?:\+\S+\s+)?test|"
    r"(?:\./)?(?:mvn|mvnw)\s+(?:[^\s;&|]+\s+)*(?:test|verify|check)|"
    r"(?:\./)?(?:gradle|gradlew)\s+(?:[^\s;&|]+\s+)*(?:test|check)|"
    r"(?:bundle\s+exec\s+)?rspec|"
    r"dotnet\s+test|phpunit|ctest|"
    r"make\s+(?:-[A-Za-z0-9=]+\s+)*(?:test|check|ci)|"
    r"tox|nox"
    r")\b",
    re.I,
)
_CI_NON_TEST_USES = re.compile(
    r"(?:pr[-_]?template|pr[-_]?title|check[-_]?pr|lint|label|stale|docs|spell|"
    r"format|prettier|eslint|cla|dco|license|codeql|dependabot|release[-_]?notes|"
    r"changelog|greet|welcome|lock|triage)",
    re.I,
)
_CI_REUSABLE_TEST_USES = re.compile(
    r"(\.github/workflows/[^@\s]*(?:test|tests|unit|integration|e2e|verify|"
    r"build[-_]?reusable|reusable[-_]?(?:build|test|ci)|(?:^|[/._-])ci(?:[._-]|$))[^@\s]*\.ya?ml|"
    r"/(?:pytest|run-tests|go-test|cargo-test|junit|vitest|jest)[^@\s]*@)",
    re.I,
)
_CI_DEPLOY_CMD = re.compile(
    r"(\b(?:wrangler\s+deploy|terraform\s+apply|helm\s+(?:upgrade|install)|kubectl\s+apply|"
    r"gcloud\s+run\s+deploy|aws\s+(?:ecs|eks|lambda|s3\s+sync)|flyctl\s+deploy|vercel\s+--prod|"
    r"netlify\s+deploy|gh\s+release\s+create|npm\s+publish|cargo\s+publish|twine\s+upload)\b|"
    r"docker/build-push-action|pypa/gh-action-pypi-publish|cloudflare/wrangler-action|"
    r"google-github-actions/deploy-cloudrun|aws-actions/amazon-ecs-deploy-task-definition)",
    re.I,
)

# --- Real test file naming & non-empty body patterns ---
_TEST_FILE_RE = re.compile(
    r"(^|/)(tests?|__tests__|spec|specs)/|"
    r"(^|/)(test_[^/]+\.py|[^/]+_test\.(py|go|rs)|[^/]+\.(test|spec)\.(js|ts|jsx|tsx|mjs)|[^/]+Test\.(java|kt|cs))$",
    re.I,
)
_JS_TEST_BODY = re.compile(
    r"\b(?:describe|it|test)\s*\([^)]*(?:=>|function\s*\([^)]*\))\s*\{[^}]*\S[^}]*\}|\bexpect\s*\(",
    re.S,
)
_GO_TEST_BODY = re.compile(r"\bfunc\s+Test[A-Z0-9_]*\s*\([^)]*\)\s*\{[^}]*\S[^}]*\}", re.S)
_RUST_TEST_BODY = re.compile(
    r"#\[(?:tokio::)?test\][\s\S]{0,160}\bfn\s+\w+\s*\([^)]*\)[^{]*\{[^}]*\S[^}]*\}",
    re.S,
)
_JVM_TEST_BODY = re.compile(r"(?:@Test\b|\[Fact\]|\[Test\])[\s\S]{0,200}\{[^}]*\S[^}]*\}", re.S)

# --- Verified Mitigation Primitives (mapped 1:1 to CWE guardrail classes) ---
_EDGE_WAF_CONFIG_RE = re.compile(
    r"\b(aws_wafv2_web_acl|aws_wafv2_rule_group|cloudflare_ruleset|cloudflare_filter|"
    r"google_compute_security_policy|azurerm_web_application_firewall|modsecurity|"
    r"SecRuleEngine|SecRule\b|envoy\.filters\.http\.|kind:\s*EnvoyFilter|kind:\s*WasmPlugin|"
    r"coraza|owasp-crs)\b",
    re.I,
)
_RATE_LIMIT_RE = re.compile(
    r"\b(limit_req_zone|limit_req\b|rate_based_statement|express-rate-limit|slowapi|"
    r"django_ratelimit|tower_governor|RateLimitConfig|kind:\s*RateLimit|ratelimit\s*\{|"
    r"cloudflare_rate_limit|X-RateLimit)\b",
    re.I,
)
_GATEWAY_AUTH_RE = re.compile(
    r"\b(kind:\s*AuthorizationPolicy|kind:\s*RequestAuthentication|envoy\.filters\.http\.jwt_authn|"
    r"auth_request\b|aws_apigatewayv2_authorizer|aws_api_gateway_authorizer|"
    r"cloudflare_zero_trust_access_policy|oauth2-proxy|jwt_verify)\b",
    re.I,
)
_FEATURE_FLAG_RE = re.compile(
    r"\b(ldclient|launchdarkly|openfeature|UnleashClient|unleash-client|flagsmith|"
    r"statsig|growthbook|splitio|@cloudflare/flagship|FEATURE_FLAG_[A-Z0-9_]+|"
    r"KILL_SWITCH_[A-Z0-9_]+|is_feature_enabled|getBooleanValue)\b",
    re.I,
)
_IAM_EGRESS_RE = re.compile(
    r"\b(kind:\s*NetworkPolicy|aws_iam_policy|aws_iam_role_policy|aws_vpc_endpoint|"
    r"http_tokens\s*=\s*[\"']required[\"']|egress\s*\{|egress:\s*$)\b",
    re.I | re.M,
)
_SECRET_ROTATION_RE = re.compile(
    r"\b(aws_secretsmanager_secret_rotation|kind:\s*ExternalSecret|kind:\s*SealedSecret|"
    r"google_secret_manager|hvac\.Client|@aws-sdk/client-secrets-manager|boto3.*secretsmanager)\b",
    re.I,
)
_APP_MIDDLEWARE_RE = re.compile(
    r"(@app\.middleware\b|add_middleware\(|Depends\(|app\.use\(|SecurityFilterChain|"
    r"MIDDLEWARE\s*=|http\.HandlerFunc|sqlalchemy\.text|PreparedStatement|sqlx::query|"
    r"prisma\.|drizzle-orm|parameterized)",
    re.I,
)

# --- High-precision Crown-Jewel Path Tokens & Content Confirmers ---
# Ambiguous everyday words (secret, login, session, cluster, vault, invoice) are NOT trusted alone
# in local code without code/IaC symbol confirmation, and benign non-security compounds are excluded.
_CROWN_HIGH_CONF_TOKENS: Dict[str, Set[str]] = {
    "auth-identity": {"authn", "authz", "oauth", "oauth2", "jwt", "oidc", "saml", "sso", "rbac", "idp"},
    "crypto-keys": {"kms", "hsm", "keystore", "mtls", "pkcs", "x509"},
    "payments-ledger": {"stripe", "braintree", "adyen", "plaid", "treasury", "payout"},
    "control-plane-infra": {"terraform", "k8s", "kubernetes", "helm", "envoy", "istio", "iam"},
    "pii-health-gov": {"pii", "hipaa", "fedramp", "fisma", "phi", "ssn", "classified"},
}

# Dedicated directory-only security domains (for remote path-only inspection)
_CROWN_DIR_TOKENS: Dict[str, Set[str]] = {
    "auth-identity": {"auth", "authn", "authz", "oauth", "oauth2", "oidc", "sso", "rbac", "identity", "idp"},
    "crypto-keys": {"crypto", "kms", "hsm", "keystore", "secrets", "mtls", "certs"},
    "payments-ledger": {"billing", "payment", "payments", "stripe", "ledger", "treasury", "checkout", "payout"},
    "control-plane-infra": {"terraform", "k8s", "kubernetes", "helm", "envoy", "istio", "iam", "infra"},
    "pii-health-gov": {"pii", "hipaa", "fedramp", "fisma", "clearance", "phi", "classified"},
}

_BENIGN_NON_SECURITY_TOKENS: Set[str] = {
    "santa", "copy", "i18n", "l10n", "translation", "translations", "locale", "locales",
    "text", "label", "labels", "strings", "timer", "stopwatch", "clock",
    "kmeans", "clustering", "ml", "plot", "chart", "animation", "animations", "anim",
    "icon", "icons", "svg", "css", "style", "styles", "theme", "template", "templates",
    "mockup", "demo", "demos", "sample", "samples", "example", "examples",
    "fixture", "fixtures", "storybook", "stories", "banner", "modal", "tooltip",
    "button", "error", "errors",
}

_CROWN_CONTENT_RE: Dict[str, re.Pattern[str]] = {
    "auth-identity": re.compile(
        r"\b(pyjwt|jsonwebtoken|authlib|passport|next-auth|oauth2|oidc|saml2|verify_jwt|check_permission)\b",
        re.I,
    ),
    "crypto-keys": re.compile(
        r"\b(aws_kms_key|cryptography\.hazmat|nacl\.|hvac|kms\.encrypt|kms\.sign|ecdsa|ed25519|rsa\.generate)\b",
        re.I,
    ),
    "payments-ledger": re.compile(
        r"\b(stripe\.|braintree|adyen|plaid|payment_intent|charge_card|ledger_entry)\b",
        re.I,
    ),
    "control-plane-infra": re.compile(
        r'\b(aws_iam_role|aws_eks_cluster|kind:\s*(?:Deployment|Ingress|AuthorizationPolicy)|resource\s+"aws_)\b',
        re.I,
    ),
    "pii-health-gov": re.compile(
        r"\b(fedramp|fisma|hipaa|social_security|patient_record|pii_redact|govcloud)\b",
        re.I,
    ),
}

_SERVICE_HINT_RE = re.compile(
    r"\b(FastAPI\(|Flask\(|express\(\)|new\s+Hono\(|http\.ListenAndServe|actix_web|axum::Router|"
    r"SpringBootApplication|uvicorn|gunicorn|EXPOSE\s+\d+|kind:\s*(?:Deployment|Service|Ingress))\b",
    re.I,
)

_YAML_DESC_KEYS = {
    "description", "summary", "comment", "comments", "note", "notes",
    "message", "title", "displayname", "help", "docs", "label", "placeholder",
}

_YAML_STRUCTURAL_KEYS = {
    "kind", "apiversion", "type", "@type", "filter", "name", "egress",
}

_YAML_BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d*[+-]?$")

_NON_TEST_SUPPORT_FILES = {
    "__init__.py", "conftest.py", "compat.py",
    "helpers.py", "helper.py", "utils.py", "util.py", "common.py", "fixtures.py",
    "setup.py", "setup.js", "setup.ts", "helpers.js", "helpers.ts",
    "helper.go", "helpers.go", "mod.rs", "common.rs",
}

_SAMPLE_REPO_RE = re.compile(
    r"(?:^|[^a-z0-9])(sample|samples|cookbook|cookbooks|quickstart|quickstarts|"
    r"tutorial|tutorials|demo|demos|starter|starters|boilerplate|example|examples|"
    r"playground|sandbox|workshop|workshops)(?:$|[^a-z0-9])",
    re.I,
)
_MAX_WORKSPACE_MEMBERS = 25


def _is_sample_or_cookbook_name(name: str) -> bool:
    return bool(name and _SAMPLE_REPO_RE.search(name))


@dataclass
class CodeInspection:
    scoped_path: Optional[str] = None
    files_scanned: int = 0
    # CI / CD / Verification quality
    has_ci_workflows: bool = False
    has_ci_test_execution: bool = False
    has_cd_deploy_pipeline: bool = False
    has_verified_tests: bool = False
    has_security_policy: bool = False
    has_dependabot_or_renovate: bool = False
    has_container_or_iac: bool = False
    is_sample_or_cookbook: bool = False
    workspace_members: List[str] = field(default_factory=list)
    # Verified mitigation primitives -> list of "rel_path: signal" evidence
    guardrail_evidence: Dict[str, List[str]] = field(default_factory=dict)
    # Verified crown-jewel categories -> list of evidence
    crown_jewel_evidence: Dict[str, List[str]] = field(default_factory=dict)
    # Asset archetype & package metadata
    detected_archetype: str = "unknown"  # service | library | infra | cli | unknown
    detected_packages: List[Tuple[str, str]] = field(default_factory=list)
    ci_evidence: List[str] = field(default_factory=list)
    test_evidence: List[str] = field(default_factory=list)
    # Dependency & import reachability tracking (0.3.0)
    runtime_dependencies: Set[str] = field(default_factory=set)
    dev_only_dependencies: Set[str] = field(default_factory=set)
    runtime_imports: Set[str] = field(default_factory=set)
    test_only_imports: Set[str] = field(default_factory=set)
    ecosystems_scanned: Set[str] = field(default_factory=set)

    @property
    def verified_guardrail_classes(self) -> Set[str]:
        return {k for k, v in self.guardrail_evidence.items() if v}

    @property
    def crown_jewel_markers(self) -> List[str]:
        return sorted(k for k, v in self.crown_jewel_evidence.items() if v)


def _tokenize_path(rel_path: str) -> Set[str]:
    """Split path into lowercase word-boundary tokens (including camelCase splitting)."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", rel_path)
    return {tok for tok in re.split(r"[^a-z0-9]+", spaced.lower()) if tok}


def _read_bounded(path: Path) -> str:
    try:
        with path.open("rb") as fh:
            raw = fh.read(_MAX_READ_BYTES)
        if b"\x00" in raw[:1024]:
            return ""
        return raw.decode("utf-8", errors="ignore")
    except OSError:
        return ""


def _record(bucket: Dict[str, List[str]], key: str, item: str, cap: int = 5) -> None:
    arr = bucket.setdefault(key, [])
    if len(arr) < cap and item not in arr:
        arr.append(item)


def _strip_yaml_comment(line: str) -> str:
    """Strip inline `#` comments outside quotes in a YAML line."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line

