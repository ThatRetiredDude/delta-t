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

import ast
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import shlex
from typing import Dict, Iterator, List, Optional, Set, Tuple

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


def _split_shell_subcommands(cmd: str) -> List[Tuple[str, str]]:
    """Split a shell command line into (segment, following_sep) tuples on &&, ||, ;, | outside quotes."""
    parts: List[Tuple[str, str]] = []
    buf: List[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if in_double and ch == "\\":
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if ch == "#" and (i == 0 or cmd[i - 1].isspace()):
                break
            if cmd[i:i + 2] in ("&&", "||"):
                seg = "".join(buf).strip()
                if seg:
                    parts.append((seg, cmd[i:i + 2]))
                buf = []
                i += 2
                continue
            if ch in (";", "|"):
                seg = "".join(buf).strip()
                if seg:
                    parts.append((seg, ch))
                buf = []
                i += 1
                continue
        buf.append(ch)
        i += 1
    seg = "".join(buf).strip()
    if seg:
        parts.append((seg, ""))
    return parts


_SHELL_ENV_ASSIGN_TOKEN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

_TWO_WORD_WRAPPERS: Dict[Tuple[str, str], Set[str]] = {
    ("uv", "run"): {
        "--group", "--only-group", "--no-group", "--extra", "--with", "--with-editable",
        "--with-requirements", "--python", "-p", "--directory", "-C", "--project",
        "--env-file", "--from", "--index", "--default-index", "--extra-index-url",
        "--find-links", "-f", "--cache-dir", "--config-file", "-e", "--env",
    },
    ("poetry", "run"): {
        "-C", "--directory", "-P", "--project", "-e", "--env", "--python", "-p",
    },
    ("pipenv", "run"): {
        "--python", "--site-packages", "-e", "--env",
    },
    ("pdm", "run"): {
        "-p", "--project", "-g", "--group", "-e", "--env", "-C", "--directory",
    },
    ("hatch", "run"): {
        "-e", "--env", "--data-dir", "--cache-dir", "--config",
    },
    ("rye", "run"): {
        "--pyproject", "-e", "--env",
    },
    ("mise", "run"): {
        "-C", "--cd", "-E", "--env", "-j", "--jobs", "--raw",
    },
    ("mise", "exec"): {
        "-C", "--cd", "-E", "--env", "-j", "--jobs",
    },
    ("asdf", "exec"): set(),
    ("bundle", "exec"): {
        "--gemfile", "-g",
    },
}

_SINGLE_WORD_WRAPPERS: Dict[str, Set[str]] = {
    "env": {"-u", "--unset", "-C", "--chdir", "-S", "--split-string"},
    "npx": {"-p", "--package", "-c", "--call", "--cache", "--prefix"},
    "pnpx": {"-p", "--package", "-c", "--call"},
    "bunx": {"-p", "--package"},
    "dlx": {"-p", "--package"},
    "xvfb-run": {"-n", "--server-num", "-f", "--auth-file", "-e", "--error-file", "-s", "--server-args", "-w", "--wait"},
    "sudo": {"-u", "--user", "-g", "--group", "-C", "--close-from", "-D", "--chdir", "-h", "--host", "-p", "--prompt"},
    "timeout": {"-k", "--kill-after", "-s", "--signal"},
    "stdbuf": {"-i", "--input", "-o", "--output", "-e", "--error"},
    "time": set(),
    "nohup": set(),
    "command": set(),
    "exec": {"-a"},
}


def _consume_wrapper_options(
    tokens: List[str],
    idx: int,
    value_flags: Set[str],
    *,
    allow_env_assign: bool = False,
    consume_one_positional: bool = False,
) -> int:
    """Advance idx past wrapper flags/flag-arguments (e.g. `--locked --group dev --`) cleanly."""
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if tok == "--":
            idx += 1
            break
        if allow_env_assign and _SHELL_ENV_ASSIGN_TOKEN_RE.match(tok):
            idx += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            if "=" in tok:
                idx += 1
                continue
            if tok in value_flags and idx + 1 < n:
                idx += 2
                continue
            idx += 1
            continue
        break
    if consume_one_positional and idx < n:
        idx += 1
    return idx


def _normalize_shell_command(subcmd: str) -> str:
    """Strip leading shell control keywords, env var assignments, and benign command wrappers with flags."""
    s = subcmd.strip()
    if not s:
        return ""
    try:
        tokens = shlex.split(s)
    except ValueError:
        tokens = s.split()
    if not tokens:
        return ""

    idx = 0
    n = len(tokens)
    while idx < n:
        low = tokens[idx].lower()
        # Strip leading shell keywords like `then`, `else`, `do`, `!`, `(`, `{`
        if low in ("then", "else", "do", "!", "(", "{"):
            idx += 1
            continue
        # Strip leading shell env assignments (`FOO=bar`)
        if _SHELL_ENV_ASSIGN_TOKEN_RE.match(tokens[idx]):
            idx += 1
            continue

        # Check two-word runner wrappers (`uv run`, `poetry run`, `bundle exec`, etc.), allowing pre-subcmd flags
        matched_two = False
        if any(runner == low for runner, _ in _TWO_WORD_WRAPPERS):
            scan = idx + 1
            while scan < n and tokens[scan].startswith("-") and tokens[scan] != "--":
                scan += 1
            if scan < n:
                pair = (low, tokens[scan].lower())
                if pair in _TWO_WORD_WRAPPERS:
                    idx = _consume_wrapper_options(
                        tokens,
                        scan + 1,
                        _TWO_WORD_WRAPPERS[pair],
                        allow_env_assign=(low == "mise"),
                    )
                    matched_two = True
        if matched_two:
            continue

        # Check single-word wrappers (`env`, `xvfb-run`, `npx`, `sudo`, `timeout`, `stdbuf`, etc.)
        if low in _SINGLE_WORD_WRAPPERS:
            idx = _consume_wrapper_options(
                tokens,
                idx + 1,
                _SINGLE_WORD_WRAPPERS[low],
                allow_env_assign=(low in ("env", "sudo")),
                consume_one_positional=(low == "timeout"),
            )
            continue

        break

    if idx >= n:
        return ""
    return " ".join(tokens[idx:])[:2048]


def inspect_workflow_content(content: str, filename: str = "") -> Tuple[Optional[str], Optional[str]]:
    """Inspect CI/CD workflow content strictly on executable `run:`/`script:`/`uses:` entries.

    Returns (test_match_str, deploy_match_str). Immune to `#` comments, `echo`, `grep`, `true`, `if false`.
    """
    shell_blocks: List[List[str]] = []
    uses_targets: List[str] = []

    if filename.lower().endswith("jenkinsfile"):
        cleaned = _strip_c_style_comments_and_strings(content, ext=".groovy", keep_import_strings=True)
        shell_blocks.append([line.strip() for line in cleaned.splitlines() if line.strip()])
    else:
        in_block_scalar = False
        block_indent = 0
        current_block: List[str] = []
        in_script_list = False
        script_indent = 0

        for raw_line in content.splitlines():
            stripped_raw = raw_line.strip()
            raw_indent = len(raw_line) - len(raw_line.lstrip(" "))

            if in_block_scalar:
                if not stripped_raw:
                    continue
                if raw_indent > block_indent:
                    shell_line = _strip_yaml_comment(raw_line).strip()
                    if shell_line:
                        current_block.append(shell_line)
                    continue
                in_block_scalar = False
                if current_block:
                    shell_blocks.append(current_block)
                    current_block = []

            clean = _strip_yaml_comment(raw_line)
            if not clean.strip():
                continue

            if in_script_list:
                s_clean = clean.lstrip()
                if (raw_indent > script_indent or (raw_indent == script_indent and s_clean.startswith("- "))) and s_clean.startswith("- "):
                    item = s_clean[2:].strip()
                    if len(item) >= 2 and item[0] == item[-1] and item[0] in ("'", '"'):
                        item = item[1:-1]
                    if item:
                        shell_blocks.append([item])
                    continue
                in_script_list = False

            m_uses = re.match(r"^\s*(?:-\s*)?uses:\s*(.+?)\s*$", clean)
            if m_uses:
                val = m_uses.group(1).strip().strip("'\"")
                if val:
                    uses_targets.append(val)
                continue

            m_run = re.match(r"^\s*(?:-\s*)?(run|script):\s*(.*?)\s*$", clean)
            if m_run:
                key = m_run.group(1)
                val = m_run.group(2).strip()
                if _YAML_BLOCK_SCALAR_RE.fullmatch(val):
                    in_block_scalar = True
                    block_indent = raw_indent
                    current_block = []
                elif not val and key == "script":
                    in_script_list = True
                    script_indent = raw_indent
                elif val:
                    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                        val = val[1:-1]
                    if val:
                        shell_blocks.append([val])

        if current_block:
            shell_blocks.append(current_block)

    test_hit: Optional[str] = None
    deploy_hit: Optional[str] = None

    for block in shell_blocks:
        skip_dead_if = False
        for cmd in block:
            skip_next_and = False
            for subcmd, sep in _split_shell_subcommands(cmd):
                if skip_next_and:
                    skip_next_and = False
                    if sep == "&&":
                        skip_next_and = True
                    continue

                if skip_dead_if:
                    if re.match(r"^fi\b", subcmd, re.I):
                        skip_dead_if = False
                        continue
                    if re.match(r"^else\b", subcmd, re.I):
                        skip_dead_if = False
                        subcmd = re.sub(r"^else\b\s*", "", subcmd, flags=re.I)
                        if not subcmd:
                            continue
                    elif re.match(r"^elif\b", subcmd, re.I):
                        skip_dead_if = False
                        if re.match(r"^elif\s+false\s*$", subcmd, re.I):
                            skip_dead_if = True
                            continue
                    else:
                        continue

                if re.match(r"^(?:if|elif)\s+false\s*$", subcmd, re.I):
                    skip_dead_if = True
                    continue

                norm = _normalize_shell_command(subcmd)
                if not norm:
                    continue
                first_word = norm.split()[0].lower()
                if first_word == "false" and sep == "&&":
                    skip_next_and = True
                    continue
                if first_word in ("echo", "printf", ":", "true", "false", "grep", "egrep", "fgrep", "rg", "cat", "head", "tail"):
                    continue

                if test_hit is None:
                    m_t = _CI_TEST_CMD.search(norm)
                    if m_t:
                        test_hit = m_t.group(0)
                if deploy_hit is None:
                    m_d = _CI_DEPLOY_CMD.search(norm)
                    if m_d:
                        deploy_hit = m_d.group(0)

    for u in uses_targets:
        if test_hit is None and _CI_REUSABLE_TEST_USES.search(u) and not _CI_NON_TEST_USES.search(u):
            test_hit = f"uses:{u}"
        if deploy_hit is None:
            m_d = _CI_DEPLOY_CMD.search(u)
            if m_d:
                deploy_hit = m_d.group(0)

    return test_hit, deploy_hit


def _eval_const_expr(node: ast.expr, _depth: int = 0) -> Tuple[bool, object]:
    """Safely fold pure constant Python expressions (used to detect dead `if 1 == 2:` branches)."""
    if _depth > 32:
        return False, None
    if isinstance(node, ast.Constant):
        return True, node.value
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        vals = []
        for elt in node.elts:
            ok, v = _eval_const_expr(elt, _depth + 1)
            if not ok:
                return False, None
            vals.append(v)
        if isinstance(node, ast.Tuple):
            return True, tuple(vals)
        if isinstance(node, ast.List):
            return True, vals
        try:
            return True, set(vals)
        except TypeError:
            return False, None
    if isinstance(node, ast.UnaryOp):
        ok, v = _eval_const_expr(node.operand, _depth + 1)
        if not ok:
            return False, None
        try:
            if isinstance(node.op, ast.Not):
                return True, not bool(v)
            if isinstance(node.op, ast.USub):
                return True, -v  # type: ignore[operator]
            if isinstance(node.op, ast.UAdd):
                return True, +v  # type: ignore[operator]
        except TypeError:
            return False, None
        return False, None
    if isinstance(node, ast.BoolOp):
        vals = []
        for vnode in node.values:
            ok, v = _eval_const_expr(vnode, _depth + 1)
            if not ok:
                return False, None
            vals.append(v)
        if isinstance(node.op, ast.And):
            return True, all(bool(x) for x in vals)
        if isinstance(node.op, ast.Or):
            return True, any(bool(x) for x in vals)
        return False, None
    if isinstance(node, ast.Compare):
        ok_l, left = _eval_const_expr(node.left, _depth + 1)
        if not ok_l:
            return False, None
        cur = left
        for op, comp in zip(node.ops, node.comparators, strict=True):
            ok_r, right = _eval_const_expr(comp, _depth + 1)
            if not ok_r:
                return False, None
            try:
                if isinstance(op, ast.Eq):
                    passed = cur == right
                elif isinstance(op, ast.NotEq):
                    passed = cur != right
                elif isinstance(op, ast.Lt):
                    passed = cur < right  # type: ignore[operator]
                elif isinstance(op, ast.LtE):
                    passed = cur <= right  # type: ignore[operator]
                elif isinstance(op, ast.Gt):
                    passed = cur > right  # type: ignore[operator]
                elif isinstance(op, ast.GtE):
                    passed = cur >= right  # type: ignore[operator]
                elif isinstance(op, ast.In):
                    passed = cur in right  # type: ignore[operator]
                elif isinstance(op, ast.NotIn):
                    passed = cur not in right  # type: ignore[operator]
                elif isinstance(op, ast.Is):
                    passed = cur is right
                elif isinstance(op, ast.IsNot):
                    passed = cur is not right
                else:
                    return False, None
            except TypeError:
                return False, None
            if not passed:
                return True, False
            cur = right
        return True, True
    return False, None


def _is_statically_false(test: ast.expr) -> bool:
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
        return True
    ok, val = _eval_const_expr(test)
    if ok:
        return not bool(val)
    return False


def _is_statically_true(test: ast.expr) -> bool:
    ok, val = _eval_const_expr(test)
    if ok:
        return bool(val)
    return False


def _walk_live_ast(node: ast.AST) -> Iterator[ast.AST]:
    """Iteratively yield AST nodes while skipping statically dead branches (`if False:`, `if 1 == 2:`, `if TYPE_CHECKING:`)."""
    stack: List[ast.AST] = [node]
    while stack:
        cur = stack.pop()
        yield cur
        if isinstance(cur, ast.If):
            if _is_statically_false(cur.test):
                stack.extend(reversed(cur.orelse))
                continue
            if _is_statically_true(cur.test):
                stack.extend(reversed(cur.body))
                continue
        children = list(ast.iter_child_nodes(cur))
        stack.extend(reversed(children))


def _is_substantive_stmt(stmt: ast.stmt) -> bool:
    """Return False for stub-only statements (`pass`, bare constants `...`/`1`/`'doc'`, bare `return`, tautological `assert True`)."""
    if isinstance(stmt, ast.Pass):
        return False
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
        return False
    if isinstance(stmt, ast.Return) and stmt.value is None:
        return False
    if isinstance(stmt, ast.Assert):
        has_real_expr = any(
            isinstance(n, (ast.Call, ast.Attribute, ast.Compare, ast.Subscript, ast.Name))
            for n in ast.walk(stmt.test)
        )
        if not has_real_expr:
            return False
    return True


def _python_file_has_tests(content: str) -> bool:
    try:
        tree = ast.parse(content)
    except (SyntaxError, RecursionError, ValueError):
        return False
    for node in _walk_live_ast(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            if any(_is_substantive_stmt(stmt) for stmt in node.body):
                return True
    return False


_RUST_CHAR_ESC_RE = re.compile(r"'\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f_]{1,6}\}|[^'\n])'")
_RUST_LIFETIME_RE = re.compile(r"'[A-Za-z_][A-Za-z0-9_]*")
_RUST_RAW_STR_RE = re.compile(r"(?:[bc])?r(#*)\"")


def _strip_c_style_comments_and_strings(
    content: str,
    *,
    ext: str = "",
    keep_import_strings: bool = True,
) -> str:
    """Strip `/* ... */`, `// ...`, and non-import string literals from JS/TS/Go/Rust/Java/C/PHP."""
    out: List[str] = []
    i = 0
    n = len(content)
    line_buf: List[str] = []
    in_go_import_block = False
    is_rust = ext == ".rs"
    is_go = ext == ".go"

    def _is_import_context() -> bool:
        if not keep_import_strings:
            return False
        if is_go and in_go_import_block:
            return True
        prefix = "".join(line_buf)
        # Strict statement-position import/require syntax only (never arbitrary `from` variable names)
        if re.match(r"^\s*(?:import|export)\b.*?\bfrom\s*$", prefix):
            return True
        if re.match(r"^\s*import\s+(?:[A-Za-z0-9_.]+\s+)?$", prefix):
            return True
        if re.search(r"(?:^|[^A-Za-z0-9_$.])(?:require|import)\s*\(\s*$", prefix):
            return True
        return False

    while i < n:
        ch = content[i]
        nxt = content[i + 1] if i + 1 < n else ""

        # Block comment /* ... */
        if ch == "/" and nxt == "*":
            end = content.find("*/", i + 2)
            if end == -1:
                break
            chunk = content[i:end + 2]
            if "\n" in chunk:
                out.append("\n")
                line_buf = []
            else:
                out.append(" ")
            i = end + 2
            continue

        # Line comment // ...
        if ch == "/" and nxt == "/":
            nl = content.find("\n", i + 2)
            if nl == -1:
                break
            out.append("\n")
            line_buf = []
            i = nl + 1
            continue

        # Rust raw strings: r"...", r#"..."#, br#"..."#, cr#"..."#
        if is_rust and ch in ("r", "b", "c") and (i == 0 or not (content[i - 1].isalnum() or content[i - 1] == "_")):
            m_raw = _RUST_RAW_STR_RE.match(content, i)
            if m_raw:
                hashes = m_raw.group(1)
                close_seq = '"' + hashes
                end = content.find(close_seq, m_raw.end())
                if end == -1:
                    out.append('""')
                    break
                if "\n" in content[m_raw.end():end]:
                    line_buf = []
                out.append('""')
                i = end + len(close_seq)
                continue

        # Rust lifetimes ('static, 'a) and char literals ('x', '\n', '\xNN', '\u{...}')
        if is_rust and ch == "'":
            m_esc = _RUST_CHAR_ESC_RE.match(content, i)
            if m_esc:
                out.append("''")
                line_buf.append("''")
                i = m_esc.end()
                continue
            if i + 2 < n and content[i + 1] not in ("'", "\\", "\n") and content[i + 2] == "'":
                out.append("''")
                line_buf.append("''")
                i += 3
                continue
            m_lt = _RUST_LIFETIME_RE.match(content, i)
            if m_lt:
                tok = m_lt.group(0)
                out.append(tok)
                line_buf.append(tok)
                i = m_lt.end()
                continue
            out.append(ch)
            line_buf.append(ch)
            i += 1
            continue

        # String / template literal
        if ch in ('"', "'", "`"):
            quote = ch
            # Go backticks are raw (no backslash escaping); JS/TS backticks DO support backslash escaping
            can_escape = (quote != "`") or (not is_go)
            j = i + 1
            while j < n:
                if can_escape and content[j] == "\\":
                    j += 2
                    continue
                if content[j] == quote:
                    j += 1
                    break
                j += 1
            if _is_import_context():
                literal = content[i:j]
                out.append(literal)
                line_buf.append(literal)
            else:
                if "\n" in content[i:j]:
                    line_buf = []
                out.append('""')
                line_buf.append('""')
            i = j
            continue

        out.append(ch)
        if ch == "\n":
            line_str = "".join(line_buf).strip()
            if is_go and re.match(r"^import\s*\($", line_str):
                in_go_import_block = True
            elif in_go_import_block and line_str.startswith(")"):
                in_go_import_block = False
            line_buf = []
        else:
            line_buf.append(ch)
        i += 1

    return "".join(out)


def _strip_jsonc_comments(content: str) -> str:
    """Strip ONLY `/* ... */` and `// ...` comments from JSON/JSONC while preserving all string literals/keys."""
    out: List[str] = []
    i = 0
    n = len(content)
    while i < n:
        ch = content[i]
        nxt = content[i + 1] if i + 1 < n else ""
        if ch == '"':
            j = i + 1
            while j < n:
                if content[j] == "\\":
                    j += 2
                    continue
                if content[j] == '"':
                    j += 1
                    break
                j += 1
            out.append(content[i:j])
            i = j
            continue
        if ch == "/" and nxt == "*":
            end = content.find("*/", i + 2)
            if end == -1:
                break
            out.append(" ")
            i = end + 2
            continue
        if ch == "/" and nxt == "/":
            nl = content.find("\n", i + 2)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_HCL_HEREDOC_RE = re.compile(r"<<(-?)([A-Za-z_][A-Za-z0-9_-]*)[ \t]*(?:\r?\n|$)")


def _strip_hcl_comments_and_strings(content: str) -> str:
    """Strip comments, heredocs (<<EOF/<<-EOF), and non-structural string literals from Terraform/HCL files."""
    out: List[str] = []
    i = 0
    n = len(content)
    while i < n:
        ch = content[i]
        nxt = content[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "*":
            end = content.find("*/", i + 2)
            if end == -1:
                break
            out.append(" ")
            i = end + 2
            continue
        if (ch == "/" and nxt == "/") or ch == "#":
            nl = content.find("\n", i + 1)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
            continue
        if ch == "<" and nxt == "<":
            m_hd = _HCL_HEREDOC_RE.match(content, i)
            if m_hd:
                indented = bool(m_hd.group(1))
                marker = m_hd.group(2)
                pos = m_hd.end()
                out.append('""\n')
                while pos < n:
                    nl = content.find("\n", pos)
                    line_end = n if nl == -1 else nl
                    line_txt = content[pos:line_end].rstrip("\r")
                    pos = n if nl == -1 else nl + 1
                    cmp_txt = line_txt.strip() if indented else line_txt
                    if cmp_txt == marker:
                        break
                i = pos
                continue
        if ch == '"':
            j = i + 1
            while j < n:
                if content[j] == "\\":
                    j += 2
                    continue
                if content[j] == '"':
                    j += 1
                    break
                j += 1
            out.append(content[i:j])
            i = j
            continue
        out.append(ch)
        i += 1

    cleaned_lines: List[str] = []
    for line in "".join(out).splitlines():
        s = line.strip()
        if not s:
            continue
        # Keep structural Terraform blocks (resource/data/module) and http_tokens = "required"
        if re.match(r'^(resource|data|module)\s+"', s) or re.search(r'\bhttp_tokens\s*=\s*["\']required["\']', s):
            cleaned_lines.append(line)
            continue
        # Skip descriptive key assignments
        m_key = re.match(r'^([A-Za-z0-9_-]+)\s*=', s)
        if m_key and m_key.group(1).lower() in _YAML_DESC_KEYS:
            continue
        # Strip arbitrary quoted string values on other attributes
        cleaned_lines.append(re.sub(r'"(?:\\.|[^"\\])*"', '""', line))
    return "\n".join(cleaned_lines)


def _strip_yaml_comments_and_strings(content: str) -> str:
    """Strip comments, block scalars (|/>), and non-structural key values from YAML."""
    cleaned: List[str] = []
    in_block_scalar = False
    block_indent = 0

    for raw_line in content.splitlines():
        stripped_raw = raw_line.strip()
        raw_indent = len(raw_line) - len(raw_line.lstrip(" "))

        if in_block_scalar:
            if not stripped_raw:
                continue
            if raw_indent > block_indent:
                continue
            in_block_scalar = False

        line = _strip_yaml_comment(raw_line)
        s = line.strip()
        if not s:
            continue

        # Block scalar under a bare list item (e.g. `- |`)
        if re.match(r"^-\s+[|>][+-]?\d*[+-]?$", s):
            in_block_scalar = True
            block_indent = raw_indent
            continue

        m_key = re.match(r"^(?:-\s*)?([@A-Za-z0-9_.-]+)\s*:\s*(.*)$", s)
        if m_key:
            key_raw = m_key.group(1)
            key_low = key_raw.lower()
            val = m_key.group(2).strip()

            if _YAML_BLOCK_SCALAR_RE.fullmatch(val):
                in_block_scalar = True
                block_indent = raw_indent
                continue

            if key_low in _YAML_DESC_KEYS:
                continue

            # Only retain values on structural Kubernetes/Envoy/Cloudflare YAML keys
            if key_low in _YAML_STRUCTURAL_KEYS:
                cleaned.append(line)
                continue

            # Non-structural key: retain key token only (drop both quoted & unquoted values)
            cleaned.append(f"{key_raw}:")
            continue

        # Drop arbitrary non-mapping scalar list items/values to prevent string poisoning
        continue

    return "\n".join(cleaned)


def _strip_conf_comments_and_strings(content: str) -> str:
    """Strip comments (#, //, /* */) and quoted string literals from nginx/vcl/conf/ini files."""
    no_c = _strip_c_style_comments_and_strings(content, keep_import_strings=False)
    lines: List[str] = []
    for line in no_c.splitlines():
        lines.append(_strip_yaml_comment(line))
    return "\n".join(lines)


def _strip_comments_and_strings(content: str, ext: str, fname: str) -> str:
    """Language-aware comment & string stripping immune to comment/literal poisoning."""
    low_fname = fname.lower()
    if ext in _C_STYLE_EXTENSIONS:
        return _strip_c_style_comments_and_strings(content, ext=ext, keep_import_strings=True)
    if ext in (".tf", ".tfvars", ".hcl"):
        return _strip_hcl_comments_and_strings(content)
    if ext in (".yml", ".yaml"):
        return _strip_yaml_comments_and_strings(content)
    if ext in (".conf", ".cfg", ".ini", ".vcl") or low_fname in ("nginx.conf", "caddyfile"):
        return _strip_conf_comments_and_strings(content)
    if ext in (".json", ".jsonc"):
        # Strip only comments (preserving keys); drop descriptive keys and arbitrary string values
        no_c = _strip_jsonc_comments(content)
        out_lines: List[str] = []
        for line in no_c.splitlines():
            m = re.match(r'^(\s*"([A-Za-z0-9_.-]+)"\s*:\s*)(.*)$', line)
            if m:
                if m.group(2).lower() in _YAML_DESC_KEYS:
                    continue
                val_part = m.group(3).strip()
                if val_part.startswith('"'):
                    out_lines.append(f'{m.group(1)}""')
                    continue
            out_lines.append(line)
        return "\n".join(out_lines)
    # Generic fallback (Ruby, TOML, Dockerfile, etc.): strip # comments and quoted strings
    lines = []
    for line in content.splitlines():
        s = _strip_yaml_comment(line)
        if not s.strip():
            continue
        lines.append(re.sub(r'"(?:\\.|[^"\\])*"|\'(?:[^\'\\]|\\.)*\'', '""', s))
    return "\n".join(lines)


def _inspect_python_ast(content: str, rel_path: str, res: CodeInspection) -> bool:
    """Inspect Python source strictly via live AST imports/calls (immune to dead branches, unused imports & strings).

    Returns True if the file imports or constructs a web/API service framework.
    """
    try:
        tree = ast.parse(content)
    except (SyntaxError, RecursionError, ValueError):
        return False

    # Collect local bindings -> imported module tokens, and all live Name references
    bound_imports: List[Tuple[str, Set[str]]] = []
    used_names: Set[str] = set()
    calls: Set[str] = set()
    string_call_args: List[Tuple[str, str]] = []

    for node in _walk_live_ast(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name.lower()
                local_name = alias.asname or alias.name.split(".")[0]
                bound_imports.append((local_name, {mod, mod.split(".")[0]}))
        elif isinstance(node, ast.ImportFrom) and node.module:
            mod = node.module.lower()
            for alias in node.names:
                if alias.name == "*":
                    continue
                local_name = alias.asname or alias.name
                bound_imports.append((local_name, {mod, mod.split(".")[0], f"{mod}.{alias.name.lower()}"}))
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            used_names.add(node.id)
        elif isinstance(node, ast.Call):
            fn_name = ""
            if isinstance(node.func, ast.Name):
                fn_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                fn_name = node.func.attr
            if fn_name:
                calls.add(fn_name)
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    string_call_args.append((fn_name, node.args[0].value))

    # Only credit imported modules whose local binding is actually referenced in live code (RT2-05)
    imports: Set[str] = set()
    for local_name, tokens in bound_imports:
        if local_name in used_names:
            imports.update(tokens)
        # Track all live-branch imported root packages for dependency reachability
        for tok in tokens:
            root_mod = tok.split(".")[0]
            if root_mod:
                res.runtime_imports.add(root_mod)
                res.runtime_imports.add(root_mod.replace("_", "-"))

    is_svc = bool(imports & {"fastapi", "flask", "django", "starlette", "sanic", "aiohttp", "tornado", "uvicorn", "gunicorn", "litestar"})

    # Verified mitigation primitives via real live imports & call sites
    ff_hits = imports & {"ldclient", "openfeature", "unleashclient", "flagsmith", "statsig", "growthbook", "splitio"}
    if ff_hits:
        _record(res.guardrail_evidence, "feature-flag", f"{rel_path}: import {sorted(ff_hits)[0]}")
    for fn, arg in string_call_args:
        if fn in ("getenv", "get") and re.match(r"^(FEATURE_FLAG_|KILL_SWITCH_)", arg):
            _record(res.guardrail_evidence, "feature-flag", f"{rel_path}: env {arg}")
        if fn == "client" and arg in ("secretsmanager", "kms", "iam", "wafv2"):
            if arg == "secretsmanager":
                _record(res.guardrail_evidence, "secret-rotation", f"{rel_path}: boto3 secretsmanager")
            elif arg == "kms":
                _record(res.crown_jewel_evidence, "crypto-keys", f"{rel_path} (call: boto3 kms)")
            elif arg == "iam":
                _record(res.crown_jewel_evidence, "control-plane-infra", f"{rel_path} (call: boto3 iam)")

    rl_hits = imports & {"slowapi", "django_ratelimit", "flask_limiter"}
    if rl_hits:
        _record(res.guardrail_evidence, "rate-limit", f"{rel_path}: import {sorted(rl_hits)[0]}")

    sec_hits = imports & {"hvac", "google.cloud.secretmanager"}
    if sec_hits:
        _record(res.guardrail_evidence, "secret-rotation", f"{rel_path}: import {sorted(sec_hits)[0]}")

    if calls & {"Depends", "add_middleware", "middleware"} or (imports & {"sqlalchemy", "django.middleware"}):
        sig = sorted((calls & {"Depends", "add_middleware", "middleware"}) or (imports & {"sqlalchemy", "django.middleware"}))[0]
        _record(res.guardrail_evidence, "app-middleware", f"{rel_path}: {sig}")

    # Verified crown-jewel imports
    auth_hits = imports & {"jwt", "pyjwt", "authlib", "oauthlib", "passlib", "saml2", "itsdangerous"}
    if auth_hits:
        _record(res.crown_jewel_evidence, "auth-identity", f"{rel_path} (import: {sorted(auth_hits)[0]})")
    crypto_hits = imports & {"cryptography", "nacl", "hvac", "ecdsa", "cryptodome", "crypto"}
    if crypto_hits:
        _record(res.crown_jewel_evidence, "crypto-keys", f"{rel_path} (import: {sorted(crypto_hits)[0]})")
    pay_hits = imports & {"stripe", "braintree", "adyen", "plaid"}
    if pay_hits:
        _record(res.crown_jewel_evidence, "payments-ledger", f"{rel_path} (import: {sorted(pay_hits)[0]})")

    return is_svc


def _inspect_workflows(repo_root: Path, res: CodeInspection) -> None:
    wf_files: List[Path] = []
    gh_wf = repo_root / ".github" / "workflows"
    if gh_wf.is_dir():
        for p in sorted(gh_wf.iterdir()):
            if p.is_file() and p.suffix.lower() in (".yml", ".yaml"):
                try:
                    p.resolve().relative_to(repo_root)
                except (OSError, ValueError):
                    continue
                wf_files.append(p)
    for alt in (".gitlab-ci.yml", "Jenkinsfile", ".circleci/config.yml", "azure-pipelines.yml"):
        p = repo_root / alt
        if p.is_file():
            try:
                p.resolve().relative_to(repo_root)
            except (OSError, ValueError):
                continue
            wf_files.append(p)

    if wf_files:
        res.has_ci_workflows = True
    for wf in wf_files[:30]:
        content = _read_bounded(wf)
        rel = str(wf.relative_to(repo_root))
        test_hit, deploy_hit = inspect_workflow_content(content, wf.name)
        if test_hit:
            res.has_ci_test_execution = True
            if len(res.ci_evidence) < 6:
                res.ci_evidence.append(f"{rel}: runs `{test_hit}`")
        if deploy_hit:
            res.has_cd_deploy_pipeline = True
            if len(res.ci_evidence) < 6:
                res.ci_evidence.append(f"{rel}: deploy `{deploy_hit}`")


def _parse_toml_sections(text: str) -> Dict[str, List[str]]:
    """Minimal zero-dep TOML section splitter mapping lowercase section header -> lines."""
    sections: Dict[str, List[str]] = {"": []}
    cur = ""
    for raw_line in text.splitlines():
        clean = _strip_yaml_comment(raw_line).strip()
        if not clean:
            continue
        m_sec = re.match(r"^\[\[?\s*([A-Za-z0-9_.\"-]+)\s*\]?\]$", clean)
        if m_sec:
            cur = m_sec.group(1).strip('"').lower()
            sections.setdefault(cur, [])
            continue
        sections.setdefault(cur, []).append(clean)
    return sections


def parse_manifest_content(filename: str, text: str) -> Tuple[Optional[Tuple[str, str]], bool, bool, bool]:
    """Parse pyproject.toml / package.json / Cargo.toml text with strict section scoping.

    Returns (detected_package_or_None, is_lib, is_cli, is_svc).
    """
    low = filename.lower()
    pkg: Optional[Tuple[str, str]] = None
    is_lib = False
    is_cli = False
    is_svc = False

    if low == "pyproject.toml":
        secs = _parse_toml_sections(text)
        # Scope package name strictly to [project] (preferred) or [tool.poetry]
        for sec_name in ("project", "tool.poetry"):
            for line in secs.get(sec_name, []):
                m_name = re.match(r'^name\s*=\s*["\']([A-Za-z0-9_.-]+)["\']$', line)
                if m_name:
                    pkg = ("pypi", m_name.group(1))
                    is_lib = True
                    break
            if pkg:
                break
        if "project.scripts" in secs or "tool.poetry.scripts" in secs:
            is_cli = True
    elif low == "package.json":
        try:
            data = json.loads(text or "{}")
            if isinstance(data, dict):
                name = data.get("name")
                if name and not data.get("private", False):
                    pkg = ("npm", str(name))
                    is_lib = True
                if data.get("exports") or data.get("main") or data.get("types"):
                    if not data.get("private", False):
                        is_lib = True
                if data.get("bin"):
                    is_cli = True
                # Only runtime dependencies classify as a deployed service (never devDependencies)
                deps = data.get("dependencies")
                if isinstance(deps, dict) and any(
                    k in deps for k in ("express", "fastify", "hono", "next", "nuxt", "@nestjs/core", "koa")
                ):
                    is_svc = True
        except json.JSONDecodeError:
            pass
    elif low == "cargo.toml":
        secs = _parse_toml_sections(text)
        pkg_lines = secs.get("package", [])
        publish_false = any(re.match(r"^publish\s*=\s*false\b", line) for line in pkg_lines)
        for line in pkg_lines:
            m_name = re.match(r'^name\s*=\s*["\']([A-Za-z0-9_-]+)["\']$', line)
            if m_name and not publish_false:
                pkg = ("cargo", m_name.group(1))
                is_lib = True
                break
        if "bin" in secs:
            is_cli = True

    return pkg, is_lib, is_cli, is_svc


def _wrangler_has_entrypoint(wname: str, raw_text: str) -> bool:
    """Verify Cloudflare Workers wrangler.toml / wrangler.json / wrangler.jsonc config safely."""
    low = wname.lower()
    keys = ("main", "routes", "compatibility_date", "workers_dev")
    if low.endswith((".json", ".jsonc")):
        no_comments = _strip_jsonc_comments(raw_text)
        no_trailing = re.sub(r",\s*([}\]])", r"\1", no_comments)
        try:
            data = json.loads(no_trailing or "{}")
            if isinstance(data, dict):
                return any(k in data for k in keys)
        except json.JSONDecodeError:
            pass
        return bool(re.search(r'"(?:main|routes|compatibility_date|workers_dev)"\s*:', no_comments))
    # wrangler.toml
    for line in raw_text.splitlines():
        clean = _strip_yaml_comment(line).strip()
        if re.match(r"^(?:main|routes|compatibility_date|workers_dev)\s*=", clean):
            return True
    return False


_PYPI_IMPORT_ALIASES: Dict[str, Tuple[str, ...]] = {
    "pyyaml": ("yaml",),
    "pillow": ("pil",),
    "beautifulsoup4": ("bs4",),
    "scikit-learn": ("sklearn",),
    "pyjwt": ("jwt",),
    "python-jose": ("jose",),
    "python-dateutil": ("dateutil",),
    "opencv-python": ("cv2",),
    "opencv-python-headless": ("cv2",),
    "pycryptodome": ("crypto",),
    "pycryptodomex": ("cryptodome",),
    "python-dotenv": ("dotenv",),
    "psycopg2-binary": ("psycopg2",),
    "attrs": ("attr", "attrs"),
    "graphql-core": ("graphql",),
}

_JS_IMPORT_SPEC_RE = re.compile(
    r"""(?:(?:\bfrom|\bimport)\s*["']([^"']+)["']|\b(?:require|import)\s*\(\s*["']([^"']+)["']\s*\))"""
)
_GO_IMPORT_SPEC_RE = re.compile(r'"([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+)"')
_RUST_USE_CRATE_RE = re.compile(r"\b(?:use|extern\s+crate)\s+(?:::)?([A-Za-z_][A-Za-z0-9_]*)\b")
_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)")


def normalize_dep_tokens(name: str) -> Set[str]:
    """Return canonical lowercase package/module alias tokens for cross-matching manifests & imports."""
    raw = (name or "").strip().lower()
    if not raw:
        return set()
    # Strip version specifiers / extras if present
    raw = re.split(r"[<>=!~;\[\s]", raw, maxsplit=1)[0].strip()
    if not raw:
        return set()
    toks = {raw}
    hy = re.sub(r"[-_.]+", "-", raw)
    un = re.sub(r"[-_.]+", "_", raw)
    toks.add(hy)
    toks.add(un)
    if raw.startswith("@") and "/" in raw:
        # Scoped npm package `@scope/pkg` -> keep full scoped name (never bare `core` to avoid collisions)
        toks.add(raw)
    elif "/" in raw:
        # Go module path `github.com/gin-gonic/gin` -> also index last segment `gin` & `owner/repo`
        segs = [s for s in raw.split("/") if s and not re.fullmatch(r"v\d+", s)]
        if segs:
            toks.add(segs[-1])
            if len(segs) >= 2:
                toks.add(f"{segs[-2]}/{segs[-1]}")
    for alias in _PYPI_IMPORT_ALIASES.get(hy, ()):
        toks.add(alias)
    return toks


def _extract_imports_from_source(content: str, stripped: str, ext: str) -> Set[str]:
    """Extract imported package/module names from a single source file."""
    found: Set[str] = set()
    if ext == ".py":
        try:
            tree = ast.parse(content)
        except SyntaxError:
            return found
        for node in _walk_live_ast(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_m = alias.name.lower().split(".")[0]
                    found.update(normalize_dep_tokens(root_m))
            elif isinstance(node, ast.ImportFrom) and node.module and (node.level or 0) == 0:
                root_m = node.module.lower().split(".")[0]
                found.update(normalize_dep_tokens(root_m))
    elif ext in (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"):
        for m in _JS_IMPORT_SPEC_RE.finditer(stripped):
            spec = (m.group(1) or m.group(2) or "").strip()
            if not spec or spec.startswith((".", "/")):
                continue
            if spec.startswith("@"):
                parts = spec.split("/")
                pkg_name = "/".join(parts[:2]) if len(parts) >= 2 else spec
            else:
                pkg_name = spec.split("/")[0]
            found.update(normalize_dep_tokens(pkg_name))
    elif ext == ".go":
        for m in _GO_IMPORT_SPEC_RE.finditer(stripped):
            found.update(normalize_dep_tokens(m.group(1)))
    elif ext == ".rs":
        for m in _RUST_USE_CRATE_RE.finditer(stripped):
            crate = m.group(1).lower()
            if crate not in ("std", "core", "alloc", "self", "super", "crate"):
                found.update(normalize_dep_tokens(crate))
    return found


def _extract_manifest_dependencies(scan_root: Path, res: CodeInspection) -> None:
    """Populate `runtime_dependencies` and `dev_only_dependencies` from repo manifests."""
    run_deps: Set[str] = set()
    dev_deps: Set[str] = set()

    pkg_json = scan_root / "package.json"
    if pkg_json.is_file():
        try:
            pkg_json.resolve().relative_to(scan_root)
            data = json.loads(_read_bounded(pkg_json) or "{}")
            if isinstance(data, dict):
                for key in ("dependencies", "peerDependencies", "optionalDependencies"):
                    blk = data.get(key)
                    if isinstance(blk, dict):
                        for k in blk:
                            run_deps.update(normalize_dep_tokens(k))
                dblk = data.get("devDependencies")
                if isinstance(dblk, dict):
                    for k in dblk:
                        dev_deps.update(normalize_dep_tokens(k))
        except (OSError, ValueError, json.JSONDecodeError):
            pass

    pyproj = scan_root / "pyproject.toml"
    if pyproj.is_file():
        try:
            pyproj.resolve().relative_to(scan_root)
            raw_py = _read_bounded(pyproj)
            secs = _parse_toml_sections(raw_py)
            # [project] dependencies = [ "pkg>=1.0", ... ]
            in_deps_arr = False
            for line in secs.get("project", []):
                if re.match(r"^dependencies\s*=\s*\[", line):
                    in_deps_arr = True
                if in_deps_arr:
                    for q in re.findall(r'["\']([^"\']+)["\']', line):
                        m = _REQ_NAME_RE.match(q)
                        if m:
                            run_deps.update(normalize_dep_tokens(m.group(1)))
                    if "]" in line:
                        in_deps_arr = False
            for line in secs.get("tool.poetry.dependencies", []):
                m = re.match(r'^([A-Za-z0-9_.-]+)\s*=', line)
                if m and m.group(1).lower() != "python":
                    run_deps.update(normalize_dep_tokens(m.group(1)))
            # Optional/dev sections
            for sec_name, lines in secs.items():
                if sec_name in (
                    "project.optional-dependencies",
                    "dependency-groups",
                    "tool.poetry.dev-dependencies",
                    "tool.poetry.group.dev.dependencies",
                    "tool.poetry.group.test.dependencies",
                ):
                    for line in lines:
                        if sec_name in ("tool.poetry.dev-dependencies", "tool.poetry.group.dev.dependencies", "tool.poetry.group.test.dependencies"):
                            m = re.match(r'^([A-Za-z0-9_.-]+)\s*=', line)
                            if m:
                                dev_deps.update(normalize_dep_tokens(m.group(1)))
                        else:
                            for q in re.findall(r'["\']([^"\']+)["\']', line):
                                m = _REQ_NAME_RE.match(q)
                                if m:
                                    dev_deps.update(normalize_dep_tokens(m.group(1)))
        except (OSError, ValueError):
            pass

    for req_name, target_set in (
        ("requirements.txt", run_deps),
        ("requirements-prod.txt", run_deps),
        ("requirements-dev.txt", dev_deps),
        ("requirements-test.txt", dev_deps),
        ("dev-requirements.txt", dev_deps),
    ):
        rp = scan_root / req_name
        if rp.is_file():
            try:
                rp.resolve().relative_to(scan_root)
                for raw_ln in _read_bounded(rp).splitlines():
                    ln = _strip_yaml_comment(raw_ln).strip()
                    if not ln or ln.startswith("-"):
                        continue
                    m = _REQ_NAME_RE.match(ln)
                    if m:
                        target_set.update(normalize_dep_tokens(m.group(1)))
            except (OSError, ValueError):
                pass

    cargo_toml = scan_root / "Cargo.toml"
    if cargo_toml.is_file():
        try:
            cargo_toml.resolve().relative_to(scan_root)
            secs = _parse_toml_sections(_read_bounded(cargo_toml))
            for sec_name, lines in secs.items():
                if sec_name == "dependencies" or sec_name.endswith(".dependencies"):
                    is_dev_sec = "dev-dependencies" in sec_name or "build-dependencies" in sec_name
                    for line in lines:
                        m = re.match(r'^([A-Za-z0-9_-]+)\s*=', line)
                        if m:
                            (dev_deps if is_dev_sec else run_deps).update(normalize_dep_tokens(m.group(1)))
                elif sec_name in ("dev-dependencies", "build-dependencies"):
                    for line in lines:
                        m = re.match(r'^([A-Za-z0-9_-]+)\s*=', line)
                        if m:
                            dev_deps.update(normalize_dep_tokens(m.group(1)))
        except (OSError, ValueError):
            pass

    go_mod = scan_root / "go.mod"
    if go_mod.is_file():
        try:
            go_mod.resolve().relative_to(scan_root)
            for raw_ln in _read_bounded(go_mod).splitlines():
                ln = raw_ln.split("//", 1)[0].strip()
                m = re.match(r"^(?:require\s+)?([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+)\s+v", ln)
                if m:
                    run_deps.update(normalize_dep_tokens(m.group(1)))
        except (OSError, ValueError):
            pass

    res.runtime_dependencies.update(run_deps)
    res.dev_only_dependencies.update(dev_deps - run_deps)


def _discover_workspace_member_dirs(scan_root: Path) -> List[Path]:
    """Safely discover bounded monorepo workspace member directories within scan_root.

    Supports pnpm-workspace.yaml, package.json `workspaces`, Cargo.toml `[workspace] members`,
    and go.work `use` blocks. Strictly rejects `..` traversal and symlinks escaping scan_root.
    """
    root_resolved = scan_root.resolve()
    patterns: List[str] = []

    # 1. pnpm-workspace.yaml
    pnpm_ws = scan_root / "pnpm-workspace.yaml"
    if pnpm_ws.is_file() and not pnpm_ws.is_symlink():
        try:
            pnpm_ws.resolve().relative_to(root_resolved)
            in_pkgs = False
            for raw_line in _read_bounded(pnpm_ws).splitlines():
                clean = _strip_yaml_comment(raw_line)
                s = clean.strip()
                if not s:
                    continue
                if re.match(r"^packages\s*:", s):
                    in_pkgs = True
                    continue
                if in_pkgs:
                    if not raw_line.startswith((" ", "\t", "-")):
                        in_pkgs = False
                        continue
                    m_item = re.match(r"^-\s*(.+)$", s)
                    if m_item:
                        pat = m_item.group(1).strip().strip("'\"")
                        if pat and not pat.startswith("!"):
                            patterns.append(pat)
        except (OSError, ValueError):
            pass

    # 2. package.json `workspaces` (array or {"packages": [...]})
    pkg_json = scan_root / "package.json"
    if pkg_json.is_file() and not pkg_json.is_symlink():
        try:
            pkg_json.resolve().relative_to(root_resolved)
            data = json.loads(_read_bounded(pkg_json) or "{}")
            if isinstance(data, dict):
                ws_field = data.get("workspaces")
                raw_list: List[str] = []
                if isinstance(ws_field, list):
                    raw_list = [str(x) for x in ws_field if isinstance(x, str)]
                elif isinstance(ws_field, dict) and isinstance(ws_field.get("packages"), list):
                    raw_list = [str(x) for x in ws_field["packages"] if isinstance(x, str)]
                for pat in raw_list:
                    clean_p = pat.strip()
                    if clean_p and not clean_p.startswith("!"):
                        patterns.append(clean_p)
        except (OSError, ValueError, json.JSONDecodeError):
            pass

    # 3. Cargo.toml `[workspace] members = [...]`
    cargo_toml = scan_root / "Cargo.toml"
    if cargo_toml.is_file() and not cargo_toml.is_symlink():
        try:
            cargo_toml.resolve().relative_to(root_resolved)
            secs = _parse_toml_sections(_read_bounded(cargo_toml))
            in_members = False
            for line in secs.get("workspace", []):
                if re.match(r"^members\s*=\s*\[", line):
                    in_members = True
                if in_members:
                    for q in re.findall(r'["\']([^"\']+)["\']', line):
                        if q.strip():
                            patterns.append(q.strip())
                    if "]" in line:
                        in_members = False
        except (OSError, ValueError):
            pass

    # 4. go.work `use (...)` or `use ./mod`
    go_work = scan_root / "go.work"
    if go_work.is_file() and not go_work.is_symlink():
        try:
            go_work.resolve().relative_to(root_resolved)
            in_use_block = False
            for raw_line in _read_bounded(go_work).splitlines():
                ln = raw_line.split("//", 1)[0].strip()
                if not ln:
                    continue
                if re.match(r"^use\s*\($", ln):
                    in_use_block = True
                    continue
                if in_use_block:
                    if ln.startswith(")"):
                        in_use_block = False
                        continue
                    mod_dir = ln.strip().strip('"')
                    if mod_dir:
                        patterns.append(mod_dir)
                else:
                    m_single = re.match(r"^use\s+(\S+)$", ln)
                    if m_single:
                        mod_dir = m_single.group(1).strip('"')
                        if mod_dir:
                            patterns.append(mod_dir)
        except (OSError, ValueError):
            pass

    members: List[Path] = []
    seen: Set[Path] = set()
    for raw_pat in patterns:
        if len(members) >= _MAX_WORKSPACE_MEMBERS:
            break
        norm_pat = raw_pat.replace("\\", "/").strip()
        while norm_pat.startswith("./"):
            norm_pat = norm_pat[2:]
        norm_pat = norm_pat.strip("/")
        if not norm_pat or norm_pat.startswith("/") or norm_pat == ".":
            continue
        segs = [s for s in norm_pat.split("/") if s]
        if any(s == ".." for s in segs) or any(s in _SKIP_DIRS for s in segs):
            continue

        candidates: List[Path] = []
        if any(ch in norm_pat for ch in ("*", "?", "[")):
            # Reject overly deep recursive globs; expand safely under scan_root
            if "**" in norm_pat:
                continue
            try:
                candidates = sorted(scan_root.glob(norm_pat))
            except (OSError, ValueError):
                candidates = []
        else:
            candidates = [scan_root / norm_pat]

        for cand in candidates:
            if len(members) >= _MAX_WORKSPACE_MEMBERS:
                break
            if cand.is_symlink() or not cand.is_dir():
                continue
            try:
                resolved = cand.resolve()
                resolved.relative_to(root_resolved)
            except (OSError, ValueError):
                continue
            if resolved == root_resolved or resolved in seen:
                continue
            if any(part in _SKIP_DIRS for part in resolved.relative_to(root_resolved).parts):
                continue
            seen.add(resolved)
            members.append(resolved)

    return members


def _parse_manifests(scan_root: Path, res: CodeInspection) -> Tuple[bool, bool, bool, bool]:
    """Extract package identifiers & archetype hints from standard manifests.

    Returns (has_library_manifest, has_cli_scripts, has_service_manifest, has_infra_manifest).
    """
    is_lib = False
    is_cli = False
    is_svc = False
    is_infra = False

    for fname in ("pyproject.toml", "package.json", "Cargo.toml"):
        fpath = scan_root / fname
        if fpath.is_file():
            try:
                fpath.resolve().relative_to(scan_root)
            except (OSError, ValueError):
                continue
            pkg, flib, fcli, fsvc = parse_manifest_content(fname, _read_bounded(fpath))
            if pkg:
                res.detected_packages.append(pkg)
            is_lib = is_lib or flib
            is_cli = is_cli or fcli
            is_svc = is_svc or fsvc
            if fname == "Cargo.toml" and (scan_root / "src" / "main.rs").is_file():
                is_cli = True

    # Go, legacy Python, Ruby, PHP, JVM, Swift, and .NET library/CLI manifests (local-vs-remote parity)
    for fname in (
        "go.mod",
        "setup.py",
        "setup.cfg",
        "Gemfile",
        "composer.json",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "Package.swift",
    ):
        fpath = scan_root / fname
        if fpath.is_file():
            try:
                fpath.resolve().relative_to(scan_root)
            except (OSError, ValueError):
                continue
            is_lib = True
            if fname == "go.mod" and ((scan_root / "main.go").is_file() or (scan_root / "cmd").is_dir()):
                is_cli = True

    try:
        for child in scan_root.iterdir():
            if not child.is_file():
                continue
            try:
                child.resolve().relative_to(scan_root)
            except (OSError, ValueError):
                continue
            low_name = child.name.lower()
            if low_name.endswith((".gemspec", ".csproj")):
                is_lib = True
            elif low_name in ("action.yml", "action.yaml"):
                is_infra = True
    except OSError:
        pass

    # Wrangler / Cloudflare Worker config (TOML, JSON, JSONC)
    for wname in ("wrangler.toml", "wrangler.json", "wrangler.jsonc"):
        wp = scan_root / wname
        if wp.is_file():
            try:
                wp.resolve().relative_to(scan_root)
            except (OSError, ValueError):
                continue
            if _wrangler_has_entrypoint(wname, _read_bounded(wp)):
                is_svc = True
                _record(res.guardrail_evidence, "edge-waf", f"{wname}: Cloudflare Workers edge entrypoint")

    _extract_manifest_dependencies(scan_root, res)

    # Monorepo workspace member discovery (when scanning a workspace root)
    member_dirs = _discover_workspace_member_dirs(scan_root)
    root_resolved = scan_root.resolve()
    for mdir in member_dirs:
        rel_m = mdir.relative_to(root_resolved).as_posix()
        if rel_m not in res.workspace_members:
            res.workspace_members.append(rel_m)
        _extract_manifest_dependencies(mdir, res)
        for fname in ("pyproject.toml", "package.json", "Cargo.toml"):
            fpath = mdir / fname
            if fpath.is_file() and not fpath.is_symlink():
                try:
                    fpath.resolve().relative_to(root_resolved)
                except (OSError, ValueError):
                    continue
                pkg, flib, fcli, fsvc = parse_manifest_content(fname, _read_bounded(fpath))
                if pkg and pkg not in res.detected_packages:
                    res.detected_packages.append(pkg)
                is_lib = is_lib or flib
                is_cli = is_cli or fcli
                is_svc = is_svc or fsvc
        if (mdir / "go.mod").is_file() and not (mdir / "go.mod").is_symlink():
            is_lib = True
            if (mdir / "main.go").is_file() or (mdir / "cmd").is_dir():
                is_cli = True
        for wname in ("wrangler.toml", "wrangler.json", "wrangler.jsonc"):
            wp = mdir / wname
            if wp.is_file() and not wp.is_symlink():
                try:
                    wp.resolve().relative_to(root_resolved)
                except (OSError, ValueError):
                    continue
                if _wrangler_has_entrypoint(wname, _read_bounded(wp)):
                    is_svc = True
                    _record(res.guardrail_evidence, "edge-waf", f"{rel_m}/{wname}: Cloudflare Workers edge entrypoint")

    return is_lib, is_cli, is_svc, is_infra


def _check_path_crown_jewels(rel_path: str, res: CodeInspection, *, allow_dir_tokens: bool) -> None:
    """Emit crown-jewel markers only from high-confidence security tokens (excluding benign compounds)."""
    path_tokens = _tokenize_path(rel_path)
    if path_tokens & _BENIGN_NON_SECURITY_TOKENS:
        return

    for category, tok_set in _CROWN_HIGH_CONF_TOKENS.items():
        matched = path_tokens & tok_set
        if matched:
            _record(res.crown_jewel_evidence, category, f"{rel_path} (token: {sorted(matched)[0]})")

    if allow_dir_tokens:
        dir_parts = Path(rel_path).parts[:-1]
        dir_tokens: Set[str] = set()
        for seg in dir_parts:
            dir_tokens.update(_tokenize_path(seg))
        if not (dir_tokens & _BENIGN_NON_SECURITY_TOKENS):
            for category, tok_set in _CROWN_DIR_TOKENS.items():
                matched = dir_tokens & tok_set
                if matched:
                    _record(res.crown_jewel_evidence, category, f"{rel_path} (dir: {sorted(matched)[0]})")


def inspect_local_codebase(repo_root: Path, subpath: Optional[str] = None) -> CodeInspection:
    """Inspect a local repository (optionally scoped to a monorepo subpath)."""
    root = repo_root.resolve()
    res = CodeInspection(scoped_path=subpath, is_sample_or_cookbook=_is_sample_or_cookbook_name(root.name))

    # Repo-wide CI/security metadata always lives at repository root
    _inspect_workflows(root, res)
    res.has_security_policy = (root / "SECURITY.md").is_file() or (root / ".github" / "SECURITY.md").is_file()
    res.has_dependabot_or_renovate = any(
        (root / rel).is_file()
        for rel in (".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json", ".github/renovate.json")
    )

    if subpath:
        candidate = (root / subpath).resolve()
        try:
            candidate.relative_to(root)
        except ValueError as exc:
            raise ValueError(f"--path {subpath!r} escapes repository root") from exc
        if not candidate.exists():
            raise ValueError(f"--path {subpath!r} does not exist inside {root}")
        if not candidate.is_dir():
            raise ValueError(f"--path {subpath!r} must be a directory, not a file")
        scan_root = candidate
    else:
        scan_root = root

    is_lib, is_cli, is_svc, is_infra = _parse_manifests(scan_root, res)
    iac_file_count = 1 if is_infra else 0
    code_file_count = 0
    test_imports_accum: Set[str] = set()

    for cur_dir, dirs, files in os.walk(scan_root, followlinks=False):
        # Skip non-code/vendor/.github dirs and any symlink directory escaping scan_root/root
        safe_dirs: List[str] = []
        for d in sorted(dirs):
            if d in _SKIP_DIRS or d == ".github":
                continue
            dpath = Path(cur_dir) / d
            try:
                dpath.resolve().relative_to(scan_root)
            except (OSError, ValueError):
                continue
            safe_dirs.append(d)
        dirs[:] = safe_dirs

        rel_dir = os.path.relpath(cur_dir, scan_root)
        dir_segs_lower = {seg.lower() for seg in Path(rel_dir).parts if seg not in (".", "")}
        in_non_prod_dir = bool(dir_segs_lower & _NON_PROD_DIRS)
        in_test_dir = bool(dir_segs_lower & _TEST_DIR_NAMES)

        for fname in sorted(files):
            if res.files_scanned >= _MAX_FILES:
                break
            fpath = Path(cur_dir) / fname

            # Symlink escape protection (RT-06): never read files resolving outside scan_root / repo_root
            try:
                resolved_fpath = fpath.resolve()
                resolved_fpath.relative_to(scan_root)
                resolved_fpath.relative_to(root)
            except (OSError, ValueError):
                continue

            rel_path = fname if rel_dir == "." else f"{rel_dir}/{fname}"
            ext = fpath.suffix.lower()
            is_doc = ext in _DOC_EXTENSIONS or in_non_prod_dir
            is_test_path = in_test_dir or bool(_TEST_FILE_RE.search(rel_path))

            if is_doc:
                continue

            # Never let test fixtures/files poison IaC, crown jewels, or guardrails
            if is_test_path:
                res.files_scanned += 1
                if ext in _CODE_EXTENSIONS:
                    code_file_count += 1
                    content = _read_bounded(fpath)
                    if content:
                        test_ok = False
                        if ext == ".py":
                            test_ok = _python_file_has_tests(content)
                            test_imports_accum.update(_extract_imports_from_source(content, "", ext))
                        else:
                            stripped = _strip_comments_and_strings(content, ext, fname)
                            test_imports_accum.update(_extract_imports_from_source(content, stripped, ext))
                            if ext in (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"):
                                test_ok = bool(_JS_TEST_BODY.search(stripped))
                            elif ext == ".go":
                                test_ok = bool(_GO_TEST_BODY.search(stripped))
                            elif ext == ".rs":
                                test_ok = bool(_RUST_TEST_BODY.search(stripped))
                            elif ext in (".java", ".kt", ".cs"):
                                test_ok = bool(_JVM_TEST_BODY.search(stripped))
                        if test_ok:
                            res.has_verified_tests = True
                            if len(res.test_evidence) < 5:
                                res.test_evidence.append(rel_path)
                continue

            if fname in ("Dockerfile", "docker-compose.yml", "docker-compose.yaml", "Chart.yaml") or ext in (".tf", ".hcl"):
                res.has_container_or_iac = True
                iac_file_count += 1
                if fname in ("Dockerfile", "docker-compose.yml", "docker-compose.yaml", "Chart.yaml"):
                    if rel_dir == "." or not is_lib:
                        is_svc = True

            res.files_scanned += 1
            if ext in _CODE_EXTENSIONS:
                code_file_count += 1

            content = _read_bounded(fpath)
            if not content:
                continue

            # 2. Verify real mitigation primitives & crown jewels
            if ext == ".py":
                res.ecosystems_scanned.add("pypi")
                if _inspect_python_ast(content, rel_path, res):
                    is_svc = True
                _check_path_crown_jewels(rel_path, res, allow_dir_tokens=False)
                continue

            active_content = _strip_comments_and_strings(content, ext, fname)
            if ext in (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"):
                res.ecosystems_scanned.add("npm")
                res.runtime_imports.update(_extract_imports_from_source(content, active_content, ext))
            elif ext == ".go":
                res.ecosystems_scanned.add("go")
                res.runtime_imports.update(_extract_imports_from_source(content, active_content, ext))
            elif ext == ".rs":
                res.ecosystems_scanned.add("cargo")
                res.runtime_imports.update(_extract_imports_from_source(content, active_content, ext))
            if not active_content.strip():
                continue

            if ext in _CONFIG_EXTENSIONS or fname.lower() in ("dockerfile", "nginx.conf", "envoy.yaml", "caddyfile"):
                m = _EDGE_WAF_CONFIG_RE.search(active_content)
                if m:
                    _record(res.guardrail_evidence, "edge-waf", f"{rel_path}: {m.group(0)}")
                m = _RATE_LIMIT_RE.search(active_content)
                if m:
                    _record(res.guardrail_evidence, "rate-limit", f"{rel_path}: {m.group(0)}")
                m = _GATEWAY_AUTH_RE.search(active_content)
                if m:
                    _record(res.guardrail_evidence, "gateway-auth", f"{rel_path}: {m.group(0)}")
                m = _IAM_EGRESS_RE.search(active_content)
                if m:
                    _record(res.guardrail_evidence, "iam-egress", f"{rel_path}: {m.group(0).strip()}")
                m = _SECRET_ROTATION_RE.search(active_content)
                if m:
                    _record(res.guardrail_evidence, "secret-rotation", f"{rel_path}: {m.group(0)}")

            if ext in _CODE_EXTENSIONS:
                m = _FEATURE_FLAG_RE.search(active_content)
                if m:
                    _record(res.guardrail_evidence, "feature-flag", f"{rel_path}: {m.group(0)}")
                m = _RATE_LIMIT_RE.search(active_content)
                if m:
                    _record(res.guardrail_evidence, "rate-limit", f"{rel_path}: {m.group(0)}")
                m = _SECRET_ROTATION_RE.search(active_content)
                if m:
                    _record(res.guardrail_evidence, "secret-rotation", f"{rel_path}: {m.group(0)}")
                m = _APP_MIDDLEWARE_RE.search(active_content)
                if m:
                    _record(res.guardrail_evidence, "app-middleware", f"{rel_path}: {m.group(0)}")
                if _SERVICE_HINT_RE.search(active_content):
                    is_svc = True

            # 3. Precision crown-jewel detection (verified code/IaC symbol OR high-confidence security token)
            _check_path_crown_jewels(rel_path, res, allow_dir_tokens=False)
            for category, regex in _CROWN_CONTENT_RE.items():
                cm = regex.search(active_content)
                if cm:
                    _record(res.crown_jewel_evidence, category, f"{rel_path} (symbol: {cm.group(0)})")

        if res.files_scanned >= _MAX_FILES:
            break

    res.dev_only_dependencies -= res.runtime_dependencies
    res.test_only_imports = test_imports_accum - res.runtime_imports

    # Determine asset archetype cleanly
    if iac_file_count > 0 and code_file_count == 0:
        res.detected_archetype = "infra"
    elif is_svc:
        res.detected_archetype = "service"
    elif is_lib:
        res.detected_archetype = "library"
    elif is_cli:
        res.detected_archetype = "cli"
    else:
        res.detected_archetype = "unknown"

    return res


def normalize_remote_subpath(subpath: Optional[str]) -> Optional[str]:
    """Normalize a remote subpath (strip leading ./ and /, reject .. traversal)."""
    if not subpath:
        return None
    s = subpath.strip().replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    s = s.strip("/")
    if not s or s == ".":
        return None
    parts = [p for p in s.split("/") if p and p != "."]
    if any(p == ".." for p in parts):
        raise ValueError(f"--path {subpath!r} escapes repository root")
    return "/".join(parts) if parts else None


def inspect_remote_tree_paths(
    paths: List[str],
    *,
    subpath: Optional[str] = None,
) -> CodeInspection:
    """Precision path-only fallback when scanning a remote GitHub repo without local checkout."""
    norm_clean = normalize_remote_subpath(subpath)
    res = CodeInspection(scoped_path=norm_clean)
    norm_sub = (norm_clean + "/") if norm_clean else None

    iac_count = 0
    has_root_dockerfile = False
    has_root_worker_config = False
    has_root_pkg_manifest = False
    has_any_pkg_manifest = False

    for p in paths:
        low = p.lower()
        if low.startswith(".github/workflows/") and (low.endswith(".yml") or low.endswith(".yaml")):
            res.has_ci_workflows = True
        if low in ("security.md", ".github/security.md"):
            res.has_security_policy = True
        if low in (".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json"):
            res.has_dependabot_or_renovate = True

        # Never scan .github/ files for crown jewels or guardrails
        if low.startswith(".github/"):
            continue

        if norm_sub:
            if not p.startswith(norm_sub):
                continue
            rel_p = p[len(norm_sub):]
        else:
            rel_p = p

        if not rel_p:
            continue

        rel_parts = [seg.lower() for seg in Path(rel_p).parts]
        dir_parts = rel_parts[:-1]
        fname = rel_parts[-1]
        ext = Path(rel_p).suffix.lower()

        # Filter vendor/skip dirs and non-prod dirs (examples, bench, evals, fixtures, docs, errors)
        if any(seg in _SKIP_DIRS or seg in _NON_PROD_DIRS for seg in dir_parts):
            continue
        if ext in _DOC_EXTENSIONS:
            continue

        # Handle test files/dirs: detect real code tests (excluding support/fixture helpers), then ALWAYS skip
        in_test_dir = any(seg in _TEST_DIR_NAMES for seg in dir_parts)
        if in_test_dir or _TEST_FILE_RE.search(rel_p):
            res.files_scanned += 1
            is_support_file = fname in _NON_TEST_SUPPORT_FILES or bool(re.match(r"^helpers?\.", fname))
            if ext in _CODE_EXTENSIONS and not is_support_file:
                res.has_verified_tests = True
                if len(res.test_evidence) < 5:
                    res.test_evidence.append(f"{rel_p} (remote path)")
            continue

        res.files_scanned += 1
        is_top_level = len(dir_parts) == 0

        if (
            fname in (
                "pyproject.toml",
                "package.json",
                "cargo.toml",
                "setup.py",
                "setup.cfg",
                "go.mod",
                "gemfile",
                "composer.json",
                "pom.xml",
                "build.gradle",
                "build.gradle.kts",
                "package.swift",
            )
            or fname.endswith((".gemspec", ".csproj"))
        ):
            has_any_pkg_manifest = True
            if is_top_level:
                has_root_pkg_manifest = True

        if (
            fname in ("dockerfile", "docker-compose.yml", "docker-compose.yaml", "chart.yaml")
            or (is_top_level and fname in ("action.yml", "action.yaml"))
            or ext in (".tf", ".hcl")
        ):
            res.has_container_or_iac = True
            iac_count += 1
            if is_top_level and fname in ("dockerfile", "docker-compose.yml", "docker-compose.yaml", "chart.yaml"):
                has_root_dockerfile = True

        if fname in ("wrangler.toml", "wrangler.json", "wrangler.jsonc", "nginx.conf", "envoy.yaml"):
            _record(res.guardrail_evidence, "edge-waf", f"{rel_p} (remote config)")
            if is_top_level and fname in ("wrangler.toml", "wrangler.json", "wrangler.jsonc"):
                has_root_worker_config = True

        # High-precision crown-jewel detection (excludes benign compounds & docs/examples/tests)
        _check_path_crown_jewels(rel_p, res, allow_dir_tokens=True)

    # Root library manifest takes precedence over nested Dockerfiles (RT-09); root wrangler config marks service
    if has_root_worker_config or (has_root_dockerfile and not has_root_pkg_manifest):
        res.detected_archetype = "service"
    elif iac_count > 0 and not has_any_pkg_manifest:
        res.detected_archetype = "infra"
    elif has_any_pkg_manifest:
        res.detected_archetype = "library"
    elif has_root_dockerfile:
        res.detected_archetype = "service"
    else:
        res.detected_archetype = "unknown"

    return res
