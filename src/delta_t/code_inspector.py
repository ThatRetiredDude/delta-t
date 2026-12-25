"""Content- & AST-aware codebase inspector for Mitigation Tempo (MT) and crown-jewel precision.

Replaces naive filename-substring heuristics with bounded, deterministic inspection of:
- CI/CD workflow YAML commands (real test execution vs. lint-only workflows; real deploy pipelines)
- Verified test definitions (Python AST, JS/TS/Go/Rust/Java test constructs)
- Real mitigation primitives mapped to CWE guardrail classes:
    edge-waf, rate-limit, gateway-auth, feature-flag, iam-egress, secret-rotation, app-middleware
- Word-boundary & import-verified crown-jewel markers (monorepo --path scoped)
- Asset archetype detection (service vs. library vs. infra vs. cli) & package manifest extraction
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
import json
import os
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

_DOC_EXTENSIONS = {".md", ".rst", ".txt", ".adoc", ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".lock"}
_CODE_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".kt", ".rb", ".php", ".cs", ".c", ".cc", ".cpp", ".h", ".hpp"}
_CONFIG_EXTENSIONS = {".tf", ".tfvars", ".hcl", ".yaml", ".yml", ".json", ".toml", ".conf", ".cfg", ".ini", ".vcl", ".jsonc"}

_MAX_FILES = 1500
_MAX_READ_BYTES = 131072

# --- Workflow command patterns (real test & deploy steps, not lint/stale bots) ---
_CI_TEST_CMD = re.compile(
    r"\b(pytest|py\.test|python3?\s+-m\s+(?:unittest|pytest)|npm\s+(?:run\s+)?test|pnpm\s+test|"
    r"yarn\s+test|vitest|jest|mocha|go\s+test|cargo\s+test|mvn\s+test|gradle\s+test|rspec|"
    r"dotnet\s+test|phpunit|ctest|bundle\s+exec\s+rspec|make\s+test|tox\b|nox\b)\b",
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

# --- Real test file naming & body patterns ---
_TEST_FILE_RE = re.compile(
    r"(^|/)(tests?|__tests__|spec|specs)/|"
    r"(^|/)(test_[^/]+\.py|[^/]+_test\.(py|go|rs)|[^/]+\.(test|spec)\.(js|ts|jsx|tsx|mjs)|[^/]+Test\.(java|kt|cs))$",
    re.I,
)
_JS_TEST_BODY = re.compile(r"\b(describe|it|test)\s*\(|expect\s*\(")
_GO_TEST_BODY = re.compile(r"\bfunc\s+Test[A-Z0-9_]*\s*\(")
_RUST_TEST_BODY = re.compile(r"#\[(?:tokio::)?test\]")
_JVM_TEST_BODY = re.compile(r"@Test\b|\[Fact\]|\[Test\]")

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

# --- Word-boundary Crown-Jewel Path Tokens & Content Confirmers ---
# Never matches substrings like 'AUTHORS.md' (auth), 'keyboard.py' (key), 'diameter.py' (iam)
_CROWN_PATH_TOKENS: Dict[str, Set[str]] = {
    "auth-identity": {"auth", "authn", "authz", "oauth", "oauth2", "jwt", "oidc", "saml", "sso", "rbac", "login", "session", "identity", "idp"},
    "crypto-keys": {"crypto", "kms", "hsm", "vault", "signing", "keystore", "secrets", "secret", "tls", "mtls", "pkcs", "x509", "certs"},
    "payments-ledger": {"billing", "payment", "payments", "stripe", "ledger", "wallet", "treasury", "invoice", "checkout", "payout"},
    "control-plane-infra": {"terraform", "k8s", "kubernetes", "helm", "envoy", "istio", "gateway", "iam", "ingress", "cluster"},
    "pii-health-gov": {"pii", "hipaa", "fedramp", "fisma", "clearance", "patient", "citizen", "ssn", "phi", "classified"},
}

_CROWN_CONTENT_RE: Dict[str, re.Pattern[str]] = {
    "auth-identity": re.compile(r"\b(pyjwt|jsonwebtoken|authlib|passport|next-auth|oauth2|oidc|saml2|verify_jwt|check_permission)\b", re.I),
    "crypto-keys": re.compile(r"\b(aws_kms_key|cryptography\.hazmat|nacl\.|hvac|kms\.encrypt|kms\.sign|ecdsa|ed25519|rsa\.generate)\b", re.I),
    "payments-ledger": re.compile(r"\b(stripe\.|braintree|adyen|plaid|payment_intent|charge_card|ledger_entry)\b", re.I),
    "control-plane-infra": re.compile(r"\b(aws_iam_role|aws_eks_cluster|kind:\s*(?:Deployment|Ingress|AuthorizationPolicy)|resource\s+\"aws_)\b", re.I),
    "pii-health-gov": re.compile(r"\b(fedramp|fisma|hipaa|social_security|patient_record|pii_redact|govcloud)\b", re.I),
}

_SERVICE_HINT_RE = re.compile(
    r"\b(FastAPI\(|Flask\(|express\(\)|new\s+Hono\(|http\.ListenAndServe|actix_web|axum::Router|"
    r"SpringBootApplication|uvicorn|gunicorn|EXPOSE\s+\d+|kind:\s*(?:Deployment|Service|Ingress))\b",
    re.I,
)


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
    # Verified mitigation primitives -> list of "rel_path: signal" evidence
    guardrail_evidence: Dict[str, List[str]] = field(default_factory=dict)
    # Verified crown-jewel categories -> list of evidence
    crown_jewel_evidence: Dict[str, List[str]] = field(default_factory=dict)
    # Asset archetype & package metadata
    detected_archetype: str = "unknown"  # service | library | infra | cli | unknown
    detected_packages: List[Tuple[str, str]] = field(default_factory=list)
    ci_evidence: List[str] = field(default_factory=list)
    test_evidence: List[str] = field(default_factory=list)

    @property
    def verified_guardrail_classes(self) -> Set[str]:
        return {k for k, v in self.guardrail_evidence.items() if v}

    @property
    def crown_jewel_markers(self) -> List[str]:
        return sorted(k for k, v in self.crown_jewel_evidence.items() if v)


def _tokenize_path(rel_path: str) -> Set[str]:
    """Split path into lowercase word-boundary tokens (including camelCase splitting)."""
    # Split camelCase before lowercasing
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


def _python_file_has_tests(content: str) -> bool:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return bool(re.search(r"^\s*def\s+test_", content, re.M))
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            return True
        if isinstance(node, ast.ClassDef):
            for base in node.bases:
                if isinstance(base, ast.Attribute) and base.attr == "TestCase":
                    return True
                if isinstance(base, ast.Name) and base.id == "TestCase":
                    return True
    return False


def _strip_line_comments(content: str) -> str:
    """Remove full-line # and // comments so commented-out directives cannot game inspection."""
    return "\n".join(
        line for line in content.splitlines()
        if not line.lstrip().startswith(("#", "//", "/*", "*"))
    )


def _inspect_python_ast(content: str, rel_path: str, res: CodeInspection) -> bool:
    """Inspect Python source strictly via AST imports/calls (immune to regex/string-literal false positives).

    Returns True if the file imports or constructs a web/API service framework.
    """
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return False

    imports: Set[str] = set()
    calls: Set[str] = set()
    string_call_args: List[Tuple[str, str]] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name.lower()
                imports.add(mod)
                imports.add(mod.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            mod = node.module.lower()
            imports.add(mod)
            imports.add(mod.split(".")[0])
            for alias in node.names:
                imports.add(f"{mod}.{alias.name.lower()}")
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

    is_svc = bool(imports & {"fastapi", "flask", "django", "starlette", "sanic", "aiohttp", "tornado", "uvicorn", "gunicorn", "litestar"})

    # Verified mitigation primitives via real imports & call sites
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
        wf_files.extend(p for p in gh_wf.iterdir() if p.is_file() and p.suffix.lower() in (".yml", ".yaml"))
    for alt in (".gitlab-ci.yml", "Jenkinsfile", ".circleci/config.yml", "azure-pipelines.yml"):
        p = repo_root / alt
        if p.is_file():
            wf_files.append(p)

    if wf_files:
        res.has_ci_workflows = True
    for wf in wf_files[:30]:
        content = _read_bounded(wf)
        rel = str(wf.relative_to(repo_root))
        m_test = _CI_TEST_CMD.search(content)
        if m_test:
            res.has_ci_test_execution = True
            if len(res.ci_evidence) < 6:
                res.ci_evidence.append(f"{rel}: runs `{m_test.group(0)}`")
        m_dep = _CI_DEPLOY_CMD.search(content)
        if m_dep:
            res.has_cd_deploy_pipeline = True
            if len(res.ci_evidence) < 6:
                res.ci_evidence.append(f"{rel}: deploy `{m_dep.group(0)}`")


def _parse_manifests(scan_root: Path, res: CodeInspection) -> Tuple[bool, bool, bool]:
    """Extract package identifiers & archetype hints from standard manifests.

    Returns (has_library_manifest, has_cli_scripts, has_service_manifest).
    """
    is_lib = False
    is_cli = False
    is_svc = False

    # Python pyproject.toml
    pyproject = scan_root / "pyproject.toml"
    if pyproject.is_file():
        txt = _read_bounded(pyproject)
        m_name = re.search(r'^\s*name\s*=\s*["\']([A-Za-z0-9_.-]+)["\']', txt, re.M)
        if m_name:
            res.detected_packages.append(("pypi", m_name.group(1)))
            is_lib = True
        if "[project.scripts]" in txt or "[tool.poetry.scripts]" in txt:
            is_cli = True

    # Node package.json
    pkg_json = scan_root / "package.json"
    if pkg_json.is_file():
        try:
            data = json.loads(_read_bounded(pkg_json) or "{}")
            if isinstance(data, dict):
                name = data.get("name")
                if name and not data.get("private", False):
                    res.detected_packages.append(("npm", str(name)))
                    is_lib = True
                if data.get("exports") or data.get("main") or data.get("types"):
                    if not data.get("private", False):
                        is_lib = True
                if data.get("bin"):
                    is_cli = True
                deps = {**(data.get("dependencies") or {}), **(data.get("devDependencies") or {})}
                if any(k in deps for k in ("express", "fastify", "hono", "next", "nuxt", "@nestjs/core", "koa")):
                    is_svc = True
        except json.JSONDecodeError:
            pass

    # Rust Cargo.toml
    cargo = scan_root / "Cargo.toml"
    if cargo.is_file():
        txt = _read_bounded(cargo)
        m_name = re.search(r'^\s*name\s*=\s*["\']([A-Za-z0-9_-]+)["\']', txt, re.M)
        if m_name and "publish = false" not in txt:
            res.detected_packages.append(("cargo", m_name.group(1)))
            is_lib = True
        if (scan_root / "src" / "main.rs").is_file() or "[[bin]]" in txt:
            is_cli = True

    # Wrangler / Cloudflare Worker config
    for wname in ("wrangler.toml", "wrangler.json", "wrangler.jsonc"):
        wp = scan_root / wname
        if wp.is_file():
            txt = _read_bounded(wp)
            if re.search(r"\b(main|routes|compatibility_date|workers_dev)\b", txt):
                is_svc = True
                _record(res.guardrail_evidence, "edge-waf", f"{wname}: Cloudflare Workers edge entrypoint")

    return is_lib, is_cli, is_svc


def inspect_local_codebase(repo_root: Path, subpath: Optional[str] = None) -> CodeInspection:
    """Inspect a local repository (optionally scoped to a monorepo subpath)."""
    root = repo_root.resolve()
    res = CodeInspection(scoped_path=subpath)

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
        scan_root = candidate
    else:
        scan_root = root

    is_lib, is_cli, is_svc = _parse_manifests(scan_root, res)
    iac_file_count = 0
    code_file_count = 0

    for cur_dir, dirs, files in os.walk(scan_root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        rel_dir = os.path.relpath(cur_dir, scan_root)
        for fname in sorted(files):
            if res.files_scanned >= _MAX_FILES:
                break
            fpath = Path(cur_dir) / fname
            rel_path = fname if rel_dir == "." else f"{rel_dir}/{fname}"
            ext = fpath.suffix.lower()
            is_doc = ext in _DOC_EXTENSIONS or rel_path.lower().startswith(("docs/", "doc/"))
            is_test_path = bool(_TEST_FILE_RE.search(rel_path))

            if fname in ("Dockerfile", "docker-compose.yml", "docker-compose.yaml", "Chart.yaml") or ext in (".tf", ".hcl"):
                res.has_container_or_iac = True
                iac_file_count += 1
                if fname in ("Dockerfile", "docker-compose.yml", "docker-compose.yaml", "Chart.yaml"):
                    is_svc = True

            if is_doc:
                continue

            res.files_scanned += 1
            if ext in _CODE_EXTENSIONS:
                code_file_count += 1

            content = _read_bounded(fpath)
            if not content:
                continue

            # 1. Verify real test definitions (never match 'latest.json' / 'attestation.txt')
            if is_test_path and ext in _CODE_EXTENSIONS:
                test_ok = False
                if ext == ".py":
                    test_ok = _python_file_has_tests(content)
                elif ext in (".js", ".ts", ".jsx", ".tsx", ".mjs"):
                    test_ok = bool(_JS_TEST_BODY.search(content))
                elif ext == ".go":
                    test_ok = bool(_GO_TEST_BODY.search(content))
                elif ext == ".rs":
                    test_ok = bool(_RUST_TEST_BODY.search(content))
                elif ext in (".java", ".kt", ".cs"):
                    test_ok = bool(_JVM_TEST_BODY.search(content))
                if test_ok:
                    res.has_verified_tests = True
                    if len(res.test_evidence) < 5:
                        res.test_evidence.append(rel_path)
                # Do not let test fixtures poison production crown jewels or guardrail primitives
                continue

            # 2. Verify real mitigation primitives & crown jewels
            if ext == ".py":
                if _inspect_python_ast(content, rel_path, res):
                    is_svc = True
                # Word-boundary path token check still applies (ignores string/regex literals)
                path_tokens = _tokenize_path(rel_path)
                for category, tok_set in _CROWN_PATH_TOKENS.items():
                    matched_toks = path_tokens & tok_set
                    if matched_toks:
                        _record(res.crown_jewel_evidence, category, f"{rel_path} (token: {sorted(matched_toks)[0]})")
                continue

            active_content = _strip_line_comments(content)
            if not active_content:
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

            # 3. Precision crown-jewel detection (word-boundary path OR verified import/resource)
            path_tokens = _tokenize_path(rel_path)
            for category, tok_set in _CROWN_PATH_TOKENS.items():
                matched_toks = path_tokens & tok_set
                if matched_toks:
                    _record(res.crown_jewel_evidence, category, f"{rel_path} (token: {sorted(matched_toks)[0]})")
                    continue
                cm = _CROWN_CONTENT_RE[category].search(active_content)
                if cm:
                    _record(res.crown_jewel_evidence, category, f"{rel_path} (symbol: {cm.group(0)})")

        if res.files_scanned >= _MAX_FILES:
            break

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


def inspect_remote_tree_paths(
    paths: List[str],
    *,
    subpath: Optional[str] = None,
) -> CodeInspection:
    """Precision path-only fallback when scanning a remote GitHub repo without local checkout."""
    res = CodeInspection(scoped_path=subpath)
    norm_sub = subpath.strip("/").rstrip("/") + "/" if subpath else None
    iac_count = 0
    has_dockerfile = False
    has_pkg_manifest = False

    for p in paths:
        low = p.lower()
        if low.startswith(".github/workflows/") and (low.endswith(".yml") or low.endswith(".yaml")):
            res.has_ci_workflows = True
        if low in ("security.md", ".github/security.md"):
            res.has_security_policy = True
        if low in (".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json"):
            res.has_dependabot_or_renovate = True

        if norm_sub and not p.startswith(norm_sub):
            continue
        rel_p = p[len(norm_sub):] if norm_sub else p
        rel_low = rel_p.lower()
        ext = Path(rel_p).suffix.lower()
        if ext in _DOC_EXTENSIONS or rel_low.startswith(("docs/", "doc/")):
            continue

        res.files_scanned += 1
        if _TEST_FILE_RE.search(rel_p) and ext in _CODE_EXTENSIONS:
            res.has_verified_tests = True
            if len(res.test_evidence) < 5:
                res.test_evidence.append(f"{rel_p} (remote path)")
            continue

        fname = Path(rel_p).name.lower()
        if fname in ("dockerfile", "docker-compose.yml", "docker-compose.yaml", "chart.yaml") or ext in (".tf", ".hcl"):
            res.has_container_or_iac = True
            iac_count += 1
            if fname in ("dockerfile", "docker-compose.yml", "chart.yaml"):
                has_dockerfile = True
        if fname in ("pyproject.toml", "package.json", "cargo.toml", "setup.py"):
            has_pkg_manifest = True
        if fname in ("wrangler.toml", "wrangler.jsonc", "nginx.conf", "envoy.yaml"):
            _record(res.guardrail_evidence, "edge-waf", f"{rel_p} (remote config)")

        # Word-boundary crown-jewel detection only (never matches AUTHORS.md / keyboard.py / diameter.py)
        tokens = _tokenize_path(rel_p)
        for category, tok_set in _CROWN_PATH_TOKENS.items():
            hit = tokens & tok_set
            if hit:
                _record(res.crown_jewel_evidence, category, f"{rel_p} (token: {sorted(hit)[0]})")

    if has_dockerfile:
        res.detected_archetype = "service"
    elif iac_count > 0 and not has_pkg_manifest:
        res.detected_archetype = "infra"
    elif has_pkg_manifest:
        res.detected_archetype = "library"
    else:
        res.detected_archetype = "unknown"

    return res
