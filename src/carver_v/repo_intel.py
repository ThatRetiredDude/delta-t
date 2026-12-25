"""Repository intelligence collector: inspects GitHub API/traffic + local git/CI/codebase signals."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Dict, List, Optional
import urllib.error
import urllib.request


@dataclass
class RepoTelemetry:
    target: str
    full_name: str = "local/repository"
    is_public: bool = True
    stars: int = 0
    forks: int = 0
    watchers: int = 0
    open_issues: int = 0
    network_dependents_signal: int = 0  # forks + watchers + traffic proxy
    views_14d: Optional[int] = None
    unique_visitors_14d: Optional[int] = None
    clones_14d: Optional[int] = None
    unique_cloners_14d: Optional[int] = None
    traffic_source: str = "public-metadata-proxy"
    primary_language: str = "Unknown"
    has_ci_workflows: bool = False
    has_automated_tests: bool = False
    has_security_policy: bool = False
    has_dependabot_or_renovate: bool = False
    has_container_or_iac: bool = False
    has_waf_or_edge_config: bool = False
    days_since_last_push: int = 7
    crown_jewel_markers: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)


def _gh_api_json(endpoint: str, token: Optional[str]) -> Optional[Any]:
    """Try GitHub REST API with GITHUB_TOKEN first, then fallback to `gh api` CLI if logged in, then anon."""
    url = f"https://api.github.com/{endpoint.lstrip('/')}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "carver-v-cli/0.1.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        # If unauthenticated or lacking traffic scope, try local `gh api` keyring auth
        if err.code in (401, 403, 404):
            try:
                proc = subprocess.run(
                    ["gh", "api", endpoint.lstrip("/")],
                    capture_output=True,
                    text=True,
                    timeout=6,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    return json.loads(proc.stdout)
            except (FileNotFoundError, subprocess.TimeoutExpired, json.JSONDecodeError):
                pass
        return None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return None


def _parse_github_slug(target: str) -> Optional[str]:
    clean = target.strip().rstrip("/")
    m = re.match(r"^https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:\.git)?$", clean)
    if m:
        return m.group(1)
    if re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", clean) and not os.path.exists(clean):
        return clean
    return None


def _git_remote_slug(local_dir: Path) -> Optional[str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(local_dir), "config", "--get", "remote.origin.url"],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        if proc.returncode != 0:
            return None
        remote = proc.stdout.strip()
        m = re.search(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?$", remote)
        return m.group(1) if m else None
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None


_CROWN_PATTERNS = {
    "auth-identity": re.compile(r"(auth|oauth|jwt|oidc|saml|login|session|sso|rbac)", re.I),
    "crypto-keys": re.compile(r"(crypto|kms|hsm|vault|signing|key|secret|tls|mtls)", re.I),
    "payments-ledger": re.compile(r"(billing|payment|stripe|ledger|wallet|treasury|invoice)", re.I),
    "control-plane-infra": re.compile(r"(terraform|k8s|kubernetes|helm|envoy|nginx|gateway|iam)", re.I),
    "pii-health-gov": re.compile(r"(pii|hipaa|fedramp|fisma|clearance|patient|citizen|ssn)", re.I),
}


def _scan_local_directory(path: Path, tel: RepoTelemetry) -> None:
    tel.has_ci_workflows = (path / ".github" / "workflows").is_dir() or (path / ".gitlab-ci.yml").exists()
    tel.has_security_policy = (path / "SECURITY.md").exists() or (path / ".github" / "SECURITY.md").exists()
    tel.has_dependabot_or_renovate = (
        (path / ".github" / "dependabot.yml").exists()
        or (path / ".github" / "dependabot.yaml").exists()
        or (path / "renovate.json").exists()
    )

    markers_found = set(tel.crown_jewel_markers)
    for root, dirs, files in os.walk(path):
        # Skip heavy / hidden directories
        dirs[:] = [
            d for d in dirs
            if d not in {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__", "vendor"}
        ]
        rel_root = os.path.relpath(root, path)
        for f in files:
            rel_path = f if rel_root == "." else f"{rel_root}/{f}"
            low = rel_path.lower()
            if "test" in low or low.startswith("tests/") or low.endswith("_test.py") or low.endswith(".spec.ts"):
                tel.has_automated_tests = True
            if f in ("Dockerfile", "docker-compose.yml", "Chart.yaml") or low.endswith(".tf"):
                tel.has_container_or_iac = True
            if any(tok in low for tok in ("cloudflare", "waf", "nginx", "envoy", "istio", "featureflag", "launchdarkly")):
                tel.has_waf_or_edge_config = True
            for label, regex in _CROWN_PATTERNS.items():
                if regex.search(rel_path):
                    markers_found.add(label)

    tel.crown_jewel_markers = sorted(markers_found)

    # Check git recency
    try:
        proc = subprocess.run(
            ["git", "-C", str(path), "log", "-1", "--format=%ct"],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip().isdigit():
            ts = int(proc.stdout.strip())
            now_ts = int(datetime.now(timezone.utc).timestamp())
            tel.days_since_last_push = max(0, (now_ts - ts) // 86400)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass


def _enrich_from_github(slug: str, tel: RepoTelemetry, token: Optional[str]) -> None:
    meta = _gh_api_json(f"repos/{slug}", token)
    if not isinstance(meta, dict) or "full_name" not in meta:
        tel.notes.append(f"GitHub metadata unavailable for {slug}; using local/default signals.")
        return

    tel.full_name = meta.get("full_name", slug)
    tel.is_public = not bool(meta.get("private", False))
    tel.stars = int(meta.get("stargazers_count", 0))
    tel.forks = int(meta.get("forks_count", 0))
    tel.watchers = int(meta.get("subscribers_count") or meta.get("watchers_count") or 0)
    tel.open_issues = int(meta.get("open_issues_count", 0))
    tel.primary_language = meta.get("language") or "Unknown"

    pushed_at = meta.get("pushed_at")
    if pushed_at:
        try:
            dt = datetime.fromisoformat(pushed_at.replace("Z", "+00:00"))
            tel.days_since_last_push = max(0, (datetime.now(timezone.utc) - dt).days)
        except ValueError:
            pass

    desc_blob = f"{meta.get('name', '')} {meta.get('description') or ''} {' '.join(meta.get('topics') or [])}"
    markers = set(tel.crown_jewel_markers)
    for label, regex in _CROWN_PATTERNS.items():
        if regex.search(desc_blob):
            markers.add(label)
    tel.crown_jewel_markers = sorted(markers)

    # Attempt 14-day live traffic endpoints (requires push access on the target repo)
    views = _gh_api_json(f"repos/{slug}/traffic/views", token)
    clones = _gh_api_json(f"repos/{slug}/traffic/clones", token)
    if isinstance(views, dict) and "count" in views:
        tel.views_14d = int(views.get("count", 0))
        tel.unique_visitors_14d = int(views.get("uniques", 0))
        tel.traffic_source = "github-traffic-api (authenticated 14d telemetry)"
    if isinstance(clones, dict) and "count" in clones:
        tel.clones_14d = int(clones.get("count", 0))
        tel.unique_cloners_14d = int(clones.get("uniques", 0))
        tel.traffic_source = "github-traffic-api (authenticated 14d telemetry)"

    # Inspect repository root & .github tree via API if not already scanned locally
    if not Path(tel.target).exists():
        tree = _gh_api_json(f"repos/{slug}/git/trees/HEAD?recursive=1", token)
        if isinstance(tree, dict) and isinstance(tree.get("tree"), list):
            for entry in tree["tree"][:2500]:
                p = str(entry.get("path", ""))
                low = p.lower()
                if low.startswith(".github/workflows/") or low == ".gitlab-ci.yml":
                    tel.has_ci_workflows = True
                if low in ("security.md", ".github/security.md"):
                    tel.has_security_policy = True
                if low in (".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json"):
                    tel.has_dependabot_or_renovate = True
                if "test" in low or low.startswith("tests/"):
                    tel.has_automated_tests = True
                if low.endswith("dockerfile") or low.endswith(".tf") or "helm" in low:
                    tel.has_container_or_iac = True
                if any(tok in low for tok in ("waf", "cloudflare", "nginx", "envoy", "featureflag")):
                    tel.has_waf_or_edge_config = True
                for label, regex in _CROWN_PATTERNS.items():
                    if regex.search(p):
                        markers.add(label)
            tel.crown_jewel_markers = sorted(markers)

    clones_val = tel.clones_14d or 0
    views_val = tel.views_14d or 0
    tel.network_dependents_signal = tel.stars + (tel.forks * 3) + (tel.watchers * 2) + clones_val + (views_val // 5)


def collect_repo_telemetry(target: str, github_token: Optional[str] = None) -> RepoTelemetry:
    """Collect telemetry from a local repo path, a GitHub `owner/repo` slug, or a GitHub URL."""
    token = github_token or os.environ.get("GITHUB_TOKEN")
    tel = RepoTelemetry(target=target)

    local_path = Path(target).expanduser()
    slug = _parse_github_slug(target)

    if local_path.exists():
        resolved = local_path.resolve()
        tel.full_name = resolved.name
        _scan_local_directory(resolved, tel)
        remote_slug = _git_remote_slug(resolved)
        if remote_slug:
            _enrich_from_github(remote_slug, tel, token)
        else:
            tel.traffic_source = "local-filesystem-only"
    elif slug:
        tel.full_name = slug
        _enrich_from_github(slug, tel, token)
    else:
        tel.notes.append(f"Target '{target}' not found locally or as GitHub slug; using baseline defaults.")

    return tel
