"""Repository telemetry collector combining local AST/config inspection, GitHub API, and registry velocity."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import subprocess
from typing import Dict, List, Optional, Set, Tuple
import urllib.parse

from .code_inspector import (
    CodeInspection,
    inspect_local_codebase,
    inspect_remote_tree_paths,
    inspect_workflow_content,
    normalize_remote_subpath,
    parse_manifest_content,
)
from .intel import RegistryTelemetry, _gh_api_get, fetch_registry_downloads

_WF_PRIORITY_RE = re.compile(r"(test|ci|check|build|verify)", re.I)


@dataclass
class RepoTelemetry:
    target: str
    full_name: str = "local/repository"
    visibility: str = "unknown"  # "public" | "private" | "unknown" (never falsely defaults to public!)
    stars: Optional[int] = None
    forks: Optional[int] = None
    watchers: Optional[int] = None
    open_issues: Optional[int] = None
    views_14d: Optional[int] = None
    unique_visitors_14d: Optional[int] = None
    clones_14d: Optional[int] = None
    unique_cloners_14d: Optional[int] = None
    network_dependents_signal: int = 0
    traffic_source: str = "none"
    primary_language: str = "Unknown"
    days_since_last_push: Optional[int] = None
    days_since_last_release: Optional[int] = None
    releases_90d: Optional[int] = None
    tree_truncated: bool = False
    # Codebase inspection results
    inspection: CodeInspection = field(default_factory=CodeInspection)
    registry: Optional[RegistryTelemetry] = None
    notes: List[str] = field(default_factory=list)

    @property
    def is_public(self) -> Optional[bool]:
        if self.visibility == "public":
            return True
        if self.visibility == "private":
            return False
        return None

    @property
    def has_ci_workflows(self) -> bool:
        return self.inspection.has_ci_workflows

    @property
    def has_ci_test_execution(self) -> bool:
        return self.inspection.has_ci_test_execution

    @property
    def has_cd_deploy_pipeline(self) -> bool:
        return self.inspection.has_cd_deploy_pipeline

    @property
    def has_automated_tests(self) -> bool:
        return self.inspection.has_verified_tests

    @property
    def verified_guardrail_classes(self) -> Set[str]:
        return self.inspection.verified_guardrail_classes

    @property
    def crown_jewel_markers(self) -> List[str]:
        return self.inspection.crown_jewel_markers

    @property
    def telemetry_confidence(self) -> str:
        """Estimate telemetry completeness: high | medium | low."""
        signals = 0
        if self.inspection.files_scanned > 0:
            signals += 2
        if self.visibility in ("public", "private"):
            signals += 1
        if self.days_since_last_push is not None:
            signals += 1
        if self.views_14d is not None or self.clones_14d is not None or self.registry is not None:
            signals += 1
        if self.tree_truncated:
            signals = max(1, signals - 1)
        if signals >= 4:
            return "high"
        if signals >= 2:
            return "medium"
        return "low"


def _parse_github_slug(target: str) -> Optional[str]:
    clean = target.strip().rstrip("/")
    if clean.startswith(("/", "./", "../", "~", "\\")):
        return None
    m = re.match(r"^https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?$", clean)
    if m:
        return m.group(1)
    if re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]+$", clean) and not os.path.exists(clean):
        owner, repo = clean.split("/", 1)
        if owner not in (".", "..") and repo not in (".", ".."):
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


def _collect_local_git_velocity(local_dir: Path, tel: RepoTelemetry) -> None:
    now_ts = int(datetime.now(timezone.utc).timestamp())
    try:
        proc = subprocess.run(
            ["git", "-C", str(local_dir), "log", "-1", "--format=%ct"],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip().isdigit():
            tel.days_since_last_push = max(0, (now_ts - int(proc.stdout.strip())) // 86400)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    # Release / tag velocity in last 90 days
    try:
        proc = subprocess.run(
            ["git", "-C", str(local_dir), "for-each-ref", "--sort=-creatordate", "--format=%(creatordate:unix)", "refs/tags"],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            tag_times = [int(x) for x in proc.stdout.splitlines() if x.strip().isdigit()]
            if tag_times:
                tel.days_since_last_release = max(0, (now_ts - tag_times[0]) // 86400)
                tel.releases_90d = sum(1 for ts in tag_times if (now_ts - ts) <= 90 * 86400)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass


def _inspect_remote_workflows(
    slug: str,
    wf_paths: List[str],
    tel: RepoTelemetry,
    token: Optional[str],
    *,
    offline: bool = False,
    use_cache: bool = True,
) -> None:
    """Fetch up to 15 prioritized workflow files via GitHub Contents API to verify real test/deploy steps."""
    prioritized = sorted(
        wf_paths,
        key=lambda p: (0 if _WF_PRIORITY_RE.search(Path(p).name) else 1, p.lower()),
    )
    for p in prioritized[:15]:
        enc_p = "/".join(urllib.parse.quote(seg, safe="") for seg in p.split("/"))
        blob = _gh_api_get(
            f"repos/{slug}/contents/{enc_p}",
            token=token,
            cache_key=f"gh_file_{slug}_{p}",
            ttl_seconds=3600,
            offline=offline,
            use_cache=use_cache,
        )
        if not isinstance(blob, dict) or not blob.get("content"):
            continue
        try:
            text = base64.b64decode(blob["content"]).decode("utf-8", errors="ignore")
        except (ValueError, TypeError):
            continue
        test_hit, deploy_hit = inspect_workflow_content(text, Path(p).name)
        if test_hit:
            tel.inspection.has_ci_test_execution = True
            if len(tel.inspection.ci_evidence) < 6:
                tel.inspection.ci_evidence.append(f"{p}: runs `{test_hit}`")
        if deploy_hit:
            tel.inspection.has_cd_deploy_pipeline = True
            if len(tel.inspection.ci_evidence) < 6:
                tel.inspection.ci_evidence.append(f"{p}: deploy `{deploy_hit}`")
        if tel.inspection.has_ci_test_execution and tel.inspection.has_cd_deploy_pipeline:
            break


def _inspect_remote_manifests(
    slug: str,
    paths: List[str],
    subpath: Optional[str],
    tel: RepoTelemetry,
    token: Optional[str],
    *,
    offline: bool = False,
    use_cache: bool = True,
) -> None:
    """Fetch root pyproject.toml / package.json / Cargo.toml remotely to populate detected_packages."""
    norm_sub = normalize_remote_subpath(subpath)
    prefix = f"{norm_sub}/" if norm_sub else ""
    path_set = set(paths)
    candidates: List[str] = []
    for fname in ("pyproject.toml", "package.json", "Cargo.toml"):
        target = f"{prefix}{fname}"
        if target in path_set:
            candidates.append(target)
        elif prefix and fname in path_set:
            candidates.append(fname)

    for p in candidates[:2]:
        enc_p = "/".join(urllib.parse.quote(seg, safe="") for seg in p.split("/"))
        blob = _gh_api_get(
            f"repos/{slug}/contents/{enc_p}",
            token=token,
            cache_key=f"gh_manifest_{slug}_{p}",
            ttl_seconds=3600,
            offline=offline,
            use_cache=use_cache,
        )
        if not isinstance(blob, dict) or not blob.get("content"):
            continue
        try:
            text = base64.b64decode(blob["content"]).decode("utf-8", errors="ignore")
        except (ValueError, TypeError):
            continue
        pkg, _, _, _ = parse_manifest_content(Path(p).name, text)
        if pkg and pkg not in tel.inspection.detected_packages:
            tel.inspection.detected_packages.append(pkg)


def _enrich_from_github(
    slug: str,
    tel: RepoTelemetry,
    *,
    token: Optional[str],
    subpath: Optional[str],
    has_local_checkout: bool,
    offline: bool,
    use_cache: bool,
) -> None:
    if offline:
        tel.notes.append("Offline mode enabled; skipped GitHub API queries.")
        return

    meta = _gh_api_get(
        f"repos/{slug}",
        token=token,
        cache_key=f"gh_repo_{slug}",
        ttl_seconds=1800,
        offline=offline,
        use_cache=use_cache,
    )
    if not isinstance(meta, dict) or "full_name" not in meta:
        tel.notes.append(f"GitHub metadata unavailable for {slug}; relying on local/baseline telemetry.")
        return

    tel.full_name = str(meta.get("full_name", slug))
    tel.visibility = "private" if bool(meta.get("private", False)) else "public"
    tel.stars = int(meta.get("stargazers_count", 0))
    tel.forks = int(meta.get("forks_count", 0))
    tel.watchers = int(meta.get("subscribers_count") or meta.get("watchers_count") or 0)
    tel.open_issues = int(meta.get("open_issues_count", 0))
    tel.primary_language = str(meta.get("language") or "Unknown")
    tel.traffic_source = "github-public-metadata"

    pushed_at = meta.get("pushed_at")
    if pushed_at:
        try:
            dt = datetime.fromisoformat(str(pushed_at).replace("Z", "+00:00"))
            tel.days_since_last_push = max(0, (datetime.now(timezone.utc) - dt).days)
        except ValueError:
            pass

    # Releases velocity
    releases = _gh_api_get(
        f"repos/{slug}/releases?per_page=10",
        token=token,
        cache_key=f"gh_releases_{slug}",
        ttl_seconds=3600,
        offline=offline,
        use_cache=use_cache,
    )
    if isinstance(releases, list) and releases:
        now_dt = datetime.now(timezone.utc)
        rel_days: List[int] = []
        for r in releases:
            if isinstance(r, dict) and r.get("published_at"):
                try:
                    rdt = datetime.fromisoformat(str(r["published_at"]).replace("Z", "+00:00"))
                    rel_days.append(max(0, (now_dt - rdt).days))
                except ValueError:
                    pass
        if rel_days:
            tel.days_since_last_release = min(rel_days)
            tel.releases_90d = sum(1 for d in rel_days if d <= 90)

    # Authenticated 14-day live traffic (requires push access)
    views = _gh_api_get(f"repos/{slug}/traffic/views", token=token, offline=offline, use_cache=False)
    clones = _gh_api_get(f"repos/{slug}/traffic/clones", token=token, offline=offline, use_cache=False)
    if isinstance(views, dict) and "count" in views:
        tel.views_14d = int(views.get("count", 0))
        tel.unique_visitors_14d = int(views.get("uniques", 0))
        tel.traffic_source = "github-traffic-api (14d authenticated)"
    if isinstance(clones, dict) and "count" in clones:
        tel.clones_14d = int(clones.get("count", 0))
        tel.unique_cloners_14d = int(clones.get("uniques", 0))
        tel.traffic_source = "github-traffic-api (14d authenticated)"

    # Remote tree & workflow inspection only if we don't already have local checkout
    if not has_local_checkout:
        tree = _gh_api_get(
            f"repos/{slug}/git/trees/HEAD?recursive=1",
            token=token,
            cache_key=f"gh_tree_{slug}",
            ttl_seconds=3600,
            offline=offline,
            use_cache=use_cache,
        )
        if isinstance(tree, dict) and isinstance(tree.get("tree"), list):
            if tree.get("truncated"):
                tel.tree_truncated = True
                tel.notes.append("GitHub recursive tree truncated on large repo; use local checkout + --path for full AST precision.")
            paths = [str(entry.get("path", "")) for entry in tree["tree"] if entry.get("path")]
            tel.inspection = inspect_remote_tree_paths(paths, subpath=subpath)
            if subpath and tel.inspection.files_scanned == 0:
                tel.notes.append(
                    f"Warning: --path {subpath!r} matched 0 scannable files in {tel.full_name}; verify subpath spelling."
                )
            wf_paths = [p for p in paths if p.lower().startswith(".github/workflows/") and p.lower().endswith((".yml", ".yaml"))]
            if wf_paths:
                _inspect_remote_workflows(slug, wf_paths, tel, token, offline=offline, use_cache=use_cache)
            _inspect_remote_manifests(slug, paths, subpath, tel, token, offline=offline, use_cache=use_cache)

    tel.network_dependents_signal = (
        (tel.stars or 0)
        + ((tel.forks or 0) * 3)
        + ((tel.watchers or 0) * 2)
        + (tel.clones_14d or 0)
        + ((tel.views_14d or 0) // 5)
    )


def collect_repo_telemetry(
    target: str,
    *,
    subpath: Optional[str] = None,
    github_token: Optional[str] = None,
    package_override: Optional[Tuple[str, str]] = None,
    advisory_packages: Optional[List[Tuple[str, str]]] = None,
    offline: bool = False,
    use_cache: bool = True,
) -> RepoTelemetry:
    """Collect verified repo telemetry from local checkout, GitHub API, and package registries."""
    token = github_token or os.environ.get("GITHUB_TOKEN")
    tel = RepoTelemetry(target=target)

    local_path = Path(target).expanduser()
    slug = _parse_github_slug(target)

    if local_path.exists():
        if not local_path.is_dir():
            raise ValueError(f"Target repository path must be a directory, not a file: {target!r}")
        resolved = local_path.resolve()
        tel.full_name = resolved.name
        tel.traffic_source = "local-filesystem-only"
        tel.inspection = inspect_local_codebase(resolved, subpath=subpath)
        if subpath and tel.inspection.files_scanned == 0:
            tel.notes.append(
                f"Warning: --path {subpath!r} matched 0 scannable files in {tel.full_name}; verify subpath spelling."
            )
        _collect_local_git_velocity(resolved, tel)
        remote_slug = _git_remote_slug(resolved)
        if remote_slug:
            tel.full_name = remote_slug
            _enrich_from_github(
                remote_slug,
                tel,
                token=token,
                subpath=subpath,
                has_local_checkout=True,
                offline=offline,
                use_cache=use_cache,
            )
    elif slug:
        tel.full_name = slug
        _enrich_from_github(
            slug,
            tel,
            token=token,
            subpath=subpath,
            has_local_checkout=False,
            offline=offline,
            use_cache=use_cache,
        )
    else:
        if target.startswith(("/", "./", "../", "~", "\\")):
            raise ValueError(f"Local repository path does not exist: {target!r}")
        tel.notes.append(f"Target '{target}' not found locally or as GitHub slug; using baseline defaults.")

    # Package registry download velocity (explicit override > advisory packages > manifest-detected)
    pkg_candidates: List[Tuple[str, str]] = []
    if package_override:
        pkg_candidates.append(package_override)
    if advisory_packages:
        pkg_candidates.extend(advisory_packages)
    pkg_candidates.extend(tel.inspection.detected_packages)

    if not offline and pkg_candidates:
        for eco, pkg_name in pkg_candidates[:3]:
            reg = fetch_registry_downloads(eco, pkg_name, offline=offline, use_cache=use_cache)
            if reg is not None:
                tel.registry = reg
                break

    return tel
