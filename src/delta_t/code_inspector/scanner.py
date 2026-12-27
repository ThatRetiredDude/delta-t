# SPDX-License-Identifier: Apache-2.0
"""Local filesystem & remote GitHub tree static repository inspection entrypoints."""

from __future__ import annotations

import os
from pathlib import Path
import re
from typing import List, Optional, Set

from .ast_analyzers import (
    _inspect_python_ast,
    _python_file_has_tests,
    _strip_comments_and_strings,
)
from .constants import (
    _APP_MIDDLEWARE_RE,
    _BENIGN_NON_SECURITY_TOKENS,
    _CODE_EXTENSIONS,
    _CONFIG_EXTENSIONS,
    _CROWN_CONTENT_RE,
    _CROWN_DIR_TOKENS,
    _CROWN_HIGH_CONF_TOKENS,
    _DOC_EXTENSIONS,
    _EDGE_WAF_CONFIG_RE,
    _FEATURE_FLAG_RE,
    _GATEWAY_AUTH_RE,
    _GO_TEST_BODY,
    _IAM_EGRESS_RE,
    _JS_TEST_BODY,
    _JVM_TEST_BODY,
    _MAX_FILES,
    _NON_PROD_DIRS,
    _NON_TEST_SUPPORT_FILES,
    _RATE_LIMIT_RE,
    _RUST_TEST_BODY,
    _SECRET_ROTATION_RE,
    _SERVICE_HINT_RE,
    _SKIP_DIRS,
    _TEST_DIR_NAMES,
    _TEST_FILE_RE,
    CodeInspection,
    _is_sample_or_cookbook_name,
    _read_bounded,
    _record,
    _tokenize_path,
)
from .manifests import (
    _extract_imports_from_source,
    _parse_manifests,
)
from .workflows import _inspect_workflows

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
