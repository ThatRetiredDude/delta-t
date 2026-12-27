# SPDX-License-Identifier: Apache-2.0
"""Package manifest, monorepo workspace discovery & dependency reachability import extractors."""

from __future__ import annotations

import ast
import json
from pathlib import Path
import re
from typing import Dict, List, Optional, Set, Tuple

from .ast_analyzers import _strip_jsonc_comments, _walk_live_ast
from .constants import (
    _MAX_WORKSPACE_MEMBERS,
    _SKIP_DIRS,
    CodeInspection,
    _read_bounded,
    _record,
    _strip_yaml_comment,
)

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

