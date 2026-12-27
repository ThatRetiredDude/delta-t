# SPDX-License-Identifier: Apache-2.0
"""Python AST & polyglot comment/string stripping analyzers for tests, guardrails & crown jewels."""

from __future__ import annotations

import ast
import re
from typing import Iterator, List, Set, Tuple

from .constants import (
    _C_STYLE_EXTENSIONS,
    _YAML_BLOCK_SCALAR_RE,
    _YAML_DESC_KEYS,
    _YAML_STRUCTURAL_KEYS,
    CodeInspection,
    _record,
    _strip_yaml_comment,
)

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

