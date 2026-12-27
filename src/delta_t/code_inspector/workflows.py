# SPDX-License-Identifier: Apache-2.0
"""CI/CD workflow static verification (anti-gaming shell wrapper stripping & test runner detection)."""

from __future__ import annotations

from pathlib import Path
import re
import shlex
from typing import Dict, List, Optional, Set, Tuple

from .ast_analyzers import _strip_c_style_comments_and_strings
from .constants import (
    _CI_DEPLOY_CMD,
    _CI_NON_TEST_USES,
    _CI_REUSABLE_TEST_USES,
    _CI_TEST_CMD,
    _YAML_BLOCK_SCALAR_RE,
    CodeInspection,
    _read_bounded,
    _strip_yaml_comment,
)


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

