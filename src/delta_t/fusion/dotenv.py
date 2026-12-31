# SPDX-License-Identifier: Apache-2.0
"""BYO-API .env credential loader, provider/wire-style resolution & interactive credential prompt."""

from __future__ import annotations

import getpass
import os
from pathlib import Path
import re
import secrets
import stat
import sys
from typing import Any, Dict, List, Optional, Set, Tuple, Union
import urllib.parse

from ..html_report import validate_no_symlink_ancestors
from .http_security import (
    _LOCALHOST_HOSTS,
    _is_allowed_dotenv_key,
    _url_hostname,
    _url_port,
    _validate_http_url,
)


def _resolve_dotenv_candidates(env_file: Optional[Union[str, Path]] = None) -> List[Tuple[Path, bool]]:
    """Return list of (path, is_explicit) candidates. Implicit lookup prefers ~/.config/delta-t/.env first (FUS-02)."""
    out: List[Tuple[Path, bool]] = []
    seen: Set[Path] = set()

    def _add(p: Path, explicit: bool) -> None:
        if p not in seen:
            seen.add(p)
            out.append((p, explicit))

    if env_file:
        _add(Path(env_file), True)
        return out

    cfg_env = Path.home() / ".config" / "delta-t" / ".env"
    _add(cfg_env, False)
    _add(Path.cwd() / ".env", False)
    pkg_root = Path(__file__).resolve().parents[3]
    _add(pkg_root / ".env", False)
    return out


def _is_safe_implicit_dotenv(path: Path) -> bool:
    """Refuse implicit auto-loading of untrusted `.env` files across POSIX & Windows (FUS-02)."""
    try:
        st = path.lstat()
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return False
    if hasattr(os, "getuid"):
        if st.st_uid != os.getuid():
            return False
        if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            return False
        return True
    # Windows / non-POSIX lacks 0600 mode bits: only auto-load user's ~/.config/delta-t/.env,
    # never an implicit .env inside an arbitrary working directory (e.g. a cloned untrusted repo).
    try:
        cfg_env = (Path.home() / ".config" / "delta-t" / ".env").resolve()
        return path.resolve() == cfg_env
    except OSError:
        return False


def load_dotenv(env_file: Optional[Union[str, Path]] = None) -> Optional[Path]:
    """Hardened stdlib `.env` loader: allowlist-only keys, symlink rejection, and private-mode check on implicit files (FUS-02)."""
    loaded_path: Optional[Path] = None
    pkg = sys.modules.get("delta_t.fusion")
    resolve_fn = getattr(pkg, "_resolve_dotenv_candidates", _resolve_dotenv_candidates) if pkg is not None else _resolve_dotenv_candidates
    for cand, is_explicit in resolve_fn(env_file):
        if not cand.exists() and not cand.is_symlink():
            continue
        if cand.is_symlink():
            continue
        if not cand.is_file():
            continue
        if not is_explicit and not _is_safe_implicit_dotenv(cand):
            continue
        try:
            raw_lines = cand.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        if loaded_path is None:
            loaded_path = cand
        for raw in raw_lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            if "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key):
                continue
            if not _is_allowed_dotenv_key(key):
                continue
            val = val.strip()
            if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
                val = val[1:-1]
            else:
                # Strip trailing inline `# comment` on unquoted values
                val = re.sub(r"\s+#.*$", "", val).strip()
            if not val or any(ch in val for ch in ("\r", "\n", "\x00")):
                continue
            if not os.environ.get(key):
                os.environ[key] = val
    return loaded_path


def _upsert_dotenv_values(target_path: Path, updates: Dict[str, str]) -> None:
    """Atomically write/update allowlisted KEY=VALUE entries in `.env` with 0600 permissions, refusing symlinks & newlines (FUS-07)."""
    target_path = validate_no_symlink_ancestors(target_path, label=".env")
    for k, v in updates.items():
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k) or not _is_allowed_dotenv_key(k):
            raise ValueError(f"Disallowed .env key: {k!r}")
        if any(ch in v for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"Invalid control/newline character in .env value for {k!r}")

    target_path.parent.mkdir(parents=True, exist_ok=True)
    existing_lines: List[str] = []
    if target_path.is_file():
        try:
            existing_lines = target_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            existing_lines = []

    remaining = dict(updates)
    out_lines: List[str] = []
    for line in existing_lines:
        m = re.match(r"^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)\s*=.*$", line)
        if m and m.group(2) in remaining:
            k = m.group(2)
            out_lines.append(f"{k}={remaining.pop(k)}")
        else:
            out_lines.append(line)

    for k, v in remaining.items():
        out_lines.append(f"{k}={v}")

    payload_bytes = ("\n".join(out_lines).rstrip() + "\n").encode("utf-8")
    # Atomic write via exclusive 0o600 temp file + os.replace() (eliminates 0644 race & symlink follow)
    tmp_path = target_path.parent / f".{target_path.name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload_bytes)
            fh.flush()
        if target_path.is_symlink():
            raise ValueError(f"Refusing to overwrite symlink .env: {target_path}")
        os.replace(str(tmp_path), str(target_path))
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


_EFFORT_BUDGET_TOKENS: Dict[str, int] = {
    "low": 1024,
    "medium": 2048,
    "high": 4096,
    "max": 8192,
}
_OPENAI_EFFORT_MAP: Dict[str, str] = {
    "low": "low",
    "medium": "medium",
    "high": "high",
    "max": "high",
}


def _resolve_api_key_for_provider(provider: str) -> str:
    generic = os.environ.get("DELTA_T_LLM_API_KEY") or ""
    if provider == "anthropic":
        return os.environ.get("ANTHROPIC_API_KEY") or generic
    if provider == "openai":
        return os.environ.get("OPENAI_API_KEY") or generic
    if provider == "deepseek":
        return os.environ.get("DEEPSEEK_API_KEY") or generic
    if provider == "gemini":
        return os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or generic
    return (
        generic
        or os.environ.get("OPENAI_API_KEY")
        or os.environ.get("DEEPSEEK_API_KEY")
        or os.environ.get("ANTHROPIC_API_KEY")
        or os.environ.get("GEMINI_API_KEY")
        or ""
    )


def _resolve_llm_provider(provider: str, llm_url: Optional[str] = None) -> Optional[str]:
    p = (provider or os.environ.get("DELTA_T_LLM_PROVIDER") or "auto").strip().lower()
    eff_url = (llm_url or os.environ.get("DELTA_T_LLM_URL") or "").strip()
    if p in ("none", "off", "false", ""):
        return None
    if p == "custom":
        return "custom" if eff_url else None
    if p != "auto":
        if p == "anthropic":
            return "anthropic" if (_resolve_api_key_for_provider("anthropic") or eff_url) else None
        if p == "openai":
            return "openai" if (_resolve_api_key_for_provider("openai") or eff_url) else None
        if p == "deepseek":
            return "deepseek" if (_resolve_api_key_for_provider("deepseek") or eff_url) else None
        if p == "gemini":
            return "gemini" if (_resolve_api_key_for_provider("gemini") or eff_url) else None
        if p == "ollama":
            return "ollama"
        return None

    # auto resolution order (honoring exact parsed hostname only — never URL path substrings, FUS-05)
    if eff_url:
        host = _url_hostname(eff_url)
        port = _url_port(eff_url)
        if host == "api.deepseek.com":
            return "deepseek"
        if host == "api.anthropic.com":
            return "anthropic"
        if host == "generativelanguage.googleapis.com":
            return "gemini"
        if host == "api.openai.com":
            return "openai"
        if host in _LOCALHOST_HOSTS and port == 11434:
            return "ollama"
        return "custom"
    if os.environ.get("ANTHROPIC_API_KEY"):
        return "anthropic"
    if os.environ.get("OPENAI_API_KEY"):
        return "openai"
    if os.environ.get("DEEPSEEK_API_KEY"):
        return "deepseek"
    if os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"):
        return "gemini"
    if os.environ.get("OLLAMA_HOST"):
        return "ollama"
    return None


def _resolve_wire_style(provider: str, style: Optional[str] = None, llm_url: Optional[str] = None) -> str:
    """Decouple wire format (`openai-chat`, `openai-responses`, `anthropic`, `gemini`) from endpoint URL."""
    s = (style or os.environ.get("DELTA_T_LLM_STYLE") or "auto").strip().lower()
    if s in ("openai", "chat", "openai-chat"):
        return "openai-chat"
    if s in ("responses", "openai-responses"):
        return "openai-responses"
    if s == "anthropic":
        return "anthropic"
    if s == "gemini":
        return "gemini"

    eff_url = (llm_url or os.environ.get("DELTA_T_LLM_URL") or "").strip()
    if eff_url:
        parsed = urllib.parse.urlparse(eff_url)
        host = (parsed.hostname or "").lower().rstrip(".")
        path = parsed.path.lower().rstrip("/")
        if path.endswith("/messages") or "/anthropic" in path:
            return "anthropic"
        if path.endswith("/responses"):
            return "openai-responses"
        if ":generatecontent" in path or host == "generativelanguage.googleapis.com":
            return "gemini"
        if path.endswith("/chat/completions"):
            return "openai-chat"

    if provider == "anthropic":
        return "anthropic"
    if provider == "gemini":
        return "gemini"
    return "openai-chat"


def _build_endpoint_url(provider: str, wire_style: str, llm_url: Optional[str], model: str) -> str:
    raw = (llm_url or os.environ.get("DELTA_T_LLM_URL") or "").strip()
    if raw:
        _validate_http_url(raw, purpose="LLM endpoint")

    if wire_style == "anthropic":
        if raw:
            u = raw.rstrip("/")
            if u.endswith("/messages"):
                return _validate_http_url(u, purpose="LLM endpoint")
            if u.endswith("/v1"):
                return _validate_http_url(u + "/messages", purpose="LLM endpoint")
            return _validate_http_url(u + "/v1/messages", purpose="LLM endpoint")
        if provider == "deepseek":
            return "https://api.deepseek.com/anthropic/v1/messages"
        return "https://api.anthropic.com/v1/messages"

    if wire_style == "openai-responses":
        if raw:
            u = raw.rstrip("/")
            if u.endswith("/responses"):
                return _validate_http_url(u, purpose="LLM endpoint")
            if u.endswith("/v1"):
                return _validate_http_url(u + "/responses", purpose="LLM endpoint")
            return _validate_http_url(u + "/v1/responses", purpose="LLM endpoint")
        return "https://api.openai.com/v1/responses"

    if wire_style == "gemini":
        if raw:
            if ":generateContent" in raw or ":generatecontent" in raw:
                return _validate_http_url(raw, purpose="LLM endpoint")
            base = raw.rstrip("/")
        else:
            base = "https://generativelanguage.googleapis.com"
        return _validate_http_url(f"{base}/v1beta/models/{urllib.parse.quote(model, safe='')}:generateContent", purpose="LLM endpoint")

    # openai-chat (OpenAI, DeepSeek, Ollama, OpenRouter, vLLM, LiteLLM, custom)
    if raw:
        u = raw.rstrip("/")
        if u.endswith("/chat/completions"):
            return _validate_http_url(u, purpose="LLM endpoint")
        if u.endswith("/v1"):
            return _validate_http_url(u + "/chat/completions", purpose="LLM endpoint")
        if _url_hostname(u) == "api.deepseek.com":
            return _validate_http_url(u + "/chat/completions", purpose="LLM endpoint")
        return _validate_http_url(u + "/v1/chat/completions", purpose="LLM endpoint")
    if provider == "deepseek":
        return "https://api.deepseek.com/chat/completions"
    if provider == "ollama":
        host = (os.environ.get("OLLAMA_HOST") or "http://localhost:11434").rstrip("/")
        return _validate_http_url(f"{host}/v1/chat/completions", purpose="Ollama endpoint")
    return "https://api.openai.com/v1/chat/completions"


def prompt_llm_credentials_interactive(
    *,
    env_file: Optional[Union[str, Path]] = None,
    input_stream: Any = None,
    output_stream: Any = None,
) -> Optional[str]:
    """Interactively prompt the user in the terminal for LLM endpoint/provider, wire style, effort, and API key."""
    in_s = input_stream or sys.stdin
    out_s = output_stream or sys.stderr

    def _ask_text(prompt_text: str) -> str:
        out_s.write(prompt_text)
        out_s.flush()
        line = in_s.readline()
        if not line:
            return ""
        return line.strip()

    def _ask_secret(prompt_text: str) -> str:
        if input_stream is None and sys.stdin.isatty():
            try:
                return getpass.getpass(prompt_text, stream=out_s).strip()
            except (EOFError, KeyboardInterrupt):
                return ""
        out_s.write(prompt_text)
        out_s.flush()
        line = in_s.readline()
        if not line:
            return ""
        return line.strip()

    out_s.write(
        "\n[Δt Fusion Center] No LLM endpoint or API key found in .env or environment.\n"
        "Only LLM-verified exploit chains can rewrite v1 -> v2 reports or fire Bold Red Alerts.\n"
    )
    out_s.flush()

    endpoint_in = _ask_text(
        "LLM endpoint URL or provider (anthropic / openai / deepseek / gemini / http://localhost:11434): "
    )
    if not endpoint_in:
        return None

    low = endpoint_in.lower().strip()
    in_host = _url_hostname(endpoint_in) if low.startswith(("http://", "https://")) else ""
    in_port = _url_port(endpoint_in) if low.startswith(("http://", "https://")) else None
    is_local_ollama = low == "ollama" or (in_host in _LOCALHOST_HOSTS and in_port == 11434)
    is_custom_url = low.startswith(("http://", "https://")) and not (
        in_host in ("api.anthropic.com", "api.openai.com", "api.deepseek.com", "generativelanguage.googleapis.com")
        or is_local_ollama
    )

    chosen_style = "auto"
    if is_custom_url and not any(low.rstrip("/").endswith(sfx) for sfx in ("/messages", "/responses", "/chat/completions")):
        style_in = _ask_text(
            "Wire protocol style [openai-chat / openai-responses / anthropic / gemini] (Enter for openai-chat): "
        ).lower().strip()
        chosen_style = style_in if style_in in ("openai-chat", "openai-responses", "anthropic", "gemini") else "openai-chat"

    key_prompt = (
        "API key (optional for local Ollama; press Enter to skip): "
        if is_local_ollama
        else "API key (hidden): "
    )
    api_key = _ask_secret(key_prompt)

    updates: Dict[str, str] = {}
    resolved_provider: Optional[str] = None

    if low == "anthropic" or in_host == "api.anthropic.com":
        if not api_key:
            out_s.write("[Δt Fusion Center] Anthropic API key required; skipping LLM setup.\n")
            return None
        os.environ["ANTHROPIC_API_KEY"] = api_key
        os.environ["DELTA_T_LLM_PROVIDER"] = "anthropic"
        updates["DELTA_T_LLM_PROVIDER"] = "anthropic"
        updates["ANTHROPIC_API_KEY"] = api_key
        if low.startswith(("http://", "https://")):
            _validate_http_url(endpoint_in, purpose="LLM endpoint")
            os.environ["DELTA_T_LLM_URL"] = endpoint_in
            updates["DELTA_T_LLM_URL"] = endpoint_in
        resolved_provider = "anthropic"
    elif low == "deepseek" or in_host == "api.deepseek.com":
        if not api_key:
            out_s.write("[Δt Fusion Center] DeepSeek API key required; skipping LLM setup.\n")
            return None
        os.environ["DEEPSEEK_API_KEY"] = api_key
        os.environ["DELTA_T_LLM_PROVIDER"] = "deepseek"
        updates["DELTA_T_LLM_PROVIDER"] = "deepseek"
        updates["DEEPSEEK_API_KEY"] = api_key
        if low.startswith(("http://", "https://")):
            _validate_http_url(endpoint_in, purpose="LLM endpoint")
            os.environ["DELTA_T_LLM_URL"] = endpoint_in
            updates["DELTA_T_LLM_URL"] = endpoint_in
        resolved_provider = "deepseek"
    elif low == "gemini" or in_host == "generativelanguage.googleapis.com":
        if not api_key:
            out_s.write("[Δt Fusion Center] Gemini API key required; skipping LLM setup.\n")
            return None
        os.environ["GEMINI_API_KEY"] = api_key
        os.environ["DELTA_T_LLM_PROVIDER"] = "gemini"
        updates["DELTA_T_LLM_PROVIDER"] = "gemini"
        updates["GEMINI_API_KEY"] = api_key
        if low.startswith(("http://", "https://")):
            _validate_http_url(endpoint_in, purpose="LLM endpoint")
            os.environ["DELTA_T_LLM_URL"] = endpoint_in
            updates["DELTA_T_LLM_URL"] = endpoint_in
        resolved_provider = "gemini"
    elif low == "openai" or in_host == "api.openai.com":
        if not api_key:
            out_s.write("[Δt Fusion Center] OpenAI API key required; skipping LLM setup.\n")
            return None
        os.environ["OPENAI_API_KEY"] = api_key
        os.environ["DELTA_T_LLM_PROVIDER"] = "openai"
        if low.startswith(("http://", "https://")):
            _validate_http_url(endpoint_in, purpose="LLM endpoint")
            os.environ["DELTA_T_LLM_URL"] = endpoint_in
            updates["DELTA_T_LLM_URL"] = endpoint_in
        updates["DELTA_T_LLM_PROVIDER"] = "openai"
        updates["OPENAI_API_KEY"] = api_key
        resolved_provider = "openai"
    elif is_local_ollama:
        host_url = "http://localhost:11434" if low == "ollama" else endpoint_in
        if host_url.endswith("/chat/completions"):
            os.environ["DELTA_T_LLM_URL"] = host_url
            updates["DELTA_T_LLM_URL"] = host_url
        else:
            os.environ["OLLAMA_HOST"] = host_url
            updates["OLLAMA_HOST"] = host_url
        os.environ["DELTA_T_LLM_PROVIDER"] = "ollama"
        updates["DELTA_T_LLM_PROVIDER"] = "ollama"
        if api_key:
            os.environ["DELTA_T_LLM_API_KEY"] = api_key
            updates["DELTA_T_LLM_API_KEY"] = api_key
        resolved_provider = "ollama"
    elif low.startswith(("http://", "https://")):
        eff_style = chosen_style if chosen_style != "auto" else _resolve_wire_style("custom", "auto", endpoint_in)
        url_norm = _build_endpoint_url("custom", eff_style, endpoint_in, "gpt-4o-mini")
        os.environ["DELTA_T_LLM_URL"] = url_norm
        os.environ["DELTA_T_LLM_PROVIDER"] = "custom"
        os.environ["DELTA_T_LLM_STYLE"] = eff_style
        updates["DELTA_T_LLM_PROVIDER"] = "custom"
        updates["DELTA_T_LLM_STYLE"] = eff_style
        updates["DELTA_T_LLM_URL"] = url_norm
        if api_key:
            os.environ["DELTA_T_LLM_API_KEY"] = api_key
            updates["DELTA_T_LLM_API_KEY"] = api_key
        resolved_provider = "custom"
    else:
        out_s.write(
            "[Δt Fusion Center] Unrecognized provider or endpoint "
            "(expected anthropic, openai, deepseek, gemini, ollama, or an http(s):// URL).\n"
        )
        return None

    effort_in = _ask_text("Reasoning effort [auto / none / low / medium / high / max] (Enter for auto): ").lower().strip()
    if effort_in in ("none", "low", "medium", "high", "max"):
        os.environ["DELTA_T_LLM_EFFORT"] = effort_in
        updates["DELTA_T_LLM_EFFORT"] = effort_in

    save_ans = _ask_text("Save endpoint & key to .env (chmod 0600) for future runs? [Y/n]: ")
    if save_ans.lower() in ("", "y", "yes"):
        target_env = Path(env_file) if env_file else (Path.cwd() / ".env")
        _upsert_dotenv_values(target_env, updates)
        out_s.write(f"[Δt Fusion Center] Saved configuration to {target_env}\n")

    return resolved_provider
