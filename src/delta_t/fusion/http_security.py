# SPDX-License-Identifier: Apache-2.0
"""HTTP transport hardening, URL/SSRF validation, terminal sanitization & safe file I/O for Fusion Center."""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sys
from typing import Any, Dict, Optional, Set, Tuple, Union
import urllib.error
import urllib.parse
import urllib.request

from ..html_report import validate_no_symlink_ancestors

_UI4_ORDER = {"N": 0, "P": 1, "A": 2}
_UI3_ORDER = {"N": 0, "R": 1}
_CIA_ORDER = {"N": 0, "L": 1, "H": 2, "S": 3}


_MAX_ADVISORY_BYTES = 2 * 1024 * 1024
_MAX_SCANNER_REPORT_BYTES = 50 * 1024 * 1024
_MAX_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024
_SUBMISSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

_DOTENV_ALLOWED_EXACT_KEYS: Set[str] = {
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "DEEPSEEK_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OLLAMA_HOST",
}

_BLOCKED_METADATA_HOSTS: Set[str] = {
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "fd00:ec2::254",
}

_LOCALHOST_HOSTS: Set[str] = {"localhost", "127.0.0.1", "::1"}

_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def _sanitize_terminal_text(text: Any) -> str:
    """Strip ANSI CSI/OSC escape sequences and ASCII control bytes from untrusted strings (FUS-12)."""
    s = str(text) if text is not None else ""
    s = _ANSI_OSC_RE.sub("", s)
    s = _ANSI_CSI_RE.sub("", s)
    s = s.replace("\r", " ").replace("\n", " ")
    s = _CTRL_CHARS_RE.sub("", s)
    return s


def _validate_submission_id(sub_id: str) -> str:
    """Strictly validate submission_id against path traversal and unsafe filename characters (FUS-01)."""
    clean = sub_id.strip()
    if (
        not clean
        or "/" in clean
        or "\\" in clean
        or ".." in clean
        or not _SUBMISSION_ID_RE.fullmatch(clean)
    ):
        raise ValueError(
            f"Invalid submission_id {sub_id!r}: must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$ "
            "and must not contain '/', '\\\\', '..', or leading '.'."
        )
    return clean


def _safe_write_report_json(report_dir: Union[str, Path], filename: str, payload: Dict[str, Any]) -> Path:
    """Write a report JSON inside report_dir without following symlinks or allowing directory escape (FUS-01)."""
    if "/" in filename or "\\" in filename or ".." in filename or filename.startswith("."):
        raise ValueError(f"Unsafe report filename: {filename!r}")
    rdir = Path(report_dir).expanduser()
    out_file = validate_no_symlink_ancestors(rdir / filename, label="report")
    rdir.mkdir(parents=True, exist_ok=True)
    rdir_resolved = rdir.resolve()
    if out_file.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink report path: {out_file}")
    try:
        out_file.resolve().relative_to(rdir_resolved)
    except ValueError as exc:
        raise ValueError(f"Report path {out_file!r} escapes report_dir {rdir_resolved!r}") from exc
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(out_file), flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(payload, indent=2, allow_nan=False) + "\n")
    return out_file


def _validate_http_url(url: str, *, purpose: str = "endpoint") -> str:
    """Enforce http(s)-only scheme and block cloud metadata / unspecified / link-local SSRF targets (FUS-04)."""
    clean = (url or "").strip()
    if not clean or any(ch in clean for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Invalid {purpose} URL: empty or contains control characters")
    parsed = urllib.parse.urlparse(clean)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported {purpose} URL scheme {scheme!r}; only 'http' and 'https' are allowed")
    raw_host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not raw_host:
        raise ValueError(f"Invalid {purpose} URL: missing hostname")
    if ":" not in raw_host:
        try:
            host = raw_host.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as exc:
            raise ValueError(f"Invalid IDNA {purpose} hostname {raw_host!r}: {exc}") from exc
        if not host or not host.isascii():
            raise ValueError(f"Invalid {purpose} hostname {raw_host!r}")
    else:
        if not raw_host.isascii():
            raise ValueError(f"Invalid non-ASCII IPv6 {purpose} host {raw_host!r}")
        host = raw_host
    if host in _BLOCKED_METADATA_HOSTS or host.endswith(".metadata.google.internal"):
        raise ValueError(f"Blocked {purpose} URL host {host!r} (cloud metadata endpoint)")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
        try:
            ip = ipaddress.IPv4Address(socket.inet_aton(host))
        except OSError:
            ip = None
    if ip is not None:
        candidates = [ip]
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            candidates.append(ip.ipv4_mapped)
        for cand_ip in candidates:
            if (
                cand_ip.is_link_local
                or cand_ip.is_unspecified
                or str(cand_ip) in _BLOCKED_METADATA_HOSTS
            ):
                raise ValueError(f"Blocked {purpose} URL IP {host!r} (link-local/unspecified/metadata range)")
    return clean


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect blocker preventing cross-host API key / header leakage on 3xx (FUS-03)."""

    # Python 3.10's HTTPRedirectHandler omits http_error_308; wire it explicitly for uniform 3xx handling.
    http_error_308 = urllib.request.HTTPRedirectHandler.http_error_302

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        if fp is not None:
            try:
                fp.close()
            except OSError:
                pass
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP {code} redirect blocked for security (no cross-host credential forwarding)",
            headers,
            None,
        )


def _build_fusion_opener() -> urllib.request.OpenerDirector:
    """Construct a hardened OpenerDirector with File/FTP handlers removed and redirects blocked (FUS-03/04)."""
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(_NoRedirectHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    return opener


_DEFAULT_HTTP_OPENER: Any = _build_fusion_opener()


def _fusion_http_open(req: urllib.request.Request, *, timeout: int, opener: Optional[Any] = None) -> Any:
    """Open an HTTP(S) request without FileHandler/FTPHandler and with redirects strictly disabled (FUS-03/04).

    Callers and tests may inject a custom `opener` (an `OpenerDirector` with `.open(req, timeout=...)`
    or a callable `(req, timeout=...)`) instead of patching global `urllib.request.urlopen`.
    """
    _validate_http_url(req.full_url, purpose="HTTP request")
    pkg = sys.modules.get("delta_t.fusion")
    default_op = getattr(pkg, "_DEFAULT_HTTP_OPENER", _DEFAULT_HTTP_OPENER) if pkg is not None else _DEFAULT_HTTP_OPENER
    active_opener = opener if opener is not None else default_op
    if isinstance(active_opener, urllib.request.OpenerDirector):
        return active_opener.open(req, timeout=timeout)
    if callable(active_opener):
        return active_opener(req, timeout=timeout)
    return active_opener.open(req, timeout=timeout)


def _read_bounded_http_body(resp: Any, max_bytes: int = _MAX_HTTP_RESPONSE_BYTES) -> bytes:
    """Read an HTTP response up to max_bytes, raising ValueError on oversized bodies (FUS-08)."""
    data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"HTTP response exceeded maximum allowed size of {max_bytes} bytes")
    return data


def _validate_http_headers(headers: Dict[str, str]) -> Dict[str, str]:
    """Reject CR/LF/NUL injection in custom HTTP header names and values (FUS-04)."""
    clean: Dict[str, str] = {}
    for k, v in headers.items():
        ks, vs = str(k).strip(), str(v)
        if not ks or not re.fullmatch(r"[A-Za-z0-9-]+", ks):
            raise ValueError(f"Invalid HTTP header name: {ks!r}")
        if any(ch in vs for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"Invalid control character in HTTP header {ks!r}")
        clean[ks] = vs
    return clean


def _is_allowed_dotenv_key(key: str) -> bool:
    return key.startswith("DELTA_T_") or key in _DOTENV_ALLOWED_EXACT_KEYS


def _url_hostname(url: str) -> str:
    try:
        return (urllib.parse.urlparse(url).hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return ""


def _url_port(url: str) -> Optional[int]:
    try:
        return urllib.parse.urlparse(url).port
    except ValueError:
        return None


def default_fusion_db_path() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else (Path.home() / ".local" / "share")
    return base / "delta-t" / "fusion.db"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _slug(val: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9._/-]+", "-", val.strip()).strip("-/").lower()
    return s or "unknown"


def _detect_git_remote_owner_repo(local_dir: Path) -> Optional[Tuple[str, str]]:
    cur = local_dir.resolve()
    if cur.is_file():
        cur = cur.parent
    for parent in [cur] + list(cur.parents):
        cfg = parent / ".git" / "config"
        if cfg.is_file():
            try:
                txt = cfg.read_text(encoding="utf-8", errors="replace")
            except OSError:
                break
            m = re.search(r"url\s*=\s*(?:https?://[^/]+/|git@[^:]+:)([^/\s]+)/([^/\s]+?)(?:\.git)?\s*$", txt, re.M)
            if m:
                return m.group(1).lower(), m.group(2).lower()
            break
    return None
