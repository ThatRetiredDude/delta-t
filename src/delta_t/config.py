# SPDX-License-Identifier: Apache-2.0
"""Zero-dependency `.delta-t.toml` configuration loader (Python 3.10+ stdlib only).

Allows organizations to supply measured defender deployment latencies (`tau_d_minutes` or
custom `tau_d_ladder` per MT tier), declared `mt_evidence_level` + `mt_evidence_ref`,
guardrail efficiency `eta`, and default SSVC role/inputs without modifying source code or
adding external dependencies.

Security invariant (P0-1): Untrusted scanned repositories are NEVER auto-loaded. Callers
must pass an explicit `config_path` (`--config`), or explicitly opt into
`trust_repo_config=True` in direct library usage (`calculator.py` never sets it).

Uses Python 3.11+ `tomllib` when available and falls back to a strict, bounded subset parser
on Python 3.10 (supporting `[section]` tables, `key = value` strings/numbers/booleans, and `#`
comments). Symlinks and files > 64 KiB are rejected fail-closed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import errno
import math
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any, Dict, Optional, Union

from .model import MT_EVIDENCE_LEVELS, normalize_mission_impact, normalize_safety_impact

_MAX_CONFIG_BYTES = 64 * 1024
_MIN_TAU_D_MINUTES = 1.0
_MAX_TAU_D_MINUTES = 525600.0  # 1 year upper bound
_MAX_EVIDENCE_REF_CHARS = 256

try:
    import tomllib as _tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # Python 3.10
    _tomllib = None


@dataclass(frozen=True)
class DeltaTConfig:
    """Validated operational configuration loaded from an explicit `.delta-t.toml` (or defaults)."""

    source_path: Optional[str] = None
    tau_d_minutes: Optional[float] = None
    tau_d_ladder: Dict[int, float] = field(default_factory=dict)
    mt_evidence_level: Optional[str] = None
    mt_evidence_ref: Optional[str] = None
    eta: Optional[float] = None
    ssvc_role: Optional[str] = None
    safety_impact: Optional[str] = None
    ssvc_exposure: Optional[str] = None
    mission_impact: Optional[str] = None

    def active_overrides(self) -> Dict[str, Any]:
        """Return non-empty configuration overrides for transparent audit and CLI display."""
        out: Dict[str, Any] = {}
        if self.tau_d_minutes is not None:
            out["tau_d_minutes"] = self.tau_d_minutes
        if self.tau_d_ladder:
            out["tau_d_ladder"] = {f"mt{k}": v for k, v in sorted(self.tau_d_ladder.items())}
        if self.mt_evidence_level is not None:
            out["mt_evidence_level"] = self.mt_evidence_level
        if self.mt_evidence_ref is not None:
            out["mt_evidence_ref"] = self.mt_evidence_ref
        if self.eta is not None:
            out["eta"] = self.eta
        if self.ssvc_role is not None:
            out["ssvc_role"] = self.ssvc_role
        if self.safety_impact is not None:
            out["safety_impact"] = self.safety_impact
        if self.ssvc_exposure is not None:
            out["ssvc_exposure"] = self.ssvc_exposure
        if self.mission_impact is not None:
            out["mission_impact"] = self.mission_impact
        return out


def _is_os_alias_symlink(anc: Path) -> bool:
    return sys.platform == "darwin" and str(anc) in ("/var", "/tmp", "/etc")


def _check_no_symlink(path: Path) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing symlink configuration file: {path}")
    abs_target = Path(os.path.abspath(str(path)))
    for anc in abs_target.parents:
        if _is_os_alias_symlink(anc):
            continue
        if anc.is_symlink():
            raise ValueError(f"Refusing configuration path with symlink ancestor: {anc}")


def _strip_toml_comment(line: str) -> str:
    in_quote: Optional[str] = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_quote == '"' and ch == "\\":
            escaped = True
            continue
        if ch in ('"', "'"):
            if in_quote is None:
                in_quote = ch
            elif in_quote == ch:
                in_quote = None
            continue
        if ch == "#" and in_quote is None:
            return line[:idx]
    return line


def _unescape_toml_basic_string(inner: str) -> str:
    out: list[str] = []
    idx = 0
    n = len(inner)
    escape_map = {'"': '"', "\\": "\\", "n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f"}
    while idx < n:
        ch = inner[idx]
        if ch == "\\" and idx + 1 < n:
            nxt = inner[idx + 1]
            if nxt in escape_map:
                out.append(escape_map[nxt])
                idx += 2
                continue
        out.append(ch)
        idx += 1
    return "".join(out)


def _parse_toml_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        raise ValueError("Empty TOML value")
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        if len(val) < 2:
            raise ValueError(f"Unterminated TOML string: {val!r}")
        inner = val[1:-1]
        if val.startswith('"'):
            inner = _unescape_toml_basic_string(inner)
        return inner
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    cleaned_num = val.replace("_", "")
    if re.fullmatch(r"[+-]?\d+", cleaned_num):
        return int(cleaned_num)
    if re.fullmatch(r"[+-]?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?|[+-]?\d+[eE][+-]?\d+", cleaned_num):
        f = float(cleaned_num)
        if not math.isfinite(f):
            raise ValueError(f"Non-finite TOML float: {val!r}")
        return f
    raise ValueError(f"Unsupported TOML value syntax (Python 3.10 subset parser): {val!r}")


def _parse_toml_fallback(text: str) -> Dict[str, Any]:
    """Strict bounded TOML subset parser for Python 3.10 (tables + scalar key=value)."""
    root: Dict[str, Any] = {}
    current: Dict[str, Any] = root
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = _strip_toml_comment(raw_line).strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            if line.startswith("[["):
                raise ValueError(f"TOML array-of-tables not supported at line {lineno}")
            sec = line[1:-1].strip()
            parts = [p.strip() for p in sec.split(".")]
            if not parts or any(not re.fullmatch(r"[A-Za-z0-9_-]+", p) for p in parts):
                raise ValueError(f"Invalid TOML table header [{sec}] at line {lineno}")
            target = root
            for p in parts:
                nxt = target.setdefault(p, {})
                if not isinstance(nxt, dict):
                    raise ValueError(f"Conflicting TOML table key {p!r} at line {lineno}")
                target = nxt
            current = target
            continue
        if "=" not in line:
            raise ValueError(f"Malformed TOML line {lineno}: {raw_line!r}")
        key_raw, val_raw = line.split("=", 1)
        key = key_raw.strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]+", key):
            raise ValueError(f"Invalid TOML key {key!r} at line {lineno}")
        if key in current:
            raise ValueError(f"Duplicate TOML key {key!r} at line {lineno}")
        current[key] = _parse_toml_scalar(val_raw)
    return root


def _parse_toml_text(text: str) -> Dict[str, Any]:
    if _tomllib is not None:
        try:
            parsed = _tomllib.loads(text)
        except Exception as exc:
            raise ValueError(f"Invalid TOML configuration: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("TOML configuration root must be a table")
        return parsed
    return _parse_toml_fallback(text)


def validate_evidence_ref(raw: Any, label: str = "mt_evidence_ref") -> str:
    """Validate a Mitigation Tempo evidence reference (non-empty stripped string <= 256 chars, no control chars)."""
    if not isinstance(raw, str):
        raise ValueError(f"{label} must be a non-empty string, got {raw!r}")
    if any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in raw):
        raise ValueError(f"{label} must not contain control characters")
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError(f"{label} must be a non-empty string")
    if len(cleaned) > _MAX_EVIDENCE_REF_CHARS:
        raise ValueError(f"{label} exceeds maximum length of {_MAX_EVIDENCE_REF_CHARS} characters")
    return cleaned


def _validate_positive_minutes(val: Any, label: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{label} must be a number of minutes in [{_MIN_TAU_D_MINUTES}, {_MAX_TAU_D_MINUTES}], got {val!r}")
    f = float(val)
    if not (math.isfinite(f) and _MIN_TAU_D_MINUTES <= f <= _MAX_TAU_D_MINUTES):
        raise ValueError(f"{label} must be in [{_MIN_TAU_D_MINUTES}, {_MAX_TAU_D_MINUTES}], got {val!r}")
    return f


def parse_delta_t_config_dict(raw: Dict[str, Any], *, source_path: Optional[str] = None) -> DeltaTConfig:
    tempo = raw.get("tempo") if isinstance(raw.get("tempo"), dict) else {}
    ssvc = raw.get("ssvc") if isinstance(raw.get("ssvc"), dict) else {}

    tau_d_minutes: Optional[float] = None
    if "tau_d_minutes" in tempo:
        tau_d_minutes = _validate_positive_minutes(tempo["tau_d_minutes"], "tempo.tau_d_minutes")

    ladder: Dict[int, float] = {}
    ladder_src = tempo.get("tau_d_ladder") if isinstance(tempo.get("tau_d_ladder"), dict) else {}
    for k, v in ladder_src.items():
        ks = str(k).strip().lower()
        m = re.fullmatch(r"(?:mt)?([1-5])", ks)
        if not m:
            raise ValueError(f"Invalid tempo.tau_d_ladder key {k!r} (expected mt1..mt5 or 1..5)")
        tier = int(m.group(1))
        ladder[tier] = _validate_positive_minutes(v, f"tempo.tau_d_ladder.{k}")

    mt_evidence_level: Optional[str] = None
    if "mt_evidence_level" in tempo:
        ev = str(tempo["mt_evidence_level"]).strip().lower()
        if ev not in MT_EVIDENCE_LEVELS:
            raise ValueError(
                f"Invalid tempo.mt_evidence_level {ev!r}; expected one of {', '.join(MT_EVIDENCE_LEVELS)}"
            )
        mt_evidence_level = ev

    mt_evidence_ref: Optional[str] = None
    if "mt_evidence_ref" in tempo and "evidence_ref" in tempo:
        ref_a = validate_evidence_ref(tempo["mt_evidence_ref"], "tempo.mt_evidence_ref")
        ref_b = validate_evidence_ref(tempo["evidence_ref"], "tempo.evidence_ref")
        if ref_a != ref_b:
            raise ValueError("Conflicting tempo.mt_evidence_ref and tempo.evidence_ref values; specify only one")
        mt_evidence_ref = ref_a
    elif "mt_evidence_ref" in tempo:
        mt_evidence_ref = validate_evidence_ref(tempo["mt_evidence_ref"], "tempo.mt_evidence_ref")
    elif "evidence_ref" in tempo:
        mt_evidence_ref = validate_evidence_ref(tempo["evidence_ref"], "tempo.evidence_ref")

    eta: Optional[float] = None
    if "eta" in tempo:
        raw_eta = tempo["eta"]
        if isinstance(raw_eta, bool) or not isinstance(raw_eta, (int, float)):
            raise ValueError(f"tempo.eta must be a float in (0.0, 1.0], got {raw_eta!r}")
        eta_f = float(raw_eta)
        if not (math.isfinite(eta_f) and 0.0 < eta_f <= 1.0):
            raise ValueError(f"tempo.eta must be in (0.0, 1.0], got {raw_eta!r}")
        eta = eta_f

    if mt_evidence_level == "effectiveness-verified" and (eta is None or not mt_evidence_ref):
        raise ValueError(
            "tempo.mt_evidence_level='effectiveness-verified' requires both explicit "
            "tempo.eta and non-empty tempo.mt_evidence_ref (or tempo.evidence_ref)"
        )

    ssvc_role: Optional[str] = None
    if "role" in ssvc:
        r = str(ssvc["role"]).strip().lower()
        if r not in ("coordinator", "deployer"):
            raise ValueError(f"Invalid ssvc.role {r!r}; expected 'coordinator' or 'deployer'")
        ssvc_role = r

    safety_impact: Optional[str] = None
    if "safety_impact" in ssvc:
        si = str(ssvc["safety_impact"]).strip().lower()
        if si != "auto":
            normalize_safety_impact(si)
        safety_impact = si

    ssvc_exposure: Optional[str] = None
    if "exposure" in ssvc:
        se = str(ssvc["exposure"]).strip().lower()
        if se not in ("auto", "small", "controlled", "open"):
            raise ValueError(f"Invalid ssvc.exposure {se!r}; expected auto|small|controlled|open")
        ssvc_exposure = se

    mission_impact: Optional[str] = None
    if "mission_impact" in ssvc:
        raw_mi = ssvc["mission_impact"]
        if not isinstance(raw_mi, str):
            raise ValueError(f"Invalid ssvc.mission_impact {raw_mi!r}; expected a string")
        mi_stripped = raw_mi.strip().lower()
        if mi_stripped == "auto":
            mission_impact = "auto"
        else:
            mission_impact = normalize_mission_impact(raw_mi)

    return DeltaTConfig(
        source_path=source_path,
        tau_d_minutes=tau_d_minutes,
        tau_d_ladder=ladder,
        mt_evidence_level=mt_evidence_level,
        mt_evidence_ref=mt_evidence_ref,
        eta=eta,
        ssvc_role=ssvc_role,
        safety_impact=safety_impact,
        ssvc_exposure=ssvc_exposure,
        mission_impact=mission_impact,
    )


def load_delta_t_config(
    *,
    config_path: Optional[Union[str, Path]] = None,
    repo_root: Optional[Union[str, Path]] = None,
    trust_repo_config: bool = False,
) -> DeltaTConfig:
    """Load `.delta-t.toml` explicitly via `config_path`.

    NEVER auto-discovers `.delta-t.toml` from `repo_root` unless the caller explicitly
    opts in with `trust_repo_config=True` (default `False`).
    """
    target: Optional[Path] = None
    explicit = config_path is not None
    if config_path is not None:
        target = Path(config_path).expanduser()
    elif trust_repo_config and repo_root is not None:
        root_p = Path(repo_root).expanduser()
        if root_p.is_dir():
            cand = root_p / ".delta-t.toml"
            if cand.exists() or cand.is_symlink():
                target = cand

    if target is None:
        return DeltaTConfig()

    _check_no_symlink(target)

    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    symlink_errnos = {errno.ELOOP}
    for _err_name in ("EMLINK", "EFTYPE"):
        _err_val = getattr(errno, _err_name, None)
        if _err_val is not None:
            symlink_errnos.add(_err_val)

    try:
        fd = os.open(str(target), flags)
    except FileNotFoundError:
        if explicit:
            raise ValueError(f"Configuration file not found: {config_path!r}") from None
        return DeltaTConfig()
    except IsADirectoryError:
        if explicit:
            raise ValueError(f"Configuration path is not a regular file: {target}") from None
        return DeltaTConfig()
    except OSError as exc:
        if exc.errno in symlink_errnos:
            raise ValueError(f"Refusing symlink configuration file: {target}") from exc
        if exc.errno in (errno.EISDIR, errno.ENXIO) or (
            exc.errno == errno.EACCES and target.is_dir()
        ):
            if explicit:
                raise ValueError(f"Configuration path is not a regular file: {target}") from exc
            return DeltaTConfig()
        raise ValueError(f"Unable to open configuration file {target}: {exc}") from exc

    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            if explicit:
                raise ValueError(f"Configuration path is not a regular file: {target}")
            return DeltaTConfig()
        if st.st_size > _MAX_CONFIG_BYTES:
            raise ValueError(f"Configuration file exceeds {_MAX_CONFIG_BYTES} bytes: {target}")
        fh = os.fdopen(fd, "rb")
        fd_owned = False
    finally:
        if fd_owned:
            os.close(fd)

    with fh:
        raw_bytes = fh.read(_MAX_CONFIG_BYTES + 1)

    if len(raw_bytes) > _MAX_CONFIG_BYTES:
        raise ValueError(f"Configuration file exceeds {_MAX_CONFIG_BYTES} bytes: {target}")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Configuration file is not valid UTF-8: {target}: {exc}") from exc
    parsed = _parse_toml_text(text)
    return parse_delta_t_config_dict(parsed, source_path=str(target))
