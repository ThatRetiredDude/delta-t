"""Backwards-compatibility shim for legacy `carver_v` imports (rebranded to `delta_t`)."""

from delta_t import *  # noqa: F401, F403
from delta_t import __all__, __version__  # noqa: F401
