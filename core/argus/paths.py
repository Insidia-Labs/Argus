"""Names of the config file, state directory and environment variables.

The 1.0 names are read as a fallback.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

CONFIG = "argus.yaml"
LEGACY_CONFIG = "insidia.yaml"
STATE = ".argus"
LEGACY_STATE = ".insidia"
ENV_PREFIX = "ARGUS_"
LEGACY_ENV_PREFIX = "INSIDIA_"

_warned: set[str] = set()


def deprecation(message: str) -> None:
    """Notices go to stderr so --json output and the MCP stream stay parseable."""
    print(message, file=sys.stderr, flush=True)


def deprecation_once(key: str, message: str) -> None:
    """For lookups that run many times per scan, such as environment variables."""
    if key in _warned:
        return
    _warned.add(key)
    deprecation(message)


def env(name: str) -> str | None:
    """ARGUS_<name>, else INSIDIA_<name>. A set ARGUS_ variable wins even when empty."""
    current = os.environ.get(ENV_PREFIX + name)
    if current is not None:
        return current
    legacy = os.environ.get(LEGACY_ENV_PREFIX + name)
    if legacy is not None:
        deprecation_once(
            LEGACY_ENV_PREFIX + name,
            f"{LEGACY_ENV_PREFIX}{name} is deprecated; set {ENV_PREFIX}{name} instead",
        )
    return legacy


def default_config(directory: Path) -> Path:
    """argus.yaml, or insidia.yaml when only that one exists."""
    current = directory / CONFIG
    legacy = directory / LEGACY_CONFIG
    if not legacy.is_file():
        return current
    if current.is_file():
        deprecation(f"{LEGACY_CONFIG} is ignored because {CONFIG} exists; delete {LEGACY_CONFIG}")
        return current
    deprecation(f"{LEGACY_CONFIG} is deprecated; rename it to {CONFIG}")
    return legacy


def runs_dir(root: Path) -> Path:
    """Where new runs are written."""
    return root / STATE / "runs"


def legacy_runs_dir(root: Path) -> Path | None:
    """1.0 runs, read but never written. None when the directory is a symlink."""
    state = root / LEGACY_STATE
    if state.is_symlink():
        return None
    return state / "runs"
