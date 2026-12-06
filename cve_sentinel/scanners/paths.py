"""Safe path containment helpers (Requirements 9.6, 10.6)."""
from __future__ import annotations

from pathlib import Path


def is_within(root: Path, candidate: Path) -> bool:
    """True if ``candidate`` (symlinks resolved) lies inside ``root`` (resolved)."""
    try:
        return Path(candidate).resolve().is_relative_to(Path(root).resolve())
    except (OSError, RuntimeError, ValueError):
        # Symlink loops, NUL bytes, etc.: treat as escaping.
        return False
