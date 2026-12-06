"""Candidate selection for the pack-driven binary heuristic (Requirements 15.9, 17.5)."""
from __future__ import annotations

import posixpath
import re

#: Per-scan cap on files handed to the binary inspector (bounds time and I/O).
MAX_BINARY_CANDIDATES = 256
_SUFFIXES = (".so", ".bin", ".dll", ".dylib", ".exe")
_SO_VERSIONED = re.compile(r"\.so\.\d")


def is_binary_candidate(name: str, executable: bool = False) -> bool:
    """True for shared objects / binaries (by name) or files with an execute bit."""
    base = posixpath.basename(name).lower()
    return executable or base.endswith(_SUFFIXES) or bool(_SO_VERSIONED.search(base))
