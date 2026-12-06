"""Generic numeric fallback: dotted numbers with an optional textual suffix.

A suffix (e.g. ``-beta``) marks a pre-release and sorts before the plain
release with the same numbers; suffixes compare lexicographically.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .base import VersionParseError

_RE = re.compile(r"^[vV]?(\d+(?:\.\d+)*)(?:[-_.+~]?([A-Za-z][A-Za-z0-9.+_-]*))?$")


@dataclass(frozen=True)
class GenericVersion:
    numbers: tuple[int, ...]
    suffix: str = ""


def parse(raw: str) -> GenericVersion:
    m = _RE.match(raw.strip())
    if not m:
        raise VersionParseError(f"not a numeric version: {raw!r}")
    return GenericVersion(tuple(int(p) for p in m.group(1).split(".")), (m.group(2) or "").lower())


def compare(a: GenericVersion, b: GenericVersion) -> int:
    n = max(len(a.numbers), len(b.numbers))
    x = a.numbers + (0,) * (n - len(a.numbers))
    y = b.numbers + (0,) * (n - len(b.numbers))
    if x != y:
        return -1 if x < y else 1
    if a.suffix == b.suffix:
        return 0
    if not a.suffix:
        return 1
    if not b.suffix:
        return -1
    return -1 if a.suffix < b.suffix else 1
