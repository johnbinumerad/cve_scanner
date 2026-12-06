"""Maven version ordering (simplified ComparableVersion)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .base import VersionParseError, sign

_QUALIFIERS = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"]
_ALIASES = {"a": "alpha", "b": "beta", "m": "milestone", "cr": "rc",
            "ga": "", "final": "", "release": ""}
_VALID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")
_TOKEN = re.compile(r"\d+|[A-Za-z]+")


@dataclass(frozen=True)
class MavenVersion:
    items: tuple[int | str, ...]


def parse(raw: str) -> MavenVersion:
    s = raw.strip().lower()
    if not s or not _VALID.match(s) or not any(c.isdigit() for c in s):
        raise VersionParseError(f"not a Maven version: {raw!r}")
    items: list[int | str] = []
    for tok in _TOKEN.findall(s):
        items.append(int(tok) if tok.isdigit() else _ALIASES.get(tok, tok))
    return MavenVersion(tuple(items))


def _qual_key(q: str) -> tuple[int, str]:
    if q in _QUALIFIERS:
        return (_QUALIFIERS.index(q), "")
    return (len(_QUALIFIERS), q)


def _cmp_item(x: int | str | None, y: int | str | None) -> int:
    if x is None:
        x = 0 if isinstance(y, int) else ""
    if y is None:
        y = 0 if isinstance(x, int) else ""
    if isinstance(x, int) and isinstance(y, int):
        return sign(x - y)
    if isinstance(x, int):
        return 1
    if isinstance(y, int):
        return -1
    kx, ky = _qual_key(x), _qual_key(y)
    return (kx > ky) - (kx < ky)


def compare(a: MavenVersion, b: MavenVersion) -> int:
    n = max(len(a.items), len(b.items))
    for i in range(n):
        x = a.items[i] if i < len(a.items) else None
        y = b.items[i] if i < len(b.items) else None
        c = _cmp_item(x, y)
        if c:
            return c
    return 0
