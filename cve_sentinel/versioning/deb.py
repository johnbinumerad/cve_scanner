"""Debian version comparison (``[epoch:]upstream[-revision]``, dpkg rules)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .base import VersionParseError, sign

_UPSTREAM = re.compile(r"^[0-9][A-Za-z0-9.+~:-]*$")
_REVISION = re.compile(r"^[A-Za-z0-9+.~]+$")


@dataclass(frozen=True)
class DebVersion:
    epoch: int
    upstream: str
    revision: str


def parse(raw: str) -> DebVersion:
    s = raw.strip()
    epoch = 0
    if ":" in s:
        e, s = s.split(":", 1)
        if not e.isdigit():
            raise VersionParseError("epoch must be numeric")
        epoch = int(e)
    revision = ""
    if "-" in s:
        s, revision = s.rsplit("-", 1)
        if not _REVISION.match(revision):
            raise VersionParseError(f"bad Debian revision in {raw!r}")
    if not _UPSTREAM.match(s):
        raise VersionParseError(f"not a Debian version: {raw!r}")
    return DebVersion(epoch, s, revision)


def _order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _verrevcmp(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _order(a[i]) if i < len(a) else 0
            bc = _order(b[j]) if j < len(b) else 0
            if ac != bc:
                return sign(ac - bc)
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return sign(first_diff)
    return 0


def compare(a: DebVersion, b: DebVersion) -> int:
    if a.epoch != b.epoch:
        return sign(a.epoch - b.epoch)
    c = _verrevcmp(a.upstream, b.upstream)
    if c:
        return c
    return _verrevcmp(a.revision, b.revision)
