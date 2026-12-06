"""RPM version comparison (``[epoch:]version[-release]``, rpmvercmp)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .base import VersionParseError, sign

_VALID = re.compile(r"^[A-Za-z0-9._+~^:-]+$")


@dataclass(frozen=True)
class RpmVersion:
    epoch: int
    version: str
    release: str


def parse(raw: str) -> RpmVersion:
    s = raw.strip()
    if not s or not _VALID.match(s):
        raise VersionParseError(f"not an RPM version: {raw!r}")
    epoch = 0
    if ":" in s:
        e, s = s.split(":", 1)
        if not e.isdigit():
            raise VersionParseError("epoch must be numeric")
        epoch = int(e)
    version, release = (s.rsplit("-", 1) + [""])[:2] if "-" in s else (s, "")
    if not version or not version[0].isalnum():
        raise VersionParseError(f"not an RPM version: {raw!r}")
    return RpmVersion(epoch, version, release)


def rpmvercmp(a: str, b: str) -> int:
    if a == b:
        return 0
    i = j = 0
    while i < len(a) or j < len(b):
        while i < len(a) and not a[i].isalnum() and a[i] not in "~^":
            i += 1
        while j < len(b) and not b[j].isalnum() and b[j] not in "~^":
            j += 1
        ta = a[i] if i < len(a) else ""
        tb = b[j] if j < len(b) else ""
        if ta == "~" or tb == "~":
            if ta != "~":
                return 1
            if tb != "~":
                return -1
            i += 1
            j += 1
            continue
        if ta == "^" or tb == "^":
            if not ta:
                return -1
            if not tb:
                return 1
            if ta != "^":
                return 1
            if tb != "^":
                return -1
            i += 1
            j += 1
            continue
        if i >= len(a) or j >= len(b):
            break
        isnum = a[i].isdigit()
        k = i
        l = j
        if isnum:
            while k < len(a) and a[k].isdigit():
                k += 1
            while l < len(b) and b[l].isdigit():
                l += 1
        else:
            while k < len(a) and a[k].isalpha():
                k += 1
            while l < len(b) and b[l].isalpha():
                l += 1
        sa, sb = a[i:k], b[j:l]
        if not sb:
            return 1 if isnum else -1
        if isnum:
            sa, sb = sa.lstrip("0"), sb.lstrip("0")
            if len(sa) != len(sb):
                return 1 if len(sa) > len(sb) else -1
        if sa != sb:
            return 1 if sa > sb else -1
        i, j = k, l
    if i >= len(a) and j >= len(b):
        return 0
    return -1 if i >= len(a) else 1


def compare(a: RpmVersion, b: RpmVersion) -> int:
    if a.epoch != b.epoch:
        return sign(a.epoch - b.epoch)
    c = rpmvercmp(a.version, b.version)
    if c:
        return c
    return rpmvercmp(a.release, b.release)
