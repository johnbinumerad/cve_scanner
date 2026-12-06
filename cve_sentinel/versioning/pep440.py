"""PEP 440 versions via ``packaging``."""

from __future__ import annotations

from packaging.version import InvalidVersion, Version

from .base import VersionParseError


def parse(raw: str) -> Version:
    try:
        return Version(raw.strip())
    except InvalidVersion as exc:
        raise VersionParseError(str(exc)) from exc


def compare(a: Version, b: Version) -> int:
    return (a > b) - (a < b)
