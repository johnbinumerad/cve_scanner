"""Shared types for version comparison schemes.

Bad versions never raise out of the public API: ``parse`` returns an
``Unparseable`` signal carrying the raw string, and ``compare`` returns it too
when either side is unparseable (Req 5.5).
"""

from __future__ import annotations

from dataclasses import dataclass


class VersionParseError(ValueError):
    """Internal error raised by scheme parsers; converted to ``Unparseable``."""


@dataclass(frozen=True)
class Unparseable:
    """Signal returned when a version string cannot be parsed by a scheme."""

    raw: str
    scheme: str
    reason: str = ""

    def __bool__(self) -> bool:  # falsy so ``if not parsed`` works
        return False


def sign(a: int | float) -> int:
    return (a > 0) - (a < 0)
