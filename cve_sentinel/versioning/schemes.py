"""Scheme registry, PURL-type/ecosystem selection, and parse()/compare()."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from . import deb, generic, maven, pep440, rpm, semver
from .base import Unparseable, VersionParseError


@dataclass(frozen=True)
class Scheme:
    name: str
    _parse: Callable[[str], Any]
    _compare: Callable[[Any, Any], int]

    def parse(self, raw: str) -> Any | Unparseable:
        """Parse ``raw``; return ``Unparseable`` (never raise) on bad input."""
        if not isinstance(raw, str):
            return Unparseable(str(raw), self.name, "not a string")
        try:
            return self._parse(raw)
        except (VersionParseError, ValueError) as exc:
            return Unparseable(raw, self.name, str(exc))

    def compare(self, a: str, b: str) -> int | Unparseable:
        """Return -1/0/1, or the first ``Unparseable`` encountered."""
        pa, pb = self.parse(a), self.parse(b)
        if isinstance(pa, Unparseable):
            return pa
        if isinstance(pb, Unparseable):
            return pb
        return self._compare(pa, pb)


SEMVER = Scheme("semver", semver.parse, semver.compare)
PEP440 = Scheme("pep440", pep440.parse, pep440.compare)
RPM = Scheme("rpm", rpm.parse, rpm.compare)
DEB = Scheme("deb", deb.parse, deb.compare)
MAVEN = Scheme("maven", maven.parse, maven.compare)
GENERIC = Scheme("generic", generic.parse, generic.compare)

SCHEMES: dict[str, Scheme] = {
    s.name: s for s in (SEMVER, PEP440, RPM, DEB, MAVEN, GENERIC)
}

# PURL type -> scheme (Req 5.4)
PURL_TYPE_SCHEMES: dict[str, Scheme] = {
    "npm": SEMVER,
    "nuget": SEMVER,
    "cargo": SEMVER,
    "pypi": PEP440,
    "maven": MAVEN,
    "deb": DEB,
    "rpm": RPM,
    "generic": GENERIC,
}

# CVE record ``versionType`` -> scheme (fallback)
VERSION_TYPE_SCHEMES: dict[str, Scheme] = {
    "semver": SEMVER,
    "python": PEP440,
    "pep440": PEP440,
    "maven": MAVEN,
    "deb": DEB,
    "dpkg": DEB,
    "rpm": RPM,
    "custom": GENERIC,
    "generic": GENERIC,
}


def purl_type(purl_or_type: str) -> str:
    """Extract the type from ``pkg:<type>/...``; pass bare types through."""
    s = purl_or_type.strip().lower()
    if s.startswith("pkg:"):
        s = s[4:].lstrip("/")
        return s.split("/", 1)[0].split("@", 1)[0]
    return s


def select_scheme(ecosystem: str | None = None, version_type: str | None = None) -> Scheme:
    """Pick a scheme from a PURL/ecosystem type, else the CVE versionType, else generic."""
    if ecosystem:
        scheme = PURL_TYPE_SCHEMES.get(purl_type(ecosystem))
        if scheme:
            return scheme
    if version_type:
        scheme = VERSION_TYPE_SCHEMES.get(version_type.strip().lower())
        if scheme:
            return scheme
    return GENERIC


def parse(scheme: str | Scheme, raw: str) -> Any | Unparseable:
    return (SCHEMES[scheme] if isinstance(scheme, str) else scheme).parse(raw)


def compare(scheme: str | Scheme, a: str, b: str) -> int | Unparseable:
    return (SCHEMES[scheme] if isinstance(scheme, str) else scheme).compare(a, b)
