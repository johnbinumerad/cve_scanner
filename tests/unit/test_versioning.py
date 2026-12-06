"""Unit tests for version comparison schemes (Req 5.2, 5.4, 5.5)."""

import pytest

from cve_sentinel.versioning import (
    DEB, GENERIC, MAVEN, PEP440, RPM, SEMVER, Unparseable, compare, parse, select_scheme,
)


@pytest.mark.parametrize(
    "scheme,lo,hi",
    [
        (SEMVER, "1.0.0", "2.0.0"),
        (SEMVER, "1.0.0-alpha", "1.0.0"),
        (SEMVER, "1.0.0-alpha.1", "1.0.0-alpha.beta"),
        (SEMVER, "1.0.0-rc.1", "1.0.0-rc.2"),
        (SEMVER, "v1.2.9", "1.10.0"),
        (PEP440, "1.0rc1", "1.0"),
        (PEP440, "1.2.9", "1.10"),
        (PEP440, "1.2.1.0", "1.2.1.1"),
        (RPM, "1.0~rc1", "1.0"),
        (RPM, "1.0-1", "1.0-2"),
        (RPM, "1.9", "1.10"),
        (RPM, "1:0.1", "2:0.0"),
        (DEB, "1.0~rc1-1", "1.0-1"),
        (DEB, "1.0-1", "1:0.5-1"),
        (DEB, "1.2.9-1", "1.2.10-1"),
        (MAVEN, "1.0-alpha", "1.0"),
        (MAVEN, "1.0-rc1", "1.0"),
        (MAVEN, "1.0", "1.0-sp1"),
        (MAVEN, "1.2", "1.10"),
        (GENERIC, "1.2", "1.10"),
        (GENERIC, "1.0-beta", "1.0"),
        (GENERIC, "1.0", "1.0.1"),
    ],
)
def test_ordering(scheme, lo, hi):
    assert scheme.compare(lo, hi) == -1
    assert scheme.compare(hi, lo) == 1
    assert scheme.compare(lo, lo) == 0


@pytest.mark.parametrize(
    "scheme,a,b",
    [(SEMVER, "1.0.0+a", "1.0.0+b"), (MAVEN, "1.0", "1.0.0"), (MAVEN, "1.0-ga", "1"),
     (GENERIC, "1.0", "1.0.0"), (PEP440, "1.0", "1.0.0")],
)
def test_equal(scheme, a, b):
    assert scheme.compare(a, b) == 0


@pytest.mark.parametrize(
    "scheme,bad",
    [(SEMVER, "1.2"), (SEMVER, "banana"), (SEMVER, ""), (PEP440, "not a version"),
     (RPM, ""), (RPM, "a b"), (DEB, "abc"), (DEB, ""), (MAVEN, "alpha"), (GENERIC, "x.y")],
)
def test_unparseable_signal_not_exception(scheme, bad):
    result = scheme.parse(bad)
    assert isinstance(result, Unparseable)
    assert result.raw == bad
    assert not result


def test_compare_returns_unparseable_with_raw():
    r = compare("semver", "1.0.0", "oops")
    assert isinstance(r, Unparseable) and r.raw == "oops"
    r = compare(SEMVER, "oops", "1.0.0")
    assert isinstance(r, Unparseable) and r.raw == "oops"


def test_parse_non_string_is_unparseable():
    assert isinstance(parse("semver", None), Unparseable)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "eco,vt,expected",
    [
        ("npm", None, SEMVER), ("nuget", None, SEMVER), ("pypi", None, PEP440),
        ("maven", None, MAVEN), ("deb", None, DEB), ("rpm", None, RPM),
        ("generic", None, GENERIC), ("pkg:npm/brotli@1.0.0", None, SEMVER),
        ("pkg:pypi/requests@2.0", None, PEP440), ("PyPI", None, PEP440),
        ("unknown", "semver", SEMVER), (None, "python", PEP440),
        (None, "rpm", RPM), (None, "custom", GENERIC), (None, None, GENERIC),
        ("unknown", "weird", GENERIC),
    ],
)
def test_select_scheme(eco, vt, expected):
    assert select_scheme(eco, vt) is expected


def test_ecosystem_wins_over_version_type():
    assert select_scheme("pypi", "semver") is PEP440
