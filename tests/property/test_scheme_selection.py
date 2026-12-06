"""Property test for ecosystem -> comparison scheme selection (Req 5.2, 5.4)."""

from __future__ import annotations

from hypothesis import given, settings, strategies as st

from cve_sentinel.versioning import schemes
from cve_sentinel.versioning.base import Unparseable

EXPECTED = {
    "npm": "semver",
    "nuget": "semver",
    "cargo": "semver",
    "pypi": "pep440",
    "maven": "maven",
    "deb": "deb",
    "rpm": "rpm",
    "generic": "generic",
}

ecosystems = st.sampled_from(sorted(EXPECTED))
names = st.from_regex(r"[a-z][a-z0-9_-]{0,12}", fullmatch=True)
numeric_version = st.tuples(
    st.integers(0, 50), st.integers(0, 50), st.integers(0, 50)
).map(lambda t: f"{t[0]}.{t[1]}.{t[2]}")


@st.composite
def ecosystem_ref(draw):
    """A bare type or a full PURL for a known ecosystem (any case)."""
    eco = draw(ecosystems)
    form = draw(st.sampled_from(["bare", "purl", "upper"]))
    if form == "bare":
        return eco, eco
    ref = f"pkg:{eco}/{draw(names)}@{draw(numeric_version)}"
    return eco, ref.upper() if form == "upper" else ref


# Feature: cve-sentinel, Property 13: Ecosystem selects the matching comparison scheme
# **Validates: Requirements 5.4, 5.2**
@settings(max_examples=100)
@given(ecosystem_ref(), st.one_of(st.none(), st.sampled_from(["semver", "rpm", "custom"])))
def test_ecosystem_selects_matching_scheme(ref, version_type):
    eco, ecosystem = ref
    scheme = schemes.select_scheme(ecosystem, version_type)
    # ecosystem wins over the CVE versionType fallback
    assert scheme.name == EXPECTED[eco]


# Feature: cve-sentinel, Property 13: Ecosystem selects the matching comparison scheme
# **Validates: Requirements 5.4, 5.2**
@settings(max_examples=100)
@given(ecosystem_ref(), numeric_version, numeric_version)
def test_comparison_uses_selected_scheme(ref, a, b):
    eco, ecosystem = ref
    selected = schemes.select_scheme(ecosystem)
    expected = schemes.SCHEMES[EXPECTED[eco]]
    assert selected is expected
    assert selected.compare(a, b) == expected.compare(a, b)
    assert not isinstance(selected.compare(a, b), Unparseable)


# Feature: cve-sentinel, Property 13: Ecosystem selects the matching comparison scheme
# **Validates: Requirements 5.4, 5.2**
@settings(max_examples=50)
@given(numeric_version)
def test_pypi_uses_pep440_and_npm_uses_semver_ordering(v):
    # PEP 440: pre-release sorts before final; "1.0" == "1.0.0"
    assert schemes.select_scheme("pypi").compare(f"{v}rc1", v) == -1
    assert schemes.select_scheme("pypi").compare("1.0", "1.0.0") == 0
    # semver: hyphenated pre-release sorts before final
    assert schemes.select_scheme("npm").compare(f"{v}-rc.1", v) == -1
    # PEP 440 normalises "1.0.0-rc1"/"1.0.0rc1" alike; semver accepts only the hyphen form
    assert schemes.select_scheme("pypi").compare(f"{v}-rc1", f"{v}rc1") == 0


# Feature: cve-sentinel, Property 13: Ecosystem selects the matching comparison scheme
# **Validates: Requirements 5.4, 5.2**
@settings(max_examples=50)
@given(st.sampled_from(["semver", "pep440", "maven", "deb", "rpm", "generic"]))
def test_unknown_ecosystem_falls_back_to_version_type(name):
    vt_for = {"semver": "semver", "pep440": "pep440", "maven": "maven",
              "deb": "deb", "rpm": "rpm", "generic": "generic"}
    assert schemes.select_scheme("pkg:unknownkind/x@1", vt_for[name]).name == name
    assert schemes.select_scheme("unknownkind").name == "generic"
