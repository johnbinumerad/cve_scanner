"""Property test for version range conversion (Requirements 5.1, 5.3)."""
from hypothesis import given, settings, strategies as st

from cve_sentinel.model.vulnerability import AffectedEntry, VersionRange, VulnerabilityModel
from cve_sentinel.versioning import compare
from cve_sentinel.versioning.ast import build_ast

_PURL = "pkg:npm/example"
_UNBOUNDED = ["*", "0", "unspecified", "n/a", "unknown", ""]

_semver = st.builds(
    lambda a, b, c: f"{a}.{b}.{c}",
    st.integers(0, 50), st.integers(0, 50), st.integers(0, 50),
)
_ordered_pair = st.tuples(_semver, _semver).filter(
    lambda p: compare("semver", p[0], p[1]) < 0
)
_status = st.sampled_from(["affected", "unaffected"])


def _constraints(vr: VersionRange):
    model = VulnerabilityModel(
        cve_id="CVE-2024-0001",
        affected=[AffectedEntry(purl=_PURL, versions=[vr], source="cna")],
    )
    return [c for n in build_ast(model).nodes for c in n.constraints]


# Feature: cve-sentinel, Property 11: Version range conversion preserves bounds
@settings(max_examples=100)
@given(pair=_ordered_pair, status=_status)
def test_less_than_is_exclusive_upper_and_lower_inclusive(pair, status):
    """**Validates: Requirements 5.1, 5.3**"""
    low, high = pair
    (c,) = _constraints(VersionRange(version=low, status=status, less_than=high))
    assert c.lower is not None and c.lower.version == low and c.lower.inclusive is True
    assert c.upper is not None and c.upper.version == high and c.upper.inclusive is False
    assert c.exclude == (status == "unaffected")
    assert compare("semver", c.lower.version, c.upper.version) < 0


# Feature: cve-sentinel, Property 11: Version range conversion preserves bounds
@settings(max_examples=100)
@given(pair=_ordered_pair, status=_status)
def test_less_than_or_equal_is_inclusive_upper(pair, status):
    """**Validates: Requirements 5.1, 5.3**"""
    low, high = pair
    (c,) = _constraints(VersionRange(version=low, status=status, less_than_or_equal=high))
    assert c.lower is not None and c.lower.version == low and c.lower.inclusive is True
    assert c.upper is not None and c.upper.version == high and c.upper.inclusive is True


# Feature: cve-sentinel, Property 11: Version range conversion preserves bounds
@settings(max_examples=100)
@given(
    high=_semver,
    zero=st.sampled_from(_UNBOUNDED),
    inclusive_upper=st.booleans(),
)
def test_zero_or_wildcard_lower_means_unbounded(high, zero, inclusive_upper):
    """**Validates: Requirements 5.1, 5.3**"""
    kw = {"less_than_or_equal": high} if inclusive_upper else {"less_than": high}
    (c,) = _constraints(VersionRange(version=zero, status="affected", **kw))
    assert c.lower is None
    assert c.upper is not None and c.upper.version == high
    assert c.upper.inclusive is inclusive_upper


# Feature: cve-sentinel, Property 11: Version range conversion preserves bounds
@settings(max_examples=100)
@given(v=_semver, status=_status)
def test_bare_version_is_exact_match(v, status):
    """**Validates: Requirements 5.1, 5.3**"""
    (c,) = _constraints(VersionRange(version=v, status=status))
    assert c.lower is not None and c.upper is not None
    assert c.lower.version == c.upper.version == v
    assert c.lower.inclusive is True and c.upper.inclusive is True
    assert c.exclude == (status == "unaffected")


# Feature: cve-sentinel, Property 11: Version range conversion preserves bounds
@settings(max_examples=50)
@given(token=st.sampled_from(["*", "unspecified", "n/a", "unknown"]))
def test_bare_wildcard_is_fully_unbounded(token):
    """**Validates: Requirements 5.1, 5.3**"""
    (c,) = _constraints(VersionRange(version=token, status="affected"))
    assert c.lower is None and c.upper is None


# Feature: cve-sentinel, Property 11: Version range conversion preserves bounds
@settings(max_examples=50)
@given(v=_semver, high=_semver)
def test_unknown_status_yields_no_constraint(v, high):
    """**Validates: Requirements 5.3**"""
    assert _constraints(VersionRange(version=v, status="unknown", less_than=high)) == []
