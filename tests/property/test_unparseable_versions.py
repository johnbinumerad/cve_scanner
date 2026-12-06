"""Property test for unparseable inventory versions (Requirement 5.5)."""
from hypothesis import given, settings, strategies as st

from cve_sentinel.model.inventory import InventoryItem
from cve_sentinel.versioning.ast import (
    AffectedAST, Bound, PackageIdentity, PackageNode, VersionConstraint,
)
from cve_sentinel.versioning.base import Unparseable
from cve_sentinel.versioning.evaluate import MatchStatus, evaluate
from cve_sentinel.versioning.schemes import PURL_TYPE_SCHEMES

# Ecosystems whose scheme rejects at least some strings (generic accepts anything).
_ECOSYSTEMS = ["npm", "nuget", "pypi", "cargo"]
_VALID_BOUND = {"npm": "1.0.0", "nuget": "1.0.0", "cargo": "1.0.0", "pypi": "1.0"}
_SCHEME_NAME = {"npm": "semver", "nuget": "semver", "cargo": "semver", "pypi": "pep440"}

# Garbage made of punctuation/letters/whitespace; filtered to what the scheme rejects.
_garbage = st.text(alphabet="abcxyz!@#$%^&*()_+= ~<>?/\\|;:'\" \t-.", min_size=1, max_size=20)


def _unparseable(eco: str):
    scheme = PURL_TYPE_SCHEMES[eco]
    return _garbage.filter(lambda s: isinstance(scheme.parse(s), Unparseable))


def _ast(eco: str, *, exclude: bool, bound: str) -> AffectedAST:
    c = VersionConstraint(
        scheme=_SCHEME_NAME[eco], upper=Bound(version=bound, inclusive=False), exclude=exclude
    )
    node = PackageNode(identity=PackageIdentity(name="pkg", ecosystem=eco), constraints=[c])
    return AffectedAST(cve_id="CVE-2024-0001", nodes=[node])


@st.composite
def _case(draw):
    eco = draw(st.sampled_from(_ECOSYSTEMS))
    raw = draw(_unparseable(eco))
    exclude = draw(st.booleans())
    return eco, raw, exclude


# Feature: cve-sentinel, Property 14: Unparseable versions yield indeterminate findings
@settings(max_examples=100)
@given(case=_case())
def test_unparseable_version_is_indeterminate_and_keeps_raw(case):
    """**Validates: Requirements 5.5**"""
    eco, raw, exclude = case
    ast = _ast(eco, exclude=exclude, bound=_VALID_BOUND[eco])
    item = InventoryItem(
        name="pkg", version=raw, ecosystem=eco, purl=f"pkg:{eco}/pkg@x", location="/x"
    )
    result = evaluate(ast, item)  # must not raise
    assert result.status is MatchStatus.INDETERMINATE
    assert result.raw_version == raw  # exact original string retained


# Feature: cve-sentinel, Property 14: Unparseable versions yield indeterminate findings
@settings(max_examples=100)
@given(eco=st.sampled_from(_ECOSYSTEMS), raw=st.text(max_size=20))
def test_arbitrary_version_never_crashes_and_indeterminate_retains_raw(eco, raw):
    """**Validates: Requirements 5.5**"""
    ast = _ast(eco, exclude=False, bound=_VALID_BOUND[eco])
    item = InventoryItem(name="pkg", version=raw, ecosystem=eco, location="/x")
    result = evaluate(ast, item)
    scheme = PURL_TYPE_SCHEMES[eco]
    if isinstance(scheme.parse(raw), Unparseable):
        assert result.status is MatchStatus.INDETERMINATE
        assert result.raw_version == raw
    else:
        assert result.status in (MatchStatus.MATCH, MatchStatus.NO_MATCH)
