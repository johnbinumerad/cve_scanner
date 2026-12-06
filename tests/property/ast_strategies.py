"""Hypothesis strategies for AffectedAST (used by test_ast_roundtrip)."""
from hypothesis import strategies as st

from cve_sentinel.versioning.ast import (
    AffectedAST,
    Bound,
    Discrepancy,
    PackageIdentity,
    PackageNode,
    RuntimeFingerprint,
    VersionConstraint,
)

_text = st.text(max_size=12)
_ver = st.text(alphabet="0123456789.-abrc", min_size=1, max_size=8)

bounds = st.builds(Bound, version=_ver, inclusive=st.booleans())
constraints = st.builds(
    VersionConstraint,
    scheme=st.sampled_from(["semver", "pep440", "cpe", "generic", "rpm", "deb", "maven"]),
    lower=st.none() | bounds,
    upper=st.none() | bounds,
    exclude=st.booleans(),
    source=st.sampled_from(["record", "pack"]),
)
identities = st.builds(
    PackageIdentity,
    purl=st.none() | _text,
    cpes=st.lists(_text, max_size=3),
    name=st.none() | _text,
    vendor=st.none() | _text,
    ecosystem=st.none() | _text,
)
fingerprints = st.builds(
    RuntimeFingerprint,
    kind=st.sampled_from(["shared_lib", "symbol", "binary", "string"]),
    value=_text,
    source=st.sampled_from(["record", "pack"]),
)
nodes = st.builds(
    PackageNode,
    identity=identities,
    constraints=st.lists(constraints, max_size=4),
    fingerprints=st.lists(fingerprints, max_size=3),
    fixed_versions=st.lists(_ver, max_size=3),
    default_status=st.none() | st.sampled_from(["affected", "unaffected", "unknown"]),
)
discrepancies = st.builds(
    Discrepancy,
    package=_text,
    record_ranges=st.lists(_text, max_size=3),
    pack_ranges=st.lists(_text, max_size=3),
    pack=st.none() | _text,
)
asts = st.builds(
    AffectedAST,
    cve_id=st.from_regex(r"CVE-[0-9]{4}-[0-9]{4,7}", fullmatch=True),
    nodes=st.lists(nodes, max_size=4),
    discrepancies=st.lists(discrepancies, max_size=3),
)
