# Feature: cve-sentinel, Property 12: Evaluation is independent of constraint order
"""**Validates: Requirements 5.7**"""

from __future__ import annotations

from hypothesis import given, settings, strategies as st

from cve_sentinel.model.inventory import InventoryItem
from cve_sentinel.versioning.ast import (
    AffectedAST,
    Bound,
    PackageIdentity,
    PackageNode,
    VersionConstraint,
)
from cve_sentinel.versioning.evaluate import evaluate

_NAMES = ["libfoo", "libbar"]
_versions = st.one_of(
    st.builds(lambda a, b, c: f"{a}.{b}.{c}", *[st.integers(0, 5)] * 3),
    st.sampled_from(["not-a-version", "1.0", "2"]),
)
_bound = st.builds(Bound, version=_versions, inclusive=st.booleans())
_scheme = st.sampled_from(["semver", "pep440", "generic"])
_constraint = st.builds(
    VersionConstraint,
    scheme=_scheme,
    lower=st.none() | _bound,
    upper=st.none() | _bound,
    exclude=st.booleans(),
)
_node = st.builds(
    PackageNode,
    identity=st.builds(PackageIdentity, name=st.sampled_from(_NAMES)),
    constraints=st.lists(_constraint, max_size=5),
)
_item = st.builds(
    InventoryItem,
    name=st.sampled_from(_NAMES),
    version=_versions,
    location=st.just("/usr/lib/x"),
)


@settings(max_examples=100, deadline=None)
@given(nodes=st.lists(_node, max_size=4), item=_item, data=st.data())
def test_evaluate_independent_of_order(nodes, item, data):
    base = evaluate(AffectedAST(cve_id="CVE-2024-0001", nodes=nodes), item)

    permuted_nodes = [
        n.model_copy(update={"constraints": data.draw(st.permutations(n.constraints))})
        for n in nodes
    ]
    permuted_nodes = data.draw(st.permutations(permuted_nodes))
    other = evaluate(AffectedAST(cve_id="CVE-2024-0001", nodes=list(permuted_nodes)), item)

    assert other.status == base.status
