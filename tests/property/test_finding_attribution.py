"""Property test: findings carry required attribution (Requirement 7.5)."""
from __future__ import annotations

from hypothesis import given, settings, strategies as st

from cve_sentinel.model import (
    AffectedEntry, InventoryItem, Target, VersionRange, VulnerabilityModel,
)
from cve_sentinel.packs.schema import DetectionPack, Fingerprint, PackRange
from cve_sentinel.scan import ScanEngine, ScanOutcome
from cve_sentinel.versioning import build_ast

CVE = "CVE-2000-0001"
_ident = st.text(alphabet="abcdefghij0123456789-_", min_size=1, max_size=10)
_semver = st.builds(lambda a, b, c: f"{a}.{b}.{c}", *[st.integers(0, 3)] * 3)
_version = st.one_of(_semver, st.just("not-a-version"))
_location = st.builds(lambda p: "/" + p, _ident)


class _Fake:
    def __init__(self, kind: str, items: list[InventoryItem]) -> None:
        self.kind, self.items = kind, items

    def scan(self, target, ctx):
        return ScanOutcome("scanned", self.items)


def _record_model() -> VulnerabilityModel:
    return VulnerabilityModel(cve_id=CVE, affected=[AffectedEntry(
        package_name="libfoo", purl="pkg:npm/libfoo", source="cna",
        versions=[VersionRange(version="0.0.0", less_than="2.0.0", status="affected",
                               version_type="semver")])])


def _pack() -> DetectionPack:
    return DetectionPack(name="pk", version="3", cve_ids=[CVE], fingerprints=[
        Fingerprint(purl="pkg:npm/libfoo", ranges=[PackRange(lower="0.0.0", upper="2.0.0")])])


@settings(max_examples=100)
@given(
    use_pack_only=st.booleans(),
    entries=st.lists(st.tuples(_ident, _version, _location), min_size=1, max_size=8),
    target_ids=st.lists(_ident, min_size=1, max_size=3, unique=True),
)
def test_findings_carry_attribution(use_pack_only, entries, target_ids):
    # Feature: cve-sentinel, Property 19: Findings carry required attribution
    # **Validates: Requirements 7.5**
    if use_pack_only:
        model, pack = VulnerabilityModel(cve_id=CVE), _pack()
    else:
        model, pack = _record_model(), None
    entries = [*entries, ("x", "1.0.0", "/guaranteed")]  # always in range
    items = [InventoryItem(name="libfoo", version=v, purl=f"pkg:npm/libfoo@{v}", location=loc)
             for _, v, loc in entries]
    targets = [Target(id=t, kind="local") for t in target_ids]
    # One scanner kind shared by all targets; every target yields the same items.
    res = ScanEngine().run(model, build_ast(model, pack), pack, targets, [_Fake("local", items)])

    assert res.findings, "in-range or unparseable items must yield findings"
    ids, locs = set(target_ids), {loc for _, _, loc in entries}
    versions = {v for _, v, _ in entries}
    for f in res.findings:
        assert f.target_id in ids
        assert f.item_name == "libfoo"
        assert f.detected_version in versions
        assert f.location in locs
        # matching constraint present and attributed to its source
        assert f.constraint is not None
        assert f.constraint.source == ("pack" if use_pack_only else "record")
        assert f.evidence["source"] == f.constraint.source
        assert f.evidence["constraint"]
        if use_pack_only:
            assert f.evidence["pack"] == "pk"
            assert res.pack is not None and res.pack.name == "pk"
