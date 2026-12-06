"""Property test: record range overrides conflicting pack range (Req 15.9)."""
from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from cve_sentinel.model import (
    AffectedEntry, InventoryItem, Target, VersionRange, VulnerabilityModel,
)
from cve_sentinel.packs.schema import DetectionPack, Fingerprint, PackRange
from cve_sentinel.scan import ScanEngine, ScanOutcome
from cve_sentinel.versioning import build_ast

CVE = "CVE-2000-0001"
PURL = "pkg:npm/libfoo"


class _Fake:
    kind = "local"

    def __init__(self, items):
        self.items = items

    def scan(self, target, ctx):
        return ScanOutcome("scanned", self.items)


def _v(n: int) -> str:
    return f"{n}.0.0"


# Feature: cve-sentinel, Property 24: Record range overrides conflicting pack range
# **Validates: Requirements 15.9**
@settings(max_examples=100, deadline=None)
@given(
    lo=st.integers(0, 10),
    width=st.integers(1, 10),
    pack_upper_delta=st.integers(-5, 10).filter(lambda d: d != 0),
    probe=st.integers(0, 30),
)
def test_record_range_overrides_conflicting_pack_range(lo, width, pack_upper_delta, probe):
    rec_upper = lo + width
    pack_upper = rec_upper + pack_upper_delta
    if pack_upper <= lo:
        pack_upper = lo + 1
        if pack_upper == rec_upper:
            pack_upper = rec_upper + 1
    model = VulnerabilityModel(cve_id=CVE, affected=[AffectedEntry(
        package_name="libfoo", purl=PURL, source="cna",
        versions=[VersionRange(version=_v(lo), less_than=_v(rec_upper),
                               status="affected", version_type="semver")],
    )])
    pack = DetectionPack(name="pk", version="1", cve_ids=[CVE], fingerprints=[
        Fingerprint(purl=PURL, ranges=[PackRange(lower=_v(lo), upper=_v(pack_upper))])])
    item = InventoryItem(name="libfoo", version=_v(probe), purl=f"{PURL}@{_v(probe)}",
                         location="/app/package-lock.json")

    ast = build_ast(model, pack)
    res = ScanEngine().run(model, ast, pack, [Target(id="t", kind="local")], [_Fake([item])])

    # Discrepancy is reported in the AST and in the scan warnings.
    assert len(ast.discrepancies) == 1
    assert ast.discrepancies[0].record_ranges != ast.discrepancies[0].pack_ranges
    assert any("record range used" in w for w in res.warnings)
    # Only record constraints decide the outcome.
    assert all(c.source == "record" for n in ast.nodes for c in n.constraints)
    expected_affected = lo <= probe < rec_upper
    affected = [f for f in res.findings if f.status == "affected"]
    assert bool(affected) == expected_affected
    for f in affected:
        assert f.evidence["source"] == "record"
