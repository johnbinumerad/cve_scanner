"""Property test for scanner failure isolation (Requirements 7.3, 7.6)."""
from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from cve_sentinel.config.model import ConfigModel
from cve_sentinel.model import (
    AffectedEntry, InventoryItem, Target, VersionRange, VulnerabilityModel,
)
from cve_sentinel.scan import ScanEngine, ScanOutcome
from cve_sentinel.versioning import build_ast

CVE = "CVE-2000-0001"


def _model() -> VulnerabilityModel:
    return VulnerabilityModel(cve_id=CVE, affected=[AffectedEntry(
        package_name="libfoo", purl="pkg:npm/libfoo", source="cna",
        versions=[VersionRange(version="1.0.0", less_than="1.2.0", status="affected", version_type="semver")],
    )])


class _Fake:
    """Scanner for one kind; fails for targets whose id is in `failing`."""

    def __init__(self, kind, failing):
        self.kind, self.failing = kind, failing
        self.seen = []

    def scan(self, target, ctx):
        self.seen.append(target.id)
        if target.id in self.failing:
            raise RuntimeError(f"err-{target.id}")
        return ScanOutcome("scanned", [InventoryItem(
            name="libfoo", version="1.1.0", purl="pkg:npm/libfoo@1.1.0", location="/app/lock")])


# Feature: cve-sentinel, Property 18: Scanner failure isolation
# **Validates: Requirements 7.3, 7.6**
@settings(max_examples=100, deadline=None)
@given(fails=st.lists(st.booleans(), min_size=1, max_size=12), workers=st.integers(1, 4))
def test_failing_scanners_do_not_block_other_targets(fails, workers):
    targets = [Target(id=f"t{i}", kind="local") for i in range(len(fails))]
    scanner = _Fake("local", {f"t{i}" for i, bad in enumerate(fails) if bad})
    scanners = [scanner]
    m = _model()
    cfg = ConfigModel(scan={"concurrency": workers})
    res = ScanEngine(cfg).run(m, build_ast(m), None, targets, scanners)

    by_id = {t.target_id: t for t in res.targets}
    assert len(res.targets) == len(targets) and set(by_id) == {t.id for t in targets}
    assert sorted(scanner.seen) == sorted(t.id for t in targets)  # every target is scanned
    for i, bad in enumerate(fails):
        status = by_id[f"t{i}"]
        if bad:
            assert status.status == "failed" and f"err-t{i}" in status.reason
        else:
            assert status.status == "scanned"
    ok_ids = [f"t{i}" for i, bad in enumerate(fails) if not bad]
    assert sorted(f.target_id for f in res.findings) == sorted(ok_ids)
