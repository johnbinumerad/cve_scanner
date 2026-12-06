"""Unit tests for the scan engine with fake scanners (Requirements 7.1-7.6, 6.4, 15.9)."""
from __future__ import annotations

import threading
import time

from cve_sentinel.config.model import ConfigModel
from cve_sentinel.model import (
    AffectedEntry, InventoryItem, K8sRef, Target, VersionRange, VulnerabilityModel,
)
from cve_sentinel.packs.schema import DetectionPack, Fingerprint, PackRange
from cve_sentinel.scan import Matcher, ScanContext, ScanEngine, ScanOutcome, dedupe_by_image_digest
from cve_sentinel.versioning import build_ast

CVE = "CVE-2000-0001"


def model() -> VulnerabilityModel:
    return VulnerabilityModel(cve_id=CVE, affected=[AffectedEntry(
        package_name="libfoo", purl="pkg:npm/libfoo", source="cna",
        versions=[VersionRange(version="1.0.0", less_than="1.2.0", status="affected", version_type="semver")],
    )])


def item(version="1.1.0", **kw) -> InventoryItem:
    return InventoryItem(name="libfoo", version=version, purl="pkg:npm/libfoo@" + version,
                         location="/app/package-lock.json", **kw)


class Fake:
    def __init__(self, kind, outcome=None, exc=None, delay=0.0):
        self.kind, self.outcome, self.exc, self.delay = kind, outcome, exc, delay
        self.seen_ctx = None

    def scan(self, target, ctx):
        self.seen_ctx = ctx
        time.sleep(self.delay)
        if self.exc:
            raise self.exc
        return self.outcome


def run(targets, scanners, pack=None, cfg=None):
    m = model()
    return ScanEngine(cfg).run(m, build_ast(m, pack), pack, targets, scanners)


def test_failure_isolation():
    targets = [Target(id="a", kind="local"), Target(id="b", kind="linux"), Target(id="c", kind="path")]
    scanners = [
        Fake("local", ScanOutcome("scanned", [item()])),
        Fake("linux", exc=RuntimeError("boom")),
        Fake("path", ScanOutcome("scanned", [item("2.0.0")])),
    ]
    res = run(targets, scanners)
    st = {t.target_id: t for t in res.targets}
    assert st["a"].status == "scanned" and st["c"].status == "scanned"
    assert st["b"].status == "failed" and "boom" in st["b"].reason
    assert [f.target_id for f in res.findings] == ["a"]


def test_missing_scanner_and_skipped_status():
    res = run([Target(id="a", kind="aws-ec2"), Target(id="b", kind="local")],
              [Fake("local", ScanOutcome("skipped", reason="unmanaged", warnings=["w"]))])
    assert [t.status for t in res.targets] == ["failed", "skipped"]
    assert any(w == "b: w" for w in res.warnings)


def test_finding_attribution_and_indeterminate():
    res = run([Target(id="t1", kind="local")],
              [Fake("local", ScanOutcome("scanned", [item("1.1.0"), item("not-a-version")]))])
    f = res.findings[0]
    assert (f.target_id, f.item_name, f.detected_version, f.location) == (
        "t1", "libfoo", "1.1.0", "/app/package-lock.json")
    assert f.status == "affected" and f.constraint is not None and f.constraint.upper == "1.2.0"
    assert f.evidence["source"] == "record"
    assert any(x.status == "indeterminate" and x.raw_version == "not-a-version" for x in res.findings)


def test_k8s_and_image_context_recorded_and_dedupe():
    k = K8sRef(namespace="ns", pod="p", container="c")
    it = item(image_digest="sha256:abc", k8s=k)
    f = Matcher(build_ast(model())).match("t", it)
    assert f.evidence["image_digest"] == "sha256:abc" and f.evidence["pod"] == "p"
    a, b = item(image_digest="sha256:abc"), item(image_digest="sha256:abc")
    assert len(dedupe_by_image_digest([a, b, item()])) == 2


def test_record_wins_over_pack_and_discrepancy_reported():
    pack = DetectionPack(name="p", version="1", cve_ids=[CVE], fingerprints=[
        Fingerprint(purl="pkg:npm/libfoo", ranges=[PackRange(lower="1.0.0", upper="9.0.0")])])
    res = run([Target(id="t", kind="local")],
              [Fake("local", ScanOutcome("scanned", [item("1.5.0")]))], pack=pack)
    assert res.findings == []  # record range (<1.2.0) decides
    assert any("record range used" in w for w in res.warnings)
    assert res.pack.name == "p"


def test_pack_only_constraint_is_attributed_to_pack():
    m = VulnerabilityModel(cve_id=CVE)
    pack = DetectionPack(name="p", version="2", cve_ids=[CVE], fingerprints=[
        Fingerprint(purl="pkg:npm/libfoo", ranges=[PackRange(lower="1.0.0", upper="2.0.0")])])
    res = ScanEngine().run(m, build_ast(m, pack), pack, [Target(id="t", kind="local")],
                           [Fake("local", ScanOutcome("scanned", [item("1.5.0")]))])
    assert res.findings[0].evidence["source"] == "pack" and res.findings[0].evidence["pack"] == "p"


def test_no_pack_generic_fallback_warning():
    res = run([], [])
    assert res.pack is None and any("generic fallback" in w for w in res.warnings)


def test_concurrency_uses_pool():
    active, peak, lock = 0, 0, threading.Lock()

    class Counting(Fake):
        def scan(self, target, ctx):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.05)
            with lock:
                active -= 1
            return ScanOutcome("scanned")

    cfg = ConfigModel(scan={"concurrency": 3})
    run([Target(id=str(i), kind="local") for i in range(6)], [Counting("local")], cfg=cfg)
    assert 1 < peak <= 3


def test_context_exposes_fingerprints():
    pack = DetectionPack(name="p", version="1", cve_ids=[CVE], fingerprints=[
        Fingerprint(purl="pkg:npm/libfoo", shared_libs=["libfoo.so*"])])
    fake = Fake("local", ScanOutcome("scanned"))
    run([Target(id="t", kind="local")], [fake], pack=pack)
    assert isinstance(fake.seen_ctx, ScanContext)
    assert fake.seen_ctx.fingerprints("shared_lib") == ["libfoo.so*"]
