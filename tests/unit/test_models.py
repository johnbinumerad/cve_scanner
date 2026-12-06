import json
from datetime import datetime, timezone

from cve_sentinel.model import (
    AffectedEntry, CvssMetric, Finding, PackRef, ScanResult, Sourced, TargetStatus,
    VersionRange, VulnerabilityModel, from_canonical_json, to_canonical_json,
)


def _vm() -> VulnerabilityModel:
    return VulnerabilityModel(
        cve_id="CVE-2026-0001",
        descriptions=[Sourced[str](value="desc", source="cna")],
        affected=[AffectedEntry(
            product="p", source="cna",
            versions=[VersionRange(version="1.0", status="affected", less_than="2.0")],
        )],
        metrics=[CvssMetric(version="3.1", base_score=9.8, severity="CRITICAL",
                            vector="CVSS:3.1/AV:N", source="cna")],
        cwes=[Sourced[str](value="CWE-787", source="adp-x")],
        published=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )


def test_vulnerability_round_trip_and_sorted_keys():
    vm = _vm()
    text = to_canonical_json(vm)
    assert from_canonical_json(VulnerabilityModel, text) == vm
    assert to_canonical_json(from_canonical_json(VulnerabilityModel, text)) == text
    data = json.loads(text)
    assert list(data) == sorted(data)
    assert " " not in text.replace("desc", "")


def test_scan_result_round_trip():
    sr = ScanResult(
        cve_id="CVE-2026-0001",
        retrieved_at=datetime(2026, 1, 2, tzinfo=timezone.utc),
        pack=PackRef(name="p", version="1"),
        targets=[TargetStatus(target_id="t", status="failed", reason="boom")],
        findings=[Finding(target_id="t", item_name="n", detected_version="1",
                          location="/x", status="affected", evidence={"b": "1", "a": "2"})],
    )
    text = to_canonical_json(sr)
    assert to_canonical_json(from_canonical_json(ScanResult, text)) == text
