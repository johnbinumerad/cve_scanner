"""Unit tests for the JSON reporter."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from cve_sentinel.model.findings import (
    Finding,
    Mitigation,
    PackRef,
    Remediation,
    ScanResult,
    TargetStatus,
)
from cve_sentinel.report.json_report import from_json, to_json


def _result() -> ScanResult:
    return ScanResult(
        cve_id="CVE-2026-111497",
        retrieved_at=datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
        stale=True,
        pack=PackRef(name="brotli", version="1.0"),
        targets=[
            TargetStatus(target_id="t1", status="scanned"),
            TargetStatus(target_id="t2", status="failed", reason="timeout"),
        ],
        findings=[
            Finding(
                target_id="t1",
                item_name="brotli",
                detected_version="1.1.0",
                location="/usr/lib/x",
                status="affected",
                evidence={"cmd": "brotli --version"},
                remediation=Remediation(
                    upgrade_commands=["pip install brotli==1.2.1"],
                    mitigations=[Mitigation(title="m", snippet="limit_req on;")],
                    fix_available=True,
                ),
            )
        ],
        value_sources={"cvss": "cna", "cwe": "adp:CISA"},
    )


def test_round_trip_equal_and_stable() -> None:
    result = _result()
    text = to_json(result)
    parsed = from_json(text)
    assert parsed == result
    assert to_json(parsed) == text


def test_contains_required_fields() -> None:
    data = json.loads(to_json(_result()))
    for key in ("cve_id", "retrieved_at", "stale", "pack", "targets", "findings", "value_sources"):
        assert key in data
    assert data["findings"][0]["remediation"]["fix_available"] is True
    assert data["value_sources"]["cwe"] == "adp:CISA"


def test_secrets_redacted_but_other_data_preserved() -> None:
    result = _result()
    result.findings[0].evidence["env"] = "password=hunter22 and tok-abcdef123"
    result.warnings.append("Authorization: Bearer abc.def.ghi")
    text = to_json(result, secrets=["tok-abcdef123"])
    assert "hunter22" not in text
    assert "tok-abcdef123" not in text
    assert "abc.def.ghi" not in text
    parsed = from_json(text)
    assert parsed.findings[0].detected_version == "1.1.0"
    assert to_json(parsed, secrets=["tok-abcdef123"]) == text


def test_from_json_rejects_invalid() -> None:
    with pytest.raises(ValidationError):
        from_json('{"cve_id": "x"}')
