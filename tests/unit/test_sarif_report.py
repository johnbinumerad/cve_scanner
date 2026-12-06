"""Unit tests for the SARIF 2.1.0 reporter."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from cve_sentinel.model.findings import (
    Finding, Mitigation, PackRef, Remediation, ScanResult, TargetStatus,
)
from cve_sentinel.report.sarif_report import (
    SarifValidationError, level_for, to_sarif, validate_sarif,
)


def _finding(status="affected", evidence=None) -> Finding:
    return Finding(
        target_id="t1", item_name="brotli", detected_version="1.1.0",
        location="/usr/lib/x", status=status, evidence=evidence or {},
        remediation=Remediation(
            upgrade_commands=["pip install brotli==1.2.1"],
            mitigations=[Mitigation(title="m", snippet="limit_req on;")],
            fix_available=True,
        ),
    )


def _result(findings=None) -> ScanResult:
    return ScanResult(
        cve_id="CVE-2026-111497",
        retrieved_at=datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
        stale=True,
        pack=PackRef(name="brotli", version="1.0"),
        targets=[TargetStatus(target_id="t1", status="scanned")],
        findings=[_finding()] if findings is None else findings,
        value_sources={"cvss": "cna"},
    )


def test_structure_and_mapping():
    doc = to_sarif(_result(), cvss_score=9.8)
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["rules"][0]["id"] == "CVE-2026-111497"
    res = run["results"][0]
    assert res["ruleId"] == "CVE-2026-111497" and res["ruleIndex"] == 0
    assert res["level"] == "error"
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "/usr/lib/x"
    assert res["locations"][0]["logicalLocations"][0]["name"] == "t1"
    assert res["properties"]["remediation"]["upgradeCommands"] == ["pip install brotli==1.2.1"]
    assert run["tool"]["driver"]["rules"][0]["properties"]["stale"] is True
    json.dumps(doc)  # serializable


def test_no_findings_is_valid():
    assert to_sarif(_result([]))["runs"][0]["results"] == []


@pytest.mark.parametrize("score,sev,status,expected", [
    (9.0, None, "affected", "error"), (5.0, None, "affected", "warning"),
    (1.0, None, "affected", "note"), (None, "High", "affected", "error"),
    (None, "medium", "affected", "warning"), (None, None, "affected", "error"),
    (9.9, None, "indeterminate", "warning"), (None, "low", "indeterminate", "note"),
])
def test_level_mapping(score, sev, status, expected):
    assert level_for(_finding(status), score, sev) == expected


def test_secrets_redacted():
    f = _finding(evidence={"env": "token=hunter2secret", "k": "contains S3CRET-VALUE"})
    text = json.dumps(to_sarif(_result([f]), secrets=["S3CRET-VALUE"]))
    assert "hunter2secret" not in text and "S3CRET-VALUE" not in text


def test_validation_rejects_malformed():
    doc = to_sarif(_result())
    bad = {**doc, "version": "2.0.0"}
    with pytest.raises(SarifValidationError):
        validate_sarif(bad)
    del doc["runs"][0]["tool"]["driver"]["name"]
    with pytest.raises(SarifValidationError):
        validate_sarif(doc)
    doc["runs"][0]["tool"]["driver"]["name"] = "x"
    doc["runs"][0]["results"][0]["level"] = "fatal"
    with pytest.raises(SarifValidationError):
        validate_sarif(doc)
