"""Unit tests for Rule_Generator (Req 14.1-14.5, 14.8, 14.9)."""
from __future__ import annotations

from datetime import datetime, timezone

from cve_sentinel.model.vulnerability import AffectedEntry, VersionRange, VulnerabilityModel
from cve_sentinel.packs.schema import DetectionPack, PackRules, RuleEntry
from cve_sentinel.rules import RuleFormat, generate, generate_with_notices, rule_id
from cve_sentinel.versioning.ast import build_ast

CVE = "CVE-2030-0001"
T1 = datetime(2024, 1, 1, tzinfo=timezone.utc)
T2 = datetime(2025, 6, 1, tzinfo=timezone.utc)


def _pack() -> DetectionPack:
    return DetectionPack(
        name="demo", version="2.3", cve_ids=[CVE],
        rules=PackRules(
            suricata=[
                RuleEntry(name="a", body='alert http any any -> any any (msg:"x"; sid:1;)',
                          false_positives="scanners"),
                RuleEntry(name="a", variant="block",
                          body='alert http any any -> any any (msg:"x"; sid:1;)'),
            ],
            yara=[RuleEntry(name="y", body="rule y { condition: true }")],
        ),
    )


def _ast():
    vm = VulnerabilityModel(cve_id=CVE, affected=[AffectedEntry(
        source="nvd", purl="pkg:npm/libdemo", product="libdemo",
        versions=[VersionRange(version="1.0", less_than="1.5", status="affected")])])
    return build_ast(vm)


def test_rule_id_stable_and_distinct():
    assert rule_id(CVE, "yara", "x") == rule_id(CVE, RuleFormat.YARA, "x")
    assert rule_id(CVE, "yara", "x") != rule_id(CVE, "sigma", "x")
    assert rule_id(CVE, "yara", "x") != rule_id(CVE, "yara", "y")


def test_pack_rules_variants_metadata_and_determinism():
    r1 = generate(CVE, _pack(), None, None, T1)
    r2 = generate(CVE, _pack(), None, None, T2)
    assert [(r.rule_id, r.body) for r in r1] == [(r.rule_id, r.body) for r in r2]
    assert len(r1) == 3
    block = next(r for r in r1 if r.variant == "block")
    assert block.body.startswith("drop ")
    alert = next(r for r in r1 if r.variant == "alert" and r.rule_type is RuleFormat.SURICATA)
    assert alert.body.startswith("alert ") and alert.false_positives == "scanners"
    assert alert.rule_id != block.rule_id
    assert alert.metadata["cve_id"] == CVE and alert.metadata["pack_version"] == "2.3"
    assert T1.isoformat() in alert.render() and T1.isoformat() not in alert.body


def test_format_filter():
    rules = generate(CVE, _pack(), None, {RuleFormat.YARA}, T1)
    assert [r.rule_type for r in rules] == [RuleFormat.YARA]


def test_no_pack_fallback_yara_and_osquery_with_notice():
    res = generate_with_notices(CVE, None, _ast(), None, T1)
    types = {r.rule_type for r in res.rules}
    assert types == {RuleFormat.YARA, RuleFormat.OSQUERY}
    assert any("no behavioral rules" in n for n in res.notices)
    assert all(r.metadata["cve_id"] == CVE for r in res.rules)
    again = generate(CVE, None, _ast(), None, T2)
    assert [(r.rule_id, r.body) for r in res.rules] == [(r.rule_id, r.body) for r in again]
    osq = next(r for r in res.rules if r.rule_type is RuleFormat.OSQUERY)
    assert "npm_packages" in osq.body and "libdemo" in osq.body
