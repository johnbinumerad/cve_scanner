"""Brotli pack network rules (Req 16.1-16.5): Suricata and WAF, alert and block variants."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from cve_sentinel.packs import load
from cve_sentinel.rules import RuleFormat, generate_validated
from cve_sentinel.rules.validators import validate_rule

CVE = "CVE-2026-111497"
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _pack():
    pack, warnings = load(CVE)
    assert warnings == [] and pack is not None
    return pack


def _entries(fmt: str):
    return getattr(_pack().rules, fmt)


@pytest.mark.parametrize("fmt", ["suricata", "waf"])
def test_entries_complete_and_valid(fmt: str) -> None:
    entries = _entries(fmt)
    assert entries
    for e in entries:
        assert e.name and e.body and e.description and e.false_positives and e.reference
        assert e.variant in {"alert", "block"}
        res = validate_rule(fmt, e.body)
        assert res.ok, (e.name, e.variant, res.summary())


@pytest.mark.parametrize("fmt", ["suricata", "waf"])
def test_each_rule_has_alert_and_block(fmt: str) -> None:
    by_name: dict[str, set[str]] = {}
    for e in _entries(fmt):
        by_name.setdefault(e.name, set()).add(e.variant)
    assert by_name and all(v == {"alert", "block"} for v in by_name.values())


def test_suricata_covers_http1_and_http2() -> None:
    bodies = [e.body for e in _entries("suricata")]
    h1 = [b for b in bodies if b.split()[1] == "http"]
    h2 = [b for b in bodies if b.split()[1] == "http2"]
    assert any("Content-Encoding|3a 20|br" in b for b in h1)
    assert any("content-encoding|3a 20|br" in b for b in h2)
    sids = [b.split("sid:")[1].split(";")[0] for b in bodies]
    assert len(sids) == len(set(sids))


def test_waf_covers_requests_and_responses() -> None:
    bodies = " ".join(e.body for e in _entries("waf"))
    assert "REQUEST_HEADERS:Content-Encoding" in bodies
    assert "RESPONSE_HEADERS:Content-Encoding" in bodies


def test_generate_validated_alert_vs_block() -> None:
    res = generate_validated(CVE, _pack(), None, {RuleFormat.SURICATA, RuleFormat.WAF}, NOW)
    assert res.failures == []
    sur = [r for r in res.rules if r.rule_type is RuleFormat.SURICATA]
    waf = [r for r in res.rules if r.rule_type is RuleFormat.WAF]
    assert len(sur) == 8 and len(waf) == 4
    for r in sur:
        assert r.body.startswith("drop " if r.variant == "block" else "alert ")
    for r in waf:
        assert ("deny" in r.body) == (r.variant == "block")
    assert all(r.false_positives and r.metadata.get("reference") for r in res.rules)
