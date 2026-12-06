"""Property test: ScanResult JSON round-trip (offline)."""

from __future__ import annotations

from datetime import datetime, timezone

from hypothesis import given, settings
from hypothesis import strategies as st

from cve_sentinel.model.findings import (
    ConstraintRef,
    Finding,
    Mitigation,
    PackRef,
    Remediation,
    ScanResult,
    TargetStatus,
)
from cve_sentinel.report.json_report import from_json, to_json

# Whitespace-free text avoids the Redactor's bearer/key=value patterns, so
# redaction is a no-op and the round-trip must be exact.
_text = st.text(
    alphabet=st.characters(min_codepoint=48, max_codepoint=122, whitelist_categories=("Ll", "Lu", "Nd")),
    min_size=0,
    max_size=12,
)
_opt_text = st.none() | _text
_cve_id = st.builds(
    lambda y, n: f"CVE-{y}-{n}", st.integers(1999, 2030), st.integers(1000, 9999999)
)

_constraint = st.builds(
    ConstraintRef,
    scheme=st.sampled_from(["semver", "pep440", "cpe", "generic", "rpm", "deb", "maven"]),
    lower=_opt_text,
    lower_inclusive=st.booleans(),
    upper=_opt_text,
    upper_inclusive=st.booleans(),
    exclude=st.booleans(),
    source=_text,
)
_mitigation = st.builds(Mitigation, title=_text, kind=_opt_text, snippet=_text)
_remediation = st.builds(
    Remediation,
    upgrade_commands=st.lists(_text, max_size=3),
    mitigations=st.lists(_mitigation, max_size=3),
    notes=st.lists(_text, max_size=3),
    fix_available=st.booleans(),
)
_finding = st.builds(
    Finding,
    target_id=_text,
    item_name=_text,
    detected_version=_text,
    location=_text,
    constraint=st.none() | _constraint,
    status=st.sampled_from(["affected", "indeterminate"]),
    raw_version=_opt_text,
    evidence=st.dictionaries(_text, _text, max_size=3),
    remediation=st.none() | _remediation,
)
_target = st.builds(
    TargetStatus,
    target_id=_text,
    status=st.sampled_from(["scanned", "failed", "skipped"]),
    reason=_opt_text,
)
scan_results = st.builds(
    ScanResult,
    cve_id=_cve_id,
    retrieved_at=st.datetimes(
        min_value=datetime(2000, 1, 1), max_value=datetime(2100, 1, 1), timezones=st.just(timezone.utc)
    ),
    stale=st.booleans(),
    pack=st.none() | st.builds(PackRef, name=_text, version=_text),
    targets=st.lists(_target, max_size=3),
    findings=st.lists(_finding, max_size=3),
    warnings=st.lists(_text, max_size=3),
    value_sources=st.dictionaries(_text, _text, max_size=3),
)


# Feature: cve-sentinel, Property 27: ScanResult JSON round-trip
# **Validates: Requirements 19.8, 19.9, 19.10**
@settings(max_examples=100)
@given(result=scan_results)
def test_scan_result_json_round_trip(result):
    first = to_json(result)
    parsed = from_json(first)
    assert parsed == result
    assert to_json(parsed) == first
