"""Property test for rule validation (Requirements 14.6, 14.7)."""
from __future__ import annotations

from datetime import datetime, timezone

from hypothesis import given, settings, strategies as st

from cve_sentinel.packs.schema import DetectionPack
from cve_sentinel.rules.generator import (
    RuleFormat,
    generate_validated,
    generate_with_notices,
)
from cve_sentinel.rules.validators import validate_rule

CVE = "CVE-2026-111497"
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
WORD = st.text(alphabet="abcdefghijklmnop", min_size=1, max_size=10)
SID = st.integers(1, 999999)


@st.composite
def valid_body(draw, fmt: RuleFormat) -> str:
    w, n = draw(WORD), draw(SID)
    if fmt is RuleFormat.SURICATA:
        return f'alert tcp any any -> any 80 (msg:"{w}"; content:"{w}"; sid:{n}; rev:1;)'
    if fmt is RuleFormat.WAF:
        return f'SecRule REQUEST_URI "@contains {w}" "id:{n},phase:1,deny"'
    if fmt is RuleFormat.SIGMA:
        return (f"title: {w}\nlogsource:\n  product: linux\ndetection:\n  sel:\n"
                f"    CommandLine|contains: {w}\n  condition: sel\nlevel: high\n")
    if fmt is RuleFormat.OSQUERY:
        return f"SELECT name, version FROM deb_packages WHERE name = '{w}';"
    return f'rule r_{w}\n{{\n    strings:\n        $a = "{w}"\n    condition:\n        $a\n}}'


@st.composite
def invalid_body(draw, fmt: RuleFormat) -> str:
    w = draw(WORD)
    return {
        RuleFormat.SURICATA: f"garbage {w}",
        RuleFormat.WAF: f"NotADirective {w}",
        RuleFormat.SIGMA: f"title: [{w}\n",
        RuleFormat.OSQUERY: f"DROP TABLE {w};",
        RuleFormat.YARA: f"rule {w} {{ condition: $undefined_{w} }}",
    }[fmt]


@st.composite
def pack_case(draw):
    """A pack with, per format, 0-3 rules each flagged valid/invalid."""
    rules: dict[str, list[dict]] = {}
    expected_invalid: set[tuple[str, str]] = set()
    expected_total = 0
    for fmt in RuleFormat:
        entries = []
        for i in range(draw(st.integers(0, 3))):
            ok = draw(st.booleans())
            body = draw(valid_body(fmt) if ok else invalid_body(fmt))
            name = f"{fmt.value}_{i}"
            entries.append({"name": name, "body": body})
            expected_total += 1
            if not ok:
                expected_invalid.add((fmt.value, name))
        rules[fmt.value] = entries
    if expected_total == 0:
        rules["osquery"] = [{"name": "osquery_0", "body": draw(valid_body(RuleFormat.OSQUERY))}]
        expected_total = 1
    pack = DetectionPack(name="p", version="1", cve_ids=[CVE], rules=rules)
    return pack, expected_invalid, expected_total


# Feature: cve-sentinel, Property 23: Generated rules validate or report precise errors
# **Validates: Requirements 14.6, 14.7**
@settings(max_examples=100, deadline=None)
@given(pack_case())
def test_generated_rules_validate_or_report_precise_errors(case):
    pack, expected_invalid, total = case
    generated = generate_with_notices(CVE, pack, None, None, NOW)
    assert len(generated.rules) == total

    out = generate_validated(CVE, pack, None, None, NOW)  # must never raise
    failed = {(f.rule_type.value, f.rule_name) for f in out.failures}
    assert failed == expected_invalid

    kept_ids = {r.rule_id for r in out.rules}
    for r in generated.rules:
        ok = validate_rule(r.rule_type.value, r.body).ok
        assert ok == ((r.rule_type.value, r.name) not in expected_invalid)
        assert (r.rule_id in kept_ids) == ok  # invalid rules excluded, valid kept

    # Each failure is reported with its identifier, a non-empty error, and a warning notice.
    for f in out.failures:
        assert f.error
        assert any(f.rule_id in n and f.error in n for n in out.notices)
    assert len(out.errors()) == len(out.failures)
    for e in out.errors():
        assert e.rule_id and e.error

    # Flag-only mode keeps everything but still reports the failures.
    kept_all = generate_validated(CVE, pack, None, None, NOW, exclude_invalid=False)
    assert len(kept_all.rules) == total
    assert {f.rule_id for f in kept_all.failures} == {f.rule_id for f in out.failures}


@settings(max_examples=100, deadline=None)
@given(st.sampled_from(list(RuleFormat)), st.text(max_size=200))
def test_validate_rule_never_raises(fmt, text):
    res = validate_rule(fmt.value, text)
    assert res.ok == (not res.errors)
