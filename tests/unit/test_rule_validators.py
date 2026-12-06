"""Unit tests for rule validators and generator validation wiring (Req 14.6, 14.7)."""
from __future__ import annotations

from datetime import datetime, timezone

from cve_sentinel.errors import ExitCode, exit_code_for
from cve_sentinel.model.vulnerability import AffectedEntry, VersionRange, VulnerabilityModel
from cve_sentinel.packs.schema import DetectionPack, PackRules, RuleEntry
from cve_sentinel.rules import RuleFormat
from cve_sentinel.rules.generator import generate_validated
from cve_sentinel.rules.validators import (
    RuleValidationError,
    validate_osquery,
    validate_rule,
    validate_sigma,
    validate_suricata,
    validate_waf,
    validate_yara,
)
from cve_sentinel.versioning.ast import build_ast

CVE = "CVE-2030-0001"
NOW = datetime(2024, 1, 1, tzinfo=timezone.utc)

GOOD_SURICATA = 'alert http any any -> $HOME_NET any (msg:"x; y"; content:"a\\;b"; sid:1000001; rev:1;)'
GOOD_SIGMA = """title: Demo
logsource:
  product: linux
detection:
  selection:
    CommandLine|contains: 'x'
  filter:
    User: root
  condition: selection and not filter
level: high
"""
GOOD_YARA = """rule demo // c
{
    strings:
        $a = "x}{" ascii
    condition:
        any of ($a*) and $a
}"""


def test_suricata_valid_and_invalid():
    assert validate_suricata(GOOD_SURICATA).ok
    r = validate_suricata("# c\nalert http any any -> any any (msg:\"x\"; sid:abc;)")
    assert not r.ok and r.errors[0].line == 2 and "sid" in r.errors[0].reason
    assert not validate_suricata("garbage").ok
    assert not validate_suricata("").ok
    assert not validate_suricata('alert http any any -> any any (msg:"x"; sid:1)').ok
    assert not validate_suricata('bogus http any any -> any any (msg:"x"; sid:1;)').ok
    assert not validate_suricata('alert http any any -> any any (msg:"x; sid:1;)').ok


def test_waf():
    assert validate_waf('SecRule REQUEST_URI "@contains /x" "id:1,phase:1,deny"').ok
    assert validate_waf('SecRule ARGS "@rx a" \\\n  "id:1,deny"').ok
    assert not validate_waf("location / { }").ok
    assert not validate_waf('SecRule ARGS "@rx a" "id:1').ok
    assert not validate_waf("SecRule ARGS").ok
    assert not validate_waf("").ok


def test_sigma():
    assert validate_sigma(GOOD_SIGMA).ok
    r = validate_sigma("title: x\nlogsource: [")
    assert not r.ok and r.errors[0].line >= 1
    assert not validate_sigma("- a\n- b").ok
    assert not validate_sigma("title: x\nlogsource:\n  product: a\n").ok
    bad = GOOD_SIGMA.replace("selection and not filter", "selection and missing")
    assert any("missing" in e.reason for e in validate_sigma(bad).errors)
    assert not validate_sigma(GOOD_SIGMA.replace("level: high", "level: huge")).ok
    assert validate_sigma(GOOD_SIGMA.replace("selection and not filter", "1 of sel*")).ok
    assert not validate_sigma(GOOD_SIGMA.replace("selection and not filter", "1 of zzz*")).ok


def test_osquery():
    assert validate_osquery("-- c\nSELECT name, version FROM deb_packages WHERE name = 'a;--b';").ok
    assert not validate_osquery("DROP TABLE x;").ok
    assert not validate_osquery("SELECT 1 FROM a; SELECT 2 FROM b;").ok
    assert not validate_osquery("SELECT name FROM (SELECT 1").ok
    assert not validate_osquery("SELECT name WHERE a = 1").ok
    assert not validate_osquery("SELECT 'a FROM t").ok
    assert not validate_osquery("-- only comment").ok


def test_yara():
    assert validate_yara(GOOD_YARA).ok
    assert validate_yara("rule y { condition: true }").ok
    assert not validate_yara("rule y { strings: $a = \"x\" }").ok
    r = validate_yara("rule y {\n strings:\n  $a = \"x\"\n condition:\n  $b\n}")
    assert not r.ok and "$b" in r.errors[0].reason
    assert not validate_yara("rule y { condition: true").ok
    assert not validate_yara('rule y { strings: $a = "x\n condition: $a }').ok
    assert not validate_yara("not a rule").ok
    assert not validate_yara("").ok


def test_dispatch_never_raises_and_unknown_format():
    assert validate_rule(RuleFormat.YARA, GOOD_YARA).ok
    assert not validate_rule("nope", "x").ok


def test_rule_validation_error_exit_code():
    err = RuleValidationError("rid", "boom")
    assert err.rule_id == "rid" and err.error == "boom"
    assert exit_code_for(err) == int(ExitCode.RUNTIME) == 3


def _pack(bad_yara: bool = True) -> DetectionPack:
    return DetectionPack(
        name="demo", version="1", cve_ids=[CVE],
        rules=PackRules(
            suricata=[RuleEntry(name="s", body=GOOD_SURICATA)],
            yara=[RuleEntry(name="y", body="rule y { condition: $zz }" if bad_yara
                            else GOOD_YARA)],
        ),
    )


def test_generator_excludes_invalid_with_warning_and_never_raises():
    res = generate_validated(CVE, _pack(), None, None, NOW)
    assert [r.rule_type for r in res.rules] == [RuleFormat.SURICATA]
    assert len(res.failures) == 1
    f = res.failures[0]
    assert f.rule_type is RuleFormat.YARA and "$zz" in f.error
    assert any(f.rule_id in n and "failed validation" in n for n in res.notices)
    assert res.errors()[0].rule_id == f.rule_id


def test_generator_flag_mode_keeps_rule_and_validation_optional():
    res = generate_validated(CVE, _pack(), None, None, NOW, exclude_invalid=False)
    assert len(res.rules) == 2 and len(res.failures) == 1
    off = generate_validated(CVE, _pack(), None, None, NOW, validate=False)
    assert len(off.rules) == 2 and not off.failures


def test_ast_generated_rules_validate():
    vm = VulnerabilityModel(cve_id=CVE, affected=[AffectedEntry(
        source="nvd", purl="pkg:npm/libdemo", product="lib'demo",
        versions=[VersionRange(version="1.0", less_than="1.5", status="affected")])])
    res = generate_validated(CVE, None, build_ast(vm), None, NOW)
    assert res.rules and not res.failures, res.failures
