"""Property test: DetectionPack YAML round-trip (design.md Property 16)."""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from cve_sentinel.packs.loader import pack_from_yaml, pack_to_yaml
from cve_sentinel.packs.schema import (
    DetectionPack,
    Fingerprint,
    FixedVersion,
    Mitigation,
    PackRange,
    PackRemediation,
    PackRules,
    RuleEntry,
    UpgradeCommand,
)

# Printable text: letters, numbers, punctuation, symbols, spaces, plus newline.
_ALPHABET = st.characters(
    whitelist_categories=("L", "N", "P", "S", "Zs"), whitelist_characters="\n"
)
text = st.text(_ALPHABET, max_size=30)
ne_text = st.text(_ALPHABET, min_size=1, max_size=30).filter(lambda s: s.strip() != "")
text_list = st.lists(text, max_size=3)

cve_ids = st.builds(
    lambda y, n: f"CVE-{y:04d}-{n}",
    st.integers(1999, 2099),
    st.integers(1000, 9_999_999),
)

pack_ranges = st.builds(
    PackRange,
    lower=st.none() | ne_text,
    upper=st.none() | ne_text,
    lower_inclusive=st.booleans(),
    upper_inclusive=st.booleans(),
    scheme=st.none()
    | st.sampled_from(["semver", "pep440", "cpe", "generic", "rpm", "deb", "maven"]),
    exclude=st.booleans(),
)

fingerprints = st.builds(
    Fingerprint,
    name=ne_text,  # satisfies the identity validator
    purl=st.none() | ne_text,
    cpe=st.none() | ne_text,
    cpes=text_list,
    ecosystem=st.none() | ne_text,
    version_type=st.none() | ne_text,
    ranges=st.lists(pack_ranges, max_size=3),
    shared_libs=text_list,
    symbols=text_list,
    binaries=text_list,
    strings=text_list,
)

rule_entries = st.builds(
    RuleEntry,
    name=text,
    body=text,
    variant=st.none() | st.sampled_from(["alert", "block"]),
    description=text,
    false_positives=text,
    reference=text,
)

pack_rules = st.builds(
    PackRules,
    suricata=st.lists(rule_entries, max_size=2),
    waf=st.lists(rule_entries, max_size=2),
    sigma=st.lists(rule_entries, max_size=2),
    osquery=st.lists(rule_entries, max_size=2),
    yara=st.lists(rule_entries, max_size=2),
)

remediations = st.builds(
    PackRemediation,
    fixed_versions=st.lists(st.builds(FixedVersion, line=text, version=text), max_size=3),
    commands=st.lists(st.builds(UpgradeCommand, manager=text, command=text), max_size=3),
    mitigations=st.lists(
        st.builds(Mitigation, title=text, description=text, snippet=text, kind=text),
        max_size=3,
    ),
    notes=text_list,
)

packs = st.builds(
    DetectionPack,
    name=ne_text,
    version=ne_text,
    cve_ids=st.lists(cve_ids, min_size=1, max_size=3),
    aliases=text_list,
    fingerprints=st.lists(fingerprints, max_size=3),
    rules=pack_rules,
    remediation=remediations,
    notes=st.dictionaries(ne_text, text, max_size=3),
)


# Feature: cve-sentinel, Property 16: DetectionPack YAML round-trip
# **Validates: Requirements 6.9, 6.10, 6.11**
@settings(max_examples=100, deadline=None)
@given(pack=packs)
def test_pack_yaml_roundtrip(pack: DetectionPack) -> None:
    first = pack_to_yaml(pack)
    parsed = pack_from_yaml(first)
    assert parsed == pack
    assert pack_to_yaml(parsed) == first
