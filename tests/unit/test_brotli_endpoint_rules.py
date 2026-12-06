"""Brotli pack endpoint rules (Req 17.1-17.4): Sigma, Osquery and YARA."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest
import yaml

from cve_sentinel.packs import load
from cve_sentinel.rules import RuleFormat, generate_validated
from cve_sentinel.rules.validators import validate_rule

CVE = "CVE-2026-111497"
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
FORMATS = ["sigma", "osquery", "yara"]


def _pack():
    pack, warnings = load(CVE)
    assert warnings == [] and pack is not None
    return pack


def _entries(fmt: str):
    return getattr(_pack().rules, fmt)


@pytest.mark.parametrize("fmt", FORMATS)
def test_entries_complete_and_valid(fmt: str) -> None:
    entries = _entries(fmt)
    assert entries
    for e in entries:
        assert e.name and e.body and e.description and e.false_positives and e.reference
        assert e.variant in {"alert", "block"}
        res = validate_rule(fmt, e.body)
        assert res.ok, (e.name, res.summary())


def test_network_rules_untouched() -> None:
    assert len(_entries("suricata")) == 8 and len(_entries("waf")) == 4


def test_sigma_covers_child_process_and_sigsegv_for_runtimes() -> None:
    docs = [yaml.safe_load(e.body) for e in _entries("sigma")]
    text = " ".join(e.body for e in _entries("sigma"))
    for runtime in ("node", "bun", "envoy", "dotnet"):
        assert f"'/{runtime}'" in text or f"'{runtime}'" in text
    cats = [d["logsource"] for d in docs]
    assert any(c.get("category") == "process_creation" for c in cats)
    assert any(d["detection"]["selection"].get("sig") == "11" for d in docs if "selection" in d["detection"])


def test_osquery_covers_children_and_library_versions() -> None:
    bodies = " ".join(e.body for e in _entries("osquery"))
    assert "c.parent = p.pid" in bodies
    assert "libbrotlidec.so.1.1.0" in bodies
    assert "libbrotlidec.so.1.0.10" not in bodies and "libbrotlidec.so.1.2.1" not in bodies


def test_yara_matches_symbol_plus_vulnerable_version() -> None:
    yara = pytest.importorskip("yara")
    rules = yara.compile(source=_entries("yara")[0].body)
    sym = b"BrotliDecoderDecompressStream\x00"
    assert rules.match(data=sym + b"brotli 1.1.0\x00")
    assert rules.match(data=sym + b"BROTLI-1.0.9\x00")
    assert not rules.match(data=sym + b"brotli 1.2.1\x00")
    assert not rules.match(data=sym + b"brotli 1.0.10\x00")
    assert not rules.match(data=b"brotli 1.1.0\x00")


def test_generate_validated_endpoint_rules() -> None:
    fmts = {RuleFormat.SIGMA, RuleFormat.OSQUERY, RuleFormat.YARA}
    res = generate_validated(CVE, _pack(), None, fmts, NOW)
    assert res.failures == []
    assert {r.rule_type for r in res.rules} == fmts
    assert all(r.false_positives and r.metadata.get("reference") for r in res.rules)


def test_yara_version_regex_semantics_without_yara() -> None:
    import re

    body = _entries("yara")[0].body
    pat = re.search(r"\$ver = /(.*)/ nocase", body).group(1)
    rx = re.compile(pat.encode(), re.IGNORECASE)
    for good in (b"brotli 1.1.0\x00", b"BROTLI-1.0.9\x00", b"brotli/1.2.0 "):
        assert rx.search(good), good
    for bad in (b"brotli 1.2.1\x00", b"brotli 1.0.10\x00", b"brotli 1.0.2\x00"):
        assert not rx.search(bad), bad
