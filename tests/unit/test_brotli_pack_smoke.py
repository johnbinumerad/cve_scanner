"""Brotli pack smoke tests (Req 16.4, 16.6, 17.4): load, AST, fixtures, rules, offline checks."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from cve_sentinel.model import Target, VulnerabilityModel
from cve_sentinel.packs import load
from cve_sentinel.rules import RuleFormat, generate_validated
from cve_sentinel.rules.validators import validate_rule
from cve_sentinel.scan import SymbolBinaryInspector, ScanContext, ScanEngine, ScanOutcome
from cve_sentinel.versioning import build_ast

CVE = "CVE-2026-111497"
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
FIX = Path(__file__).parent.parent / "fixtures" / "brotli"
ALL_FORMATS = ("suricata", "waf", "sigma", "osquery", "yara")


def _pack():
    pack, warnings = load(CVE)
    assert warnings == [] and pack is not None
    return pack


def _entries(fmt: str):
    return getattr(_pack().rules, fmt)


class _BinaryScanner:
    """Minimal scanner that runs the pack-derived binary inspector over fixture paths."""

    kind = "path"

    def __init__(self, inspector: SymbolBinaryInspector, paths: list[Path]) -> None:
        self.inspector, self.paths = inspector, paths

    def scan(self, target: Target, ctx: ScanContext) -> ScanOutcome:
        items = [i for p in self.paths for i in self.inspector.inspect(str(p))]
        return ScanOutcome("scanned", items)


def _scan_fixture(name: str):
    pack = _pack()
    model = VulnerabilityModel(cve_id=CVE)
    ast = build_ast(model, pack)
    scanner = _BinaryScanner(SymbolBinaryInspector.from_pack(pack), [FIX / name])
    return ScanEngine().run(model, ast, pack, [Target(id="t", kind="path")], [scanner])


# --- load / AST -----------------------------------------------------------

def test_pack_loads_and_builds_ast() -> None:
    pack = _pack()
    ast = build_ast(VulnerabilityModel(cve_id=CVE), pack)
    assert ast.cve_id == CVE and ast.nodes
    assert any(n.constraints for n in ast.nodes)
    assert "BrotliDecoderDecompressStream" in {
        fp.value for n in ast.nodes for fp in n.fingerprints if fp.kind == "symbol"
    }


# --- fixtures through ScanEngine ------------------------------------------

def test_vulnerable_fixture_yields_affected_finding() -> None:
    res = _scan_fixture("vulnerable_static.bin")
    assert [(f.item_name, f.detected_version, f.status) for f in res.findings] == [
        ("brotli", "1.1.0", "affected")
    ]
    assert res.findings[0].location.endswith("vulnerable_static.bin")


@pytest.mark.parametrize("name", ["fixed_static.bin", "benign_no_brotli.bin", "version_no_symbol.bin",
                                  "benign_payload.br", "malformed_payload.br"])
def test_clean_fixtures_yield_no_affected_finding(name: str) -> None:
    res = _scan_fixture(name)
    assert not [f for f in res.findings if f.status == "affected"]
    assert res.findings == []


def test_symbol_without_version_is_indeterminate() -> None:
    res = _scan_fixture("symbol_no_version.bin")
    assert [f.status for f in res.findings] == ["indeterminate"]


# --- YARA-equivalent checks over fixtures ---------------------------------

def _yara_rx() -> re.Pattern[bytes]:
    body = _entries("yara")[0].body
    return re.compile(re.search(r"\$ver = /(.*)/ nocase", body).group(1).encode(), re.IGNORECASE)


@pytest.mark.parametrize("name,expected", [
    ("vulnerable_static.bin", True), ("fixed_static.bin", False), ("benign_no_brotli.bin", False),
    ("symbol_no_version.bin", False), ("benign_payload.br", False), ("malformed_payload.br", False),
])
def test_yara_equivalent_on_fixtures(name: str, expected: bool) -> None:
    data = (FIX / name).read_bytes()
    hit = b"BrotliDecoderDecompressStream" in data and bool(_yara_rx().search(data))
    assert hit is expected


@pytest.mark.parametrize("name,expected", [
    ("vulnerable_static.bin", True), ("fixed_static.bin", False), ("benign_no_brotli.bin", False),
])
def test_real_yara_on_fixtures(name: str, expected: bool) -> None:
    yara = pytest.importorskip("yara")
    rules = yara.compile(source=_entries("yara")[0].body)
    assert bool(rules.match(data=(FIX / name).read_bytes())) is expected


# --- network rule trigger/skip over synthetic header sets -----------------

def _suricata_content(body: str) -> bytes:
    """Decode the first `content:"...|hex|..."` of a Suricata rule into bytes."""
    raw = re.search(r'content:"([^"]*)"', body).group(1)
    out = b""
    for i, part in enumerate(raw.split("|")):
        out += bytes.fromhex(part.replace(" ", "")) if i % 2 else part.encode()
    return out


def test_suricata_content_triggers_only_on_br_encoding() -> None:
    h1 = next(e.body for e in _entries("suricata") if e.body.split()[1] == "http")
    needle = _suricata_content(h1)
    assert needle in b"Content-Encoding: br\r\n"
    for skip in (b"Content-Encoding: gzip\r\n", b"Accept: text/html\r\n"):
        assert needle not in skip


def test_waf_rules_trigger_on_br_and_skip_other_encodings() -> None:
    for e in _entries("waf"):
        m = re.search(r'@rx\s+([^"\s]+)', e.body) or re.search(r'"@rx ([^"]+)"', e.body)
        if not m:
            pytest.skip("WAF rule has no @rx operator to evaluate offline")
        rx = re.compile(m.group(1), re.IGNORECASE)
        assert rx.search("br") or rx.search("gzip, br")
        assert not rx.search("gzip") and not rx.search("identity")


# --- validation and generation --------------------------------------------

@pytest.mark.parametrize("fmt", ALL_FORMATS)
def test_all_rules_validate(fmt: str) -> None:
    entries = _entries(fmt)
    assert entries
    for e in entries:
        res = validate_rule(fmt, e.body)
        assert res.ok, (fmt, e.name, res.summary())


def test_sigma_documents_parse() -> None:
    for e in _entries("sigma"):
        doc = yaml.safe_load(e.body)
        assert doc["detection"]["condition"] and doc["logsource"]


def test_rule_generation_succeeds_for_all_formats() -> None:
    fmts = {RuleFormat(f) for f in ALL_FORMATS}
    res = generate_validated(CVE, _pack(), None, fmts, NOW)
    assert res.failures == []
    assert {r.rule_type for r in res.rules} == fmts
