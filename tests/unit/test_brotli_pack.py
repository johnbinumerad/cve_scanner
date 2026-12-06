"""Brotli built-in pack loads via Pack_Loader (Req 15.1-15.8)."""

from __future__ import annotations

from cve_sentinel.packs import load
from cve_sentinel.packs.loader import BUILTIN_DIR

CVE = "CVE-2026-111497"


def _pack():
    pack, warnings = load(CVE)
    assert warnings == []
    assert pack is not None
    return pack


def test_builtin_pack_file_is_in_package_dir() -> None:
    assert (BUILTIN_DIR / "brotli" / "pack.yaml").is_file()


def test_metadata_and_aliases() -> None:
    pack = _pack()
    assert pack.cve_ids == [CVE]
    assert {"Broccoli2Shell", "Node2Shell", "HTTP2Shell"} <= set(pack.aliases)
    assert "CWE-787" in pack.notes["cwe"]
    assert "cvss" in pack.notes and "unverified" in pack.notes


def test_fingerprint_coverage() -> None:
    names = {f.name for f in _pack().fingerprints}
    expected = {
        "brotli", "node", "bun", "brotlicffi", "urllib3", "requests", "httpx", "aiohttp",
        "System.IO.Compression.BrotliStream", "envoy", "istio", "ffmpeg", "apache-arrow",
        "clickhouse",
    }
    assert expected <= names


def test_ranges_and_shared_libs() -> None:
    fps = _pack().fingerprints
    upstream = next(f for f in fps if f.purl == "pkg:generic/google/brotli")
    assert {"libbrotlidec.so*", "libbrotlienc.so*"} <= set(upstream.shared_libs)
    r = upstream.ranges[0]
    assert (r.lower, r.upper, r.upper_inclusive) == ("1.0.3", "1.2.0", True)
    node = next(f for f in fps if f.name == "node")
    assert [(x.lower, x.upper) for x in node.ranges] == [
        (None, "22.23.4"), ("23.0.0", "24.22.1"), ("25.0.0", "26.12.1"),
    ]
    bun = next(f for f in fps if f.name == "bun")
    assert (bun.ranges[0].upper, bun.ranges[0].upper_inclusive) == ("1.4.3", True)
    cffi = next(f for f in fps if f.name == "brotlicffi")
    assert (cffi.ranges[0].upper, cffi.ranges[0].upper_inclusive) == ("1.2.1.0", False)


def test_remediation_fixed_lines() -> None:
    fixed = {f.line: f.version for f in _pack().remediation.fixed_versions}
    assert fixed == {"1.0": "1.0.10", "1.1": "1.1.1", "1.2": "1.2.1"}
