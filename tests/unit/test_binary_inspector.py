"""Symbol/strings binary heuristic (Req 17.5, 17.6)."""
from __future__ import annotations

from pathlib import Path

from cve_sentinel.packs import load
from cve_sentinel.scan import BinaryInspector, SymbolBinaryInspector

FIX = Path(__file__).parent.parent / "fixtures" / "brotli"


def _make(**kw) -> SymbolBinaryInspector:
    kw.setdefault("name", "brotli")
    kw.setdefault("purl", "pkg:generic/google/brotli")
    kw.setdefault("strings", ["brotli"])
    return SymbolBinaryInspector(["BrotliDecoderDecompressStream"], **kw)


def _inspect(name: str, **kw):
    return _make(**kw).inspect(str(FIX / name))


def test_satisfies_protocol() -> None:
    assert isinstance(_make(), BinaryInspector)


def test_vulnerable_binary_records_path_and_version() -> None:
    items = _inspect("vulnerable_static.bin")
    assert [(i.name, i.version) for i in items] == [("brotli", "1.1.0")]
    assert items[0].location == str(FIX / "vulnerable_static.bin")
    assert items[0].purl == "pkg:generic/google/brotli@1.1.0"


def test_fixed_version_is_reported_for_matcher_to_clear() -> None:
    assert [i.version for i in _inspect("fixed_static.bin")] == ["1.2.1"]


def test_symbol_without_version_is_unknown() -> None:
    items = _inspect("symbol_no_version.bin")
    assert [i.version for i in items] == ["unknown"]
    assert items[0].purl is None


def test_no_symbol_means_no_findings() -> None:
    assert _inspect("benign_no_brotli.bin") == []
    assert _inspect("version_no_symbol.bin") == []


def test_payload_fixtures_are_not_binaries_with_decoder() -> None:
    assert _inspect("benign_payload.br") == []
    assert _inspect("malformed_payload.br") == []


def test_missing_file_returns_empty() -> None:
    assert _make().inspect(str(FIX / "nope.bin")) == []


def test_match_across_chunk_boundary(tmp_path: Path) -> None:
    from cve_sentinel.scan import binary

    data = b"A" * (binary._CHUNK - 10) + b"BrotliDecoderDecompressStream\x00brotli 1.0.9\x00"
    p = tmp_path / "big.bin"
    p.write_bytes(data)
    assert [i.version for i in _make().inspect(str(p))] == ["1.0.9"]


def test_read_is_bounded(tmp_path: Path) -> None:
    p = tmp_path / "late.bin"
    p.write_bytes(b"\x00" * 4096 + b"BrotliDecoderDecompressStream brotli 1.1.0")
    assert _make(max_bytes=1024).inspect(str(p)) == []


def test_from_pack_uses_pack_symbols() -> None:
    pack, _ = load("CVE-2026-111497")
    insp = SymbolBinaryInspector.from_pack(pack)
    assert insp.name == "brotli"
    assert b"BrotliDecoderDecompressStream" in insp.symbols
    assert insp.inspect(str(FIX / "vulnerable_static.bin"))[0].version == "1.1.0"
