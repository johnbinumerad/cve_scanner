"""Unit tests for the Detection Pack schema and Pack_Loader (Req 6)."""

from __future__ import annotations

import logging
from pathlib import Path

from cve_sentinel.config.model import ConfigModel, PacksConfig
from cve_sentinel.model.vulnerability import AffectedEntry, VersionRange, VulnerabilityModel
from cve_sentinel.packs import (
    DetectionPack,
    PythonPackPlugin,
    load,
    pack_from_yaml,
    pack_json_schema,
    pack_to_yaml,
)
from cve_sentinel.packs.loader import PackLoadError
from cve_sentinel.versioning.ast import build_ast

CVE = "CVE-2030-0001"

VALID = f"""
name: demo
version: "1.0"
cve_ids: [{CVE}]
fingerprints:
  - name: libdemo
    purl: pkg:npm/libdemo
    ecosystem: npm
    ranges:
      - lower: "1.0.0"
        upper: "2.0.0"
    shared_libs: ["libdemo.so*"]
    symbols: [demo_decode]
"""


def _cfg(*dirs: Path, py: tuple[Path, ...] = ()) -> ConfigModel:
    return ConfigModel(packs=PacksConfig(directories=list(dirs), python_pack_directories=list(py)))


def test_yaml_round_trip():
    pack = pack_from_yaml(VALID)
    text = pack_to_yaml(pack)
    again = pack_from_yaml(text)
    assert again == pack
    assert pack_to_yaml(again) == text


def test_invalid_field_path_reported():
    try:
        pack_from_yaml("name: x\nversion: '1'\ncve_ids: [not-a-cve]\n")
    except PackLoadError as exc:
        assert exc.field_path == "cve_ids"
    else:
        raise AssertionError("expected PackLoadError")


def test_unknown_field_rejected_and_unsafe_yaml_not_executed():
    try:
        pack_from_yaml("!!python/object/apply:os.system ['true']")
    except PackLoadError:
        pass
    else:
        raise AssertionError("expected PackLoadError")
    try:
        pack_from_yaml(VALID + "bogus: 1\n")
    except PackLoadError as exc:
        assert exc.field_path == "bogus"


def test_json_schema_published():
    schema = pack_json_schema()
    assert "fingerprints" in schema["properties"]


def test_load_from_configured_dir(tmp_path):
    (tmp_path / "demo.yaml").write_text(VALID)
    pack, warnings = load(CVE, _cfg(tmp_path), builtin_dir=tmp_path / "none")
    assert pack is not None and pack.name == "demo" and warnings == []


def test_load_ignores_pack_for_other_cve(tmp_path):
    (tmp_path / "demo.yaml").write_text(VALID)
    pack, warnings = load("CVE-2030-9999", _cfg(tmp_path), builtin_dir=tmp_path / "none")
    assert pack is None and warnings == []


def test_invalid_pack_warns_with_file_and_falls_back(tmp_path, caplog):
    bad = tmp_path / "bad.yaml"
    bad.write_text(f"name: x\nversion: '1'\ncve_ids: [{CVE}]\nfingerprints:\n  - ecosystem: npm\n")
    broken = tmp_path / "broken.yaml"
    broken.write_text("a: [unclosed")
    with caplog.at_level(logging.WARNING, logger="cve_sentinel.packs"):
        pack, warnings = load(CVE, _cfg(tmp_path), builtin_dir=tmp_path / "none")
    assert pack is None
    files = {w.file for w in warnings}
    assert str(bad) in files and str(broken) in files
    bad_w = next(w for w in warnings if w.file == str(bad))
    assert bad_w.field_path == "fingerprints.0"
    assert str(bad) in caplog.text


def test_valid_pack_survives_alongside_invalid(tmp_path):
    (tmp_path / "a.yaml").write_text("not: [valid")
    (tmp_path / "b.yaml").write_text(VALID)
    pack, warnings = load(CVE, _cfg(tmp_path), builtin_dir=tmp_path / "none")
    assert pack is not None and len(warnings) == 1


def test_last_configured_dir_wins_and_shadow_reported(tmp_path):
    d1, d2 = tmp_path / "d1", tmp_path / "d2"
    d1.mkdir()
    d2.mkdir()
    (d1 / "p.yaml").write_text(VALID)
    (d2 / "p.yaml").write_text(VALID.replace("name: demo", "name: newer"))
    pack, warnings = load(CVE, _cfg(d1, d2), builtin_dir=tmp_path / "none")
    assert pack is not None and pack.name == "newer"
    assert [w.kind for w in warnings] == ["shadowed"]


def test_builtin_dir_searched_first(tmp_path):
    b = tmp_path / "builtin"
    b.mkdir()
    (b / "p.yaml").write_text(VALID)
    pack, _ = load(CVE, _cfg(), builtin_dir=b)
    assert pack is not None and pack.name == "demo"


PY_PACK = f"""
from cve_sentinel.packs import DetectionPack

def get_pack():
    return DetectionPack(name="pyp", version="1", cve_ids=["{CVE}"])
"""


def test_python_pack_only_from_allow_list(tmp_path):
    pydir = tmp_path / "py"
    pydir.mkdir()
    (pydir / "mypack.py").write_text(PY_PACK)
    # In a regular pack dir, a .py file is never imported.
    pack, _ = load(CVE, _cfg(pydir), builtin_dir=tmp_path / "none")
    assert pack is None
    pack, _ = load(CVE, _cfg(py=(pydir,)), builtin_dir=tmp_path / "none")
    assert pack is not None and pack.name == "pyp"


def test_failing_python_plugin_does_not_abort(tmp_path):
    pydir = tmp_path / "py"
    pydir.mkdir()
    (pydir / "boom.py").write_text("raise RuntimeError('x')\n")
    pack, warnings = load(CVE, _cfg(py=(pydir,)), builtin_dir=tmp_path / "none")
    assert pack is None and len(warnings) == 1 and "boom.py" in warnings[0].file


def test_plugin_protocol_runtime_checkable():
    class P:
        def get_pack(self) -> DetectionPack:
            return DetectionPack(name="a", version="1", cve_ids=[CVE])

        def scan_hooks(self):
            return []

    assert isinstance(P(), PythonPackPlugin)


def test_build_ast_consumes_pack_schema():
    pack = pack_from_yaml(VALID)
    model = VulnerabilityModel(
        cve_id=CVE,
        affected=[AffectedEntry(source="cna", package_name="libdemo", versions=[VersionRange(version="1.0.0", less_than="2.0.0", status="affected")])],
    )
    ast = build_ast(model, pack)
    node = ast.nodes[0]
    assert {f.kind for f in node.fingerprints} == {"shared_lib", "symbol"}
