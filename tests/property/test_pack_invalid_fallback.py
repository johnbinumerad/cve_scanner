"""Property test for invalid-pack fallback.

# Feature: cve-sentinel, Property 17: Invalid packs are skipped and fallback engages

**Validates: Requirements 6.2, 6.3, 6.4**
"""

from __future__ import annotations

import copy
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import yaml
from hypothesis import given, settings
from hypothesis import strategies as st

from cve_sentinel.packs.loader import load

CVE_ID = "CVE-2024-12345"


def _valid_pack() -> dict[str, Any]:
    return {
        "schema_version": "1",
        "name": "demo",
        "version": "1.0",
        "cve_ids": [CVE_ID],
        "fingerprints": [{"name": "demo-lib"}],
    }


def _drop(key: str):
    def f(d: dict[str, Any], _v: Any) -> None:
        del d[key]

    return f


def _set(key: str, value: Any):
    def f(d: dict[str, Any], _v: Any) -> None:
        d[key] = value

    return f


def _extra(d: dict[str, Any], v: Any) -> None:
    d["unknown_" + v] = 1


# (mutation, expected failing field path)
_MUTATIONS = [
    (_drop("name"), "name"),
    (_drop("version"), "version"),
    (_drop("cve_ids"), "cve_ids"),
    (_set("name", ""), "name"),
    (_set("version", ""), "version"),
    (_set("name", ["not", "a", "string"]), "name"),
    (_set("cve_ids", [CVE_ID, "not-a-cve"]), "cve_ids"),
    (_set("fingerprints", [{"strings": ["x"]}]), "fingerprints.0"),
    (_set("fingerprints", "nope"), "fingerprints"),
    (_set("rules", ["bad"]), "rules"),
    (_extra, None),  # expected path computed from the key
]

_word = st.text(alphabet="abcdefghij", min_size=1, max_size=8)


@st.composite
def invalid_pack_files(draw):
    """Returns (file name, file text, expected field path or None, expected_field_required)."""
    kind = draw(st.sampled_from(["schema", "root", "yaml"]))
    stem = draw(_word)
    suffix = draw(st.sampled_from([".yaml", ".yml"]))
    if kind == "schema":
        mutate, path = draw(st.sampled_from(_MUTATIONS))
        key = draw(_word)
        data = copy.deepcopy(_valid_pack())
        mutate(data, key)
        if path is None:
            path = "unknown_" + key
        return stem + suffix, yaml.safe_dump(data), path
    if kind == "root":
        text = draw(st.sampled_from(["- a\n- b\n", "just a string\n", "42\n", "null\n"]))
        return stem + suffix, text, "<root>"
    # malformed YAML: no field path exists, but the file must still be named
    return stem + suffix, "name: [unclosed\n  : : {", None


@settings(max_examples=100, deadline=None)
@given(spec=invalid_pack_files(), with_sibling_noise=st.booleans())
def test_invalid_pack_is_skipped_and_fallback_engages(spec, with_sibling_noise):
    fname, text, field_path = spec
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        builtin = root / "builtin"
        builtin.mkdir()
        packs = root / "packs"
        packs.mkdir()
        bad = packs / fname
        bad.write_text(text, encoding="utf-8")
        if with_sibling_noise:
            # A pack declaring only a different CVE is ignored silently.
            other = _valid_pack()
            other["cve_ids"] = ["CVE-1999-0001"]
            (packs / "zz_other.yaml").write_text(yaml.safe_dump(other), encoding="utf-8")
        cfg = SimpleNamespace(directories=[str(packs)], python_pack_directories=[])

        pack, warnings = load(CVE_ID, cfg, builtin_dir=builtin)  # must not raise

        assert pack is None  # record-only fallback
        mine = [w for w in warnings if w.file == str(bad)]
        assert mine, f"no warning naming {bad}"
        text_out = str(mine[0])
        assert str(bad) in text_out
        if field_path is not None:
            assert mine[0].field_path == field_path
            assert field_path in text_out
