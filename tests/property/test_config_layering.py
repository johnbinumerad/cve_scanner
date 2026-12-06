"""Property test for config layering precedence (Req 21.1, 21.3)."""
from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

import yaml
from hypothesis import given, settings
from hypothesis import strategies as st

from cve_sentinel.config import ConfigError, load_config

# (section, key, strategy of valid values). Values are ints/strs so they survive
# the string round-trip through environment variables.
_FIELDS: list[tuple[str, str, st.SearchStrategy[Any]]] = [
    ("scan", "concurrency", st.integers(1, 1000)),
    ("rate_limit", "burst", st.integers(1, 1000)),
    ("cache", "backend", st.sampled_from(["sqlite", "json"])),
    ("api", "user_agent_suffix", st.text("abcdefgh", min_size=1, max_size=8)),
]


@st.composite
def _layers(draw: st.DrawFn) -> tuple[dict, dict, dict]:
    """Return (file, env, cli) layers as nested dicts with overlapping keys."""
    layers: list[dict[str, Any]] = [{}, {}, {}]
    for section, key, values in _FIELDS:
        for layer in layers:
            if draw(st.booleans()):
                layer.setdefault(section, {})[key] = draw(values)
    return layers[0], layers[1], layers[2]


def _env_from_layer(layer: dict[str, Any]) -> dict[str, str]:
    return {
        f"CVE_SENTINEL_{sec.upper()}__{key.upper()}": str(val)
        for sec, body in layer.items()
        for key, val in body.items()
    }


def _load(file_layer: dict, env_layer: dict, cli_layer: dict):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "config.yaml"
        path.write_text(yaml.safe_dump(file_layer), encoding="utf-8")
        return load_config(path, _env_from_layer(env_layer), cli_layer)


# Feature: cve-sentinel, Property 30: Config layering precedence
# **Validates: Requirements 21.1, 21.3**
@settings(max_examples=100, deadline=None)
@given(layers=_layers())
def test_cli_over_env_over_file(layers: tuple[dict, dict, dict]) -> None:
    file_layer, env_layer, cli_layer = layers
    cfg = _load(file_layer, env_layer, cli_layer)
    for section, key, _ in _FIELDS:
        expected_present = [
            layer[section][key]
            for layer in (cli_layer, env_layer, file_layer)  # highest first
            if key in layer.get(section, {})
        ]
        if expected_present:
            actual = getattr(getattr(cfg, section), key)
            # Env values are strings coerced by the model; compare via str.
            assert str(actual) == str(expected_present[0])


# Feature: cve-sentinel, Property 30: Config layering precedence
# **Validates: Requirements 21.1, 21.3**
@settings(max_examples=100, deadline=None)
@given(
    layers=_layers(),
    unknown=st.text("xyzq", min_size=1, max_size=6).map(lambda s: f"zz_{s}"),
    section=st.sampled_from([None, "api", "scan", "cache", "rate_limit"]),
    where=st.sampled_from(["file", "env", "cli"]),
)
def test_unknown_key_raises_config_error_naming_path(
    layers: tuple[dict, dict, dict],
    unknown: str,
    section: str | None,
    where: str,
) -> None:
    if section is None and where == "env":
        # Env keys need a section separator; top-level unknowns aren't expressible.
        where = "file"
    file_layer, env_layer, cli_layer = (dict(layer) for layer in layers)
    target = {"file": file_layer, "env": env_layer, "cli": cli_layer}[where]
    if section is None:
        target[unknown] = "x"
        expected_path = unknown
    else:
        target[section] = {**target.get(section, {}), unknown: "x"}
        expected_path = f"{section}.{unknown}"

    try:
        _load(file_layer, env_layer, cli_layer)
    except ConfigError as exc:
        assert exc.key_path == expected_path
        assert expected_path in str(exc)
    else:
        raise AssertionError("unknown key was accepted")
