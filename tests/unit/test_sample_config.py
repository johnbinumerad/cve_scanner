"""The sample config validates, covers every key, and holds no secrets (Req 21.5, 21.6)."""
from pathlib import Path

import yaml

from cve_sentinel.config.loader import SECRET_KEY_PATTERN, load_config
from cve_sentinel.config.model import ConfigModel

SAMPLE = Path(__file__).resolve().parents[2] / "config.sample.yaml"


def _paths(model_cls, prefix=""):
    out = set()
    for name, field in model_cls.model_fields.items():
        out.add(prefix + name)
        ann = field.annotation
        for arg in (ann, *getattr(ann, "__args__", ())):
            if isinstance(arg, type) and hasattr(arg, "model_fields"):
                out |= _paths(arg, f"{prefix}{name}.")
    return out


def _flatten(data, prefix=""):
    out = set()
    for k, v in (data or {}).items():
        out.add(prefix + k)
        if isinstance(v, dict):
            out |= _flatten(v, f"{prefix}{k}.")
    return out


def test_sample_config_loads_and_validates():
    cfg = load_config(SAMPLE, {}, {})
    assert cfg.api.base_url.startswith("https://")


def test_sample_config_lists_every_key():
    data = yaml.safe_load(SAMPLE.read_text(encoding="utf-8"))
    assert _paths(ConfigModel) <= _flatten(data)


def test_sample_config_contains_no_secret_keys():
    data = yaml.safe_load(SAMPLE.read_text(encoding="utf-8"))
    assert not [k for k in _flatten(data) if SECRET_KEY_PATTERN.search(k)]
