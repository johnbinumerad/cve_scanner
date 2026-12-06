"""Layered config loading: CLI > environment > file (Req 21)."""
from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from cve_sentinel.config.model import ConfigModel
from cve_sentinel.errors import UsageError

ENV_PREFIX = "CVE_SENTINEL_"
ENV_SEP = "__"

#: Key names (case-insensitive substrings) that denote secrets (Req 21.6, 4.6).
SECRET_KEY_PATTERN = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|apikey|credential|private[_-]?key"
    r"|access[_-]?key|auth)",
    re.IGNORECASE,
)


class ConfigError(UsageError):
    """Invalid configuration; carries the offending key path and a reason."""

    def __init__(self, key_path: str, reason: str) -> None:
        self.key_path = key_path
        self.reason = reason
        super().__init__(f"Config error at '{key_path}': {reason}")


def reject_secrets(raw: Mapping[str, Any], _prefix: str = "") -> None:
    """Raise ConfigError naming the first secret-typed key found at any depth."""
    for key, value in raw.items():
        path = f"{_prefix}.{key}" if _prefix else str(key)
        if SECRET_KEY_PATTERN.search(str(key)):
            raise ConfigError(
                path,
                "secrets must not be set in configuration; "
                "provide them via environment variables or provider credential chains",
            )
        if isinstance(value, Mapping):
            reject_secrets(value, path)


def merge_layers(
    file: Mapping[str, Any], env: Mapping[str, Any], cli: Mapping[str, Any]
) -> dict[str, Any]:
    """Deep-merge layers; precedence CLI > env > file."""
    result: dict[str, Any] = {}
    for layer in (file, env, cli):
        _deep_update(result, layer)
    return result


def _deep_update(base: dict[str, Any], layer: Mapping[str, Any]) -> None:
    for key, value in layer.items():
        if isinstance(value, Mapping):
            existing = base.get(key)
            if not isinstance(existing, dict):
                existing = {}
                base[key] = existing
            _deep_update(existing, value)
        else:
            base[key] = value


def env_to_layer(env: Mapping[str, str]) -> dict[str, Any]:
    """Map CVE_SENTINEL_<SECTION>__<KEY>=value to a nested dict.

    Variables without the section separator (e.g. credential variables) are
    not configuration and are ignored.
    """
    layer: dict[str, Any] = {}
    for name, value in env.items():
        if not name.startswith(ENV_PREFIX):
            continue
        parts = name[len(ENV_PREFIX):].lower().split(ENV_SEP)
        if len(parts) < 2 or not all(parts):
            continue
        node = layer
        for part in parts[:-1]:
            node = node.setdefault(part, {})
            if not isinstance(node, dict):
                break
        else:
            node[parts[-1]] = value
    return layer


def _read_file(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(str(path), f"cannot read config file: {exc.strerror or exc}") from exc
    try:
        data = yaml.safe_load(text)  # YAML is a superset of JSON
    except yaml.YAMLError as exc:
        raise ConfigError(str(path), f"invalid YAML/JSON: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(str(path), "top-level config must be a mapping")
    return data


def load_config(
    path: Path | None, env: Mapping[str, str], cli: Mapping[str, Any]
) -> ConfigModel:
    file_layer = _read_file(path) if path is not None else {}
    reject_secrets(file_layer)
    reject_secrets(cli)
    merged = merge_layers(file_layer, env_to_layer(env), cli)
    try:
        return ConfigModel.model_validate(merged)
    except ValidationError as exc:
        err = exc.errors()[0]
        key_path = ".".join(str(p) for p in err["loc"]) or "<root>"
        raise ConfigError(key_path, err["msg"]) from exc
