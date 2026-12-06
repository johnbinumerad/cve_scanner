"""Canonical, sorted-key JSON serialization helpers for pydantic models."""

from __future__ import annotations

import json
from typing import Any, TypeVar

from pydantic import BaseModel

M = TypeVar("M", bound=BaseModel)


def canonical_dumps(data: Any) -> str:
    """Dump plain JSON data with sorted keys, compact separators, and stable unicode."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def to_canonical_json(model: BaseModel) -> str:
    """Serialize a model to canonical JSON (sorted keys, deterministic output)."""
    return canonical_dumps(model.model_dump(mode="json"))


def from_canonical_json(model_type: type[M], text: str) -> M:
    """Parse JSON text into the given model type, validating it."""
    return model_type.model_validate_json(text)
