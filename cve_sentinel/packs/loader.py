"""Pack_Loader: discover, validate and load Detection Packs (Requirement 6).

Never aborts: an invalid pack yields a ``PackWarning`` (logged, naming the file
and failing field path) and the caller falls back to record-only scanning.
YAML is parsed with ``yaml.safe_load`` only; Python packs load exclusively from
``packs.python_pack_directories`` (explicit allow-list, Req 6.8).
"""

from __future__ import annotations

import hashlib
import importlib.util
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from .schema import DetectionPack

log = logging.getLogger("cve_sentinel.packs")

BUILTIN_DIR = Path(__file__).parent / "builtin"
YAML_SUFFIXES = (".yaml", ".yml")


@dataclass(frozen=True)
class PackWarning:
    file: str
    message: str
    field_path: str | None = None
    kind: str = "invalid"  # "invalid" | "shadowed" | "error"

    def __str__(self) -> str:
        where = f" (field {self.field_path})" if self.field_path else ""
        return f"{self.file}: {self.message}{where}"


@dataclass(frozen=True)
class PackCandidate:
    path: Path
    pack: DetectionPack
    origin: str  # "builtin" | "configured" | "python"


class PackLoadError(Exception):
    def __init__(self, message: str, field_path: str | None = None) -> None:
        super().__init__(message)
        self.field_path = field_path


# --------------------------------------------------------------------------
# YAML (de)serialization
# --------------------------------------------------------------------------

def pack_to_yaml(pack: DetectionPack) -> str:
    return yaml.safe_dump(
        pack.model_dump(mode="json"), sort_keys=True, allow_unicode=True, default_flow_style=False
    )


def pack_from_yaml(text: str) -> DetectionPack:
    """Parse + validate. Raises ``PackLoadError`` with the failing field path."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PackLoadError(f"invalid YAML: {exc}") from exc
    return _validate(data)


def _validate(data: Any) -> DetectionPack:
    if not isinstance(data, dict):
        raise PackLoadError("pack must be a YAML mapping", field_path="<root>")
    try:
        return DetectionPack.model_validate(data)
    except ValidationError as exc:
        err = exc.errors()[0]
        path = ".".join(str(p) for p in err["loc"]) or "<root>"
        raise PackLoadError(err["msg"], field_path=path) from exc


# --------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------

def _packs_cfg(cfg: Any) -> Any:
    return getattr(cfg, "packs", cfg)


def _yaml_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.rglob("*") if p.is_file() and p.suffix in YAML_SUFFIXES)


def _declares(raw: Any, cve_id: str) -> bool:
    """True unless ``raw`` clearly declares only other CVE IDs."""
    if isinstance(raw, dict):
        ids = raw.get("cve_ids")
        if isinstance(ids, list) and all(isinstance(i, str) for i in ids):
            return cve_id in ids
    return True


def _load_yaml_file(path: Path, cve_id: str | None) -> DetectionPack | PackWarning | None:
    try:
        text = path.read_text(encoding="utf-8")
        raw = yaml.safe_load(text)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        return PackWarning(str(path), f"cannot read pack: {exc}")
    if cve_id is not None and not _declares(raw, cve_id):
        return None
    try:
        return _validate(raw)
    except PackLoadError as exc:
        return PackWarning(str(path), str(exc), exc.field_path)


def _load_python_file(path: Path) -> DetectionPack:
    digest = hashlib.sha256(str(path.resolve()).encode()).hexdigest()[:12]
    spec = importlib.util.spec_from_file_location(f"cve_sentinel_pack_{digest}", path)
    if spec is None or spec.loader is None:
        raise PackLoadError("cannot import module")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    plugin = getattr(module, "plugin", module)
    getter = getattr(plugin, "get_pack", None)
    if not callable(getter):
        raise PackLoadError("module does not implement get_pack()")
    pack = getter()
    if isinstance(pack, DetectionPack):
        # Re-validate so hand-built (constructed without validation) objects are checked.
        return _validate(pack.model_dump(mode="json"))
    return _validate(pack)


def discover(
    cve_id: str, cfg: Any = None, *, builtin_dir: Path | None = None
) -> tuple[list[PackCandidate], list[PackWarning]]:
    """Valid candidates declaring ``cve_id``, in search order (builtin first), plus warnings."""
    pcfg = _packs_cfg(cfg) if cfg is not None else None
    candidates: list[PackCandidate] = []
    warnings: list[PackWarning] = []

    sources: list[tuple[Path, str]] = [(builtin_dir or BUILTIN_DIR, "builtin")]
    for d in getattr(pcfg, "directories", []) or []:
        sources.append((Path(d), "configured"))

    for directory, origin in sources:
        for path in _yaml_files(directory):
            result = _load_yaml_file(path, cve_id)
            if isinstance(result, PackWarning):
                warnings.append(result)
            elif result is not None and cve_id in result.cve_ids:
                candidates.append(PackCandidate(path, result, origin))

    for d in getattr(pcfg, "python_pack_directories", []) or []:
        directory = Path(d)
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.py")):
            if path.name.startswith("_"):
                continue
            try:
                pack = _load_python_file(path)
            except PackLoadError as exc:
                warnings.append(PackWarning(str(path), str(exc), exc.field_path))
                continue
            except Exception as exc:  # plugin code must not abort the loader
                warnings.append(PackWarning(str(path), f"plugin failed: {exc!r}", kind="error"))
                continue
            if cve_id in pack.cve_ids:
                candidates.append(PackCandidate(path, pack, "python"))
    return candidates, warnings


def load(
    cve_id: str, cfg: Any = None, *, builtin_dir: Path | None = None
) -> tuple[DetectionPack | None, list[PackWarning]]:
    """Load the pack for ``cve_id``; ``(None, warnings)`` means record-only fallback.

    If several valid packs declare the ID, the last one in search order wins and
    the others are reported as shadowed.
    """
    candidates, warnings = discover(cve_id, cfg, builtin_dir=builtin_dir)
    chosen: DetectionPack | None = None
    if candidates:
        winner = candidates[-1]
        chosen = winner.pack
        for other in candidates[:-1]:
            warnings.append(
                PackWarning(
                    str(other.path),
                    f"pack '{other.pack.name}' shadowed by {winner.path}",
                    kind="shadowed",
                )
            )
    for w in warnings:
        log.warning("pack warning: %s", w)
    if chosen is None:
        log.info("no valid Detection Pack for %s; using record-only fallback", cve_id)
    return chosen, warnings
