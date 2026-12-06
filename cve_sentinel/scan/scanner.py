"""Scanner protocol, scan context and outcome (Requirements 7.1, 7.2, 7.3)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

from cve_sentinel.config.model import ConfigModel
from cve_sentinel.model.inventory import InventoryItem, Target
from cve_sentinel.versioning.ast import AffectedAST


@runtime_checkable
class BinaryInspector(Protocol):
    """Optional hook for YARA / strings heuristics on binaries."""

    def inspect(self, path: str) -> list[InventoryItem]: ...


@dataclass(frozen=True)
class ScanContext:
    """Read-only data shared with every scanner."""

    ast: AffectedAST
    config: ConfigModel = field(default_factory=ConfigModel)
    pack: Any | None = None
    binary_inspector: BinaryInspector | None = None

    def fingerprints(self, kind: str) -> list[str]:
        """Sorted, de-duplicated fingerprint values of ``kind`` (e.g. ``shared_lib`` globs)."""
        return sorted({fp.value for n in self.ast.nodes for fp in n.fingerprints if fp.kind == kind})


@dataclass
class ScanOutcome:
    status: Literal["scanned", "failed", "skipped"]
    items: list[InventoryItem] = field(default_factory=list)
    reason: str | None = None
    warnings: list[str] = field(default_factory=list)


@runtime_checkable
class Scanner(Protocol):
    kind: str

    def scan(self, target: Target, ctx: ScanContext) -> ScanOutcome: ...
