"""Matcher: evaluates inventory items against the AST and builds Findings (Req 7.4, 7.5, 15.9)."""
from __future__ import annotations

from collections.abc import Iterable

from cve_sentinel.model.findings import Finding
from cve_sentinel.model.inventory import InventoryItem
from cve_sentinel.model.serialization import canonical_dumps
from cve_sentinel.versioning import AffectedAST, MatchStatus, evaluate


class Matcher:
    """CVE-agnostic matcher.

    Record-over-pack conflicts are resolved when the AST is built (``build_ast``
    keeps record ranges and records a ``Discrepancy``); every finding records the
    ``source`` of the constraint that decided it, plus the pack name when the
    constraint came from a pack.
    """

    def __init__(self, ast: AffectedAST, pack_name: str | None = None) -> None:
        self.ast = ast
        self.pack_name = pack_name

    def match(self, target_id: str, item: InventoryItem) -> Finding | None:
        res = evaluate(self.ast, item)
        if res.status is MatchStatus.NO_MATCH:
            return None
        evidence: dict[str, str] = {}
        if res.package:
            evidence["package"] = res.package
        if res.constraint is not None:
            evidence["constraint"] = res.constraint.describe()
            evidence["source"] = res.constraint.source
            if res.constraint.source == "pack" and self.pack_name:
                evidence["pack"] = self.pack_name
        if res.reason:
            evidence["reason"] = res.reason
        if item.image_digest:
            evidence["image_digest"] = item.image_digest
        if item.layer_digest:
            evidence["layer_digest"] = item.layer_digest
        if item.k8s:
            evidence["namespace"] = item.k8s.namespace
            evidence["pod"] = item.k8s.pod
            evidence["container"] = item.k8s.container
        affected = res.status is MatchStatus.MATCH
        return Finding(
            target_id=target_id,
            item_name=item.name,
            detected_version=item.version,
            location=item.location,
            constraint=res.constraint.to_ref() if res.constraint is not None else None,
            status="affected" if affected else "indeterminate",
            raw_version=None if affected else (res.raw_version or item.version),
            evidence=evidence,
        )

    def match_all(self, target_id: str, items: Iterable[InventoryItem]) -> list[Finding]:
        seen: set[str] = set()
        out: list[Finding] = []
        for item in items:
            f = self.match(target_id, item)
            if f is None:
                continue
            key = canonical_dumps(f.model_dump(mode="json"))
            if key not in seen:
                seen.add(key)
                out.append(f)
        return out

    def discrepancy_warnings(self) -> list[str]:
        return [
            f"{d.message}: {d.package} (record: {', '.join(d.record_ranges)}; "
            f"pack{' ' + d.pack if d.pack else ''}: {', '.join(d.pack_ranges)})"
            for d in self.ast.discrepancies
        ]


def dedupe_by_image_digest(items: Iterable[InventoryItem]) -> list[InventoryItem]:
    """Collapse items from the same image digest so each digest is scanned/matched once.

    Items without a digest are kept as-is. Pod-specific context (``k8s``) is ignored for the
    key; callers fan results out to every pod using the digest (Req 13.3).
    """
    seen: set[tuple[str, str, str, str]] = set()
    out: list[InventoryItem] = []
    for it in items:
        if it.image_digest is None:
            out.append(it)
            continue
        key = (it.image_digest, it.name, it.version, it.location)
        if key not in seen:
            seen.add(key)
            out.append(it)
    return out
