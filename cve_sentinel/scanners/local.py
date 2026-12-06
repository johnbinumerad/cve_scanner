"""LocalScanner: inventory the local host without any network connection (Req 8.3, 8.4, 8.6, 8.9)."""
from __future__ import annotations

from cve_sentinel.model.inventory import InventoryItem, Target
from cve_sentinel.scan.scanner import ScanContext, ScanOutcome
from cve_sentinel.scanners.filesystem import FilesystemScanner
from cve_sentinel.scanners.hostinv import CommandRunner, collect_linux_inventory, subprocess_runner


class LocalScanner:
    """Target kind ``local``.

    Optional ``params['path']`` is a project root whose lockfiles are read
    (symlinks resolving outside it are skipped). ``params['pip'] == 'true'``
    adds the Python environment's packages.
    """

    kind = "local"

    def __init__(self, runner: CommandRunner | None = None) -> None:
        self._runner = runner or subprocess_runner()

    def scan(self, target: Target, ctx: ScanContext) -> ScanOutcome:
        items, warnings = collect_linux_inventory(
            self._runner,
            ctx.fingerprints("shared_lib"),
            include_pip=target.params.get("pip", "").lower() == "true",
        )
        root = target.params.get("path")
        if root:
            fs = FilesystemScanner().scan(target.model_copy(update={"kind": "path"}), ctx)
            if fs.status == "failed":
                return fs
            items.extend(fs.items)
            warnings.extend(fs.warnings)
        return ScanOutcome(status="scanned", items=_dedupe(items), warnings=warnings)


def _dedupe(items: list[InventoryItem]) -> list[InventoryItem]:
    seen, out = set(), []
    for i in items:
        key = (i.name, i.version, i.location)
        if key not in seen:
            seen.add(key)
            out.append(i)
    return out
