"""FilesystemScanner: recursive lockfile discovery and SBOM input (Requirements 9.1-9.6)."""
from __future__ import annotations

import os
from pathlib import Path

from cve_sentinel.model.inventory import InventoryItem, Target
from cve_sentinel.scan.scanner import ScanContext, ScanOutcome
from cve_sentinel.scanners.binfiles import MAX_BINARY_CANDIDATES, is_binary_candidate
from cve_sentinel.scanners.lockfiles import LockfileParseError, parser_for
from cve_sentinel.scanners.paths import is_within
from cve_sentinel.scanners.sbom import parse_sbom

_SKIP_DIRS = {".git"}


class FilesystemScanner:
    """Target kind ``path``; ``params['path']`` is the root, optional ``params['sbom']`` an SBOM file."""

    kind = "path"

    def scan(self, target: Target, ctx: ScanContext) -> ScanOutcome:
        raw = target.params.get("path")
        sbom = target.params.get("sbom")
        if not raw and not sbom:
            return ScanOutcome(status="failed", reason="missing 'path' or 'sbom' parameter")
        items: list[InventoryItem] = []
        warnings: list[str] = []

        if sbom:
            self._parse(Path(sbom), parse_sbom, items, warnings)
        if raw:
            root = Path(raw)
            if not root.exists():
                return ScanOutcome(status="failed", reason=f"path does not exist: {raw}")
            if root.is_file():
                parser = parser_for(str(root))
                if parser:
                    self._parse(root, parser, items, warnings)
                self._inspect_binaries([root], ctx, items)
            else:
                for f in self.discover(root, warnings):
                    parser = parser_for(str(f))
                    if parser:
                        self._parse(f, parser, items, warnings)
                if ctx.binary_inspector is not None:
                    self._inspect_binaries(self.discover_binaries(root), ctx, items)
        return ScanOutcome(status="scanned", items=items, warnings=warnings)

    @staticmethod
    def _inspect_binaries(paths: list[Path], ctx: ScanContext, items: list[InventoryItem]) -> None:
        """Pass candidate binaries through the pack-driven inspector, when one is provided."""
        if ctx.binary_inspector is None:
            return
        for p in paths[:MAX_BINARY_CANDIDATES]:
            if p.is_file() and is_binary_candidate(p.name, os.access(p, os.X_OK)):
                items.extend(ctx.binary_inspector.inspect(str(p)))

    @staticmethod
    def discover_binaries(root: Path) -> list[Path]:
        """Bounded list of candidate binary / shared-object files under ``root`` (no symlink escapes)."""
        found: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and not Path(dirpath, d).is_symlink())
            for name in sorted(filenames):
                p = Path(dirpath, name)
                if p.is_symlink() or not p.is_file() or not is_within(root, p):
                    continue
                if is_binary_candidate(name, os.access(p, os.X_OK)):
                    found.append(p)
                    if len(found) >= MAX_BINARY_CANDIDATES:
                        return found
        return found

    @staticmethod
    def discover(root: Path, warnings: list[str] | None = None) -> list[Path]:
        """Recursively list supported files under ``root`` without leaving it."""
        warnings = warnings if warnings is not None else []
        found: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            keep = []
            for d in sorted(dirnames):
                p = Path(dirpath, d)
                if d in _SKIP_DIRS:
                    continue
                if p.is_symlink() and not is_within(root, p):
                    warnings.append(f"skipped symlink escaping root: {p}")
                    continue
                if p.is_symlink():
                    continue  # in-root symlinked dirs are reached via their real path
                keep.append(d)
            dirnames[:] = keep
            for name in sorted(filenames):
                p = Path(dirpath, name)
                if parser_for(name) is None:
                    continue
                if not is_within(root, p):
                    warnings.append(f"skipped symlink escaping root: {p}")
                    continue
                found.append(p)
        return found

    @staticmethod
    def _parse(path: Path, parser, items: list[InventoryItem], warnings: list[str]) -> None:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            items.extend(parser(text, str(path)))
        except LockfileParseError as exc:
            warnings.append(f"parse error: {exc.path}: {exc.reason}")
        except OSError as exc:
            warnings.append(f"cannot read {path}: {exc}")
