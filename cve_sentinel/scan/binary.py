"""Generic symbol/strings binary heuristic (Requirements 17.5, 17.6, 15.9).

Detects a statically linked or bundled component by looking for the pack-declared
``symbols`` in a file and a nearby version string, found with the pack-declared
``version_pattern`` (or, absent that, a version following the pack ``strings`` markers /
fingerprint name). All identifiers come from pack data; nothing is hard-coded here.
Reads are bounded (``max_bytes``) and chunked with overlap, so large binaries never load
fully into memory.

Confidence is deliberately low: the result is an ``InventoryItem`` that the Matcher
evaluates against the Affected_AST. When a symbol is present but no version string
is found, the item carries version ``"unknown"`` so the Matcher reports it as
INDETERMINATE rather than affected or clean.
"""
from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from cve_sentinel.model.inventory import InventoryItem

log = logging.getLogger(__name__)

DEFAULT_MAX_BYTES = 256 * 1024 * 1024
_CHUNK = 4 * 1024 * 1024
_OVERLAP = 512
UNKNOWN_VERSION = "unknown"
_VERSION = rb"v?(\d{1,4}\.\d{1,4}\.\d{1,4})(?![\d.])"


class SymbolBinaryInspector:
    """Concrete ``BinaryInspector`` driven by pack ``symbols`` / ``strings`` / ``version_pattern``."""

    def __init__(
        self,
        symbols: Iterable[str],
        strings: Iterable[str] = (),
        *,
        name: str,
        purl: str | None = None,
        version_pattern: str | None = None,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> None:
        self.symbols = [s.encode() for s in symbols if s]
        self.strings = [s.encode() for s in strings if s]
        self.name = name
        self.purl = purl
        self.max_bytes = max(1, max_bytes)
        if version_pattern:
            # Pack-supplied regex; group 1 is the version.
            self._version_re = re.compile(version_pattern.encode())
        else:
            markers = [re.escape(m) for m in (self.strings or [name.encode()])]
            self._version_re = re.compile(
                rb"(?:" + rb"|".join(markers) + rb")[ \t:=/_\-]{0,3}" + _VERSION, re.IGNORECASE
            )

    @classmethod
    def from_pack(cls, pack: Any, name: str | None = None, **kw: Any) -> SymbolBinaryInspector:
        """Build from the first fingerprint of a DetectionPack that declares ``symbols``
        (restricted to fingerprint ``name`` when given)."""
        for fp in getattr(pack, "fingerprints", []) or []:
            if fp.symbols and (name is None or fp.name == name):
                return cls(
                    fp.symbols, fp.strings, name=fp.name or name or "unknown",
                    purl=fp.purl, version_pattern=getattr(fp, "version_pattern", None), **kw,
                )
        return cls([], name=name or "unknown", **kw)

    def _scan_file(self, path: str) -> tuple[bool, set[str]]:
        found_symbol = False
        versions: set[str] = set()
        remaining = self.max_bytes
        tail = b""
        with open(path, "rb") as fh:
            while remaining > 0:
                chunk = fh.read(min(_CHUNK, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                buf = tail + chunk
                if not found_symbol and any(s in buf for s in self.symbols):
                    found_symbol = True
                for m in self._version_re.finditer(buf):
                    versions.add(m.group(1).decode("ascii"))
                tail = buf[-_OVERLAP:]
        return found_symbol, versions

    def inspect(self, path: str) -> list[InventoryItem]:
        if not self.symbols or not Path(path).is_file():
            return []
        try:
            found, versions = self._scan_file(path)
        except OSError as exc:
            log.warning("binary inspection failed for %s: %s", path, exc)
            return []
        if not found:
            return []
        if not versions:
            versions = {UNKNOWN_VERSION}
        return [
            InventoryItem(
                name=self.name,
                version=v,
                ecosystem="generic",
                purl=None if (v == UNKNOWN_VERSION or not self.purl) else f"{self.purl}@{v}",
                location=path,
            )
            for v in sorted(versions)
        ]
