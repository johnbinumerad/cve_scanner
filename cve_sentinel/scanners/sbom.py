"""CycloneDX and SPDX JSON SBOM parser (Requirement 9.5)."""
from __future__ import annotations

import json
import re
from urllib.parse import unquote

from cve_sentinel.model.inventory import InventoryItem
from cve_sentinel.scanners.lockfiles import LockfileParseError


def _ecosystem_from_purl(purl: str | None) -> str | None:
    m = re.match(r"^pkg:([^/]+)/", purl or "")
    return m.group(1).lower() if m else None


def _name_from_purl(purl: str) -> str:
    body = purl.split("?")[0].split("#")[0].split("@")[0]
    parts = body[len("pkg:"):].split("/", 1)[-1]
    return unquote(parts)


def parse_sbom(text: str, path: str) -> list[InventoryItem]:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError) as exc:
        raise LockfileParseError(path, f"invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise LockfileParseError(path, "expected a JSON object")
    if data.get("bomFormat") == "CycloneDX":
        return _cyclonedx(data, path)
    if "spdxVersion" in data:
        return _spdx(data, path)
    raise LockfileParseError(path, "not a CycloneDX or SPDX JSON document")


def _finish(items: list[InventoryItem]) -> list[InventoryItem]:
    return sorted(items, key=lambda i: (i.name, i.version, i.purl or ""))


def _cyclonedx(data: dict, path: str) -> list[InventoryItem]:
    comps = data.get("components", [])
    if not isinstance(comps, list):
        raise LockfileParseError(path, "'components' must be an array")
    out: list[InventoryItem] = []

    def walk(components: list) -> None:
        for c in components:
            if not isinstance(c, dict):
                raise LockfileParseError(path, "component must be an object")
            name, ver = c.get("name"), c.get("version")
            if name and ver:
                purl = c.get("purl")
                full = f"{c['group']}/{name}" if c.get("group") and not purl else name
                out.append(InventoryItem(name=full, version=str(ver), ecosystem=_ecosystem_from_purl(purl),
                                         purl=purl, location=path))
            if isinstance(c.get("components"), list):
                walk(c["components"])

    walk(comps)
    return _finish(out)


def _spdx(data: dict, path: str) -> list[InventoryItem]:
    pkgs = data.get("packages", [])
    if not isinstance(pkgs, list):
        raise LockfileParseError(path, "'packages' must be an array")
    out: list[InventoryItem] = []
    for p in pkgs:
        if not isinstance(p, dict):
            raise LockfileParseError(path, "package must be an object")
        purl = next((r.get("referenceLocator") for r in p.get("externalRefs", [])
                     if isinstance(r, dict) and r.get("referenceType") == "purl"), None)
        name, ver = p.get("name"), p.get("versionInfo")
        if name and ver:
            out.append(InventoryItem(name=name, version=str(ver), ecosystem=_ecosystem_from_purl(purl),
                                     purl=purl, location=path))
    return _finish(out)
