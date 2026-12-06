"""Pure lockfile parsers producing InventoryItems with PURLs (Requirements 9.2-9.4).

Each parser has the signature ``parse(text, path) -> list[InventoryItem]`` and
raises :class:`LockfileParseError` on malformed input.
"""
from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Callable
from fnmatch import fnmatch
from pathlib import PurePath
from urllib.parse import quote

from cve_sentinel.errors import RuntimeSentinelError
from cve_sentinel.model.inventory import InventoryItem


class LockfileParseError(RuntimeSentinelError):
    def __init__(self, path: str, reason: str) -> None:
        self.path = path
        self.reason = reason
        super().__init__(f"{path}: {reason}")


def make_purl(ptype: str, name: str, version: str, namespace: str | None = None) -> str:
    """Build a package URL; name/namespace/version are percent-encoded."""
    ns = ""
    if namespace:
        ns = "/".join(quote(p, safe="") for p in namespace.split("/")) + "/"
    return f"pkg:{ptype}/{ns}{quote(name, safe='')}@{quote(version, safe='')}"


def _item(ptype: str, name: str, version: str, path: str, namespace: str | None = None) -> InventoryItem:
    return InventoryItem(
        name=f"{namespace}/{name}" if namespace and ptype in ("golang", "maven") else name,
        version=version,
        ecosystem=ptype,
        purl=make_purl(ptype, name, version, namespace),
        location=path,
    )


def _npm_item(full_name: str, version: str, path: str) -> InventoryItem:
    if full_name.startswith("@") and "/" in full_name:
        ns, name = full_name.split("/", 1)
        return InventoryItem(
            name=full_name, version=version, ecosystem="npm",
            purl=make_purl("npm", name, version, ns), location=path,
        )
    return _item("npm", full_name, version, path)


def _load_json(text: str, path: str) -> object:
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError) as exc:
        raise LockfileParseError(path, f"invalid JSON: {exc}") from exc


def _load_toml(text: str, path: str) -> dict:
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise LockfileParseError(path, f"invalid TOML: {exc}") from exc


def parse_package_lock(text: str, path: str) -> list[InventoryItem]:
    data = _load_json(text, path)
    if not isinstance(data, dict):
        raise LockfileParseError(path, "expected a JSON object")
    items: dict[tuple[str, str], InventoryItem] = {}

    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, meta in packages.items():
            if not key or not isinstance(meta, dict) or "node_modules/" not in key:
                continue
            name = meta.get("name") or key.rsplit("node_modules/", 1)[1]
            ver = meta.get("version")
            if isinstance(ver, str) and ver:
                items[(name, ver)] = _npm_item(name, ver, path)
    elif isinstance(data.get("dependencies"), dict):  # lockfileVersion 1

        def walk(deps: dict) -> None:
            for name, meta in deps.items():
                if not isinstance(meta, dict):
                    continue
                ver = meta.get("version")
                if isinstance(ver, str) and ver:
                    items[(name, ver)] = _npm_item(name, ver, path)
                if isinstance(meta.get("dependencies"), dict):
                    walk(meta["dependencies"])

        walk(data["dependencies"])
    else:
        raise LockfileParseError(path, "no 'packages' or 'dependencies' section")
    return [items[k] for k in sorted(items)]


_YARN_SPEC = re.compile(r'^"?(@?[^@\s"]+)@')


def parse_yarn_lock(text: str, path: str) -> list[InventoryItem]:
    items: dict[tuple[str, str], InventoryItem] = {}
    name: str | None = None
    saw_entry = False
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            if not line.rstrip().endswith(":"):
                raise LockfileParseError(path, f"line {lineno}: malformed entry header")
            m = _YARN_SPEC.match(line.split(",")[0].strip())
            if not m:
                raise LockfileParseError(path, f"line {lineno}: malformed entry header")
            name = m.group(1)
            saw_entry = True
        elif name and (m := re.match(r'^\s{2}"?version"?:?\s+"?([^"\s]+)"?\s*$', line)):
            items[(name, m.group(1))] = _npm_item(name, m.group(1), path)
    if text.strip() and not saw_entry:
        raise LockfileParseError(path, "no entries found")
    return [items[k] for k in sorted(items)]


_REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([^\s;#\\]+)")


def parse_requirements(text: str, path: str) -> list[InventoryItem]:
    items: dict[tuple[str, str], InventoryItem] = {}
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", "-")):
            continue
        m = _REQ.match(s)
        if m:  # unpinned requirements carry no concrete version and are skipped
            name = re.sub(r"[-_.]+", "-", m.group(1)).lower()
            items[(name, m.group(2))] = _item("pypi", name, m.group(2), path)
    return [items[k] for k in sorted(items)]


def parse_poetry_lock(text: str, path: str) -> list[InventoryItem]:
    data = _load_toml(text, path)
    pkgs = data.get("package")
    if pkgs is None:
        return []
    if not isinstance(pkgs, list):
        raise LockfileParseError(path, "'package' must be an array of tables")
    out = []
    for p in pkgs:
        if not isinstance(p, dict) or not p.get("name") or not p.get("version"):
            raise LockfileParseError(path, "package entry missing name or version")
        name = re.sub(r"[-_.]+", "-", str(p["name"])).lower()
        out.append(_item("pypi", name, str(p["version"]), path))
    return sorted(out, key=lambda i: (i.name, i.version))


def parse_pipfile_lock(text: str, path: str) -> list[InventoryItem]:
    data = _load_json(text, path)
    if not isinstance(data, dict) or not any(k in data for k in ("default", "develop")):
        raise LockfileParseError(path, "missing 'default'/'develop' sections")
    items: dict[tuple[str, str], InventoryItem] = {}
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            ver = meta.get("version", "") if isinstance(meta, dict) else ""
            if ver.startswith("=="):
                n = re.sub(r"[-_.]+", "-", name).lower()
                items[(n, ver[2:])] = _item("pypi", n, ver[2:], path)
    return [items[k] for k in sorted(items)]


def parse_go_sum(text: str, path: str) -> list[InventoryItem]:
    items: dict[tuple[str, str], InventoryItem] = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        parts = line.split()
        if not parts:
            continue
        if len(parts) != 3:
            raise LockfileParseError(path, f"line {lineno}: expected 'module version hash'")
        mod, ver = parts[0], parts[1].removesuffix("/go.mod")
        items[(mod, ver)] = _item("golang", mod.rsplit("/", 1)[-1], ver, path,
                                  namespace=mod.rsplit("/", 1)[0] if "/" in mod else None)
        if "/" not in mod:
            items[(mod, ver)] = _item("golang", mod, ver, path)
    return [items[k] for k in sorted(items)]


def parse_cargo_lock(text: str, path: str) -> list[InventoryItem]:
    data = _load_toml(text, path)
    pkgs = data.get("package", [])
    if not isinstance(pkgs, list):
        raise LockfileParseError(path, "'package' must be an array of tables")
    out = []
    for p in pkgs:
        if not isinstance(p, dict) or not p.get("name") or not p.get("version"):
            raise LockfileParseError(path, "package entry missing name or version")
        out.append(_item("cargo", str(p["name"]), str(p["version"]), path))
    return sorted(out, key=lambda i: (i.name, i.version))


def parse_deps_json(text: str, path: str) -> list[InventoryItem]:
    data = _load_json(text, path)
    libs = data.get("libraries") if isinstance(data, dict) else None
    if not isinstance(libs, dict):
        raise LockfileParseError(path, "missing 'libraries' object")
    out = []
    for key, meta in libs.items():
        if isinstance(meta, dict) and meta.get("type") not in (None, "package"):
            continue  # skip project references
        name, sep, ver = key.rpartition("/")
        if not sep or not name or not ver:
            raise LockfileParseError(path, f"malformed library key {key!r}")
        out.append(_item("nuget", name, ver, path))
    return sorted(out, key=lambda i: (i.name, i.version))


Parser = Callable[[str, str], list[InventoryItem]]

#: (glob on file name, parser)
LOCKFILE_PARSERS: tuple[tuple[str, Parser], ...] = (
    ("package-lock.json", parse_package_lock),
    ("yarn.lock", parse_yarn_lock),
    ("requirements*.txt", parse_requirements),
    ("poetry.lock", parse_poetry_lock),
    ("Pipfile.lock", parse_pipfile_lock),
    ("go.sum", parse_go_sum),
    ("Cargo.lock", parse_cargo_lock),
    ("*.deps.json", parse_deps_json),
)


def parser_for(path: str) -> Parser | None:
    name = PurePath(path).name
    for pattern, parser in LOCKFILE_PARSERS:
        if fnmatch(name, pattern):
            return parser
    return None
