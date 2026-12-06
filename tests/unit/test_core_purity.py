"""Core-purity guard (Requirements 5.6, 24.3).

1. Core packages (everything except ``packs/builtin/``) contain no CVE-ID literals and no
   pack-specific identifiers.
2. Pure modules do not import network/SDK/subprocess modules, directly (AST) or transitively
   (fresh interpreter ``sys.modules`` check).
3. Importing ``cve_sentinel`` / the CLI does not import optional cloud/remote SDKs (lazy imports).
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / "cve_sentinel"
BUILTIN = CORE / "packs" / "builtin"

CVE_ID_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
# Pack-specific identifiers that must live only in packs/builtin/.
PACK_SPECIFIC_RE = re.compile(r"brotli", re.IGNORECASE)

PURE_MODULES = [
    "cve_sentinel.versioning",
    "cve_sentinel.normalize",
    "cve_sentinel.model",
    "cve_sentinel.remediation",
    "cve_sentinel.rules.generator",
    "cve_sentinel.report",
]
FORBIDDEN_PURE = ["httpx", "boto3", "botocore", "azure", "google", "kubernetes", "paramiko", "winrm",
                  "subprocess", "socket", "requests"]
OPTIONAL_SDKS = ["boto3", "botocore", "azure", "google", "kubernetes", "paramiko", "winrm"]


def _core_files() -> list[Path]:
    return [p for p in sorted(CORE.rglob("*")) if p.is_file() and p.suffix in {".py", ".yaml", ".yml", ".json"}
            and BUILTIN not in p.parents and "__pycache__" not in p.parts]


def _hits(regex: re.Pattern[str]) -> list[str]:
    out = []
    for p in _core_files():
        for n, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if regex.search(line):
                out.append(f"{p.relative_to(ROOT)}:{n}: {line.strip()}")
    return out


def test_no_cve_id_literals_in_core() -> None:
    assert _hits(CVE_ID_RE) == []


def test_no_pack_specific_identifiers_in_core() -> None:
    assert _hits(PACK_SPECIFIC_RE) == []


def _module_files(mod: str) -> list[Path]:
    rel = Path(*mod.split("."))
    if (ROOT / rel).is_dir():
        return sorted((ROOT / rel).rglob("*.py"))
    return [ROOT / rel.with_suffix(".py")]


def _imported_roots(path: Path) -> set[str]:
    roots: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            roots.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            roots.add(node.module.split(".")[0])
    return roots


@pytest.mark.parametrize("mod", PURE_MODULES)
def test_pure_modules_have_no_forbidden_direct_imports(mod: str) -> None:
    bad = {f"{f.relative_to(ROOT)}: {sorted(_imported_roots(f) & set(FORBIDDEN_PURE))}"
           for f in _module_files(mod) if _imported_roots(f) & set(FORBIDDEN_PURE)}
    assert not bad, sorted(bad)


def _loaded_after_import(module: str, names: list[str]) -> list[str]:
    code = (
        "import sys, json\n"
        f"import {module}\n"
        f"names = {names!r}\n"
        "print(json.dumps(sorted(m for m in sys.modules if m.split('.')[0] in names)))\n"
    )
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=ROOT, check=False)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout.strip().splitlines()[-1])


def _baseline(names: list[str]) -> set[str]:
    """Modules in ``names`` already loaded by a bare interpreter (not attributable to the core)."""
    return set(_loaded_after_import("sys", names))


@pytest.mark.parametrize("mod", PURE_MODULES)
def test_pure_modules_do_not_transitively_import_forbidden(mod: str) -> None:
    loaded = set(_loaded_after_import(mod, FORBIDDEN_PURE)) - _baseline(FORBIDDEN_PURE)
    assert not loaded, f"{mod} transitively imports {sorted(loaded)}"


@pytest.mark.parametrize("mod", ["cve_sentinel", "cve_sentinel.cli", "cve_sentinel.cli.app"])
def test_optional_sdks_not_imported_at_import_time(mod: str) -> None:
    loaded = _loaded_after_import(mod, OPTIONAL_SDKS)
    assert not loaded, f"importing {mod} eagerly imports optional SDKs {loaded}"
