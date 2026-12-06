"""Shared host-inventory helpers for on-prem scanners (Requirements 8.4-8.6, 8.9).

Everything here builds *read-only* query commands and parses their output.
Commands are expressed as argv lists; remote scanners quote them with
``shlex.join`` so no untrusted text reaches a shell unquoted.
"""
from __future__ import annotations

import json
import posixpath
import re
import shlex
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from cve_sentinel.model.inventory import InventoryItem
from cve_sentinel.scanners.lockfiles import make_purl

#: Directories searched for shared libraries on Linux hosts.
LIB_DIRS = ("/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/local/lib", "/opt")

#: Read-only package queries: label -> argv.
DPKG_CMD = ("dpkg-query", "-W", "-f", "${Package}\t${Version}\n")
RPM_CMD = ("rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n")
PIP_CMD = ("python3", "-m", "pip", "list", "--format=json")

_SAFE_GLOB = re.compile(r"^[A-Za-z0-9._+*?\[\]-]+$")


@dataclass(frozen=True)
class CommandResult:
    stdout: str
    stderr: str = ""
    returncode: int = 0


#: A command runner executes an argv and returns its result. Injectable for tests.
CommandRunner = Callable[[Sequence[str]], CommandResult]


def subprocess_runner(timeout_s: float = 60.0) -> CommandRunner:
    """Default local runner: no shell, bounded time, missing binaries -> rc 127."""

    def run(argv: Sequence[str]) -> CommandResult:
        try:
            p = subprocess.run(  # noqa: S603 - argv list, no shell
                list(argv), capture_output=True, text=True, timeout=timeout_s, check=False
            )
        except FileNotFoundError:
            return CommandResult("", f"{argv[0]}: not found", 127)
        except subprocess.TimeoutExpired:
            return CommandResult("", f"{argv[0]}: timed out", 124)
        return CommandResult(p.stdout, p.stderr, p.returncode)

    return run


def find_command(globs: Sequence[str], dirs: Sequence[str] = LIB_DIRS) -> list[str]:
    """argv for a read-only ``find`` matching any of ``globs`` (already validated)."""
    argv = ["find", *dirs, "-xdev", "-type", "f", "("]
    for i, g in enumerate(globs):
        if i:
            argv.append("-o")
        argv += ["-name", g]
    argv.append(")")
    return argv


def safe_globs(globs: Sequence[str]) -> tuple[list[str], list[str]]:
    """Split fingerprint globs into (usable, rejected-with-warning)."""
    ok, warns = [], []
    for g in globs:
        if _SAFE_GLOB.match(g):
            ok.append(g)
        else:
            warns.append(f"ignored unsafe shared-library pattern: {g!r}")
    return ok, warns


def _tsv_items(text: str, ptype: str, location: str) -> list[InventoryItem]:
    items = []
    for line in text.splitlines():
        name, sep, version = line.partition("\t")
        name, version = name.strip(), version.strip()
        if sep and name and version:
            items.append(
                InventoryItem(
                    name=name, version=version, ecosystem=ptype,
                    purl=make_purl(ptype, name, version), location=location,
                )
            )
    return items


def parse_dpkg(text: str) -> list[InventoryItem]:
    return _tsv_items(text, "deb", "dpkg")


def parse_rpm(text: str) -> list[InventoryItem]:
    return _tsv_items(text, "rpm", "rpm")


def parse_pip(text: str) -> list[InventoryItem]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    items = []
    for e in data if isinstance(data, list) else []:
        if isinstance(e, dict) and e.get("name") and e.get("version"):
            n, v = str(e["name"]), str(e["version"])
            items.append(
                InventoryItem(name=n, version=v, ecosystem="pypi",
                              purl=make_purl("pypi", n.lower(), v), location="pip")
            )
    return items


def parse_shared_libs(text: str) -> list[InventoryItem]:
    """``find`` output (one path per line) -> shared-library items."""
    items, seen = [], set()
    for line in text.splitlines():
        path = line.strip()
        if not path or path in seen:
            continue
        seen.add(path)
        base = posixpath.basename(path)
        _, sep, ver = base.partition(".so.")
        items.append(
            InventoryItem(name=base, version=ver if sep and ver else "unknown",
                          ecosystem="generic", location=path)
        )
    return items


def collect_linux_inventory(
    run: CommandRunner, shared_lib_globs: Sequence[str], *, include_pip: bool = False
) -> tuple[list[InventoryItem], list[str]]:
    """Query dpkg, rpm, optional pip, and shared libraries through ``run``.

    A package manager that is absent (non-zero rc) is skipped, not an error.
    """
    items: list[InventoryItem] = []
    warnings: list[str] = []
    queries: list[tuple[str, Sequence[str], Callable[[str], list[InventoryItem]]]] = [
        ("dpkg", DPKG_CMD, parse_dpkg),
        ("rpm", RPM_CMD, parse_rpm),
    ]
    if include_pip:
        queries.append(("pip", PIP_CMD, parse_pip))
    for label, argv, parse in queries:
        res = run(argv)
        if res.returncode == 0:
            items.extend(parse(res.stdout))
        elif res.returncode not in (124, 126, 127):
            warnings.append(f"{label} query failed (rc={res.returncode})")
        elif res.returncode == 124:
            warnings.append(f"{label} query timed out")
    globs, bad = safe_globs(shared_lib_globs)
    warnings.extend(bad)
    if globs:
        res = run(find_command(globs))
        # find exits 1 when some directories are unreadable/missing but still lists matches.
        if res.stdout:
            items.extend(parse_shared_libs(res.stdout))
        elif res.returncode == 124:
            warnings.append("shared-library search timed out")
    return items, warnings


def quote_argv(argv: Sequence[str]) -> str:
    return shlex.join(argv)


# --- Windows -------------------------------------------------------------

#: Read-only registry query (Requirement 8.5).
WINDOWS_UNINSTALL_PS = (
    "$p='HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
    "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*';"
    "Get-ItemProperty -Path $p -ErrorAction SilentlyContinue | "
    "Where-Object { $_.DisplayName } | "
    "Select-Object DisplayName,DisplayVersion | ConvertTo-Json -Compress"
)


def parse_windows_uninstall(text: str) -> list[InventoryItem]:
    text = text.strip()
    if not text:
        return []
    data = json.loads(text)
    if isinstance(data, dict):
        data = [data]
    items, seen = [], set()
    for e in data if isinstance(data, list) else []:
        if not isinstance(e, dict):
            continue
        name, ver = e.get("DisplayName"), e.get("DisplayVersion")
        if not name or not ver or (name, ver) in seen:
            continue
        seen.add((name, ver))
        items.append(
            InventoryItem(name=str(name), version=str(ver), ecosystem="windows",
                          location="HKLM:Uninstall")
        )
    return items
