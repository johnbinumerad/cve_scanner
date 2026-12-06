"""Shared error hierarchy and exit-code mapping.

Exit codes (design: "Exit Codes"):
    0  success, no findings, no failed targets
    1  scan completed with at least one finding
    2  usage or configuration error
    3  runtime error (API, rule validation, missing optional SDK, failed targets)
"""

from __future__ import annotations

import importlib
from enum import IntEnum
from types import ModuleType


class ExitCode(IntEnum):
    OK = 0
    FINDINGS = 1
    USAGE = 2
    RUNTIME = 3


class SentinelError(Exception):
    """Base class for all CVE_Sentinel errors."""

    exit_code: ExitCode = ExitCode.RUNTIME


class UsageError(SentinelError):
    """Invalid CLI usage or configuration (exit code 2)."""

    exit_code = ExitCode.USAGE


class RuntimeSentinelError(SentinelError):
    """Runtime failure such as API, validation, or scanner errors (exit code 3)."""

    exit_code = ExitCode.RUNTIME


#: Optional dependency group -> install hint is derived from the group name.
EXTRA_GROUPS = ("aws", "azure", "gcp", "k8s", "ssh", "winrm")


class MissingExtraError(RuntimeSentinelError):
    """An optional dependency group (cloud SDK) is not installed."""

    def __init__(self, group: str, module: str | None = None) -> None:
        self.group = group
        self.module = module
        self.install_command = f"pip install cve-sentinel[{group}]"
        detail = f" (missing module '{module}')" if module else ""
        super().__init__(
            f"Optional dependency group '{group}' is not installed{detail}. "
            f"Install it with: {self.install_command}"
        )


def exit_code_for(exc: BaseException) -> int:
    """Map an exception to a process exit code."""
    if isinstance(exc, SentinelError):
        return int(exc.exit_code)
    return int(ExitCode.RUNTIME)


def lazy_import(module: str, extra: str) -> ModuleType:
    """Import an optional-dependency module on demand.

    Raises MissingExtraError(extra) when the module (or its top-level
    package) is not installed. ImportErrors raised from inside an installed
    package are re-raised unchanged.
    """
    try:
        return importlib.import_module(module)
    except ModuleNotFoundError as exc:
        top = module.split(".")[0]
        missing = (exc.name or "").split(".")[0]
        if missing == top:
            raise MissingExtraError(extra, module) from exc
        raise
