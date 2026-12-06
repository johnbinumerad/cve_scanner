"""Report writer (Req 19.1, 19.2).

``write`` renders the requested formats into ``out_dir`` using atomic
(temp file + rename) writes. A failure in one format does not prevent the
others from being written; failures are reported together afterwards.
"""
from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Callable, Iterable
from pathlib import Path

from cve_sentinel.errors import RuntimeSentinelError, UsageError
from cve_sentinel.model.findings import ScanResult
from cve_sentinel.report.html_report import to_html
from cve_sentinel.report.json_report import to_json
from cve_sentinel.report.sarif_report import to_sarif

FORMAT_FILES = {"json": "report.json", "sarif": "report.sarif", "html": "report.html"}


class ReportWriteError(RuntimeSentinelError):
    """One or more report formats failed; ``written`` lists those that succeeded."""

    def __init__(self, failures: dict[str, str], written: list[Path]) -> None:
        self.failures = failures
        self.written = written
        detail = "; ".join(f"{fmt}: {msg}" for fmt, msg in failures.items())
        ok = ", ".join(str(p) for p in written) or "none"
        super().__init__(f"Failed to write report format(s) [{detail}]. Written: {ok}")


def _atomic_write(path: Path, text: str) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write(
    result: ScanResult,
    formats: Iterable[str],
    out_dir: str | Path,
    secrets: Iterable[str] = (),
) -> list[Path]:
    """Write the requested formats into ``out_dir``; return the paths written."""
    requested = list(dict.fromkeys(f.lower() for f in formats))
    unknown = [f for f in requested if f not in FORMAT_FILES]
    if unknown:
        raise UsageError(
            f"Unknown output format(s): {', '.join(unknown)}. "
            f"Valid: {', '.join(FORMAT_FILES)}"
        )
    secrets = tuple(secrets)
    renderers: dict[str, Callable[[], str]] = {
        "json": lambda: to_json(result, secrets),
        "sarif": lambda: json.dumps(to_sarif(result, secrets), indent=2, sort_keys=True),
        "html": lambda: to_html(result, secrets),
    }
    out = Path(out_dir)
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ReportWriteError({f: f"cannot create {out}: {exc}" for f in requested}, []) from exc
    written: list[Path] = []
    failures: dict[str, str] = {}
    for fmt in requested:
        try:
            path = out / FORMAT_FILES[fmt]
            _atomic_write(path, renderers[fmt]())
            written.append(path)
        except Exception as exc:  # noqa: BLE001 - reported per format
            failures[fmt] = f"{type(exc).__name__}: {exc}"
    if failures:
        raise ReportWriteError(failures, written)
    return written
