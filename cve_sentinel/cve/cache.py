"""Local CVE record cache: SQLite and one-file-per-ID JSON backends.

Freshness (age < TTL) is decided by the client, not stored here. Entries
carry the retrieval timestamp so the client can compute age.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import sqlite3
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

# Used only to keep cache keys safe as file names (no path traversal).
_SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


@dataclass(frozen=True)
class CacheEntry:
    record: dict[str, Any]
    retrieved_at: datetime


@runtime_checkable
class Cache(Protocol):
    def get(self, cve_id: str) -> CacheEntry | None: ...

    def put(self, cve_id: str, record: dict[str, Any], retrieved_at: datetime) -> None: ...

    def purge(self, cve_id: str | None) -> int:
        """Remove one entry (or all when ``None``); return the number removed."""
        ...


def _to_iso(ts: datetime) -> str:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc).isoformat()


def _from_iso(text: str) -> datetime:
    ts = datetime.fromisoformat(text)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts


class SqliteCache:
    """SQLite-backed cache with table ``cve_cache(cve_id PK, retrieved_at, record_json)``."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._path = str(path)
        if self._path != ":memory:":
            Path(self._path).parent.mkdir(parents=True, exist_ok=True)
        self._memory_conn: sqlite3.Connection | None = None
        if self._path == ":memory:":
            self._memory_conn = sqlite3.connect(":memory:", check_same_thread=False)
        with self._connect() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS cve_cache ("
                "cve_id TEXT PRIMARY KEY, "
                "retrieved_at TEXT NOT NULL, "
                "record_json TEXT NOT NULL)"
            )

    @contextlib.contextmanager
    def _connect(self):
        conn = self._memory_conn or sqlite3.connect(self._path)
        try:
            with conn:  # commit/rollback
                yield conn
        finally:
            if self._memory_conn is None:
                conn.close()

    def get(self, cve_id: str) -> CacheEntry | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT retrieved_at, record_json FROM cve_cache WHERE cve_id = ?",
                (cve_id,),
            ).fetchone()
        if row is None:
            return None
        try:
            return CacheEntry(record=json.loads(row[1]), retrieved_at=_from_iso(row[0]))
        except (ValueError, TypeError):
            return None  # corrupt entry treated as a miss

    def put(self, cve_id: str, record: dict[str, Any], retrieved_at: datetime) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO cve_cache (cve_id, retrieved_at, record_json) "
                "VALUES (?, ?, ?)",
                (cve_id, _to_iso(retrieved_at), json.dumps(record, sort_keys=True)),
            )

    def purge(self, cve_id: str | None) -> int:
        with self._connect() as conn:
            if cve_id is None:
                cur = conn.execute("DELETE FROM cve_cache")
            else:
                cur = conn.execute("DELETE FROM cve_cache WHERE cve_id = ?", (cve_id,))
            return cur.rowcount


class JsonFileCache:
    """One JSON file per CVE ID in a directory; writes are atomic (temp + rename)."""

    _SUFFIX = ".json"

    def __init__(self, directory: str | os.PathLike[str]) -> None:
        self._dir = Path(directory)
        self._dir.mkdir(parents=True, exist_ok=True)

    def _file(self, cve_id: str) -> Path:
        if not _SAFE_KEY_RE.match(cve_id):
            raise ValueError(f"invalid cache key: {cve_id!r}")
        return self._dir / f"{cve_id}{self._SUFFIX}"

    def get(self, cve_id: str) -> CacheEntry | None:
        try:
            data = json.loads(self._file(cve_id).read_text(encoding="utf-8"))
            return CacheEntry(
                record=data["record"], retrieved_at=_from_iso(data["retrieved_at"])
            )
        except (OSError, ValueError, KeyError, TypeError):
            return None  # missing or corrupt entry treated as a miss

    def put(self, cve_id: str, record: dict[str, Any], retrieved_at: datetime) -> None:
        target = self._file(cve_id)
        payload = json.dumps(
            {"retrieved_at": _to_iso(retrieved_at), "record": record}, sort_keys=True
        )
        fd, tmp = tempfile.mkstemp(dir=self._dir, prefix=".tmp-", suffix=".part")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, target)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    def purge(self, cve_id: str | None) -> int:
        if cve_id is not None:
            targets = [self._file(cve_id)]
        else:
            targets = list(self._dir.glob(f"*{self._SUFFIX}"))
        removed = 0
        for path in targets:
            try:
                path.unlink()
                removed += 1
            except FileNotFoundError:
                pass
        return removed
