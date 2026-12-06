"""JSON reporter (Req 19.1, 19.3, 19.8, 19.9, 15.8).

``to_json`` renders a ScanResult as canonical JSON with secrets scrubbed from
all string values; ``from_json`` parses it back. Redaction is idempotent and
leaves non-secret data untouched, so serialize -> parse -> serialize is stable.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from cve_sentinel.model.findings import ScanResult
from cve_sentinel.model.serialization import canonical_dumps, from_canonical_json
from cve_sentinel.scan.redactor import Redactor


def _scrub(value: Any, redactor: Redactor) -> Any:
    if isinstance(value, str):
        return redactor.redact(value)
    if isinstance(value, list):
        return [_scrub(v, redactor) for v in value]
    if isinstance(value, dict):
        # Keys are structural (field names, ids) and are left intact.
        return {k: _scrub(v, redactor) for k, v in value.items()}
    return value


def to_json(result: ScanResult, secrets: Iterable[str] = ()) -> str:
    """Serialize a scan result to canonical, secret-redacted JSON."""
    data = result.model_dump(mode="json")
    return canonical_dumps(_scrub(data, Redactor(secrets)))


def from_json(text: str) -> ScanResult:
    """Parse JSON produced by :func:`to_json` back into a ScanResult."""
    return from_canonical_json(ScanResult, text)
