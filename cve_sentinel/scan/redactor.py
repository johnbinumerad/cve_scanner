"""Credential redaction for logs and report text (Req 7.7, 23.5)."""

from __future__ import annotations

import logging
import os
import re
from collections.abc import Iterable, Mapping

REDACTED = "[REDACTED]"

_PEM_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+")
_KV_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key)\b(\s*[=:]\s*)\S+"
)
_SECRET_ENV_NAME_RE = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|access[_-]?key|credential|private[_-]?key)"
)
_MIN_SECRET_LEN = 4


def env_secret_values(env: Mapping[str, str] | None = None) -> tuple[str, ...]:
    """Collect values of credential-looking environment variables."""
    source = os.environ if env is None else env
    return tuple(
        sorted(
            {v for k, v in source.items() if v and len(v) >= _MIN_SECRET_LEN
             and _SECRET_ENV_NAME_RE.search(k)},
            key=len,
            reverse=True,
        )
    )


def redact(text: str, secrets: Iterable[str] = ()) -> str:
    """Scrub PEM private keys, bearer tokens, key=value secrets and known values."""
    # Known values first so they are removed wherever they appear.
    for value in sorted({s for s in secrets if s}, key=len, reverse=True):
        text = text.replace(value, REDACTED)
    text = _PEM_RE.sub(REDACTED, text)
    text = _BEARER_RE.sub(lambda m: f"{m.group(1)} {REDACTED}", text)
    text = _KV_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)
    return text


class Redactor(logging.Filter):
    """Logging filter scrubbing secrets from the message and its args."""

    def __init__(self, secrets: Iterable[str] = (), include_env: bool = False) -> None:
        super().__init__()
        values = list(secrets)
        if include_env:
            values.extend(env_secret_values())
        self._secrets = tuple(values)

    def redact(self, text: str) -> str:
        return redact(text, self._secrets)

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self.redact(record.getMessage())
        record.args = None
        if record.exc_info:
            # Pre-render so the formatter never emits unredacted traceback text.
            record.exc_text = self.redact(
                logging.Formatter().formatException(record.exc_info)
            )
        return True
