"""Structured JSON logging with credential redaction (Req 23.5)."""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from typing import IO

from cve_sentinel.scan.redactor import REDACTED, Redactor, redact

__all__ = ["LOG_LEVELS", "REDACTED", "RedactingFilter", "JsonFormatter", "configure_logging", "redact"]

RedactingFilter = Redactor

LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")

class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = record.exc_text or redact(self.formatException(record.exc_info))
        return json.dumps(payload, sort_keys=True)


def configure_logging(
    level: str = "INFO",
    stream: IO[str] | None = None,
    secrets: tuple[str, ...] = (),
) -> logging.Logger:
    """Configure the 'cve_sentinel' logger to emit JSON lines to stderr."""
    level = level.upper()
    if level not in LOG_LEVELS:
        raise ValueError(f"invalid log level: {level}")
    logger = logging.getLogger("cve_sentinel")
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setFormatter(JsonFormatter())
    handler.addFilter(Redactor(secrets, include_env=True))
    logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False
    return logger
