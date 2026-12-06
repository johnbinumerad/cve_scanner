import io
import json
import logging

import pytest
from hypothesis import settings

from cve_sentinel.errors import (
    ExitCode,
    MissingExtraError,
    SentinelError,
    UsageError,
    exit_code_for,
    lazy_import,
)
from cve_sentinel.log import configure_logging


def test_hypothesis_max_examples():
    assert settings().max_examples == 100


def test_exit_code_mapping():
    assert exit_code_for(UsageError("x")) == 2
    assert exit_code_for(SentinelError("x")) == 3
    assert exit_code_for(MissingExtraError("aws")) == 3
    assert exit_code_for(RuntimeError("x")) == 3
    assert (ExitCode.OK, ExitCode.FINDINGS) == (0, 1)


def test_lazy_import_present():
    assert lazy_import("json", "aws") is json


def test_lazy_import_missing_raises_with_install_hint():
    with pytest.raises(MissingExtraError) as ei:
        lazy_import("definitely_not_installed_sdk.sub", "gcp")
    assert ei.value.group == "gcp"
    assert "pip install cve-sentinel[gcp]" in str(ei.value)


def test_json_logging_redacts_secrets():
    buf = io.StringIO()
    logger = configure_logging("INFO", stream=buf, secrets=("hunter2",))
    logger.info("login with hunter2 token=abc123 Bearer xyz.987")
    logger.info("key -----BEGIN RSA PRIVATE KEY-----\nAAA\n-----END RSA PRIVATE KEY-----")
    lines = [json.loads(line) for line in buf.getvalue().splitlines()]
    assert all(rec["level"] == "INFO" for rec in lines)
    text = buf.getvalue()
    for leaked in ("hunter2", "abc123", "xyz.987", "AAA"):
        assert leaked not in text
    logging.getLogger("cve_sentinel").handlers.clear()
