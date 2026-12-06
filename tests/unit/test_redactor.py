import io
import logging

from cve_sentinel.log import configure_logging
from cve_sentinel.scan.redactor import REDACTED, Redactor, env_secret_values, redact

PEM = "-----BEGIN RSA PRIVATE KEY-----\nabc\ndef\n-----END RSA PRIVATE KEY-----"


def test_redact_patterns():
    out = redact(f"Authorization: Bearer abc.def-1 password=hunter2 {PEM}")
    assert "abc.def-1" not in out and "hunter2" not in out and "abc\ndef" not in out
    assert REDACTED in out


def test_redact_known_values():
    assert redact("x s3cr3tval y", ["s3cr3tval"]) == f"x {REDACTED} y"


def test_env_secret_values():
    env = {"AWS_SECRET_KEY": "topsecret", "HOME": "/home/u", "MY_TOKEN": "ab"}
    assert env_secret_values(env) == ("topsecret",)


def test_filter_scrubs_args_and_env(monkeypatch):
    monkeypatch.setenv("DB_PASSWORD", "envpw123")
    buf = io.StringIO()
    logger = configure_logging("INFO", stream=buf)
    logger.info("connect %s using %s", "envpw123", "Bearer tok123")
    assert "envpw123" not in buf.getvalue() and "tok123" not in buf.getvalue()


def test_filter_scrubs_exception_text():
    buf = io.StringIO()
    logger = configure_logging("INFO", stream=buf, secrets=("hunter2",))
    try:
        raise ValueError("bad hunter2")
    except ValueError:
        logger.exception("failed")
    assert "hunter2" not in buf.getvalue()


def test_redactor_filter_returns_true():
    rec = logging.LogRecord("n", logging.INFO, "f", 1, "token=abc", None, None)
    assert Redactor().filter(rec) is True
    assert "abc" not in rec.msg
