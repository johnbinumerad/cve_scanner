"""Property test for CLI exit codes (Requirements 19.6, 19.7, 23.7)."""
from __future__ import annotations

import tempfile
from datetime import UTC, datetime
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from typer.testing import CliRunner

from cve_sentinel.cli import pipeline
from cve_sentinel.cli.app import app
from cve_sentinel.cli.pipeline import Dependencies, ScanRequest
from cve_sentinel.cli.targets import parse_target
from cve_sentinel.config.model import ConfigModel
from cve_sentinel.cve.client import CVENotFound
from cve_sentinel.errors import (
    ExitCode, MissingExtraError, RuntimeSentinelError, UsageError, exit_code_for,
)
from cve_sentinel.model.inventory import InventoryItem
from cve_sentinel.scan import ScanOutcome
from tests.unit.test_pipeline import FakeTransport, NullSleeper

CVE = "CVE-2024-12345"
NOW = datetime(2026, 1, 1, tzinfo=UTC)

# One target spec per scanner kind, so each kind gets exactly one fake outcome.
_TARGET_SPECS = {"local": "local", "path": "path:/x", "image": "image:./a.tar", "k8s": "k8s"}

# Outcome kinds: clean scan, affected scan, scanner crash, missing optional SDK.
_OUTCOMES = ("clean", "affected", "crash", "missing_extra")


class _Fake:
    def __init__(self, kind: str, outcome: str) -> None:
        self.kind = kind
        self.outcome = outcome

    def scan(self, target, ctx):
        if self.outcome == "crash":
            raise RuntimeError("boom")
        if self.outcome == "missing_extra":
            raise MissingExtraError("aws", "boto3")
        version = "1.2.0" if self.outcome == "affected" else "2.0.0"  # affected range [1.0.0, 1.5.0)
        return ScanOutcome("scanned", [InventoryItem(
            name="widget", version=version, purl=f"pkg:npm/widget@{version}",
            location="/app/package-lock.json")])


def _expected(outcomes: list[str]) -> int:
    if "affected" in outcomes:
        return int(ExitCode.FINDINGS)
    if "crash" in outcomes or "missing_extra" in outcomes:
        return int(ExitCode.RUNTIME)
    return int(ExitCode.OK)


# Feature: cve-sentinel, Property 29: Exit code reflects scan outcome
# **Validates: Requirements 19.6, 19.7, 23.7**
@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.dictionaries(st.sampled_from(sorted(_TARGET_SPECS)), st.sampled_from(_OUTCOMES), min_size=1))
def test_scan_exit_code_reflects_outcome(per_kind):
    with tempfile.TemporaryDirectory() as tmp:
        cfg = ConfigModel.model_validate({
            "cache": {"path": str(Path(tmp) / "cache")},
            "report": {"output_dir": str(Path(tmp) / "out"), "formats": ["json"]},
        })
        deps = Dependencies(transport=FakeTransport(),
                            scanners={k: _Fake(k, o) for k, o in per_kind.items()},
                            sleeper=NullSleeper(), now=lambda: NOW, env={})
        targets = [parse_target(_TARGET_SPECS[k]) for k in per_kind]
        code = pipeline.scan(cfg, ScanRequest(CVE, targets), deps)
    assert code == _expected(list(per_kind.values()))


# Feature: cve-sentinel, Property 29: Exit code reflects scan outcome
# **Validates: Requirements 19.6, 19.7, 23.7**
@settings(max_examples=30, deadline=None)
@given(st.sampled_from([UsageError, RuntimeSentinelError, CVENotFound]),
       st.text(max_size=20))
def test_error_exit_codes_are_2_for_usage_and_3_for_runtime(exc_type, msg):
    try:
        exc = exc_type(msg)
    except TypeError:
        exc = exc_type(CVE)
    expected = ExitCode.USAGE if isinstance(exc, UsageError) else ExitCode.RUNTIME
    assert exit_code_for(exc) == int(expected)
    assert exit_code_for(ValueError(msg)) == int(ExitCode.RUNTIME)


# Feature: cve-sentinel, Property 29: Exit code reflects scan outcome
# **Validates: Requirements 19.6, 19.7, 23.7**
@settings(max_examples=30, deadline=None)
@given(st.text(alphabet=st.characters(codec="ascii", exclude_characters="\x00"), max_size=20)
       .filter(lambda s: not s.startswith("CVE-")))
def test_cli_usage_errors_exit_2(bad_id):
    runner = CliRunner()
    # invalid CVE id -> usage error
    assert runner.invoke(app, ["scan", "--cve-id", bad_id, "--target", "local"]).exit_code == 2
    # valid id but no target -> usage error
    assert runner.invoke(app, ["scan", "--cve-id", CVE]).exit_code == 2
