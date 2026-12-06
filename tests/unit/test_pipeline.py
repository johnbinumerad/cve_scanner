"""Offline tests for the wired CLI pipeline (Task 17.2): fakes for transport and scanners."""
from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from pathlib import Path

import pytest

from cve_sentinel.cli import pipeline
from cve_sentinel.cli.pipeline import (
    Dependencies, FetchRequest, RemediateRequest, RulesRequest, ScanRequest,
    build_default_dependencies, default_scanners,
)
from cve_sentinel.cli.targets import TARGET_KINDS, parse_target
from cve_sentinel.config.model import ConfigModel
from cve_sentinel.cve.client import CVENotFound, TransportResponse
from cve_sentinel.cve.cache import JsonFileCache, SqliteCache
from cve_sentinel.errors import ExitCode, MissingExtraError
from cve_sentinel.model.inventory import InventoryItem
from cve_sentinel.scan import ScanOutcome
from tests.unit.test_normalizer import make_record

CVE = "CVE-2024-12345"
NOW = datetime(2026, 1, 1, tzinfo=UTC)


def record() -> dict:
    """Schema-valid record with strict 3-part semver bounds: widget [1.0.0, 1.5.0)."""
    rec = make_record()
    vs = rec["containers"]["cna"]["affected"][0]["versions"]
    vs[0].update(version="1.0.0", lessThan="1.5.0")
    vs[1]["version"] = "1.5.0"
    return rec


class FakeTransport:
    def __init__(self, status: int = 200, rec: dict | None = None) -> None:
        self.status = status
        self.body = json.dumps(rec if rec is not None else record()).encode()
        self.calls = 0

    def get(self, url, headers, timeout):
        self.calls += 1
        return TransportResponse(self.status, {}, self.body)


class ExplodingTransport:
    def get(self, url, headers, timeout):  # pragma: no cover - must never run
        raise AssertionError("network call made")


class FakeScanner:
    def __init__(self, kind: str, outcome: ScanOutcome | Exception) -> None:
        self.kind = kind
        self.outcome = outcome
        self.calls = 0

    def scan(self, target, ctx):
        self.calls += 1
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


def widget(version: str) -> InventoryItem:
    return InventoryItem(name="widget", version=version, purl=f"pkg:npm/widget@{version}",
                         location="/app/package-lock.json")


class NullSleeper:
    def sleep(self, seconds: float) -> None:
        pass


@pytest.fixture
def cfg(tmp_path):
    return ConfigModel.model_validate({
        "cache": {"path": str(tmp_path / "cache")},
        "report": {"output_dir": str(tmp_path / "out"), "formats": ["json"]},
    })


def deps_for(scanners=(), transport=None) -> Dependencies:
    return Dependencies(transport=transport or FakeTransport(),
                        scanners={s.kind: s for s in scanners},
                        sleeper=NullSleeper(), now=lambda: NOW, env={})


def req(targets, **kw) -> ScanRequest:
    return ScanRequest(CVE, [parse_target(t) for t in targets], **kw)


# -- exit codes ------------------------------------------------------------------
def test_scan_with_findings_exits_1_and_writes_report(cfg, tmp_path):
    scanner = FakeScanner("local", ScanOutcome("scanned", [widget("1.2.0")]))
    code = pipeline.scan(cfg, req(["local"]), deps_for([scanner]))
    assert code == ExitCode.FINDINGS
    data = json.loads((tmp_path / "out" / "report.json").read_text())
    assert data["findings"][0]["item_name"] == "widget"
    # remediation attached (no fix on the same release line in this record -> no-fix text)
    assert data["findings"][0]["remediation"]["fix_available"] is False


def test_scan_clean_exits_0(cfg):
    scanner = FakeScanner("local", ScanOutcome("scanned", [widget("2.0.0")]))
    assert pipeline.scan(cfg, req(["local"]), deps_for([scanner])) == ExitCode.OK


def test_failed_target_without_findings_exits_3(cfg):
    scanner = FakeScanner("local", RuntimeError("boom"))
    assert pipeline.scan(cfg, req(["local"]), deps_for([scanner])) == ExitCode.RUNTIME


def test_findings_take_precedence_over_failed_targets(cfg):
    good = FakeScanner("local", ScanOutcome("scanned", [widget("1.0.0")]))
    bad = FakeScanner("path", RuntimeError("boom"))
    assert pipeline.scan(cfg, req(["local", "path:/x"]), deps_for([good, bad])) == ExitCode.FINDINGS


def test_missing_extra_prints_install_hint_and_exits_3(cfg, capsys):
    scanner = FakeScanner("aws-ec2", MissingExtraError("aws", "boto3"))
    code = pipeline.scan(cfg, req(["aws-ec2:i-0abc"]), deps_for([scanner]))
    assert code == ExitCode.RUNTIME
    assert "pip install cve-sentinel[aws]" in capsys.readouterr().err


def test_unregistered_kind_is_failed_target(cfg):
    assert pipeline.scan(cfg, req(["local"]), deps_for([])) == ExitCode.RUNTIME


def test_api_not_found_raises_runtime_error(cfg):
    with pytest.raises(CVENotFound):
        pipeline.scan(cfg, req(["local"]), deps_for([], FakeTransport(status=404)))


# -- dry run ---------------------------------------------------------------------
def test_dry_run_lists_plan_without_network_or_scans(cfg, capsys):
    scanner = FakeScanner("local", RuntimeError("must not scan"))
    deps = deps_for([scanner], ExplodingTransport())
    code = pipeline.scan(cfg, req(["local", "path:/srv/app"], dry_run=True), deps)
    out = capsys.readouterr().out
    assert code == ExitCode.OK
    assert "local" in out and "path:/srv/app" in out and "FakeScanner" in out
    assert scanner.calls == 0


def test_dry_run_with_default_dependencies_makes_no_calls(cfg, capsys):
    code = pipeline.scan(cfg, req(["image:./app.tar", "k8s"], dry_run=True))
    out = capsys.readouterr().out
    assert code == ExitCode.OK
    assert "ImageScanner" in out and "K8sScanner" in out


# -- fetch -----------------------------------------------------------------------
def test_fetch_prints_record_and_uses_cache(cfg, capsys):
    transport = FakeTransport()
    deps = deps_for(transport=transport)
    assert pipeline.fetch(cfg, FetchRequest(CVE), deps) == 0
    assert json.loads(capsys.readouterr().out)["cveMetadata"]["cveId"] == CVE
    pipeline.fetch(cfg, FetchRequest(CVE), deps)
    assert transport.calls == 1  # second call served from cache
    pipeline.fetch(cfg, FetchRequest(CVE, refresh=True), deps)
    assert transport.calls == 2


def test_fetch_output_file(cfg, tmp_path):
    out = tmp_path / "rec" / "r.json"
    assert pipeline.fetch(cfg, FetchRequest(CVE, output=out), deps_for()) == 0
    assert json.loads(out.read_text())["cveMetadata"]["cveId"] == CVE


# -- rules -----------------------------------------------------------------------
def test_rules_writes_files_without_pack(cfg, tmp_path, capsys):
    out_dir = tmp_path / "rules"
    code = pipeline.rules(cfg, RulesRequest(CVE, ["yara", "osquery"], out_dir), deps_for())
    assert code == 0
    names = {p.suffix for p in out_dir.iterdir()}
    assert names <= {".yar", ".sql"} and names
    assert "no behavioral rules available" in capsys.readouterr().err


def test_rules_validation_failure_exits_3(cfg, tmp_path, monkeypatch, capsys):
    import cve_sentinel.rules as rules_pkg
    from cve_sentinel.rules.generator import RuleValidationFailure, ValidatedGeneration
    from cve_sentinel.rules import RuleFormat

    def failing(*a, **k):
        return ValidatedGeneration([], [RuleValidationFailure("rid-1", "n", RuleFormat.YARA, "bad syntax")], [])

    monkeypatch.setattr(rules_pkg, "generate_validated", failing)
    code = pipeline.rules(cfg, RulesRequest(CVE, None, tmp_path / "r"), deps_for())
    assert code == ExitCode.RUNTIME
    assert "rid-1" in capsys.readouterr().err


# -- remediate -------------------------------------------------------------------
def test_remediate_with_targets_prints_text_only(cfg, capsys):
    scanner = FakeScanner("local", ScanOutcome("scanned", [widget("1.2.0")]))
    code = pipeline.remediate(cfg, RemediateRequest(CVE, [parse_target("local")]), deps_for([scanner]))
    out = capsys.readouterr().out
    assert code == 0
    assert "widget 1.2.0" in out and "No fix is available" in out


def test_remediate_without_targets_is_generic(cfg, capsys):
    assert pipeline.remediate(cfg, RemediateRequest(CVE), deps_for()) == 0
    assert "Remediation guidance" in capsys.readouterr().out


# -- registry, binary inspector, redactor, cache ---------------------------------
def test_default_registry_covers_every_target_kind():
    assert set(default_scanners()) == set(TARGET_KINDS)
    assert set(build_default_dependencies().scanners) == set(TARGET_KINDS)


def test_binary_inspector_built_from_brotli_pack():
    from cve_sentinel.packs import load
    from cve_sentinel.scan import SymbolBinaryInspector

    pack, _ = load("CVE-2026-111497")
    assert isinstance(pipeline._binary_inspector(pack), SymbolBinaryInspector)
    assert pipeline._binary_inspector(None) is None


def test_redactor_attached_to_logging_handlers():
    from cve_sentinel.log import configure_logging
    from cve_sentinel.scan.redactor import Redactor

    logger = configure_logging("INFO")
    for h in logger.handlers:
        h.filters.clear()
    pipeline._ensure_redactor({"MY_API_TOKEN": "supersecretvalue"})
    assert all(any(isinstance(f, Redactor) for f in h.filters) for h in logging.getLogger("cve_sentinel").handlers)
    configure_logging("INFO")


def test_open_cache_directory_vs_file(tmp_path):
    def mk(backend, path):
        return ConfigModel.model_validate({"cache": {"backend": backend, "path": str(path)}})

    c = pipeline.open_cache(mk("sqlite", tmp_path / "cachedir"))      # no suffix -> directory
    assert isinstance(c, SqliteCache) and (tmp_path / "cachedir" / "cve_cache.sqlite").is_file()
    c = pipeline.open_cache(mk("sqlite", tmp_path / "x.db"))          # suffix -> database file
    assert isinstance(c, SqliteCache) and (tmp_path / "x.db").is_file()
    c = pipeline.open_cache(mk("json", tmp_path / "jdir"))            # json -> directory
    assert isinstance(c, JsonFileCache) and (tmp_path / "jdir").is_dir()
