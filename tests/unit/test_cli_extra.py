"""Extra CLI unit tests (Task 17.4; Requirements 20.4, 20.5, 20.7, 19.6, 19.7, 3.8).

Covers: --help for every command, usage errors, dry-run without network, config
precedence through CLI flags, missing-extra message, end-to-end exit codes through
CliRunner with injected fakes, output format selection, cache clear, packs validate.
"""
from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cve_sentinel.cli import app, pipeline
from cve_sentinel.cli.pipeline import Dependencies
from cve_sentinel.cve.cache import JsonFileCache
from cve_sentinel.errors import MissingExtraError
from cve_sentinel.scan import ScanOutcome
from tests.unit.test_pipeline import (
    CVE, ExplodingTransport, FakeScanner, FakeTransport, NullSleeper, widget,
)

runner = CliRunner()
NOW = datetime(2026, 1, 1, tzinfo=UTC)


def inject(monkeypatch, scanners=(), transport=None) -> Dependencies:
    """Make the CLI-built pipeline use offline fakes."""
    deps = Dependencies(transport=transport or FakeTransport(),
                        scanners={s.kind: s for s in scanners},
                        sleeper=NullSleeper(), now=lambda: NOW, env={})
    monkeypatch.setattr(pipeline, "build_default_dependencies", lambda cfg=None, env=None: deps)
    return deps


@pytest.fixture
def base(tmp_path):
    """Global flags isolating cache and (via --output-dir) reports in tmp_path."""
    return ["--cache-backend", "json", "--cache-path", str(tmp_path / "cache")]


# -- help ----------------------------------------------------------------------------
ALL_COMMANDS = [
    ["version"], ["fetch"], ["scan"], ["rules"], ["remediate"],
    ["cache"], ["cache", "clear"], ["packs"], ["packs", "list"],
    ["packs", "validate"], ["config"], ["config", "schema"],
]


@pytest.mark.parametrize("argv", ALL_COMMANDS, ids=lambda a: " ".join(a))
def test_help_for_every_command(argv):
    r = runner.invoke(app, [*argv, "--help"])
    assert r.exit_code == 0, r.output
    assert "Usage" in r.output and "--help" in r.output


def test_root_help_lists_log_level_values_and_exit_codes():
    r = runner.invoke(app, ["--help"])
    assert r.exit_code == 0
    for w in ("--log-level", "DEBUG", "ERROR", "--config", "--cache-backend", "--pack-dir"):
        assert w in r.output


def test_no_args_shows_help():
    r = runner.invoke(app, [])
    assert "Usage" in r.output and "scan" in r.output


@pytest.mark.parametrize("argv", [["cache"], ["packs"], ["config"]])
def test_group_without_subcommand_shows_help(argv):
    assert "Usage" in runner.invoke(app, argv).output


# -- usage errors --------------------------------------------------------------------
def test_unknown_command_and_option_are_usage_errors():
    assert runner.invoke(app, ["bogus"]).exit_code == 2
    assert runner.invoke(app, ["fetch", "--cve-id", CVE, "--nope"]).exit_code == 2


def test_packs_validate_missing_argument_is_usage_error():
    assert runner.invoke(app, ["packs", "validate"]).exit_code == 2


def test_cve_id_missing_value_is_usage_error():
    r = runner.invoke(app, ["fetch", "--cve-id"])
    assert r.exit_code == 2


def test_invalid_cache_backend_and_non_positive_concurrency():
    assert runner.invoke(app, ["--cache-backend", "redis", "version"]).exit_code == 2
    assert runner.invoke(app, ["--concurrency", "0", "version"]).exit_code == 2
    assert runner.invoke(app, ["--cache-ttl-hours", "-1", "version"]).exit_code == 2


def test_rules_and_scan_validate_cve_id_before_running(monkeypatch):
    inject(monkeypatch, [], ExplodingTransport())
    assert runner.invoke(app, ["rules", "--cve-id", "nope"]).exit_code == 2
    assert runner.invoke(app, ["scan", "--cve-id", "nope", "-t", "local"]).exit_code == 2
    assert runner.invoke(app, ["packs", "list", "--cve-id", "nope"]).exit_code == 2
    assert runner.invoke(app, ["cache", "clear", "--cve-id", "nope"]).exit_code == 2


def test_remediate_missing_cve_id_names_option():
    r = runner.invoke(app, ["remediate"])
    assert r.exit_code == 2 and "--cve-id" in r.output


# -- dry run -------------------------------------------------------------------------
def test_dry_run_end_to_end_no_network_no_scan(monkeypatch, base, tmp_path):
    scanner = FakeScanner("local", RuntimeError("must not scan"))
    inject(monkeypatch, [scanner], ExplodingTransport())
    r = runner.invoke(app, [*base, "scan", "--cve-id", CVE, "-t", "local", "-t", "path:/srv/app",
                            "--dry-run", "-f", "sarif"])
    assert r.exit_code == 0, r.output
    assert "Dry run" in r.output and "path:/srv/app" in r.output
    assert "FakeScanner" in r.output and "sarif" in r.output
    assert scanner.calls == 0
    assert not (tmp_path / "cache").exists() or not any((tmp_path / "cache").iterdir())


def test_dry_run_with_default_dependencies_makes_no_network(monkeypatch, base):
    # Real default dependencies: the lazy transport must never be touched.
    from cve_sentinel.cve import client

    def boom(*a, **k):  # pragma: no cover - must not run
        raise AssertionError("HttpxTransport constructed")

    monkeypatch.setattr(client, "HttpxTransport", boom)
    r = runner.invoke(app, [*base, "scan", "--cve-id", CVE, "-t", "image:./a.tar", "-t", "k8s", "--dry-run"])
    assert r.exit_code == 0, r.output
    assert "ImageScanner" in r.output and "K8sScanner" in r.output


def test_dry_run_shows_default_report_formats_from_config(monkeypatch, base, tmp_path):
    inject(monkeypatch, [], ExplodingTransport())
    cfg = tmp_path / "c.yaml"
    cfg.write_text("report:\n  formats: [html]\n")
    r = runner.invoke(app, ["--config", str(cfg), *base, "scan", "--cve-id", CVE, "-t", "local", "--dry-run"])
    assert r.exit_code == 0 and "report formats: html" in r.output


# -- config precedence via CLI flags -------------------------------------------------
def _fetch_cfg(monkeypatch, args, env=None):
    seen = {}
    monkeypatch.setattr(pipeline, "fetch", lambda cfg, req: seen.update(cfg=cfg) or 0)
    for k, v in (env or {}).items():
        monkeypatch.setenv(k, v)
    r = runner.invoke(app, [*args, "fetch", "--cve-id", CVE])
    assert r.exit_code == 0, r.output
    return seen["cfg"]


def test_cli_flags_override_env_and_file(monkeypatch, tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("api:\n  base_url: https://file.example\ncache:\n  backend: sqlite\n  ttl_hours: 1\n")
    cfg = _fetch_cfg(
        monkeypatch,
        ["--config", str(f), "--api-base-url", "https://cli.example", "--cache-backend", "json",
         "--cache-path", str(tmp_path / "p"), "--cache-ttl-hours", "99", "--pack-dir", str(tmp_path / "d1"),
         "--pack-dir", str(tmp_path / "d2")],
        {"CVE_SENTINEL_API__BASE_URL": "https://env.example", "CVE_SENTINEL_CACHE__TTL_HOURS": "5"},
    )
    assert str(cfg.api.base_url).startswith("https://cli.example")
    assert cfg.cache.backend == "json" and cfg.cache.ttl_hours == 99
    assert str(cfg.cache.path) == str(tmp_path / "p")
    assert [str(d) for d in cfg.packs.directories] == [str(tmp_path / "d1"), str(tmp_path / "d2")]


def test_env_overrides_file_when_no_flag(monkeypatch, tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("api:\n  base_url: https://file.example\n")
    cfg = _fetch_cfg(monkeypatch, ["--config", str(f)], {"CVE_SENTINEL_API__BASE_URL": "https://env.example"})
    assert str(cfg.api.base_url).startswith("https://env.example")


def test_config_path_from_env_var(monkeypatch, tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("scan:\n  concurrency: 4\n")
    cfg = _fetch_cfg(monkeypatch, [], {"CVE_SENTINEL_CONFIG": str(f)})
    assert cfg.scan.concurrency == 4


def test_scan_output_dir_and_aws_region_flags_reach_config(monkeypatch, tmp_path):
    seen = {}
    monkeypatch.setattr(pipeline, "scan", lambda cfg, req: seen.update(cfg=cfg) or 0)
    r = runner.invoke(app, ["scan", "--cve-id", CVE, "-t", "local", "--output-dir", str(tmp_path / "o"),
                            "--aws-region", "eu-west-1", "--aws-region", "us-east-2"])
    assert r.exit_code == 0, r.output
    assert str(seen["cfg"].report.output_dir) == str(tmp_path / "o")
    assert seen["cfg"].cloud.aws_regions == ["eu-west-1", "us-east-2"]


def test_invalid_config_value_exit_2(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("scan:\n  concurrency: -3\n")
    assert runner.invoke(app, ["--config", str(f), "fetch", "--cve-id", CVE]).exit_code == 2


# -- exit codes end to end -----------------------------------------------------------
def _scan(monkeypatch, base, tmp_path, scanners, extra=()):
    inject(monkeypatch, scanners)
    return runner.invoke(app, [*base, "scan", "--cve-id", CVE, "--output-dir", str(tmp_path / "out"), *extra])


def test_e2e_findings_exit_1(monkeypatch, base, tmp_path):
    s = FakeScanner("local", ScanOutcome("scanned", [widget("1.2.0")]))
    r = _scan(monkeypatch, base, tmp_path, [s], ["-t", "local", "-f", "json"])
    assert r.exit_code == 1, r.output
    assert "1 finding(s)" in r.output


def test_e2e_clean_exit_0(monkeypatch, base, tmp_path):
    s = FakeScanner("local", ScanOutcome("scanned", [widget("2.0.0")]))
    r = _scan(monkeypatch, base, tmp_path, [s], ["-t", "local", "-f", "json"])
    assert r.exit_code == 0, r.output
    assert "0 finding(s)" in r.output


def test_e2e_failed_target_exit_3(monkeypatch, base, tmp_path):
    s = FakeScanner("local", RuntimeError("boom"))
    r = _scan(monkeypatch, base, tmp_path, [s], ["-t", "local", "-f", "json"])
    assert r.exit_code == 3, r.output
    assert "1 failed target(s)" in r.output


def test_e2e_missing_extra_message_and_exit_3(monkeypatch, base, tmp_path):
    s = FakeScanner("aws-ec2", MissingExtraError("aws", "boto3"))
    r = _scan(monkeypatch, base, tmp_path, [s], ["-t", "aws-ec2:i-0abc", "-f", "json"])
    assert r.exit_code == 3, r.output
    assert "pip install cve-sentinel[aws]" in r.output


def test_e2e_unknown_cve_exit_3(monkeypatch, base, tmp_path):
    inject(monkeypatch, [], FakeTransport(status=404))
    r = runner.invoke(app, [*base, "fetch", "--cve-id", CVE])
    assert r.exit_code == 3 and "error:" in r.output


def test_e2e_fetch_prints_record_exit_0(monkeypatch, base):
    inject(monkeypatch)
    r = runner.invoke(app, [*base, "fetch", "--cve-id", CVE])
    assert r.exit_code == 0 and CVE in r.output


def test_e2e_fetch_output_file(monkeypatch, base, tmp_path):
    inject(monkeypatch)
    out = tmp_path / "x" / "rec.json"
    r = runner.invoke(app, [*base, "fetch", "--cve-id", CVE, "-o", str(out)])
    assert r.exit_code == 0 and CVE in out.read_text()


def test_e2e_remediate_exit_codes(monkeypatch, base):
    inject(monkeypatch, [FakeScanner("local", ScanOutcome("scanned", [widget("1.2.0")]))])
    assert runner.invoke(app, [*base, "remediate", "--cve-id", CVE]).exit_code == 0
    r = runner.invoke(app, [*base, "remediate", "--cve-id", CVE, "-t", "local"])
    assert r.exit_code == 0 and "widget 1.2.0" in r.output
    inject(monkeypatch, [FakeScanner("local", RuntimeError("x"))])
    assert runner.invoke(app, [*base, "remediate", "--cve-id", CVE, "-t", "local"]).exit_code == 3


def test_e2e_rules_writes_files(monkeypatch, base, tmp_path):
    inject(monkeypatch)
    out = tmp_path / "rules"
    r = runner.invoke(app, [*base, "rules", "--cve-id", CVE, "--format", "yara", "--output-dir", str(out)])
    assert r.exit_code == 0, r.output
    assert any(out.iterdir())


# -- output format selection ---------------------------------------------------------
@pytest.mark.parametrize(
    "flags,suffixes",
    [
        (["-f", "json"], {".json"}),
        (["-f", "sarif"], {".sarif"}),
        (["-f", "html"], {".html"}),
        (["-f", "json", "-f", "html"], {".json", ".html"}),
    ],
)
def test_output_format_selection_writes_only_requested(monkeypatch, base, tmp_path, flags, suffixes):
    s = FakeScanner("local", ScanOutcome("scanned", [widget("2.0.0")]))
    r = _scan(monkeypatch, base, tmp_path, [s], ["-t", "local", *flags])
    assert r.exit_code == 0, r.output
    written = {p.suffix for p in (tmp_path / "out").iterdir()}
    assert written == suffixes


def test_default_output_format_comes_from_config(monkeypatch, base, tmp_path):
    cfg = tmp_path / "c.yaml"
    cfg.write_text("report:\n  formats: [html]\n")
    s = FakeScanner("local", ScanOutcome("scanned", [widget("2.0.0")]))
    inject(monkeypatch, [s])
    r = runner.invoke(app, ["--config", str(cfg), *base, "scan", "--cve-id", CVE, "-t", "local",
                            "--output-dir", str(tmp_path / "out")])
    assert r.exit_code == 0, r.output
    assert {p.suffix for p in (tmp_path / "out").iterdir()} == {".html"}


def test_output_format_is_case_insensitive_and_rejects_unknown(monkeypatch, base, tmp_path):
    s = FakeScanner("local", ScanOutcome("scanned", [widget("2.0.0")]))
    assert _scan(monkeypatch, base, tmp_path, [s], ["-t", "local", "-f", "JSON"]).exit_code == 0
    assert _scan(monkeypatch, base, tmp_path, [s], ["-t", "local", "-f", "xml"]).exit_code == 2


# -- cache clear ---------------------------------------------------------------------
def _seeded(tmp_path, *ids):
    d = tmp_path / "cache"
    c = JsonFileCache(d)
    for i in ids:
        c.put(i, {"a": 1}, NOW)
    return d, c


def test_cache_clear_one_leaves_others(tmp_path):
    d, c = _seeded(tmp_path, CVE, "CVE-2023-0001")
    r = runner.invoke(app, ["--cache-backend", "json", "--cache-path", str(d), "cache", "clear", "--cve-id", CVE])
    assert r.exit_code == 0 and "Removed 1 cache entry" in r.output
    assert c.get(CVE) is None and c.get("CVE-2023-0001") is not None


def test_cache_clear_all(tmp_path):
    d, c = _seeded(tmp_path, CVE, "CVE-2023-0001")
    r = runner.invoke(app, ["--cache-backend", "json", "--cache-path", str(d), "cache", "clear", "--all"])
    assert r.exit_code == 0 and "Removed 2 cache entries" in r.output
    assert c.get(CVE) is None and c.get("CVE-2023-0001") is None


def test_cache_clear_absent_entry_reports_zero(tmp_path):
    d, _ = _seeded(tmp_path)
    r = runner.invoke(app, ["--cache-backend", "json", "--cache-path", str(d), "cache", "clear", "--cve-id", CVE])
    assert r.exit_code == 0 and "Removed 0 cache entries" in r.output


def test_cache_clear_sqlite_default_backend(tmp_path):
    r = runner.invoke(app, ["--cache-path", str(tmp_path / "sq"), "cache", "clear", "--all"])
    assert r.exit_code == 0 and "Removed 0" in r.output


def test_cache_clear_without_scope_message():
    r = runner.invoke(app, ["cache", "clear"])
    assert r.exit_code == 2 and "--cve-id" in r.output and "--all" in r.output


# -- packs ---------------------------------------------------------------------------
BUILTIN = Path(pipeline.__file__).parents[1] / "packs" / "builtin"


def test_packs_list_no_filter_lists_builtin():
    r = runner.invoke(app, ["packs", "list"])
    assert r.exit_code == 0 and "builtin:" in r.output


def test_packs_list_unknown_cve_reports_none():
    r = runner.invoke(app, ["packs", "list", "--cve-id", "CVE-1999-0001"])
    assert r.exit_code == 0 and "No Detection Packs found" in r.output


def test_packs_list_includes_configured_dir(tmp_path):
    src = next(BUILTIN.rglob("pack.yaml"))
    d = tmp_path / "mypacks"
    d.mkdir()
    (d / "copy.yaml").write_text(src.read_text())
    r = runner.invoke(app, ["--pack-dir", str(d), "packs", "list"])
    assert r.exit_code == 0 and "configured:" in r.output


def test_packs_validate_valid_prints_ok():
    r = runner.invoke(app, ["packs", "validate", str(next(BUILTIN.rglob("pack.yaml")))])
    assert r.exit_code == 0 and r.output.startswith("OK:")


def test_packs_validate_invalid_exit_3_prints_invalid(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("name: 1\n")
    r = runner.invoke(app, ["packs", "validate", str(bad)])
    assert r.exit_code == 3 and "INVALID" in r.output


def test_packs_validate_malformed_yaml_exit_3(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("a: [unclosed\n")
    assert runner.invoke(app, ["packs", "validate", str(bad)]).exit_code == 3


def test_packs_validate_missing_file_exit_2(tmp_path):
    r = runner.invoke(app, ["packs", "validate", str(tmp_path / "none.yaml")])
    assert r.exit_code == 2 and "not found" in r.output


# -- config schema -------------------------------------------------------------------
def test_config_schema_output_file(tmp_path):
    out = tmp_path / "s.json"
    r = runner.invoke(app, ["config", "schema", "-o", str(out)])
    assert r.exit_code == 0 and '"properties"' in out.read_text()
