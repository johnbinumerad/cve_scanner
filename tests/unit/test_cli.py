"""Unit tests for the Typer CLI layer (Requirements 20.1-20.7, 3.8)."""
from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from cve_sentinel import __version__
from cve_sentinel.cli import app, pipeline
from cve_sentinel.cli.targets import TARGET_KINDS, parse_target
from cve_sentinel.errors import RuntimeSentinelError, UsageError

runner = CliRunner()
CVE = "CVE-2026-111497"


@pytest.fixture
def calls(monkeypatch):
    """Replace the pipeline entry points with recorders returning exit code 0."""
    seen: dict[str, tuple] = {}

    def rec(name, code=0):
        def fn(cfg, req):
            seen[name] = (cfg, req)
            return code
        return fn

    for n in ("fetch", "scan", "rules", "remediate"):
        monkeypatch.setattr(pipeline, n, rec(n))
    monkeypatch.setattr(pipeline, "cache_clear", lambda cfg, cid: seen.update(cache=(cfg, cid)) or 0)
    monkeypatch.setattr(pipeline, "packs_list", lambda cfg, cid: seen.update(packs=(cfg, cid)) or 0)
    return seen


def test_help_lists_commands_and_global_options():
    r = runner.invoke(app, ["--help"])
    assert r.exit_code == 0
    for word in ("fetch", "scan", "rules", "remediate", "cache", "packs", "--config", "--log-level"):
        assert word in r.output


@pytest.mark.parametrize(
    "argv,options",
    [
        (["fetch"], ["--cve-id", "--refresh", "--output"]),
        (["scan"], ["--cve-id", "--target", "--dry-run", "--output-format", "--refresh"]),
        (["rules"], ["--cve-id", "--format", "--output-dir"]),
        (["remediate"], ["--cve-id", "--target"]),
        (["cache", "clear"], ["--cve-id", "--all"]),
        (["packs", "list"], ["--cve-id"]),
        (["packs", "validate"], []),
        (["config", "schema"], ["--output"]),
    ],
)
def test_command_help_lists_options(argv, options):
    r = runner.invoke(app, [*argv, "--help"])
    assert r.exit_code == 0
    for opt in options:
        assert opt in r.output


@pytest.mark.parametrize("cmd", ["fetch", "scan", "rules", "remediate"])
def test_missing_cve_id_names_option(cmd):
    r = runner.invoke(app, [cmd, "-t", "local"] if cmd in ("scan", "remediate") else [cmd])
    assert r.exit_code == 2
    assert "--cve-id" in r.output


@pytest.mark.parametrize("bad", ["cve-2026-1", "CVE-26-12345", "CVE-2026-123", "CVE-2026-12a45", "CVE-２０２６-1234", ""])
def test_invalid_cve_id_is_usage_error(bad, calls):
    r = runner.invoke(app, ["fetch", "--cve-id", bad])
    assert r.exit_code == 2
    assert "invalid CVE ID" in r.output
    assert "fetch" not in calls


def test_version_flag_and_command():
    assert __version__ in runner.invoke(app, ["--version"]).output
    assert __version__ in runner.invoke(app, ["version"]).output


def test_invalid_log_level_rejected():
    r = runner.invoke(app, ["--log-level", "LOUD", "version"])
    assert r.exit_code == 2


@pytest.mark.parametrize("level", ["DEBUG", "info", "Warning", "ERROR"])
def test_log_level_accepted_case_insensitive(level):
    assert runner.invoke(app, ["--log-level", level, "version"]).exit_code == 0


def test_fetch_passes_request(calls):
    r = runner.invoke(app, ["fetch", "--cve-id", CVE, "--refresh"])
    assert r.exit_code == 0
    cfg, req = calls["fetch"]
    assert req.cve_id == CVE and req.refresh is True


def test_scan_requires_target(calls):
    r = runner.invoke(app, ["scan", "--cve-id", CVE])
    assert r.exit_code == 2
    assert "--target" in r.output
    assert "scan" not in calls


def test_scan_parses_targets_formats_and_dry_run(calls):
    r = runner.invoke(
        app,
        ["scan", "--cve-id", CVE, "-t", "local", "-t", "linux:root@h:2222", "--dry-run",
         "-f", "json", "-f", "SARIF", "--aws-region", "us-east-1"],
    )
    assert r.exit_code == 0, r.output
    cfg, req = calls["scan"]
    assert req.dry_run is True
    assert [t.kind for t in req.targets] == ["local", "linux"]
    assert req.targets[1].params == {"user": "root", "host": "h", "port": "2222"}
    assert req.output_formats == ["json", "sarif"]
    assert cfg.cloud.aws_regions == ["us-east-1"]


def test_scan_rejects_unknown_output_format(calls):
    r = runner.invoke(app, ["scan", "--cve-id", CVE, "-t", "local", "-f", "pdf"])
    assert r.exit_code == 2
    assert "scan" not in calls


def test_scan_bad_target_is_usage_error(calls):
    r = runner.invoke(app, ["scan", "--cve-id", CVE, "-t", "ftp:host"])
    assert r.exit_code == 2
    assert "unknown target kind" in r.output


def test_rules_formats(calls):
    r = runner.invoke(app, ["rules", "--cve-id", CVE, "--format", "sigma", "--format", "yara"])
    assert r.exit_code == 0
    assert calls["rules"][1].formats == ["sigma", "yara"]
    assert runner.invoke(app, ["rules", "--cve-id", CVE, "--format", "bogus"]).exit_code == 2


def test_global_options_override_config_layers(calls, tmp_path, monkeypatch):
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text("scan:\n  concurrency: 2\ncache:\n  ttl_hours: 5\napi:\n  timeout_s: 9\n")
    monkeypatch.setenv("CVE_SENTINEL_CACHE__TTL_HOURS", "7")
    monkeypatch.setenv("CVE_SENTINEL_SCAN__CONCURRENCY", "3")
    r = runner.invoke(app, ["--config", str(cfg_file), "--concurrency", "8", "fetch", "--cve-id", CVE])
    assert r.exit_code == 0, r.output
    cfg = calls["fetch"][0]
    assert cfg.scan.concurrency == 8          # CLI > env > file
    assert cfg.cache.ttl_hours == 7           # env > file
    assert cfg.api.timeout_s == 9             # file only


def test_unknown_config_key_exit_2_names_key(tmp_path):
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text("bogus: 1\n")
    r = runner.invoke(app, ["--config", str(cfg_file), "fetch", "--cve-id", CVE])
    assert r.exit_code == 2
    assert "bogus" in r.output


def test_missing_config_file_is_usage_error(tmp_path):
    r = runner.invoke(app, ["--config", str(tmp_path / "nope.yaml"), "fetch", "--cve-id", CVE])
    assert r.exit_code == 2


def test_exit_codes_pass_through(monkeypatch):
    monkeypatch.setattr(pipeline, "scan", lambda cfg, req: 1)
    assert runner.invoke(app, ["scan", "--cve-id", CVE, "-t", "local"]).exit_code == 1

    def boom(cfg, req):
        raise RuntimeSentinelError("api down")

    monkeypatch.setattr(pipeline, "fetch", boom)
    r = runner.invoke(app, ["fetch", "--cve-id", CVE])
    assert r.exit_code == 3 and "api down" in r.output

    def bad(cfg, req):
        raise UsageError("bad usage")

    monkeypatch.setattr(pipeline, "fetch", bad)
    assert runner.invoke(app, ["fetch", "--cve-id", CVE]).exit_code == 2


def test_pipeline_runtime_error_exits_3(monkeypatch, tmp_path):
    from cve_sentinel.cve.client import TransportResponse

    class NotFound:
        def get(self, url, headers, timeout):
            return TransportResponse(404, {}, b"")

    monkeypatch.setattr(pipeline, "build_default_dependencies",
                        lambda cfg=None, env=None: pipeline.Dependencies(transport=NotFound(), scanners={}))
    r = runner.invoke(app, ["--cache-path", str(tmp_path / "c"), "fetch", "--cve-id", CVE])
    assert r.exit_code == 3


def test_cache_clear_requires_exactly_one_scope(calls):
    assert runner.invoke(app, ["cache", "clear"]).exit_code == 2
    assert runner.invoke(app, ["cache", "clear", "--all", "--cve-id", CVE]).exit_code == 2
    assert runner.invoke(app, ["cache", "clear", "--all"]).exit_code == 0
    assert calls["cache"][1] is None
    assert runner.invoke(app, ["cache", "clear", "--cve-id", CVE]).exit_code == 0
    assert calls["cache"][1] == CVE


def test_cache_clear_real_json_backend(tmp_path):
    from cve_sentinel.cve.cache import JsonFileCache
    from datetime import datetime, timezone

    d = tmp_path / "cache"
    JsonFileCache(d).put(CVE, {"a": 1}, datetime.now(timezone.utc))
    r = runner.invoke(app, ["--cache-backend", "json", "--cache-path", str(d), "cache", "clear", "--cve-id", CVE])
    assert r.exit_code == 0, r.output
    assert "Removed 1" in r.output
    assert JsonFileCache(d).get(CVE) is None


def test_packs_list_and_validate():
    r = runner.invoke(app, ["packs", "list", "--cve-id", CVE])
    assert r.exit_code == 0
    assert "CVE-2026-111497" in r.output
    builtin = next(Path(pipeline.__file__).parents[1].joinpath("packs", "builtin").rglob("pack.yaml"))
    assert runner.invoke(app, ["packs", "validate", str(builtin)]).exit_code == 0


def test_packs_validate_invalid_and_missing(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("name: 1\n")
    assert runner.invoke(app, ["packs", "validate", str(bad)]).exit_code == 3
    assert runner.invoke(app, ["packs", "validate", str(tmp_path / "none.yaml")]).exit_code == 2


def test_config_schema_prints_json():
    r = runner.invoke(app, ["config", "schema"])
    assert r.exit_code == 0
    assert '"properties"' in r.output


# ---- target spec parsing --------------------------------------------------
@pytest.mark.parametrize(
    "spec,kind,params",
    [
        ("local", "local", {}),
        ("local:/proj", "local", {"path": "/proj"}),
        ("linux:host.example", "linux", {"host": "host.example"}),
        ("windows:win01:5985,scheme=http", "windows", {"host": "win01", "port": "5985", "scheme": "http"}),
        ("path:/srv/app,sbom=/srv/bom.json", "path", {"path": "/srv/app", "sbom": "/srv/bom.json"}),
        ("image:registry.io:5000/app:1.2", "image", {"ref": "registry.io:5000/app:1.2"}),
        ("image:./app.tar", "image", {"path": "./app.tar"}),
        ("aws-ec2:i-0abc,region=us-east-1", "aws-ec2", {"instance_id": "i-0abc", "region": "us-east-1"}),
        ("ecr:team/app,tag=latest", "ecr", {"repository": "team/app", "tag": "latest"}),
        ("lambda,region=eu-west-1", "lambda", {"region": "eu-west-1"}),
        ("lambda", "lambda", {}),
        ("azure-vm:vm1,subscription=S", "azure-vm", {"vm": "vm1", "subscription": "S"}),
        ("acr:myreg", "acr", {"registry": "myreg"}),
        ("gcp-gce:vm1,project=p,zone=z", "gcp-gce", {"instance": "vm1", "project": "p", "zone": "z"}),
        ("gcp-ar:repo,location=l", "gcp-ar", {"repository": "repo", "location": "l"}),
        ("k8s:ctx,namespaces=a;b", "k8s", {"context": "ctx", "namespaces": "a;b"}),
        ("k8s", "k8s", {}),
    ],
)
def test_parse_target_valid(spec, kind, params):
    t = parse_target(spec)
    assert t.kind == kind and t.params == params and t.id == spec


@pytest.mark.parametrize(
    "spec",
    ["", "nope:x", "linux", "linux:@host", "linux:host:99999", "path", "aws-ec2", "acr",
     "gcp-gce:vm1", "gcp-ar:repo", "ecr:r,password=x", "linux:h,ssh_private_key=x",
     "path:/a,path=/b", "windows:h,a=1,a=2"],
)
def test_parse_target_invalid(spec):
    with pytest.raises(UsageError):
        parse_target(spec)


def test_all_kinds_are_covered_by_parser():
    assert set(TARGET_KINDS) == {
        "linux", "windows", "local", "path", "image", "aws-ec2", "ecr", "lambda",
        "azure-vm", "acr", "gcp-gce", "gcp-ar", "k8s",
    }
