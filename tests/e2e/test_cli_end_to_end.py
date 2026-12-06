"""End-to-end offline tests driving the CLI with injected fakes (Task 19.1).

``pipeline.build_default_dependencies`` is patched so the CVE API is a fake transport
serving a CVE JSON 5.x record for CVE-2026-111497 (modeled on the builtin brotli pack),
while the real path/image scanners run over fixtures in ``tmp_path`` and
``tests/fixtures/brotli``. Nothing touches the network.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cve_sentinel.cli import app, pipeline
from cve_sentinel.cli.pipeline import Dependencies
from cve_sentinel.cve.client import TransportError, TransportResponse
from cve_sentinel.report.json_report import from_json
from cve_sentinel.report.sarif_report import validate_sarif
from cve_sentinel.scan import ScanOutcome
from cve_sentinel.scanners.filesystem import FilesystemScanner
from cve_sentinel.scanners.image import ImageScanner
from tests.unit.test_image_scanner import docker_save, tar_bytes

CVE = "CVE-2026-111497"
FIXTURES = Path(__file__).parent.parent / "fixtures" / "brotli"
NOW = datetime(2026, 6, 1, tzinfo=UTC)
ORG = "00000000-0000-4000-8000-000000000001"

runner = CliRunner()


def brotli_record(upper: str = "1.2.0") -> dict:
    """CVE JSON 5.x record: brotli 1.0.3 through ``upper`` inclusive (matches the pack by default)."""
    return {
        "dataVersion": "5.1",
        "dataType": "CVE_RECORD",
        "cveMetadata": {
            "cveId": CVE, "assignerOrgId": ORG, "state": "PUBLISHED",
            "datePublished": "2026-05-01T10:00:00.000Z", "dateUpdated": "2026-05-02T10:00:00.000Z",
        },
        "containers": {"cna": {
            "providerMetadata": {"orgId": ORG, "shortName": "fixture"},
            "affected": [{
                "vendor": "google", "product": "brotli", "packageName": "brotli",
                "defaultStatus": "unaffected",
                "versions": [{"version": "1.0.3", "status": "affected",
                              "lessThanOrEqual": upper, "versionType": "semver"}],
            }],
            "descriptions": [{"lang": "en", "value": "Out-of-bounds write in the Brotli decoder."}],
            "metrics": [{"cvssV3_1": {
                "version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL",
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}],
            "problemTypes": [{"descriptions": [
                {"lang": "en", "description": "CWE-787", "cweId": "CWE-787", "type": "CWE"}]}],
            "references": [{"url": "https://example.com/advisory"}],
        }},
    }


class FakeCveTransport:
    """Serves one record, or fails like an unreachable API when ``record`` is None."""

    def __init__(self, record: dict | None) -> None:
        self.record = record
        self.calls = 0

    def get(self, url, headers, timeout):
        self.calls += 1
        if self.record is None:
            raise TransportError("unreachable")
        assert CVE in url
        return TransportResponse(200, {}, json.dumps(self.record).encode())


class NullSleeper:
    def sleep(self, seconds: float) -> None:
        pass


class ExplodingScanner:
    kind = "path"

    def scan(self, target, ctx):
        raise AssertionError("dry-run must not scan")


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Patch dependency construction; returns a holder to customise transport/scanners."""
    class Env:
        transport = FakeCveTransport(brotli_record())
        scanners = {"path": FilesystemScanner(), "image": ImageScanner()}
        out = tmp_path / "out"
        cache = tmp_path / "cache"

    holder = Env()

    def build(cfg=None, env=None):
        return Dependencies(transport=holder.transport, scanners=holder.scanners,
                            sleeper=NullSleeper(), now=lambda: NOW, env={})

    monkeypatch.setattr(pipeline, "build_default_dependencies", build)
    return holder


def invoke(env, *args, ttl: str | None = None):
    glob = ["--cache-path", str(env.cache)]
    if ttl is not None:
        glob += ["--cache-ttl-hours", ttl]
    return runner.invoke(app, [*glob, *args])


def scan(env, *targets, fmt=("json", "sarif", "html"), extra=()):
    args = ["scan", "--cve-id", CVE, "--output-dir", str(env.out)]
    for t in targets:
        args += ["-t", t]
    for f in fmt:
        args += ["-f", f]
    return invoke(env, *args, *extra)


def vulnerable_tree(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "requirements.txt").write_text("brotli==1.1.0\nrequests==2.31.0\n")
    (root / "package-lock.json").write_text(json.dumps({"packages": {
        "": {"name": "app"}, "node_modules/brotli": {"version": "1.0.9"}}}))
    return root


# -- fetch ------------------------------------------------------------------------
def test_fetch_prints_record_and_second_call_hits_cache(env):
    r = invoke(env, "fetch", "--cve-id", CVE)
    assert r.exit_code == 0, r.output
    assert json.loads(r.stdout)["cveMetadata"]["cveId"] == CVE
    assert invoke(env, "fetch", "--cve-id", CVE).exit_code == 0
    assert env.transport.calls == 1
    assert invoke(env, "fetch", "--cve-id", CVE, "--refresh").exit_code == 0
    assert env.transport.calls == 2


def test_fetch_writes_output_file(env, tmp_path):
    dest = tmp_path / "rec.json"
    assert invoke(env, "fetch", "--cve-id", CVE, "-o", str(dest)).exit_code == 0
    assert json.loads(dest.read_text())["containers"]["cna"]["affected"][0]["product"] == "brotli"


# -- scan --dry-run ---------------------------------------------------------------
def test_dry_run_lists_plan_with_no_network_or_scan(env, tmp_path):
    env.transport = FakeCveTransport(None)
    env.scanners = {"path": ExplodingScanner()}
    r = scan(env, f"path:{tmp_path}", "image:./app.tar", extra=["--dry-run"])
    assert r.exit_code == 0, r.output
    assert "Dry run" in r.output and "ExplodingScanner" in r.output and "no scanner registered" in r.output
    assert env.transport.calls == 0
    assert not env.out.exists()


# -- scan with path + image fixtures -------------------------------------------------
def test_path_scan_writes_validated_json_sarif_html_and_exits_1(env, tmp_path):
    tree = vulnerable_tree(tmp_path / "app")
    r = scan(env, f"path:{tree}")
    assert r.exit_code == 1, r.output
    assert "2 finding(s)" in r.output

    result = from_json((env.out / "report.json").read_text())
    assert result.cve_id == CVE and not result.stale
    assert result.pack is not None and result.pack.name == "brotli"
    assert {(f.item_name, f.detected_version) for f in result.findings} == {
        ("brotli", "1.1.0"), ("brotli", "1.0.9")}
    assert all(f.status == "affected" and f.remediation is not None for f in result.findings)
    assert result.value_sources  # CVSS / CWE provenance recorded
    # JSON round-trip is lossless
    assert from_json(from_json((env.out / "report.json").read_text()).model_dump_json()) == result

    sarif = json.loads((env.out / "report.sarif").read_text())
    validate_sarif(sarif)
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == 2

    html = (env.out / "report.html").read_text()
    assert CVE in html and "brotli" in html


def test_output_format_filter_limits_files(env, tmp_path):
    tree = vulnerable_tree(tmp_path / "app")
    assert scan(env, f"path:{tree}", fmt=("sarif",)).exit_code == 1
    assert sorted(p.name for p in env.out.iterdir()) == ["report.sarif"]


def test_clean_path_exits_0(env, tmp_path):
    tree = tmp_path / "clean"
    tree.mkdir()
    (tree / "requirements.txt").write_text("brotli==1.2.1\nrequests==2.31.0\n")  # fixed version
    r = scan(env, f"path:{tree}", fmt=("json",))
    assert r.exit_code == 0, r.output
    assert from_json((env.out / "report.json").read_text()).findings == []


def test_sbom_input_is_scanned(env, tmp_path):
    bom = tmp_path / "bom.json"
    bom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"type": "library", "name": "brotli", "version": "1.0.5", "purl": "pkg:pypi/brotli@1.0.5"}]}))
    root = tmp_path / "sbomroot"
    root.mkdir()
    r = scan(env, f"path:{root},sbom={bom}", fmt=("json",))
    assert r.exit_code == 1, r.output
    (f,) = from_json((env.out / "report.json").read_text()).findings
    assert (f.item_name, f.detected_version) == ("brotli", "1.0.5")


def test_image_scan_with_vulnerable_lockfile_layer(env, tmp_path):
    layer = tar_bytes([("app/requirements.txt", b"brotli==1.0.4\n")])
    docker_save(tmp_path / "img.tar", [layer])
    r = scan(env, f"image:{tmp_path / 'img.tar'}", fmt=("json",))
    assert r.exit_code == 1, r.output
    (f,) = from_json((env.out / "report.json").read_text()).findings
    assert f.item_name == "brotli" and f.location == "/app/requirements.txt"
    assert f.evidence.get("image_digest", "").startswith("sha256:")


def test_binary_fixtures_scanned_through_pack_inspector(env, tmp_path):
    """Pipeline builds the pack's binary inspector; the shipped scanner applies it."""
    root = tmp_path / "bins"
    root.mkdir()
    for name in ("vulnerable_static.bin", "fixed_static.bin", "benign_no_brotli.bin",
                 "symbol_no_version.bin", "version_no_symbol.bin"):
        (root / name).write_bytes((FIXTURES / name).read_bytes())
    r = scan(env, f"path:{root}", fmt=("json",))
    assert r.exit_code == 1, r.output
    result = from_json((env.out / "report.json").read_text())
    by_loc = {Path(f.location).name: f for f in result.findings}
    assert by_loc["vulnerable_static.bin"].detected_version == "1.1.0"
    assert "fixed_static.bin" not in by_loc and "benign_no_brotli.bin" not in by_loc
    # symbol present without a version string is reported as indeterminate, never silently dropped
    assert by_loc["symbol_no_version.bin"].status == "indeterminate"
    assert "version_no_symbol.bin" not in by_loc


def test_shipped_path_scanner_detects_binary_fixtures(env, tmp_path):
    root = tmp_path / "bins"
    root.mkdir()
    (root / "vulnerable_static.bin").write_bytes((FIXTURES / "vulnerable_static.bin").read_bytes())
    assert scan(env, f"path:{root}", fmt=("json",)).exit_code == 1


# -- exit codes 0 / 1 / 3 -----------------------------------------------------------
def test_exit_3_for_failed_target_without_findings(env, tmp_path):
    r = scan(env, f"path:{tmp_path / 'does-not-exist'}", fmt=("json",))
    assert r.exit_code == 3
    assert "failed" in r.output


def test_exit_1_wins_over_failed_target(env, tmp_path):
    tree = vulnerable_tree(tmp_path / "app")
    assert scan(env, f"path:{tree}", f"path:{tmp_path / 'nope'}", fmt=("json",)).exit_code == 1


def test_exit_3_when_api_record_missing(env):
    class NotFound:
        def get(self, url, headers, timeout):
            return TransportResponse(404, {}, b"")

    env.transport = NotFound()
    assert invoke(env, "fetch", "--cve-id", CVE).exit_code == 3


def test_exit_2_for_usage_errors(env):
    assert invoke(env, "scan", "--cve-id", CVE).exit_code == 2
    assert invoke(env, "fetch", "--cve-id", "nope").exit_code == 2


# -- stale cache fallback -------------------------------------------------------------
def test_stale_cache_fallback_is_flagged_in_report(env, tmp_path):
    tree = vulnerable_tree(tmp_path / "app")
    assert invoke(env, "fetch", "--cve-id", CVE, ttl="0").exit_code == 0  # seed cache
    env.transport = FakeCveTransport(None)  # API now unreachable; ttl=0 -> entry is stale
    r = invoke(env, "scan", "--cve-id", CVE, "-t", f"path:{tree}", "-f", "json",
               "--output-dir", str(env.out), ttl="0")
    assert r.exit_code == 1, r.output
    assert "stale" in r.output
    assert from_json((env.out / "report.json").read_text()).stale is True
    assert env.transport.calls >= 1


def test_unreachable_api_without_cache_exits_3(env):
    env.transport = FakeCveTransport(None)
    assert invoke(env, "fetch", "--cve-id", CVE).exit_code == 3


# -- record-over-pack conflict -----------------------------------------------------------
def test_record_range_overrides_pack_range_and_discrepancy_reported(env, tmp_path):
    # Record says affected up to 1.1.5; the pack says up to 1.2.0 (inclusive).
    env.transport = FakeCveTransport(brotli_record(upper="1.1.5"))
    root = tmp_path / "app"
    root.mkdir()
    (root / "requirements.txt").write_text("brotli==1.2.0\n")
    r = scan(env, f"path:{root}", fmt=("json",))
    assert r.exit_code == 0, r.output  # record wins: 1.2.0 is outside the record range
    result = from_json((env.out / "report.json").read_text())
    assert result.findings == []
    assert any("record range used" in w for w in result.warnings)

    (root / "requirements.txt").write_text("brotli==1.1.0\n")
    assert scan(env, f"path:{root}", fmt=("json",)).exit_code == 1
    (f,) = from_json((env.out / "report.json").read_text()).findings
    assert f.evidence["source"] == "record"


# -- rules ------------------------------------------------------------------------------
@pytest.mark.parametrize("fmt,suffixes", [
    ("suricata", {".rules"}), ("waf", None), ("sigma", {".yml", ".yaml"}),
    ("osquery", {".sql"}), ("yara", {".yar"}),
])
def test_rules_generated_for_every_format(env, tmp_path, fmt, suffixes):
    out = tmp_path / f"rules-{fmt}"
    r = invoke(env, "rules", "--cve-id", CVE, "--format", fmt, "--output-dir", str(out))
    assert r.exit_code == 0, r.output
    files = [p for p in out.iterdir() if p.is_file()]
    assert files and all(p.read_text().strip() for p in files)
    assert CVE in "".join(p.read_text() for p in files)
    if suffixes:
        assert {p.suffix for p in files} <= suffixes


def test_rules_all_formats_are_deterministic(env, tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    assert invoke(env, "rules", "--cve-id", CVE, "--output-dir", str(a)).exit_code == 0
    assert invoke(env, "rules", "--cve-id", CVE, "--output-dir", str(b)).exit_code == 0
    names = sorted(p.name for p in a.iterdir())
    assert len(names) >= 5
    assert names == sorted(p.name for p in b.iterdir())
    for n in names:
        assert (a / n).read_text() == (b / n).read_text()


# -- remediate --------------------------------------------------------------------------
def test_remediate_text_without_targets(env):
    r = invoke(env, "remediate", "--cve-id", CVE)
    assert r.exit_code == 0, r.output
    assert "1.2.1" in r.output and "pip install" in r.output


def test_remediate_with_target_prints_commands_not_executed(env, tmp_path):
    tree = vulnerable_tree(tmp_path / "app")
    r = invoke(env, "remediate", "--cve-id", CVE, "-t", f"path:{tree}")
    assert r.exit_code == 0, r.output
    assert "brotli 1.1.0" in r.output and "$ " in r.output
