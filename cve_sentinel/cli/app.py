"""Typer CLI for CVE_Sentinel (Requirement 20).

The layer is deliberately thin: it validates input, builds the CLI config layer
(CLI > env > file via ``cve_sentinel.config``), and delegates to
``cve_sentinel.cli.pipeline``. Errors map to exit codes through
``cve_sentinel.errors`` (0 ok, 1 findings, 2 usage/config, 3 runtime).
"""
from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Optional

import typer

from cve_sentinel import __version__
from cve_sentinel.cli import pipeline
from cve_sentinel.cli.targets import TARGET_KINDS, parse_targets
from cve_sentinel.config.loader import load_config
from cve_sentinel.config.model import ConfigModel, config_json_schema
from cve_sentinel.errors import ExitCode, SentinelError, UsageError, exit_code_for

#: Same pattern as ``cve_sentinel.cve.client.CVE_ID_RE`` (ASCII digits, fullmatch).
CVE_ID_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


class LogLevel(str, Enum):
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"


class OutputFormat(str, Enum):
    json = "json"
    sarif = "sarif"
    html = "html"


class CacheBackend(str, Enum):
    sqlite = "sqlite"
    json = "json"


class RuleFormatOpt(str, Enum):
    suricata = "suricata"
    waf = "waf"
    sigma = "sigma"
    osquery = "osquery"
    yara = "yara"


@dataclass
class GlobalOptions:
    config: Path | None
    log_level: str
    overrides: dict[str, Any]


app = typer.Typer(
    name="cve-sentinel",
    help=(
        "CVE_Sentinel: retrieve any CVE record, scan on-prem and cloud targets for "
        "affected software, generate detection rules and remediation guidance.\n\n"
        "Exit codes: 0 success; 1 scan found vulnerabilities; 2 usage or "
        "configuration error; 3 runtime error."
    ),
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
    rich_markup_mode=None,
)
cache_app = typer.Typer(help="Manage the local CVE record cache.", no_args_is_help=True, rich_markup_mode=None)
packs_app = typer.Typer(help="List and validate Detection Packs.", no_args_is_help=True, rich_markup_mode=None)
config_app = typer.Typer(help="Inspect configuration.", no_args_is_help=True, rich_markup_mode=None)
app.add_typer(cache_app, name="cache")
app.add_typer(packs_app, name="packs")
app.add_typer(config_app, name="config")


# --------------------------------------------------------------------------
# Option helpers
# --------------------------------------------------------------------------
def validate_cve_id(value: str) -> str:
    """Typer callback: reject IDs not matching ``CVE-YYYY-NNNN+`` (Req 1.2)."""
    if CVE_ID_PATTERN.fullmatch(value) is None:
        raise typer.BadParameter(
            f"invalid CVE ID {value!r}; expected CVE-<4-digit year>-<4 or more digits>"
        )
    return value


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"cve-sentinel {__version__}")
        raise typer.Exit(0)


CveIdOpt = typer.Option(
    ..., "--cve-id", callback=validate_cve_id,
    help="CVE identifier, e.g. CVE-<year>-<number>.",
)
OptionalCveIdOpt = typer.Option(
    None, "--cve-id", callback=lambda v: validate_cve_id(v) if v is not None else None,
    help="CVE identifier, e.g. CVE-<year>-<number>.",
)
RefreshOpt = typer.Option(False, "--refresh", help="Bypass the cache and fetch a fresh record.")
TargetOpt = typer.Option(
    None, "--target", "-t",
    help=(
        "Target spec 'kind[:value][,key=value...]'; repeatable. Kinds: "
        + ", ".join(TARGET_KINDS)
        + ". Examples: local; linux:user@host:22; windows:host; path:/srv/app; "
        "image:repo/app:1.0; image:./img.tar; aws-ec2:i-0abc,region=us-east-1; "
        "ecr:repo,tag=latest; lambda,region=us-east-1; azure-vm:vm1,subscription=SUB; "
        "acr:registry; gcp-gce:vm1,project=P,zone=Z; gcp-ar:repo,project=P,location=L; "
        "k8s:context,namespaces=ns1;ns2"
    ),
)


def _opts(ctx: typer.Context) -> GlobalOptions:
    obj = ctx.find_root().obj
    if obj is None:  # command invoked without the callback (defensive)
        obj = GlobalOptions(None, "INFO", {})
    return obj


def _build_config(ctx: typer.Context, extra: dict[str, Any] | None = None) -> ConfigModel:
    """Resolve config: file < environment < CLI options (Req 21.1)."""
    g = _opts(ctx)
    cli_layer: dict[str, Any] = {}
    _merge(cli_layer, g.overrides)
    if extra:
        _merge(cli_layer, extra)
    return load_config(g.config, os.environ, cli_layer)


def _merge(base: dict[str, Any], layer: dict[str, Any]) -> None:
    for k, v in layer.items():
        if isinstance(v, dict):
            _merge(base.setdefault(k, {}), v)
        else:
            base[k] = v


def _run(fn, *args: Any) -> None:
    """Invoke a pipeline function; translate errors into exit codes."""
    try:
        code = fn(*args)
    except SentinelError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(exit_code_for(exc)) from None
    raise typer.Exit(int(code))


def _guard(fn):
    """Run ``fn`` mapping SentinelError to typer.Exit (for config building etc.)."""
    try:
        return fn()
    except SentinelError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(exit_code_for(exc)) from None


def _targets(specs: list[str] | None, *, required: bool) -> list:
    def go():
        if required and not specs:
            raise UsageError("at least one --target is required")
        return parse_targets(specs or [])
    return _guard(go)


# --------------------------------------------------------------------------
# Root callback (global options)
# --------------------------------------------------------------------------
@app.callback()
def main_callback(
    ctx: typer.Context,
    config: Optional[Path] = typer.Option(
        None, "--config", envvar="CVE_SENTINEL_CONFIG", dir_okay=False,
        help="Path to the config.yaml file (settings: CLI options > environment > file).",
    ),
    log_level: LogLevel = typer.Option(
        LogLevel.INFO, "--log-level", case_sensitive=False,
        help="Log verbosity: DEBUG, INFO, WARNING or ERROR.",
    ),
    api_base_url: Optional[str] = typer.Option(None, "--api-base-url", help="Override api.base_url."),
    cache_backend: Optional[CacheBackend] = typer.Option(
        None, "--cache-backend", case_sensitive=False,
        help="Override cache.backend (sqlite or json).",
    ),
    cache_path: Optional[Path] = typer.Option(None, "--cache-path", help="Override cache.path."),
    cache_ttl_hours: Optional[float] = typer.Option(None, "--cache-ttl-hours", min=0, help="Override cache.ttl_hours."),
    concurrency: Optional[int] = typer.Option(None, "--concurrency", min=1, help="Override scan.concurrency."),
    pack_dir: Optional[list[Path]] = typer.Option(
        None, "--pack-dir", help="Additional Detection Pack directory (repeatable); replaces packs.directories."
    ),
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True, help="Show the version and exit."
    ),
) -> None:
    overrides: dict[str, Any] = {}
    if api_base_url is not None:
        overrides.setdefault("api", {})["base_url"] = api_base_url
    if cache_backend is not None:
        overrides.setdefault("cache", {})["backend"] = cache_backend.value
    if cache_path is not None:
        overrides.setdefault("cache", {})["path"] = str(cache_path)
    if cache_ttl_hours is not None:
        overrides.setdefault("cache", {})["ttl_hours"] = cache_ttl_hours
    if concurrency is not None:
        overrides.setdefault("scan", {})["concurrency"] = concurrency
    if pack_dir:
        overrides.setdefault("packs", {})["directories"] = [str(p) for p in pack_dir]
    ctx.obj = GlobalOptions(config, log_level.value, overrides)
    if ctx.resilient_parsing:
        return
    try:
        from cve_sentinel.log import configure_logging

        configure_logging(log_level.value)
    except Exception:  # logging setup must never block the CLI
        pass


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------
@app.command("version")
def version_cmd() -> None:
    """Print the CVE_Sentinel version."""
    typer.echo(f"cve-sentinel {__version__}")


@app.command("fetch")
def fetch_cmd(
    ctx: typer.Context,
    cve_id: str = CveIdOpt,
    refresh: bool = RefreshOpt,
    output: Optional[Path] = typer.Option(None, "--output", "-o", dir_okay=False, help="Write the record JSON to this file instead of stdout."),
) -> None:
    """Fetch (cache-first) and show the CVE record for --cve-id."""
    cfg = _guard(lambda: _build_config(ctx))
    _run(pipeline.fetch, cfg, pipeline.FetchRequest(cve_id, refresh, output))


@app.command("scan")
def scan_cmd(
    ctx: typer.Context,
    cve_id: str = CveIdOpt,
    target: Optional[list[str]] = TargetOpt,
    dry_run: bool = typer.Option(False, "--dry-run", help="List the targets and scanners that would be used without connecting to any target."),
    output_format: Optional[list[OutputFormat]] = typer.Option(
        None, "--output-format", "-f", case_sensitive=False,
        help="Report format: json, sarif or html; repeatable (default: report.formats from config).",
    ),
    output_dir: Optional[Path] = typer.Option(None, "--output-dir", file_okay=False, help="Report output directory (overrides report.output_dir)."),
    aws_region: Optional[list[str]] = typer.Option(None, "--aws-region", help="AWS region to scan; repeatable (overrides cloud.aws_regions)."),
    refresh: bool = RefreshOpt,
) -> None:
    """Scan targets for software affected by --cve-id. Exits 1 when findings exist."""
    targets = _targets(target, required=True)
    extra: dict[str, Any] = {}
    if output_dir is not None:
        extra.setdefault("report", {})["output_dir"] = str(output_dir)
    if aws_region:
        extra.setdefault("cloud", {})["aws_regions"] = list(aws_region)
    cfg = _guard(lambda: _build_config(ctx, extra))
    formats = [f.value for f in output_format] if output_format else None
    _run(pipeline.scan, cfg, pipeline.ScanRequest(cve_id, targets, dry_run, refresh, formats))


@app.command("rules")
def rules_cmd(
    ctx: typer.Context,
    cve_id: str = CveIdOpt,
    format: Optional[list[RuleFormatOpt]] = typer.Option(
        None, "--format", case_sensitive=False,
        help="Rule format: suricata, waf, sigma, osquery or yara; repeatable (default: all).",
    ),
    output_dir: Optional[Path] = typer.Option(None, "--output-dir", file_okay=False, help="Directory for generated rule files (overrides report.output_dir)."),
    refresh: bool = RefreshOpt,
) -> None:
    """Generate detection rules for --cve-id (from its Detection Pack or the record)."""
    cfg = _guard(lambda: _build_config(ctx))
    formats = [f.value for f in format] if format else None
    _run(pipeline.rules, cfg, pipeline.RulesRequest(cve_id, formats, output_dir, refresh))


@app.command("remediate")
def remediate_cmd(
    ctx: typer.Context,
    cve_id: str = CveIdOpt,
    target: Optional[list[str]] = TargetOpt,
    refresh: bool = RefreshOpt,
) -> None:
    """Print upgrade commands and interim mitigations for --cve-id (text only, never executed)."""
    targets = _targets(target, required=False)
    cfg = _guard(lambda: _build_config(ctx))
    _run(pipeline.remediate, cfg, pipeline.RemediateRequest(cve_id, targets, refresh))


@cache_app.command("clear")
def cache_clear_cmd(
    ctx: typer.Context,
    cve_id: Optional[str] = OptionalCveIdOpt,
    all_: bool = typer.Option(False, "--all", help="Remove the cache entries of all CVE IDs."),
) -> None:
    """Remove cached records for --cve-id, or for every CVE ID with --all."""
    if (cve_id is None) == (not all_):
        # neither given, or both given
        raise typer.BadParameter("specify exactly one of --cve-id or --all", param_hint="'--cve-id' / '--all'")
    cfg = _guard(lambda: _build_config(ctx))
    _run(pipeline.cache_clear, cfg, cve_id)


@packs_app.command("list")
def packs_list_cmd(
    ctx: typer.Context,
    cve_id: Optional[str] = OptionalCveIdOpt,
) -> None:
    """List Detection Packs (optionally only those declaring --cve-id)."""
    cfg = _guard(lambda: _build_config(ctx))
    _run(pipeline.packs_list, cfg, cve_id)


@packs_app.command("validate")
def packs_validate_cmd(
    ctx: typer.Context,
    path: Path = typer.Argument(..., dir_okay=False, help="Detection Pack YAML file to validate."),
) -> None:
    """Validate a Detection Pack file against the pack schema (exit 3 if invalid)."""
    cfg = _guard(lambda: _build_config(ctx))
    _run(pipeline.packs_validate, cfg, path)


@config_app.command("schema")
def config_schema_cmd(
    output: Optional[Path] = typer.Option(None, "--output", "-o", dir_okay=False, help="Write the JSON Schema to this file instead of stdout."),
) -> None:
    """Print the JSON Schema of config.yaml."""
    import json

    text = json.dumps(config_json_schema(), indent=2, sort_keys=True)
    if output is not None:
        output.write_text(text + "\n", encoding="utf-8")
    else:
        typer.echo(text)


def main() -> None:
    """Console-script entry point (``cve-sentinel``)."""
    try:
        app(standalone_mode=True)
    except SentinelError as exc:  # defensive: handlers normally translate these
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(exit_code_for(exc)) from None


__all__ = ["app", "main", "validate_cve_id", "CVE_ID_PATTERN", "ExitCode"]
