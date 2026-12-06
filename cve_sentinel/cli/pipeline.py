"""Pipeline entry points called by the thin CLI layer.

``fetch``, ``scan``, ``rules`` and ``remediate`` wire the full flow::

    CVEClient (cache, rate limit, retry) -> normalize -> pack load -> build_ast
      -> ScanEngine (scanner registry, optional binary inspector)
      -> remediation -> reporters / rule generation

Each function returns a process exit code (``ExitCode``) or raises a ``SentinelError``
(the CLI maps it through ``exit_code_for``):

* 0  success, no findings and no failed targets
* 1  scan completed with at least one finding (Req 19.6)
* 2  usage or configuration error
* 3  runtime error: API failure, rule validation failure, missing optional SDK,
     or failed targets without findings (Req 19.7, 23.7)

Everything that touches the outside world (HTTP transport, scanners, clocks, cache,
environment) comes from a ``Dependencies`` bundle so tests run offline with fakes.
``build_default_dependencies()`` produces the real bundle; the pipeline functions take
an optional ``deps`` argument and fall back to it.

``cache_clear``, ``packs_list`` and ``packs_validate`` are small and self-contained.
"""
from __future__ import annotations

import json
import logging
import os
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cve_sentinel.config.model import ConfigModel
from cve_sentinel.cve.cache import Cache
from cve_sentinel.cve.clock import Clock, Sleeper, SystemClock, SystemSleeper
from cve_sentinel.errors import ExitCode, MissingExtraError, RuntimeSentinelError, UsageError
from cve_sentinel.model.findings import Finding, ScanResult
from cve_sentinel.model.inventory import Target
from cve_sentinel.model.vulnerability import VulnerabilityModel

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class FetchRequest:
    cve_id: str
    refresh: bool = False
    output: Path | None = None


@dataclass(frozen=True)
class ScanRequest:
    cve_id: str
    targets: list[Target] = field(default_factory=list)
    dry_run: bool = False
    refresh: bool = False
    #: ``None`` means use ``config.report.formats``.
    output_formats: list[str] | None = None


@dataclass(frozen=True)
class RulesRequest:
    cve_id: str
    #: ``None`` means every format the pack defines.
    formats: list[str] | None = None
    output_dir: Path | None = None
    refresh: bool = False


@dataclass(frozen=True)
class RemediateRequest:
    cve_id: str
    targets: list[Target] = field(default_factory=list)
    refresh: bool = False


# --------------------------------------------------------------------------
# Dependencies (injectable for offline tests)
# --------------------------------------------------------------------------
class _LazyTransport:
    """Defers creating the httpx client until the first request (dry-run never does)."""

    def __init__(self, proxy: Any | None) -> None:
        self._proxy = proxy
        self._inner: Any | None = None

    def get(self, url: str, headers: Mapping[str, str], timeout: float):
        if self._inner is None:
            from cve_sentinel.cve.client import HttpxTransport

            self._inner = HttpxTransport(self._proxy)
        return self._inner.get(url, headers, timeout)


@dataclass
class Dependencies:
    """Everything the pipeline needs from the outside world."""

    transport: Any                       # cve_sentinel.cve.client.Transport
    scanners: Mapping[str, Any]          # target kind -> Scanner
    clock: Clock = field(default_factory=SystemClock)
    sleeper: Sleeper = field(default_factory=SystemSleeper)
    now: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))
    env: Mapping[str, str] = field(default_factory=lambda: dict(os.environ))
    #: ``None`` -> ``open_cache(cfg)`` (configured backend).
    cache: Cache | None = None


def default_scanners() -> dict[str, Any]:
    """Registry mapping every target kind in ``cli/targets.py`` to its scanner.

    Constructing scanners is cheap and does no I/O; cloud SDKs are imported lazily on
    first use and raise ``MissingExtraError`` (reported with an install hint).
    """
    from cve_sentinel.scanners.aws import aws_scanners
    from cve_sentinel.scanners.azure import AzureScanner
    from cve_sentinel.scanners.filesystem import FilesystemScanner
    from cve_sentinel.scanners.gcp import GcpScanner
    from cve_sentinel.scanners.image import ImageScanner
    from cve_sentinel.scanners.k8s import K8sScanner
    from cve_sentinel.scanners.local import LocalScanner
    from cve_sentinel.scanners.ssh_linux import SshLinuxScanner
    from cve_sentinel.scanners.winrm_windows import WinRmScanner

    registry: dict[str, Any] = {
        "local": LocalScanner(),
        "linux": SshLinuxScanner(),
        "windows": WinRmScanner(),
        "path": FilesystemScanner(),
        "image": ImageScanner(),
        "k8s": K8sScanner(),
    }
    for scanner in aws_scanners():
        registry[scanner.kind] = scanner
    registry.update(AzureScanner().registrations())
    registry.update(GcpScanner().registrations())
    return registry


def build_default_dependencies(cfg: ConfigModel | None = None,
                               env: Mapping[str, str] | None = None) -> Dependencies:
    """Real-world dependency bundle: httpx transport (lazy), all scanners, system clocks."""
    cfg = cfg or ConfigModel()
    return Dependencies(
        transport=_LazyTransport(cfg.proxy),
        scanners=default_scanners(),
        env=dict(os.environ if env is None else env),
    )


# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------
class _ExtraGuard:
    """Scanner wrapper that records ``MissingExtraError`` (then re-raises it).

    The engine turns any scanner exception into a failed target; the guard lets the
    pipeline additionally print the install command (Req 23.7).
    """

    def __init__(self, inner: Any, missing: list[MissingExtraError]) -> None:
        self._inner = inner
        self._missing = missing
        self.kind = inner.kind

    def scan(self, target: Target, ctx: Any):
        try:
            return self._inner.scan(target, ctx)
        except MissingExtraError as exc:
            self._missing.append(exc)
            raise


def _ensure_redactor(env: Mapping[str, str]) -> None:
    """Make sure every handler of the ``cve_sentinel`` logger scrubs credentials (Req 23.5)."""
    from cve_sentinel.scan.redactor import Redactor, env_secret_values

    logger = logging.getLogger("cve_sentinel")
    for handler in logger.handlers:
        if not any(isinstance(f, Redactor) for f in handler.filters):
            handler.addFilter(Redactor(env_secret_values(env)))


def _secrets(env: Mapping[str, str]) -> tuple[str, ...]:
    from cve_sentinel.scan.redactor import env_secret_values

    return env_secret_values(env)


def _eprint(text: str, env: Mapping[str, str] | None = None) -> None:
    from cve_sentinel.scan.redactor import redact

    print(redact(text, _secrets(env or {})), file=sys.stderr)


def _client(cfg: ConfigModel, deps: Dependencies):
    from cve_sentinel.cve.client import CVEClient
    from cve_sentinel.cve.ratelimit import RateLimiter

    limiter = RateLimiter(cfg.rate_limit.requests_per_second, cfg.rate_limit.burst,
                          deps.clock, deps.sleeper)
    cache = deps.cache if deps.cache is not None else open_cache(cfg)
    return CVEClient(cfg, cache, limiter, deps.transport, deps.clock, deps.sleeper,
                     env=deps.env, wall_clock=deps.now)


@dataclass
class _Prepared:
    model: VulnerabilityModel
    pack: Any | None
    ast: Any
    retrieved_at: datetime
    stale: bool


def _prepare(cfg: ConfigModel, cve_id: str, refresh: bool, deps: Dependencies) -> _Prepared:
    """CVEClient -> normalize -> pack load -> build_ast."""
    from cve_sentinel.normalize import normalize
    from cve_sentinel.packs import load
    from cve_sentinel.versioning import build_ast

    fetched = _client(cfg, deps).get(cve_id, refresh=refresh)
    if fetched.stale:
        _eprint(f"warning: CVE API unreachable; using stale cached record for {cve_id}")
    model = normalize(fetched.record)
    pack, pack_warnings = load(cve_id, cfg)
    for w in pack_warnings:
        _eprint(f"warning: {w}")
    ast = build_ast(model, pack)
    return _Prepared(model, pack, ast, fetched.retrieved_at, fetched.stale)


def _binary_inspector(pack: Any | None):
    """Symbol/strings binary heuristic built from the pack's ``symbols`` fingerprint, if any."""
    from cve_sentinel.scan import SymbolBinaryInspector

    for fp in getattr(pack, "fingerprints", None) or []:
        if getattr(fp, "symbols", None):
            return SymbolBinaryInspector.from_pack(pack, name=fp.name)
    return None


def _value_sources(model: VulnerabilityModel) -> dict[str, str]:
    """Provenance of CVSS and CWE values (Req 15.8)."""
    out: dict[str, str] = {}
    for m in model.metrics:
        out[f"cvss:{m.version}:{m.vector}"] = m.source
    for c in model.cwes:
        out[f"cwe:{c.value}"] = c.source
    return out


_PACKAGE_MANAGER_BY_FILE = {
    "package-lock.json": "npm", "yarn.lock": "yarn", "requirements.txt": "pip",
    "poetry.lock": "poetry",
}


def _target_context(finding: Finding):
    from cve_sentinel.remediation import TargetContext

    name = finding.location.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    manager = _PACKAGE_MANAGER_BY_FILE.get(name)
    if name.endswith(".deps.json"):
        manager = "dotnet"
    return TargetContext(package_manager=manager)


def _run_scan(cfg: ConfigModel, prep: _Prepared, targets: list[Target], deps: Dependencies
              ) -> tuple[ScanResult, list[MissingExtraError]]:
    from cve_sentinel.remediation import remediate as remediate_finding
    from cve_sentinel.scan import ScanEngine

    missing: list[MissingExtraError] = []
    scanners = {kind: _ExtraGuard(s, missing) for kind, s in deps.scanners.items()}
    engine = ScanEngine(cfg, binary_inspector=_binary_inspector(prep.pack))
    result = engine.run(prep.model, prep.ast, prep.pack, targets, scanners,
                        retrieved_at=prep.retrieved_at, stale=prep.stale)
    findings = [
        f.model_copy(update={"remediation": remediate_finding(f, prep.ast, prep.pack, _target_context(f))})
        for f in result.findings
    ]
    result = result.model_copy(update={"findings": findings,
                                       "value_sources": _value_sources(prep.model)})
    return result, missing


def _report_missing(missing: list[MissingExtraError]) -> None:
    for exc in {e.group: e for e in missing}.values():
        _eprint(f"error: {exc}")


def exit_code_for_result(result: ScanResult, missing: list[MissingExtraError] | None = None) -> int:
    """Property 29: findings -> 1; clean -> 0; failed targets/missing extras -> 3."""
    if result.findings:
        return int(ExitCode.FINDINGS)
    if missing or any(t.status == "failed" for t in result.targets):
        return int(ExitCode.RUNTIME)
    return int(ExitCode.OK)


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------
def fetch(cfg: ConfigModel, req: FetchRequest, deps: Dependencies | None = None) -> int:
    """Fetch (cache-first) and print or write the raw CVE record JSON."""
    deps = deps or build_default_dependencies(cfg)
    _ensure_redactor(deps.env)
    fetched = _client(cfg, deps).get(req.cve_id, refresh=req.refresh)
    if fetched.stale:
        _eprint(f"warning: CVE API unreachable; showing stale cached record for {req.cve_id}")
    text = json.dumps(fetched.record, indent=2, sort_keys=True, ensure_ascii=False)
    if req.output is not None:
        try:
            req.output.parent.mkdir(parents=True, exist_ok=True)
            req.output.write_text(text + "\n", encoding="utf-8")
        except OSError as exc:
            raise RuntimeSentinelError(f"cannot write {req.output}: {exc}") from exc
    else:
        print(text)
    return int(ExitCode.OK)


def _scanner_name(scanner: Any | None) -> str:
    return "(no scanner registered)" if scanner is None else type(scanner).__name__


def _print_plan(req_cve: str, targets: list[Target], formats: list[str], deps: Dependencies) -> None:
    print(f"Dry run: scan plan for {req_cve} (no connections made)")
    for t in targets:
        params = ",".join(f"{k}={v}" for k, v in sorted(t.params.items())
                          if k not in ("password", "token", "secret"))
        print(f"  target {t.id}  kind={t.kind}  scanner={_scanner_name(deps.scanners.get(t.kind))}"
              + (f"  params={params}" if params else ""))
    print(f"  report formats: {', '.join(formats)}")


def scan(cfg: ConfigModel, req: ScanRequest, deps: Dependencies | None = None) -> int:
    from cve_sentinel.report import write

    formats = list(req.output_formats or cfg.report.formats)
    deps = deps or build_default_dependencies(cfg)
    if req.dry_run:
        _print_plan(req.cve_id, req.targets, formats, deps)
        return int(ExitCode.OK)
    _ensure_redactor(deps.env)
    prep = _prepare(cfg, req.cve_id, req.refresh, deps)
    result, missing = _run_scan(cfg, prep, req.targets, deps)
    paths = write(result, formats, cfg.report.output_dir, _secrets(deps.env))
    for p in paths:
        print(f"wrote {p}")
    _report_missing(missing)
    for t in result.targets:
        if t.status == "failed":
            _eprint(f"warning: target {t.target_id} failed: {t.reason}", deps.env)
    print(f"{req.cve_id}: {len(result.findings)} finding(s), "
          f"{sum(t.status == 'failed' for t in result.targets)} failed target(s)")
    return exit_code_for_result(result, missing)


def rules(cfg: ConfigModel, req: RulesRequest, deps: Dependencies | None = None) -> int:
    """Generate and validate detection rules; any validation failure exits 3 (Req 14.7)."""
    from cve_sentinel.rules import RuleFormat, generate_validated
    from cve_sentinel.rules.generator import rules_to_files

    deps = deps or build_default_dependencies(cfg)
    _ensure_redactor(deps.env)
    prep = _prepare(cfg, req.cve_id, req.refresh, deps)
    formats = {RuleFormat(f) for f in req.formats} if req.formats else None
    gen = generate_validated(req.cve_id, prep.pack, prep.ast, formats, deps.now())
    out_dir = req.output_dir or (cfg.report.output_dir / "rules")
    files = rules_to_files(gen.rules)
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        for name, content in files.items():
            (out_dir / name).write_text(content, encoding="utf-8")
    except OSError as exc:
        raise RuntimeSentinelError(f"cannot write rules to {out_dir}: {exc}") from exc
    for name in sorted(files):
        print(f"wrote {out_dir / name}")
    for notice in gen.notices:
        _eprint(f"notice: {notice}")
    for err in gen.errors():
        _eprint(f"error: {err}")
    return int(ExitCode.RUNTIME) if gen.failures else int(ExitCode.OK)


def _print_remediation(finding: Finding) -> None:
    rem = finding.remediation
    print(f"[{finding.target_id}] {finding.item_name} {finding.detected_version} ({finding.location})")
    if rem is None:
        return
    for note in rem.notes:
        print(f"  note: {note}")
    for cmd in rem.upgrade_commands:
        print(f"  $ {cmd}")
    for m in rem.mitigations:
        print(f"  mitigation: {m.title}")
        for line in m.snippet.splitlines():
            print(f"    {line}")


def _print_generic_remediation(prep: _Prepared) -> None:
    """Target-independent guidance: fixed versions from the AST and pack data (text only)."""
    print(f"Remediation guidance for {prep.model.cve_id}")
    shown = False
    for node in prep.ast.nodes:
        if node.fixed_versions:
            shown = True
            label = node.identity.name or node.identity.purl or "package"
            print(f"  {label}: fixed in {', '.join(sorted(node.fixed_versions))}")
    rem = getattr(prep.pack, "remediation", None)
    for fv in getattr(rem, "fixed_versions", []) or []:
        shown = True
        print(f"  release line {fv.line}: fixed in {fv.version}")
    for c in getattr(rem, "commands", []) or []:
        shown = True
        print(f"  $ {c.command}")
    for m in getattr(rem, "mitigations", []) or []:
        shown = True
        print(f"  mitigation: {m.title}")
        for line in (m.snippet or "").splitlines():
            print(f"    {line}")
    for note in getattr(rem, "notes", []) or []:
        shown = True
        print(f"  note: {note}")
    if not shown:
        print("  No fixed version or mitigation is known for this CVE.")


def remediate(cfg: ConfigModel, req: RemediateRequest, deps: Dependencies | None = None) -> int:
    """Print remediation text (never executes anything). With targets, scans them first."""
    deps = deps or build_default_dependencies(cfg)
    _ensure_redactor(deps.env)
    prep = _prepare(cfg, req.cve_id, req.refresh, deps)
    if not req.targets:
        _print_generic_remediation(prep)
        return int(ExitCode.OK)
    result, missing = _run_scan(cfg, prep, req.targets, deps)
    _report_missing(missing)
    for t in result.targets:
        if t.status == "failed":
            _eprint(f"warning: target {t.target_id} failed: {t.reason}", deps.env)
    if not result.findings:
        print(f"No affected software found for {req.cve_id}.")
    for f in result.findings:
        _print_remediation(f)
    failed = missing or any(t.status == "failed" for t in result.targets)
    return int(ExitCode.RUNTIME) if failed else int(ExitCode.OK)


# --------------------------------------------------------------------------
# Cache / packs
# --------------------------------------------------------------------------
def open_cache(cfg: ConfigModel):
    """Construct the cache backend selected by configuration (Req 3.6).

    ``cache.path`` is interpreted per backend:

    * ``json``: always a *directory* (one ``<CVE-ID>.json`` file per record).
    * ``sqlite``: a *directory* when the path is an existing directory or has no file
      suffix (the default ``.cve_sentinel_cache``); the database is then
      ``<path>/cve_cache.sqlite``. A path with a suffix (e.g. ``cache.db``) is used
      directly as the database file.

    Directories are created on demand by the backends (``SqliteCache`` creates the
    parent of the database file, ``JsonFileCache`` its directory).
    """
    from cve_sentinel.cve.cache import JsonFileCache, SqliteCache

    path = Path(cfg.cache.path)
    if cfg.cache.backend == "json":
        return JsonFileCache(path)
    if path.is_dir() or path.suffix == "":
        path = path / "cve_cache.sqlite"
    return SqliteCache(path)


def cache_clear(cfg: ConfigModel, cve_id: str | None) -> int:
    """Remove cache entries for one CVE ID or for all (Req 3.8)."""
    removed = open_cache(cfg).purge(cve_id)
    scope = cve_id or "all CVE IDs"
    print(f"Removed {removed} cache entr{'y' if removed == 1 else 'ies'} for {scope}.")
    return int(ExitCode.OK)


def packs_list(cfg: ConfigModel, cve_id: str | None) -> int:
    """List Detection Packs from the built-in and configured directories."""
    from cve_sentinel.packs import loader

    rows: list[tuple[str, str, str, str]] = []
    problems = 0
    sources = [(loader.BUILTIN_DIR, "builtin")] + [(Path(d), "configured") for d in cfg.packs.directories]
    for directory, origin in sources:
        for path in loader._yaml_files(directory):
            result = loader._load_yaml_file(path, cve_id)
            if result is None:
                continue
            if isinstance(result, loader.PackWarning):
                problems += 1
                print(f"warning: {result}", file=sys.stderr)
                continue
            rows.append((result.name, result.version, ",".join(result.cve_ids), f"{origin}:{path}"))
    if not rows:
        print("No Detection Packs found.")
    for name, version, ids, where in rows:
        print(f"{name}\t{version}\t{ids}\t{where}")
    return int(ExitCode.OK)


def packs_validate(cfg: ConfigModel, path: Path) -> int:
    """Validate one pack YAML file against the schema; exit 3 when invalid."""
    from cve_sentinel.packs import loader

    if not path.is_file():
        raise UsageError(f"pack file not found: {path}")
    result = loader._load_yaml_file(path, None)
    if isinstance(result, loader.PackWarning):
        print(f"INVALID: {result}", file=sys.stderr)
        return int(ExitCode.RUNTIME)
    assert result is not None
    print(f"OK: {result.name} {result.version} ({', '.join(result.cve_ids)})")
    return int(ExitCode.OK)
