"""Scan engine: concurrent, failure-isolated scanning (Requirements 7.1-7.6, 6.4)."""
from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any

from cve_sentinel.config.model import ConfigModel
from cve_sentinel.model.findings import Finding, PackRef, ScanResult, TargetStatus
from cve_sentinel.model.inventory import Target
from cve_sentinel.model.vulnerability import VulnerabilityModel
from cve_sentinel.versioning import AffectedAST

from .matcher import Matcher
from .scanner import BinaryInspector, ScanContext, ScanOutcome, Scanner

log = logging.getLogger(__name__)


def _index(scanners: Iterable[Scanner] | Mapping[str, Scanner]) -> dict[str, Scanner]:
    if isinstance(scanners, Mapping):
        return dict(scanners)
    return {s.kind: s for s in scanners}


class ScanEngine:
    def __init__(self, config: ConfigModel | None = None,
                 binary_inspector: BinaryInspector | None = None) -> None:
        self.config = config or ConfigModel()
        self.binary_inspector = binary_inspector

    def _scan_one(self, target: Target, scanner: Scanner | None, ctx: ScanContext,
                  matcher: Matcher) -> tuple[TargetStatus, list[Finding], list[str]]:
        if scanner is None:
            return (TargetStatus(target_id=target.id, status="failed",
                                 reason=f"no scanner registered for target kind {target.kind!r}"), [], [])
        try:
            outcome: ScanOutcome = scanner.scan(target, ctx)
            findings = matcher.match_all(target.id, outcome.items) if outcome.status == "scanned" else []
            warnings = [f"{target.id}: {w}" for w in outcome.warnings]
            return TargetStatus(target_id=target.id, status=outcome.status, reason=outcome.reason), findings, warnings
        except Exception as exc:  # noqa: BLE001 - isolation boundary (Req 7.3)
            log.warning("scanner for target %s failed: %s", target.id, type(exc).__name__)
            reason = f"{type(exc).__name__}: {exc}"
            return TargetStatus(target_id=target.id, status="failed", reason=reason), [], []

    def run(self, model: VulnerabilityModel, ast: AffectedAST, pack: Any | None,
            targets: Iterable[Target], scanners: Iterable[Scanner] | Mapping[str, Scanner],
            *, retrieved_at: datetime | None = None, stale: bool = False) -> ScanResult:
        targets = list(targets)
        by_kind = _index(scanners)
        pack_name = getattr(pack, "name", None)
        ctx = ScanContext(ast=ast, config=self.config, pack=pack, binary_inspector=self.binary_inspector)
        matcher = Matcher(ast, pack_name)
        workers = max(1, self.config.scan.concurrency)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(self._scan_one, t, by_kind.get(t.kind), ctx, matcher) for t in targets]
            results = [f.result() for f in futures]  # input order => deterministic output
        warnings = matcher.discrepancy_warnings()
        if pack is None:
            warnings.append("no detection pack applies; using generic fallback from the CVE record")
        statuses, findings = [], []
        for status, fnds, warns in results:
            statuses.append(status)
            findings.extend(fnds)
            warnings.extend(warns)
        return ScanResult(
            cve_id=model.cve_id,
            retrieved_at=retrieved_at or model.modified or datetime.now(UTC),
            stale=stale,
            pack=PackRef(name=pack.name, version=pack.version) if pack is not None else None,
            targets=statuses,
            findings=findings,
            warnings=warnings,
        )
