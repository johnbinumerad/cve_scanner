"""Findings and scan results (Requirements 7.5, 7.6)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class _Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ConstraintRef(_Base):
    """Plain description of the version constraint that produced a finding.

    The full AST constraint type lives with the AST models; this is the
    serializable snapshot recorded on a finding.
    """

    scheme: Literal["semver", "pep440", "cpe", "generic", "rpm", "deb", "maven"]
    lower: str | None = None
    lower_inclusive: bool = True
    upper: str | None = None
    upper_inclusive: bool = False
    exclude: bool = False
    source: str = "record"


class Mitigation(_Base):
    title: str
    kind: str | None = None  # e.g. "nginx", "envoy", "apache"
    snippet: str


class Remediation(_Base):
    upgrade_commands: list[str] = Field(default_factory=list)
    mitigations: list[Mitigation] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    fix_available: bool = False


class Finding(_Base):
    target_id: str
    item_name: str
    detected_version: str
    location: str
    constraint: ConstraintRef | None = None
    status: Literal["affected", "indeterminate"]
    raw_version: str | None = None
    evidence: dict[str, str] = Field(default_factory=dict)
    remediation: Remediation | None = None


class TargetStatus(_Base):
    target_id: str
    status: Literal["scanned", "failed", "skipped"]
    reason: str | None = None


class PackRef(_Base):
    name: str
    version: str


class ScanResult(_Base):
    cve_id: str
    retrieved_at: datetime
    stale: bool = False
    pack: PackRef | None = None
    targets: list[TargetStatus] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    value_sources: dict[str, str] = Field(default_factory=dict)
