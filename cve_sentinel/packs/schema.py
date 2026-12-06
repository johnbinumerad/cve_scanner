"""Detection Pack schema (Requirements 6.2, 6.5, 6.9, 6.10).

Field names align with what ``versioning.ast.build_ast`` reads from a pack:
``name`` and ``fingerprints`` (``purl``, ``cpe``/``cpes``, ``name``, ``ecosystem``,
``ranges``, ``shared_libs``, ``symbols``, ``binaries``, ``strings``).
"""

from __future__ import annotations

import json
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SCHEMA_VERSION = "1"
CVE_ID_PATTERN = r"^CVE-\d{4}-\d{4,}$"


class _Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PackRange(_Base):
    """A version range in a fingerprint (read by ``build_ast._pack_constraint``)."""

    lower: str | None = None
    upper: str | None = None
    lower_inclusive: bool = True
    upper_inclusive: bool = False
    scheme: Literal["semver", "pep440", "cpe", "generic", "rpm", "deb", "maven"] | None = None
    exclude: bool = False


class Fingerprint(_Base):
    name: str | None = None
    purl: str | None = None
    cpe: str | None = None
    cpes: list[str] = Field(default_factory=list)
    ecosystem: str | None = None
    version_type: str | None = None
    ranges: list[PackRange] = Field(default_factory=list)
    shared_libs: list[str] = Field(default_factory=list)
    symbols: list[str] = Field(default_factory=list)
    binaries: list[str] = Field(default_factory=list)
    strings: list[str] = Field(default_factory=list)
    # Regex (one capture group = version) used by the binary heuristic; optional.
    version_pattern: str | None = None

    @model_validator(mode="after")
    def _needs_identity(self) -> Fingerprint:
        if not (self.name or self.purl or self.cpe or self.cpes):
            raise ValueError("fingerprint needs at least one of name, purl, cpe, cpes")
        return self


class RuleEntry(_Base):
    name: str
    body: str
    variant: Literal["alert", "block"] | None = None
    description: str = ""
    false_positives: str = ""
    reference: str = ""


class PackRules(_Base):
    suricata: list[RuleEntry] = Field(default_factory=list)
    waf: list[RuleEntry] = Field(default_factory=list)
    sigma: list[RuleEntry] = Field(default_factory=list)
    osquery: list[RuleEntry] = Field(default_factory=list)
    yara: list[RuleEntry] = Field(default_factory=list)


class FixedVersion(_Base):
    """A fixed version for one release line (e.g. line ``1.1`` -> ``1.1.1``)."""

    line: str
    version: str


class UpgradeCommand(_Base):
    manager: str
    command: str


class Mitigation(_Base):
    title: str
    description: str = ""
    snippet: str = ""
    kind: str = "generic"  # e.g. nginx, envoy, apache, generic


class PackRemediation(_Base):
    fixed_versions: list[FixedVersion] = Field(default_factory=list)
    commands: list[UpgradeCommand] = Field(default_factory=list)
    mitigations: list[Mitigation] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class DetectionPack(_Base):
    schema_version: str = SCHEMA_VERSION
    name: str = Field(min_length=1)
    version: str = Field(min_length=1)
    cve_ids: list[str] = Field(min_length=1)
    aliases: list[str] = Field(default_factory=list)
    fingerprints: list[Fingerprint] = Field(default_factory=list)
    rules: PackRules = Field(default_factory=PackRules)
    remediation: PackRemediation = Field(default_factory=PackRemediation)
    notes: dict[str, str] = Field(default_factory=dict)

    @field_validator("cve_ids")
    @classmethod
    def _check_cve_ids(cls, v: list[str]) -> list[str]:
        import re

        for item in v:
            if not re.match(CVE_ID_PATTERN, item):
                raise ValueError(f"invalid CVE ID: {item!r}")
        return v


class BinaryHook(Protocol):
    """Optional binary-scan hook supplied by a Python pack."""

    def __call__(self, path: str, data: bytes) -> list[str]: ...


@runtime_checkable
class PythonPackPlugin(Protocol):
    """Interface a Python Detection Pack module exposes as ``plugin`` (or module-level functions)."""

    def get_pack(self) -> DetectionPack: ...

    def scan_hooks(self) -> list[BinaryHook]:  # optional
        ...


def pack_json_schema() -> dict[str, Any]:
    """Published JSON Schema for YAML packs."""
    return DetectionPack.model_json_schema()


def pack_json_schema_text() -> str:
    return json.dumps(pack_json_schema(), indent=2, sort_keys=True)
