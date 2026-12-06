"""Scan targets and inventory items."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

TargetKind = Literal[
    "linux", "windows", "local", "path", "image", "aws-ec2", "ecr", "lambda",
    "azure-vm", "acr", "gcp-gce", "gcp-ar", "k8s",
]


class _Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Target(_Base):
    id: str
    kind: TargetKind
    params: dict[str, str] = Field(default_factory=dict)


class K8sRef(_Base):
    namespace: str
    pod: str
    container: str


class InventoryItem(_Base):
    name: str
    version: str
    ecosystem: str | None = None
    purl: str | None = None
    location: str
    image_digest: str | None = None
    layer_digest: str | None = None
    k8s: K8sRef | None = None
