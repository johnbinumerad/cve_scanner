"""Configuration models (Req 21). All sections forbid unknown keys."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _split_csv(value: Any) -> Any:
    """Allow comma-separated strings (from env/CLI) for list fields."""
    if isinstance(value, str):
        return [p.strip() for p in value.split(",") if p.strip()]
    return value


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ApiConfig(_Section):
    # Placeholder default; verify against cve.org (Req 1.7).
    base_url: str = "https://cveawg.mitre.org/api"
    timeout_s: float = Field(default=30.0, gt=0)
    user_agent_suffix: str = ""


class RateLimitConfig(_Section):
    requests_per_second: float = Field(default=1.0, gt=0)
    burst: int = Field(default=1, ge=1)


class CacheConfig(_Section):
    backend: Literal["sqlite", "json"] = "sqlite"
    path: Path = Path(".cve_sentinel_cache")
    ttl_hours: float = Field(default=24.0, ge=0)


class ProxyConfig(_Section):
    http: str | None = None
    https: str | None = None
    no_proxy: list[str] = Field(default_factory=list)

    _csv = field_validator("no_proxy", mode="before")(_split_csv)

    @field_validator("http", "https")
    @classmethod
    def _no_credentials(cls, v: str | None) -> str | None:
        if v is not None:
            from urllib.parse import urlsplit

            parts = urlsplit(v)
            if parts.username or parts.password:
                raise ValueError("proxy URL must not embed credentials")
        return v


class ScanConfig(_Section):
    concurrency: int = Field(default=4, ge=1)
    connect_timeout_s: float = Field(default=10.0, gt=0)
    ssh_known_hosts: Path | None = None


class CloudConfig(_Section):
    aws_regions: list[str] = Field(default_factory=list)
    azure_subscriptions: list[str] = Field(default_factory=list)
    gcp_projects: list[str] = Field(default_factory=list)

    _csv = field_validator(
        "aws_regions", "azure_subscriptions", "gcp_projects", mode="before"
    )(_split_csv)


class PacksConfig(_Section):
    directories: list[Path] = Field(default_factory=list)
    python_pack_directories: list[Path] = Field(default_factory=list)

    _csv = field_validator("directories", "python_pack_directories", mode="before")(
        _split_csv
    )


class ReportConfig(_Section):
    output_dir: Path = Path("reports")
    formats: list[Literal["json", "sarif", "html"]] = Field(
        default_factory=lambda: ["json"]
    )

    _csv = field_validator("formats", mode="before")(_split_csv)


class ConfigModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    api: ApiConfig = Field(default_factory=ApiConfig)
    rate_limit: RateLimitConfig = Field(default_factory=RateLimitConfig)
    cache: CacheConfig = Field(default_factory=CacheConfig)
    proxy: ProxyConfig | None = None
    scan: ScanConfig = Field(default_factory=ScanConfig)
    cloud: CloudConfig = Field(default_factory=CloudConfig)
    packs: PacksConfig = Field(default_factory=PacksConfig)
    report: ReportConfig = Field(default_factory=ReportConfig)


def config_json_schema() -> dict[str, Any]:
    """JSON Schema for the configuration file (Req 21.2)."""
    return ConfigModel.model_json_schema()


def write_config_schema(path: Path) -> None:
    path.write_text(json.dumps(config_json_schema(), indent=2, sort_keys=True) + "\n")
