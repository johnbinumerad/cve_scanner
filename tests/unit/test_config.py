import pytest

from cve_sentinel.config import (
    ConfigError,
    ConfigModel,
    config_json_schema,
    load_config,
    merge_layers,
    reject_secrets,
)
from cve_sentinel.errors import UsageError


def test_defaults():
    cfg = load_config(None, {}, {})
    assert cfg.cache.ttl_hours == 24
    assert cfg.proxy is None


def test_precedence(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("rate_limit:\n  requests_per_second: 2\n  burst: 5\n")
    env = {"CVE_SENTINEL_RATE_LIMIT__REQUESTS_PER_SECOND": "3", "PATH": "/x"}
    cli = {"rate_limit": {"requests_per_second": 4}}
    cfg = load_config(f, env, cli)
    assert cfg.rate_limit.requests_per_second == 4
    assert cfg.rate_limit.burst == 5
    assert load_config(f, env, {}).rate_limit.requests_per_second == 3


def test_env_list_csv():
    cfg = load_config(None, {"CVE_SENTINEL_CLOUD__AWS_REGIONS": "a, b"}, {})
    assert cfg.cloud.aws_regions == ["a", "b"]


def test_unknown_key_names_path(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("cache:\n  bogus: 1\n")
    with pytest.raises(ConfigError) as ei:
        load_config(f, {}, {})
    assert ei.value.key_path == "cache.bogus"
    assert isinstance(ei.value, UsageError)


def test_secret_rejected(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("api:\n  api_key: abc\n")
    with pytest.raises(ConfigError) as ei:
        load_config(f, {}, {})
    assert ei.value.key_path == "api.api_key"


def test_proxy_credentials_rejected():
    with pytest.raises(ConfigError):
        load_config(None, {}, {"proxy": {"http": "http://u:p@host:1"}})


def test_reject_secrets_ok():
    reject_secrets({"api": {"base_url": "x"}})


def test_merge_layers_and_schema():
    assert merge_layers({"a": {"b": 1}}, {"a": {"b": 2}}, {}) == {"a": {"b": 2}}
    schema = config_json_schema()
    assert schema["additionalProperties"] is False
    assert set(ConfigModel.model_fields) <= set(schema["properties"])
