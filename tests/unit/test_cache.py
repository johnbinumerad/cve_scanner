from datetime import datetime, timezone

import pytest

from cve_sentinel.cve.cache import Cache, JsonFileCache, SqliteCache

TS = datetime(2025, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
REC = {"cveMetadata": {"cveId": "CVE-2024-0001"}, "x": [1, 2]}


@pytest.fixture(params=["sqlite", "json"])
def cache(request, tmp_path):
    if request.param == "sqlite":
        return SqliteCache(tmp_path / "c.db")
    return JsonFileCache(tmp_path / "cache")


def test_protocol(cache):
    assert isinstance(cache, Cache)


def test_miss_returns_none(cache):
    assert cache.get("CVE-2024-0001") is None


def test_put_get_roundtrip_with_timestamp(cache):
    cache.put("CVE-2024-0001", REC, TS)
    entry = cache.get("CVE-2024-0001")
    assert entry is not None
    assert entry.record == REC
    assert entry.retrieved_at == TS


def test_put_replaces(cache):
    cache.put("CVE-2024-0001", REC, TS)
    cache.put("CVE-2024-0001", {"new": 1}, TS)
    assert cache.get("CVE-2024-0001").record == {"new": 1}


def test_purge_one_and_all(cache):
    for i in range(3):
        cache.put(f"CVE-2024-000{i}", REC, TS)
    assert cache.purge("CVE-2024-0000") == 1
    assert cache.purge("CVE-2024-0000") == 0
    assert cache.purge(None) == 2
    assert cache.purge(None) == 0


def test_json_atomic_write_leaves_no_temp_files(tmp_path):
    c = JsonFileCache(tmp_path)
    c.put("CVE-2024-0001", REC, TS)
    assert [p.name for p in tmp_path.iterdir()] == ["CVE-2024-0001.json"]


def test_json_rejects_path_traversal(tmp_path):
    with pytest.raises(ValueError):
        JsonFileCache(tmp_path).put("../evil", REC, TS)


def test_json_corrupt_file_is_miss(tmp_path):
    c = JsonFileCache(tmp_path)
    (tmp_path / "CVE-2024-0001.json").write_text("{not json")
    assert c.get("CVE-2024-0001") is None


def test_default_ttl_is_24_hours():
    from cve_sentinel.config.model import ConfigModel

    assert ConfigModel().cache.ttl_hours == 24


def test_naive_timestamp_treated_as_utc(cache):
    cache.put("CVE-2024-0001", REC, TS.replace(tzinfo=None))
    assert cache.get("CVE-2024-0001").retrieved_at == TS
