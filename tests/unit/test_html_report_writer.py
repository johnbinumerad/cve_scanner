"""Unit tests for the HTML reporter and report writer."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from cve_sentinel.errors import UsageError
from cve_sentinel.model.findings import Finding, PackRef, ScanResult, TargetStatus
from cve_sentinel.report import ReportWriteError, to_html, write
from cve_sentinel.report import writer as writer_mod

XSS = "<script>alert(1)</script>"


def _result(text: str = "x") -> ScanResult:
    return ScanResult(
        cve_id="CVE-2026-111497",
        retrieved_at=datetime(2026, 1, 2, tzinfo=timezone.utc),
        pack=PackRef(name="brotli", version="1.0"),
        targets=[TargetStatus(target_id=text, status="failed", reason=text)],
        findings=[Finding(target_id=text, item_name=text, detected_version="1.1.0",
                          location=text, status="affected")],
        warnings=[text],
        value_sources={text: text},
    )


def test_html_escapes_and_is_accessible():
    html = to_html(_result(XSS))
    assert XSS not in html
    assert "&lt;script&gt;" in html
    assert '<html lang="en">' in html
    assert '<th scope="col">' in html and "<h1>" in html and "<h2>" in html
    assert "http://" not in html and "https://" not in html


def test_html_contains_required_fields():
    html = to_html(_result())
    for needle in ("CVE-2026-111497", "brotli", "2026-01-02", "affected", "failed"):
        assert needle in html


def test_write_all_formats_creates_dir(tmp_path):
    out = tmp_path / "a" / "b"
    paths = write(_result(), ["json", "sarif", "html"], out)
    assert sorted(p.name for p in paths) == ["report.html", "report.json", "report.sarif"]
    assert json.loads((out / "report.sarif").read_text())["version"] == "2.1.0"
    assert not list(out.glob("*.tmp"))


def test_write_only_requested_formats(tmp_path):
    write(_result(), ["json"], tmp_path)
    assert [p.name for p in tmp_path.iterdir()] == ["report.json"]


def test_unknown_format_rejected(tmp_path):
    with pytest.raises(UsageError):
        write(_result(), ["pdf"], tmp_path)


def test_partial_failure_reported(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("render broke")
    monkeypatch.setattr(writer_mod, "to_html", boom)
    with pytest.raises(ReportWriteError) as ei:
        write(_result(), ["json", "html"], tmp_path)
    assert "html" in ei.value.failures and "render broke" in str(ei.value)
    assert [p.name for p in ei.value.written] == ["report.json"]
    assert (tmp_path / "report.json").exists() and not (tmp_path / "report.html").exists()
    assert not list(tmp_path.glob("*.tmp"))
