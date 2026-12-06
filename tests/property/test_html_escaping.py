"""Property test: HTML report escapes all external text (offline)."""

from __future__ import annotations

from datetime import datetime, timezone
from html.parser import HTMLParser

from hypothesis import given, settings
from hypothesis import strategies as st

from cve_sentinel.model.findings import (
    Finding,
    Mitigation,
    PackRef,
    Remediation,
    ScanResult,
    TargetStatus,
)
from cve_sentinel.report.html_report import to_html

_HOSTILE = [
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    "'><svg/onload=alert(1)>",
    "</td></tr></table><h1>pwned</h1>",
    "<!-- c --><a href=\"javascript:alert(1)\">x</a>",
    "&lt;b&gt;&amp;<b>",
]
# Markup-heavy random text; avoids '=' after secret-looking words so the
# redactor (which is orthogonal to escaping) stays a no-op.
_random = st.text(alphabet="<>&\"'/=!;-xyz ", min_size=0, max_size=30)
_hostile = st.sampled_from(_HOSTILE) | _random | st.builds(
    lambda a, b, c: a + b + c, _random, st.sampled_from(_HOSTILE), _random
)
_N = 12


class _Events(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.events: list[tuple] = []

    def handle_starttag(self, tag, attrs):
        self.events.append(("start", tag, tuple(attrs)))

    def handle_startendtag(self, tag, attrs):
        self.events.append(("startend", tag, tuple(attrs)))

    def handle_endtag(self, tag):
        self.events.append(("end", tag))

    def handle_comment(self, data):
        self.events.append(("comment", data))

    def handle_decl(self, decl):
        self.events.append(("decl", decl))

    def handle_pi(self, data):
        self.events.append(("pi", data))


def _structure(html: str) -> list[tuple]:
    p = _Events()
    p.feed(html)
    p.close()
    return p.events


def _build(v: list[str]) -> ScanResult:
    return ScanResult(
        cve_id="CVE-2024-12345",
        retrieved_at=datetime(2024, 1, 1, tzinfo=timezone.utc),
        pack=PackRef(name=v[0], version=v[1]),
        targets=[TargetStatus(target_id=v[2], status="failed", reason=v[3])],
        findings=[
            Finding(
                target_id=v[4],
                item_name=v[5],
                detected_version=v[6],
                location=v[7],
                status="affected",
                remediation=Remediation(
                    upgrade_commands=[v[8]],
                    mitigations=[Mitigation(title=v[9], snippet=v[10])],
                    notes=[v[11]],
                ),
            )
        ],
        warnings=[v[3]],
        value_sources={v[2]: v[5]},
    )


# Feature: cve-sentinel, Property 28: HTML output escapes all external text
# **Validates: Requirements 19.5**
@settings(max_examples=100)
@given(values=st.lists(_hostile, min_size=_N, max_size=_N))
def test_html_report_escapes_external_text(values):
    html = to_html(_build(values))
    baseline = to_html(_build(["x"] * _N))

    # Parsed structure (tags, attributes, comments) is identical to a render
    # with benign text: no injected elements, attributes, comments or decls.
    assert _structure(html) == _structure(baseline)
    assert not any(e[0] in ("comment", "pi") for e in _structure(html))

    # No raw markup-significant text survives unescaped.
    for s in values:
        if len(s) >= 3 and any(ch in s for ch in "<>"):
            assert s not in html
    assert "<script" not in html.lower()
