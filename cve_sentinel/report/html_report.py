"""HTML reporter (Req 19.1, 19.3, 19.5).

Renders a self-contained page (inline CSS, no external assets) using Jinja2
with ``autoescape=True`` so all target- and CVE-derived text is escaped.
Strings are secret-redacted before rendering.
"""
from __future__ import annotations

from collections.abc import Iterable

from jinja2 import Environment

from cve_sentinel.model.findings import ScanResult
from cve_sentinel.report.json_report import _scrub
from cve_sentinel.scan.redactor import Redactor

_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CVE_Sentinel report: {{ r.cve_id }}</title>
<style>
body{font-family:system-ui,sans-serif;margin:2rem;color:#111;background:#fff}
table{border-collapse:collapse;width:100%;margin-bottom:1.5rem}
th,td{border:1px solid #555;padding:.4rem .6rem;text-align:left;vertical-align:top}
th{background:#eee}
pre{white-space:pre-wrap;background:#f5f5f5;padding:.5rem}
</style>
</head>
<body>
<main>
<h1>CVE_Sentinel report: {{ r.cve_id }}</h1>
<h2>Summary</h2>
<table>
<caption>Scan summary</caption>
<tbody>
<tr><th scope="row">CVE ID</th><td>{{ r.cve_id }}</td></tr>
<tr><th scope="row">Record retrieved</th><td>{{ r.retrieved_at }}</td></tr>
<tr><th scope="row">Cache stale</th><td>{{ "yes" if r.stale else "no" }}</td></tr>
<tr><th scope="row">Detection pack</th><td>{% if r.pack %}{{ r.pack.name }} {{ r.pack.version }}{% else %}none{% endif %}</td></tr>
</tbody>
</table>
{% if r.warnings %}
<h2>Warnings</h2>
<ul>{% for w in r.warnings %}<li>{{ w }}</li>{% endfor %}</ul>
{% endif %}
<h2>Targets</h2>
{% if r.targets %}
<table>
<caption>Target statuses</caption>
<thead><tr><th scope="col">Target</th><th scope="col">Status</th><th scope="col">Reason</th></tr></thead>
<tbody>
{% for t in r.targets %}<tr><th scope="row">{{ t.target_id }}</th><td>{{ t.status }}</td><td>{{ t.reason or "" }}</td></tr>
{% endfor %}</tbody>
</table>
{% else %}<p>No targets.</p>{% endif %}
<h2>Findings</h2>
{% if r.findings %}
<table>
<caption>Findings</caption>
<thead><tr><th scope="col">Target</th><th scope="col">Item</th><th scope="col">Version</th><th scope="col">Location</th><th scope="col">Status</th><th scope="col">Remediation</th></tr></thead>
<tbody>
{% for f in r.findings %}<tr>
<th scope="row">{{ f.target_id }}</th><td>{{ f.item_name }}</td><td>{{ f.detected_version }}</td><td>{{ f.location }}</td><td>{{ f.status }}</td>
<td>{% if f.remediation %}
{% for c in f.remediation.upgrade_commands %}<pre>{{ c }}</pre>{% endfor %}
{% for m in f.remediation.mitigations %}<p>{{ m.title }}</p><pre>{{ m.snippet }}</pre>{% endfor %}
{% for n in f.remediation.notes %}<p>{{ n }}</p>{% endfor %}
{% endif %}</td>
</tr>
{% endfor %}</tbody>
</table>
{% else %}<p>No findings.</p>{% endif %}
{% if r.value_sources %}
<h2>Value sources</h2>
<table>
<caption>Value sources</caption>
<thead><tr><th scope="col">Field</th><th scope="col">Source</th></tr></thead>
<tbody>
{% for k, v in r.value_sources.items() %}<tr><th scope="row">{{ k }}</th><td>{{ v }}</td></tr>
{% endfor %}</tbody>
</table>
{% endif %}
</main>
</body>
</html>
"""

_ENV = Environment(autoescape=True)
_COMPILED = _ENV.from_string(_TEMPLATE)


def to_html(result: ScanResult, secrets: Iterable[str] = ()) -> str:
    """Render a self-contained, escaped, secret-redacted HTML report."""
    data = _scrub(result.model_dump(mode="json"), Redactor(secrets))
    return _COMPILED.render(r=data)
