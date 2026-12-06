"""Interim mitigations supplied by packs (Req 18.6, 18.7, 18.9)."""

from __future__ import annotations

from typing import Any

from cve_sentinel.model.findings import Mitigation

# Mitigation kinds that only apply to targets serving HTTP traffic.
HTTP_KINDS = frozenset({"nginx", "envoy", "apache", "http"})


def convert_mitigations(pack_mitigations: list[Any], serves_http: bool | None) -> list[Mitigation]:
    """Convert pack mitigations to report mitigations.

    HTTP-specific kinds are dropped only when the target is known not to serve HTTP.
    """
    out: list[Mitigation] = []
    for m in pack_mitigations:
        kind = (getattr(m, "kind", None) or "generic")
        if serves_http is False and kind.lower() in HTTP_KINDS:
            continue
        title = getattr(m, "title", "")
        desc = getattr(m, "description", "") or ""
        snippet = getattr(m, "snippet", "") or desc
        out.append(Mitigation(title=title, kind=kind, snippet=snippet))
    return out
