"""Report download for a finished scan (RF-18)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query, Response, status
from sqlmodel import select

from webvigil.api.db import Finding as FindingRow
from webvigil.api.db import Scan, ScanStatus, SuppressionEvent
from webvigil.api.deps import HTTP_422_UNPROCESSABLE, CurrentUser, ScanId, SessionDep
from webvigil.api.mapping import rows_to_result
from webvigil.api.report_enrichment import enrich
from webvigil.api.routes.suppression import load_events_for_findings
from webvigil.api.suppression import FindingRef, resolve_many
from webvigil.core.output import Sink, safe_text
from webvigil.reporting import get_reporter
from webvigil.reporting._ordering import sort_findings

router = APIRouter(prefix="/scans", tags=["reports"])

_FORMATS = ("json", "sarif", "html", "md")
_WITH_RESULTS = {ScanStatus.COMPLETED, ScanStatus.INTERRUPTED}
_MEDIA_TYPE = {
    "json": "application/json",
    "sarif": "application/sarif+json",
    "html": "text/html; charset=utf-8",
    "md": "text/markdown; charset=utf-8",
}
_HTML_CSP = "sandbox; default-src 'none'; style-src 'unsafe-inline'"


@router.get("/{scan_id}/report")
def download_report(
    scan_id: ScanId,
    _user: CurrentUser,
    session: SessionDep,
    report_format: str = Query(default="json", alias="format", max_length=4096),
    download: bool = Query(default=True),
) -> Response:
    """
    Render a finished scan into ``json`` / ``sarif`` / ``html`` / ``md`` from the stored
    rows. ``download=false`` serves it inline. 409 when the scan has no results.
    """
    if report_format not in _FORMATS:
        detail = safe_text(f"unknown format: {report_format!r}", Sink.MESSAGE)
        raise HTTPException(HTTP_422_UNPROCESSABLE, detail)
    scan = session.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    if ScanStatus(scan.status) not in _WITH_RESULTS:
        raise HTTPException(status.HTTP_409_CONFLICT, "the scan has no results to report")

    findings = list(session.exec(select(FindingRow).where(FindingRow.scan_id == scan_id)))
    result = rows_to_result(scan, findings)
    # JSON preserves canonical storage order; SARIF, HTML and Markdown use the shared display
    # order. Everything attached by position below must follow the format being rendered.
    ordered_findings = (
        sort_findings(result.findings)
        if report_format in ("sarif", "html", "md")
        else list(result.findings)
    )
    row_of = {id(finding): row for finding, row in zip(result.findings, findings, strict=True)}
    ordered_rows = [row_of[id(finding)] for finding in ordered_findings]
    body = get_reporter(report_format).render(result)
    payload = _suppression_payload(session, findings, ordered_rows=ordered_rows)
    if report_format == "sarif":
        payload["_sarif_finding_meta"] = [
            {
                "confidence": {
                    "name": finding.confidence.name,
                    "value": int(finding.confidence),
                },
                "evidence": {
                    "count": len(finding.evidence),
                    "labels": [item.label for item in finding.evidence],
                },
            }
            for finding in ordered_findings
        ]
    profile = _profile_payload(scan.options or {})
    if profile:
        payload["profile"] = profile
    body = enrich(report_format, body, payload)
    disposition = "attachment" if download else "inline"
    headers = {
        "content-disposition": f'{disposition}; filename="awss-{scan_id}.{report_format}"',
        "x-content-type-options": "nosniff",
    }
    if report_format == "html":
        headers["content-security-policy"] = _HTML_CSP
    return Response(content=body, media_type=_MEDIA_TYPE[report_format], headers=headers)


def _suppression_payload(
    session: SessionDep,
    findings: list[FindingRow],
    ordered_rows: list[FindingRow] | None = None,
) -> dict[str, Any]:
    """
    The ``suppressions`` annotation for one report, keyed by fingerprint, plus
    optional per-finding entries in ``ordered_rows`` order, matched by row id.
    """
    refs = [FindingRef(row.id, row.fingerprint) for row in findings]
    events = load_events_for_findings(session, findings)
    states = resolve_many(refs, events)
    by_fingerprint: dict[str, dict[str, Any]] = {}
    per_row_info: dict[int, dict[str, Any]] = {}
    for row in findings:
        state = states.get(row.id) if row.id is not None else None
        if state is not None and state.status == "suppressed" and state.winner is not None:
            winner: SuppressionEvent = state.winner
            entry = {
                "status": state.status,
                "reason": winner.reason,
                "username": winner.username,
                "created_at": winner.created_at.isoformat(),
                "event_id": winner.id,
                "scope": winner.scope,
            }
            by_fingerprint[row.fingerprint] = entry
            if row.id is not None:
                per_row_info[row.id] = entry

    payload: dict[str, Any] = {"suppressions": by_fingerprint}
    if ordered_rows is not None and per_row_info:
        payload["_per_finding_suppressions"] = [
            per_row_info.get(row.id) if row.id is not None else None for row in ordered_rows
        ]
    return payload


def _profile_payload(options: dict[str, Any]) -> dict[str, Any]:
    """The ``profile`` annotation for one report, from the scan's stored options."""
    from webvigil.profiles.policy import ScanProfile, get_profile_config

    profile_id = options.get("profile")
    if not isinstance(profile_id, str):
        return {}
    try:
        profile = ScanProfile[profile_id.upper()]
        config = get_profile_config(profile)
    except (KeyError, ValueError):
        return {}
    return {
        "id": profile.name.lower(),
        "auth_required_on_active": config.auth_required_on_active,
        "opt_in_checks": sorted(config.opt_in_checks),
        "enabled_kinds": sorted(config.enabled_kinds),
        "limits": config.limits,
    }
