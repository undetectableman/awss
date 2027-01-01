"""
Suppression actions on a finding (spec 028, P0.3).

One POST, two scopes: the default records the action on the named finding only;
``?scope=global`` records it on the finding's fingerprint, so it governs every
finding that shares the identity — including findings of scans not run yet. The
scan's result itself is never touched: an action is a new append-only
``suppression_event`` row, and the monotonic ``id`` is the order key the
effective state resolves on (:mod:`webvigil.api.suppression`).

Global scope is reachable only through a real finding: its row supplies the
fingerprint, so no client ever types one and no rule exists without a finding.
"""

from typing import Any, cast

from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import func
from sqlmodel import select

from webvigil.api.client_address import request_client
from webvigil.api.db import Finding as FindingRow
from webvigil.api.db import Scan, ScanStatus, SuppressionEvent
from webvigil.api.deps import CurrentUser, ScanId, SessionDep
from webvigil.api.events import SuppressionEvent as SuppressionEventName
from webvigil.api.events import record_suppression
from webvigil.api.schemas import SuppressionEventOut, SuppressionRequest, SuppressionScope

router = APIRouter(prefix="/scans", tags=["suppression"])

# The same two statuses a report downloads from (reports.py): results exist and can be acted on.
_WITH_RESULTS = {ScanStatus.COMPLETED, ScanStatus.INTERRUPTED}

_EVENT_BY_NAME = {
    ("single", "suppress"): SuppressionEventName.SINGLE_SUPPRESSED,
    ("single", "unsuppress"): SuppressionEventName.SINGLE_UNSUPPRESSED,
    ("global", "suppress"): SuppressionEventName.GLOBAL_SUPPRESSED,
    ("global", "unsuppress"): SuppressionEventName.GLOBAL_UNSUPPRESSED,
}


@router.post("/{scan_id}/findings/{finding_id}/suppression", status_code=status.HTTP_201_CREATED)
def set_suppression(
    scan_id: ScanId,
    finding_id: ScanId,
    body: SuppressionRequest,
    user: CurrentUser,
    session: SessionDep,
    request: Request,
    scope: SuppressionScope = Query(default="single"),
) -> SuppressionEventOut:
    """
    Record a suppression or unsuppression on a finding — for it alone, or for every finding
    sharing its fingerprint when ``scope=global``.

    404 when the scan or the finding is unknown (or the finding belongs to another scan);
    409 when the scan has no results to act on; 422 for a non-string action or scope.
    Returns the stored event.
    """
    scan = session.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    if ScanStatus(scan.status) not in _WITH_RESULTS:
        raise HTTPException(status.HTTP_409_CONFLICT, "the scan has no results to act on")
    finding = session.get(FindingRow, finding_id)
    if finding is None or finding.scan_id != scan_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")

    event = SuppressionEvent(
        action=body.action,
        scope=scope,
        scan_id=scan_id if scope == "single" else None,
        finding_id=finding.id if scope == "single" else None,
        fingerprint=finding.fingerprint if scope == "global" else None,
        reason=body.reason,
        username=user.username,
    )
    session.add(event)
    session.commit()
    session.refresh(event)

    record_suppression(
        _EVENT_BY_NAME[(scope, body.action)],
        username=user.username,
        client=request_client(request),
        scan_id=event.scan_id,
        finding_id=event.finding_id,
        fingerprint=event.fingerprint,
        reason=event.reason,
    )
    return SuppressionEventOut.from_row(event)


def load_events_for_findings(session: SessionDep, rows: list[FindingRow]) -> list[SuppressionEvent]:
    """
    One batched load of the latest event per single finding and global fingerprint.

    Args:
        session (SessionDep): The request-scoped session.
        rows (list[FindingRow]): The finding rows to load events for.

    Returns:
        list[SuppressionEvent]: At most one single-scope event per finding and one global
            event per fingerprint. Older events remain append-only in the database, but
            cannot win over the latest event in their own scope; returning only these
            candidates bounds read cost as the audit history grows.
    """
    if not rows:
        return []
    finding_ids = [row.id for row in rows if row.id is not None]
    fingerprints = sorted({row.fingerprint for row in rows if row.fingerprint})
    conditions = []
    if finding_ids:
        latest_single_ids = (
            select(func.max(SuppressionEvent.id))
            .where(
                SuppressionEvent.scope == "single",
                cast(Any, SuppressionEvent.finding_id).in_(finding_ids),
            )
            .group_by(cast(Any, SuppressionEvent.finding_id))
        )
        conditions.append(
            select(SuppressionEvent).where(cast(Any, SuppressionEvent.id).in_(latest_single_ids))
        )
    if fingerprints:
        latest_global_ids = (
            select(func.max(SuppressionEvent.id))
            .where(
                SuppressionEvent.scope == "global",
                cast(Any, SuppressionEvent.fingerprint).in_(fingerprints),
            )
            .group_by(cast(Any, SuppressionEvent.fingerprint))
        )
        conditions.append(
            select(SuppressionEvent).where(cast(Any, SuppressionEvent.id).in_(latest_global_ids))
        )
    events: list[SuppressionEvent] = []
    for statement in conditions:
        events.extend(session.exec(statement).all())
    return events
