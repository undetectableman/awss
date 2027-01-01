"""
Deterministic effective-state resolution for finding suppression (spec 028, P0.3).

The table is the source of truth; this module only reads and orders it. The single
precedence rule (findings.md §3) is applied here: a finding's pool is its single-scope
events (by ``finding_id``) plus the global events keyed on its ``fingerprint``; the
highest-``id`` event in the pool wins, and because SQLite serialises writers, ``id``
order equals commit order — so the result is deterministic with no ``created_at``
tie-break. Pure: no database, no I/O, no mutation of the caller's events.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from webvigil.api.db import SuppressionEvent


@dataclass(frozen=True)
class FindingRef:
    """
    The two keys the resolver needs from a finding row.

    Attributes:
        id (int | None): The finding row's primary key (the single-scope event key).
        fingerprint (str | None): Its 16-hex identity (the global-scope event key);
            ``None`` reaches global events not at all.
    """

    id: int | None
    fingerprint: str | None


@dataclass(frozen=True)
class EffectiveState:
    """
    A finding's effective status and the event that decided it.

    Attributes:
        status (str): ``"open"`` or ``"suppressed"``.
        winner (SuppressionEvent | None): The highest-id event of the pool when the
            finding is suppressed; ``None`` when open, so a caller shows nothing extra.
    """

    status: str
    winner: SuppressionEvent | None


def _pool(ref: FindingRef, events: Iterable[SuppressionEvent]) -> list[SuppressionEvent]:
    """
    Args:
        ref (FindingRef): The finding to resolve.
        events (Iterable[SuppressionEvent]): The events to search.

    Returns:
        list[SuppressionEvent]: This finding's pool — its single-scope events plus the
            global events keyed on its fingerprint (only when it has one).
    """
    pool = (
        [event for event in events if event.scope == "single" and event.finding_id == ref.id]
        if ref.id is not None
        else []
    )
    if ref.fingerprint is not None:
        pool += [
            event
            for event in events
            if event.scope == "global" and event.fingerprint == ref.fingerprint
        ]
    return pool


def resolve_effective_state(ref: FindingRef, events: Sequence[SuppressionEvent]) -> EffectiveState:
    """
    The single precedence rule for one finding.

    Args:
        ref (FindingRef): The finding to resolve.
        events (Sequence[SuppressionEvent]): All candidate events (typically the one
            batched load for the page; order is irrelevant — ``id`` decides).

    Returns:
        EffectiveState: ``suppressed`` iff the highest-``id`` event in the pool is a
            ``suppress``; else ``open``. An empty pool is open with no winner.
    """
    pool = _pool(ref, events)
    pool = [event for event in pool if event.id is not None]
    if not pool:
        return EffectiveState(status="open", winner=None)
    winner = max(pool, key=lambda event: event.id or 0)
    if winner.action == "suppress":
        return EffectiveState(status="suppressed", winner=winner)
    return EffectiveState(status="open", winner=None)


def resolve_many(
    refs: Sequence[FindingRef], events: Sequence[SuppressionEvent]
) -> dict[int, EffectiveState]:
    """
    Resolve every finding against one shared event list — the batch path
    ``list_findings`` uses, so a page is one load and a set of lookups, not an N+1.

    Args:
        refs (Sequence[FindingRef]): The findings to resolve.
        events (Sequence[SuppressionEvent]): The events to search, shared across all.

    Returns:
        dict[int, EffectiveState]: Each finding's state, keyed by its id (``None``-id
            refs are omitted — there is nothing to key them under).
    """
    latest_single: dict[int, SuppressionEvent] = {}
    latest_global: dict[str, SuppressionEvent] = {}
    for event in events:
        event_id = event.id
        if event_id is None:
            continue
        if event.scope == "single" and event.finding_id is not None:
            previous = latest_single.get(event.finding_id)
            previous_id = previous.id if previous is not None else None
            if previous is None or previous_id is None or event_id > previous_id:
                latest_single[event.finding_id] = event
        elif event.scope == "global" and event.fingerprint is not None:
            previous = latest_global.get(event.fingerprint)
            previous_id = previous.id if previous is not None else None
            if previous is None or previous_id is None or event_id > previous_id:
                latest_global[event.fingerprint] = event

    resolved: dict[int, EffectiveState] = {}
    for ref in refs:
        if ref.id is None:
            continue
        candidates = [latest_single[ref.id]] if ref.id in latest_single else []
        if ref.fingerprint is not None and ref.fingerprint in latest_global:
            candidates.append(latest_global[ref.fingerprint])
        if not candidates:
            resolved[ref.id] = EffectiveState(status="open", winner=None)
            continue
        winner = max(candidates, key=lambda event: event.id or 0)
        resolved[ref.id] = (
            EffectiveState(status="suppressed", winner=winner)
            if winner.action == "suppress"
            else EffectiveState(status="open", winner=None)
        )
    return resolved
