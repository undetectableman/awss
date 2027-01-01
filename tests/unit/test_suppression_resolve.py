"""
Pure, deterministic effective-state resolution for finding suppression (spec 028, P0.3).

The single precedence rule (findings.md §3): the highest-``id`` event in a finding's pool
(single-scope events on its ``id`` plus global-scope events on its fingerprint) wins. No
database and no I/O here — the table is the source of truth, this only reads and orders it.
"""

from __future__ import annotations

from webvigil.api.db import SuppressionEvent
from webvigil.api.suppression import (
    EffectiveState,
    FindingRef,
    resolve_effective_state,
    resolve_many,
)


def _evt(
    id: int,
    *,
    action: str,
    scope: str,
    finding_id: int | None = None,
    fingerprint: str | None = None,
    reason: str | None = None,
    username: str = "admin",
) -> SuppressionEvent:
    return SuppressionEvent(
        id=id,
        action=action,
        scope=scope,
        scan_id=finding_id,  # placeholder; only finding_id / fingerprint matter to the resolver
        finding_id=finding_id,
        fingerprint=fingerprint,
        reason=reason,
        username=username,
    )


def test_no_events_is_open() -> None:
    """An empty pool means the finding is open with no winning event."""
    state = resolve_effective_state(FindingRef(id=7, fingerprint="a" * 16), [])
    assert state.status == "open"
    assert state.winner is None


def test_single_suppress_suppresses() -> None:
    """A single-scope suppress is the winning event: suppressed."""
    state = resolve_effective_state(
        FindingRef(id=1, fingerprint="a" * 16),
        [_evt(5, action="suppress", scope="single", finding_id=1)],
    )
    assert state.status == "suppressed"
    assert state.winner is not None and state.winner.id == 5


def test_single_unsuppress_is_open() -> None:
    """A single-scope unsuppress is the highest-id event: open, and no winning event."""
    state = resolve_effective_state(
        FindingRef(id=1, fingerprint="a" * 16),
        [_evt(5, action="unsuppress", scope="single", finding_id=1)],
    )
    assert state.status == "open"
    assert state.winner is None


def test_global_suppress_suppresses_by_fingerprint() -> None:
    """A global event keys on the fingerprint, not the finding id."""
    state = resolve_effective_state(
        FindingRef(id=1, fingerprint="a" * 16),
        [_evt(3, action="suppress", scope="global", fingerprint="a" * 16)],
    )
    assert state.status == "suppressed"
    assert state.winner is not None and state.winner.scope == "global"


def test_global_suppress_does_not_match_a_different_fingerprint() -> None:
    """A global event for another fingerprint does not reach this finding."""
    state = resolve_effective_state(
        FindingRef(id=1, fingerprint="a" * 16),
        [_evt(3, action="suppress", scope="global", fingerprint="b" * 16)],
    )
    assert state.status == "open"
    assert state.winner is None


def test_later_single_wins_over_earlier_global() -> None:
    """Override direction 1: a single event with the higher id beats an earlier global one."""
    events = [
        _evt(1, action="suppress", scope="global", fingerprint="a" * 16),
        _evt(2, action="unsuppress", scope="single", finding_id=1),
    ]
    state = resolve_effective_state(FindingRef(id=1, fingerprint="a" * 16), events)
    assert state.status == "open"
    assert state.winner is None


def test_later_global_wins_over_earlier_single() -> None:
    """Override direction 2: a global event with the higher id beats an earlier single one."""
    events = [
        _evt(1, action="unsuppress", scope="single", finding_id=1),
        _evt(2, action="suppress", scope="global", fingerprint="a" * 16),
    ]
    state = resolve_effective_state(FindingRef(id=1, fingerprint="a" * 16), events)
    assert state.status == "suppressed"
    assert state.winner is not None and state.winner.id == 2


def test_same_direction_reinforces() -> None:
    """Two suppresses in different scopes: still suppressed, highest id is the winner."""
    events = [
        _evt(1, action="suppress", scope="single", finding_id=1),
        _evt(2, action="suppress", scope="global", fingerprint="a" * 16),
    ]
    state = resolve_effective_state(FindingRef(id=1, fingerprint="a" * 16), events)
    assert state.status == "suppressed"
    assert state.winner is not None and state.winner.id == 2


def test_none_fingerprint_cannot_match_a_global_event() -> None:
    """A finding with no fingerprint is reached only by single-scope events."""
    events = [
        _evt(1, action="suppress", scope="global", fingerprint="c" * 16),
        _evt(2, action="suppress", scope="single", finding_id=9),
    ]
    state = resolve_effective_state(FindingRef(id=9, fingerprint=None), events)
    assert state.status == "suppressed"
    assert state.winner is not None and state.winner.scope == "single"


def test_deleted_single_event_with_null_finding_id_is_inert() -> None:
    """ON DELETE SET NULL leaves a single event as history, not a match for an unsaved row."""
    orphaned = _evt(7, action="suppress", scope="single", finding_id=None)
    state = resolve_effective_state(FindingRef(id=None, fingerprint=None), [orphaned])
    assert state.status == "open"
    assert state.winner is None


def test_highest_id_is_the_winner_among_many() -> None:
    """Among a mixed pool, the max-id event decides the state and is the reported winner."""
    events = [
        _evt(1, action="suppress", scope="single", finding_id=1),
        _evt(2, action="unsuppress", scope="global", fingerprint="a" * 16),
        _evt(3, action="suppress", scope="single", finding_id=1),
        _evt(4, action="unsuppress", scope="single", finding_id=1),
    ]
    state = resolve_effective_state(FindingRef(id=1, fingerprint="a" * 16), events)
    assert state.status == "open"
    assert state.winner is None  # highest id is an unsuppress


def test_resolve_many_keys_each_finding_independently() -> None:
    """The batch helper resolves every finding against the shared event list."""
    events = [
        _evt(1, action="suppress", scope="single", finding_id=1),
        _evt(2, action="suppress", scope="global", fingerprint="b" * 16),
    ]
    out = resolve_many(
        [FindingRef(id=1, fingerprint="a" * 16), FindingRef(id=2, fingerprint="b" * 16)],
        events,
    )
    assert out[1].status == "suppressed" and out[1].winner.id == 1
    assert out[2].status == "suppressed" and out[2].winner.id == 2
    assert out[2].winner.scope == "global"


def test_event_is_not_mutated_by_the_resolver() -> None:
    """The resolver reads events; it never rewrites or reorders the caller's objects."""
    event = _evt(1, action="suppress", scope="single", finding_id=1)
    before = (event.id, event.action, event.scope)
    resolve_effective_state(FindingRef(id=1, fingerprint="a" * 16), [event])
    assert (event.id, event.action, event.scope) == before
    assert EffectiveState(status="open", winner=None).winner is None
