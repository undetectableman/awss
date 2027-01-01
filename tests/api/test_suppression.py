"""
Suppression actions on findings (spec 028, P0.3).

Drives the real app through ``TestClient``: ``auth_client`` is wired to the fake
orchestrator, so a scan completes instantly and its finding rows can
be acted on. The POST records one append-only ``suppression_event`` row and
returns it; the list endpoint's ``status`` / ``suppression`` fields show the
effective state the event history resolves to.
"""

from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from tests.api.conftest import ADMIN, BlockingOrchestrator
from webvigil.api.app import create_app
from webvigil.api.config import WebConfig


def _completed_scan(client: TestClient) -> int:
    """
    Args:
        client (TestClient): An authenticated API client.

    Returns:
        int: The id of a freshly-created scan, once it reaches ``completed``.
    """
    scan_id = client.post("/api/scans", json={"target": "https://example.com"}).json()["id"]
    deadline = time.time() + 5
    while time.time() < deadline:
        if client.get(f"/api/scans/{scan_id}").json()["status"] == "completed":
            return scan_id
        time.sleep(0.05)
    raise AssertionError("scan did not complete")


def _finding(client: TestClient, scan_id: int, index: int = 0) -> dict:
    """
    Args:
        client (TestClient): An authenticated API client.
        scan_id (int): The scan whose findings to read.
        index (int): The position of the finding in the default-ordered page.

    Returns:
        dict: The finding item, with the row ``id`` the suppression action names.
    """
    return client.get(f"/api/scans/{scan_id}/findings").json()["items"][index]


def _post(
    client: TestClient,
    scan_id: int,
    finding_id: int,
    *,
    action: str = "suppress",
    scope: str = "single",
    reason: str | None = None,
) -> dict:
    """
    Args:
        client (TestClient): An authenticated API client.
        scan_id (int): The scan that owns the finding.
        finding_id (int): The finding row to act on.
        action (str): The action to record; anything outside the closed set is a 422.
        scope (str): The scope to record in; anything outside the closed set is a 422.
        reason (str | None): The rationale to store, if any.

    Returns:
        dict: The response body, a stored ``suppression_event``.
    """
    body: dict = {"action": action}
    if reason is not None:
        body["reason"] = reason
    response = client.post(
        f"/api/scans/{scan_id}/findings/{finding_id}/suppression?scope={scope}", json=body
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_suppress_single(auth_client: TestClient) -> None:
    """A single-scope suppress stores an event on the finding and shows it suppressed."""
    scan_id = _completed_scan(auth_client)
    finding = _finding(auth_client, scan_id)

    event = _post(auth_client, scan_id, finding["id"], reason="expected: fixture site")

    assert event["scope"] == "single"
    assert event["action"] == "suppress"
    assert event["scan_id"] == scan_id
    assert event["finding_id"] == finding["id"]
    assert event["fingerprint"] is None
    assert event["reason"] == "expected: fixture site"
    assert event["username"] == "admin"
    assert event["id"]

    listed = _finding(auth_client, scan_id)
    assert listed["status"] == "suppressed"
    assert listed["suppression"]["id"] == event["id"]
    assert listed["suppression"]["reason"] == "expected: fixture site"
    assert listed["suppression"]["username"] == "admin"


def test_unsuppress_single_reopens(auth_client: TestClient) -> None:
    """A later unsuppress is the highest-id event: the finding reads open again."""
    scan_id = _completed_scan(auth_client)
    finding = _finding(auth_client, scan_id)
    _post(auth_client, scan_id, finding["id"])
    event = _post(auth_client, scan_id, finding["id"], action="unsuppress")

    assert event["action"] == "unsuppress"
    listed = _finding(auth_client, scan_id)
    assert listed["status"] == "open"
    assert listed["suppression"] is None


def test_repeated_suppress_accumulates(auth_client: TestClient) -> None:
    """A second suppress keeps the finding suppressed; the winner is the latest event."""
    scan_id = _completed_scan(auth_client)
    finding = _finding(auth_client, scan_id)
    first = _post(auth_client, scan_id, finding["id"])
    second = _post(auth_client, scan_id, finding["id"], reason="again")

    assert second["id"] > first["id"]
    listed = _finding(auth_client, scan_id)
    assert listed["status"] == "suppressed"
    assert listed["suppression"]["id"] == second["id"]


def test_suppress_global(auth_client: TestClient) -> None:
    """A global-scope suppress rules on the finding's fingerprint and keeps no row refs."""
    scan_id = _completed_scan(auth_client)
    finding = _finding(auth_client, scan_id)

    event = _post(auth_client, scan_id, finding["id"], scope="global")

    assert event["scope"] == "global"
    assert event["fingerprint"] == finding["fingerprint"]
    assert event["scan_id"] is None
    assert event["finding_id"] is None

    listed = _finding(auth_client, scan_id)
    assert listed["status"] == "suppressed"
    assert listed["suppression"]["scope"] == "global"


def test_global_scope_reaches_a_scan_sharing_the_fingerprint(auth_client: TestClient) -> None:
    """A global event in one scan governs the same finding in another scan."""
    scan_a = _completed_scan(auth_client)
    scan_b = _completed_scan(auth_client)
    finding_a = _finding(auth_client, scan_a)
    finding_b = _finding(auth_client, scan_b)
    assert finding_a["fingerprint"] == finding_b["fingerprint"]

    _post(auth_client, scan_a, finding_a["id"], scope="global")

    listed = _finding(auth_client, scan_b)
    assert listed["status"] == "suppressed"
    assert listed["suppression"]["scope"] == "global"


def test_global_unsuppress_reopens_matching_findings_across_scans(auth_client: TestClient) -> None:
    """A global unsuppress is a fingerprint event and reopens current and future matches."""
    scan_a = _completed_scan(auth_client)
    scan_b = _completed_scan(auth_client)
    finding_a = _finding(auth_client, scan_a)
    finding_b = _finding(auth_client, scan_b)
    assert finding_a["fingerprint"] == finding_b["fingerprint"]

    suppressed = _post(auth_client, scan_a, finding_a["id"], scope="global")
    reopened = _post(auth_client, scan_b, finding_b["id"], action="unsuppress", scope="global")

    assert reopened["id"] > suppressed["id"]
    assert reopened["scope"] == "global"
    assert reopened["action"] == "unsuppress"
    assert reopened["fingerprint"] == finding_a["fingerprint"]
    assert reopened["scan_id"] is None
    assert reopened["finding_id"] is None
    assert _finding(auth_client, scan_a)["status"] == "open"
    assert _finding(auth_client, scan_b)["status"] == "open"

    scan_c = _completed_scan(auth_client)
    assert _finding(auth_client, scan_c)["status"] == "open"


def test_single_event_beats_an_earlier_global_event(auth_client: TestClient) -> None:
    """Override direction 1: a later single event wins over an earlier global one."""
    scan_a = _completed_scan(auth_client)
    scan_b = _completed_scan(auth_client)
    finding_a = _finding(auth_client, scan_a)
    finding_b = _finding(auth_client, scan_b)
    _post(auth_client, scan_a, finding_a["id"], scope="global")
    event = _post(auth_client, scan_b, finding_b["id"], action="unsuppress")

    listed_b = _finding(auth_client, scan_b)
    assert listed_b["status"] == "open"
    listed_a = _finding(auth_client, scan_a)
    assert listed_a["status"] == "suppressed"  # the global still rules the first scan
    assert listed_a["suppression"]["scope"] == "global"
    assert event["id"]


def test_global_event_beats_an_earlier_single_event(auth_client: TestClient) -> None:
    """Override direction 2: a later global event wins over an earlier single one."""
    scan_a = _completed_scan(auth_client)
    scan_b = _completed_scan(auth_client)
    finding_a = _finding(auth_client, scan_a)
    finding_b = _finding(auth_client, scan_b)
    _post(auth_client, scan_a, finding_a["id"])
    event = _post(auth_client, scan_b, finding_b["id"], scope="global")

    listed_a = _finding(auth_client, scan_a)
    assert listed_a["status"] == "suppressed"
    assert listed_a["suppression"]["scope"] == "global"
    assert event["id"]


def test_unknown_scan_is_404(auth_client: TestClient) -> None:
    """A suppression request for a scan that does not exist is a 404."""
    assert (
        auth_client.post(
            "/api/scans/999/findings/1/suppression", json={"action": "suppress"}
        ).status_code
        == 404
    )


def test_unknown_finding_is_404(auth_client: TestClient) -> None:
    """A suppression request for a finding that does not exist is a 404."""
    scan_id = _completed_scan(auth_client)
    assert (
        auth_client.post(
            f"/api/scans/{scan_id}/findings/999/suppression", json={"action": "suppress"}
        ).status_code
        == 404
    )


def test_finding_of_another_scan_is_404(auth_client: TestClient) -> None:
    """A finding named under a scan that does not own it is a 404, not a silent cross-scan write."""
    scan_a = _completed_scan(auth_client)
    scan_b = _completed_scan(auth_client)
    finding_a = _finding(auth_client, scan_a)
    assert (
        auth_client.post(
            f"/api/scans/{scan_b}/findings/{finding_a['id']}/suppression",
            json={"action": "suppress"},
        ).status_code
        == 404
    )


def test_a_running_scan_cannot_be_acted_on(web_config: WebConfig) -> None:
    """The guard is the report's: no results, no actions — 409 while the scan runs."""
    app = create_app(web_config, orchestrator_factory=BlockingOrchestrator)
    with TestClient(app) as client:
        client.post("/api/setup", json=ADMIN)
        client.post("/api/auth/login", json=ADMIN)
        scan_id = client.post("/api/scans", json={"target": "https://example.com"}).json()["id"]
        deadline = time.time() + 5
        while client.get(f"/api/scans/{scan_id}").json()["status"] != "running":
            assert time.time() < deadline
            time.sleep(0.05)

        assert (
            client.post(
                f"/api/scans/{scan_id}/findings/1/suppression", json={"action": "suppress"}
            ).status_code
            == 409
        )
        client.post(f"/api/scans/{scan_id}/cancel")


@pytest.mark.parametrize("action", ["delete", ""])
def test_bad_action_is_422(auth_client: TestClient, action: str) -> None:
    """The action is a closed set; anything else is a 422, not a stored row."""
    scan_id = _completed_scan(auth_client)
    finding = _finding(auth_client, scan_id)
    assert (
        auth_client.post(
            f"/api/scans/{scan_id}/findings/{finding['id']}/suppression",
            json={"action": action},
        ).status_code
        == 422
    )


@pytest.mark.parametrize("scope", ["everywhere", ""])
def test_bad_scope_is_422(auth_client: TestClient, scope: str) -> None:
    """The scope is a closed set; anything else is a 422."""
    scan_id = _completed_scan(auth_client)
    finding = _finding(auth_client, scan_id)
    assert (
        auth_client.post(
            f"/api/scans/{scan_id}/findings/{finding['id']}/suppression?scope={scope}",
            json={"action": "suppress"},
        ).status_code
        == 422
    )


def test_reason_is_truncated_to_the_text_bound(auth_client: TestClient) -> None:
    """A reason over the bound is cut, not refused; the cut text is what is stored."""
    scan_id = _completed_scan(auth_client)
    finding = _finding(auth_client, scan_id)
    reason = "x" * 100_000
    event = _post(auth_client, scan_id, finding["id"], reason=reason)

    stored = event["reason"]
    assert stored is not None
    assert len(stored) < 100_000
    assert _finding(auth_client, scan_id)["suppression"]["reason"] == stored


def test_suppression_routes_need_auth(client: TestClient) -> None:
    """Without a session the suppression endpoints are unauthenticated 401s."""
    response = client.post("/api/scans/1/findings/1/suppression", json={"action": "suppress"})
    assert response.status_code == 401
    assert client.get("/api/scans/1/findings").status_code == 401


def test_deleting_a_scan_keeps_the_global_history(auth_client: TestClient) -> None:
    """
    A global event's refs are NULLed when its scan is deleted, but its fingerprint survives,
    so a later scan with the same finding stays suppressed.
    """
    scan_a = _completed_scan(auth_client)
    finding_a = _finding(auth_client, scan_a)
    _post(auth_client, scan_a, finding_a["id"], scope="global")
    deleted = auth_client.delete(f"/api/scans/{scan_a}")
    assert deleted.status_code == 204
    assert deleted.content == b""

    scan_b = _completed_scan(auth_client)
    listed = _finding(auth_client, scan_b)
    assert listed["status"] == "suppressed"
    assert listed["suppression"]["fingerprint"] == finding_a["fingerprint"]
