"""
Report download: formats, headers, byte-identity, and non-terminal 409 — RF-18, RF-19.

Drives the real app through ``TestClient``; ``auth_client`` is wired to a fake
orchestrator that completes instantly, so ``_completed_scan`` just posts a scan
and polls until it is done. The report endpoint rebuilds the same
:class:`ScanResult` the offline reporter would render, and refuses (409) while a
scan is still running (:class:`BlockingOrchestrator`).
"""

from __future__ import annotations

import json
import time
from datetime import UTC

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session

from tests.api.conftest import ADMIN, BlockingOrchestrator, FakeOrchestrator
from tests.support import make_finding, make_result
from webvigil.api.app import create_app
from webvigil.api.config import WebConfig
from webvigil.api.db import Scan, ScanStatus
from webvigil.reporting import get_reporter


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


def test_report_download_requires_authentication(client: TestClient) -> None:
    assert client.get("/api/scans/1/report?format=json").status_code == 401


def _completed_profile_scan(client: TestClient, profile: str) -> int:
    """
    A scan recorded under the given profile, once it reaches ``completed``.

    Args:
        client (TestClient): An authenticated API client.
        profile (str): A profile id (``passive_only``, ``safe_active`` or
            ``advanced_authorized``) stored on the scan's options.

    Returns:
        int: The scan's id.
    """
    scan_id = client.post(
        "/api/scans", json={"target": "https://example.com", "profile": profile}
    ).json()["id"]
    deadline = time.time() + 5
    while time.time() < deadline:
        if client.get(f"/api/scans/{scan_id}").json()["status"] == "completed":
            return scan_id
        time.sleep(0.05)
    raise AssertionError("scan did not complete")


@pytest.mark.parametrize(
    ("fmt", "content_type"),
    [
        ("json", "application/json"),
        ("sarif", "application/sarif+json"),
        ("html", "text/html"),
        ("md", "text/markdown"),
    ],
)
def test_each_format_downloads(auth_client: TestClient, fmt: str, content_type: str) -> None:
    """Each report format downloads with the right content type and an attachment filename."""
    scan_id = _completed_scan(auth_client)
    response = auth_client.get(f"/api/scans/{scan_id}/report?format={fmt}")
    assert response.status_code == 200
    assert content_type in response.headers["content-type"]
    assert response.headers["content-disposition"].startswith("attachment;")
    assert f"awss-{scan_id}.{fmt}" in response.headers["content-disposition"]
    assert response.text


def test_download_false_is_inline(auth_client: TestClient) -> None:
    """``download=false`` serves the report inline instead of as an attachment."""
    scan_id = _completed_scan(auth_client)
    response = auth_client.get(f"/api/scans/{scan_id}/report?format=html&download=false")
    assert response.headers["content-disposition"].startswith("inline;")


@pytest.mark.parametrize("fmt", ["json", "sarif", "html", "md"])
def test_every_report_is_served_with_nosniff(auth_client: TestClient, fmt: str) -> None:
    """No report format may be read by a browser as another content type (issue #163)."""
    scan_id = _completed_scan(auth_client)
    response = auth_client.get(f"/api/scans/{scan_id}/report?format={fmt}")
    assert response.headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize("download", ["true", "false"])
def test_the_html_report_carries_a_sandbox_policy(auth_client: TestClient, download: str) -> None:
    """Inline or attached, the HTML report gets a policy with no script and a unique origin."""
    scan_id = _completed_scan(auth_client)
    response = auth_client.get(f"/api/scans/{scan_id}/report?format=html&download={download}")
    assert (
        response.headers["content-security-policy"]
        == "sandbox; default-src 'none'; style-src 'unsafe-inline'"
    )


@pytest.mark.parametrize("fmt", ["json", "sarif", "md"])
def test_only_the_html_report_carries_the_policy(auth_client: TestClient, fmt: str) -> None:
    """The policy is for the one format a browser renders as a page."""
    scan_id = _completed_scan(auth_client)
    response = auth_client.get(f"/api/scans/{scan_id}/report?format={fmt}")
    assert "content-security-policy" not in response.headers


def test_json_report_keeps_the_reporters_document(auth_client: TestClient) -> None:
    """
    The API's JSON report is the reporter's document with one additive root key: ``webvigil``.

    P0.3 makes the annotation part of the Web download, so byte-identity with the engine's
    output is gone; the check is document-identity — the same content, the extra key aside.
    """
    FakeOrchestrator.result = make_result(
        make_finding(check_id="http.headers.csp"),
        make_finding(check_id="tls.https", dedup_key="no-https"),
    )
    scan_id = _completed_scan(auth_client)

    api_document = json.loads(auth_client.get(f"/api/scans/{scan_id}/report?format=json").text)
    engine_document = json.loads(get_reporter("json").render(FakeOrchestrator.result))
    # The API rebuilds the same ScanResult the reporter would render, findings included.
    assert api_document.pop("webvigil") == {"suppressions": {}}
    assert api_document == engine_document


def test_multiple_evidence_samples_survive_all_report_formats(auth_client: TestClient) -> None:
    """Scan-wide aggregation samples remain visible in every exported report format."""
    from webvigil.core.findings import EvidenceItem

    finding = make_finding(check_id="disclosure.private_ip").model_copy(
        update={
            "evidence": (
                EvidenceItem.of("body", "127.0.0.1 first location"),
                EvidenceItem.of("additional occurrence 2", "127.0.0.1 second location"),
                EvidenceItem.of("additional occurrence 3", "127.0.0.1 third location"),
                EvidenceItem.of("occurrences", "observed 4 times; up to 3 locations are shown"),
            )
        }
    )
    FakeOrchestrator.result = make_result(finding)
    scan_id = _completed_scan(auth_client)

    json_doc = json.loads(auth_client.get(f"/api/scans/{scan_id}/report?format=json").text)
    evidence = json_doc["findings"][0]["evidence"]
    assert [item["label"] for item in evidence] == [
        "body",
        "additional occurrence 2",
        "additional occurrence 3",
        "occurrences",
    ]
    assert "127.0.0.1 third location" in evidence[2]["content"]
    assert "observed 4 times" in evidence[3]["content"]

    sarif_doc = json.loads(auth_client.get(f"/api/scans/{scan_id}/report?format=sarif").text)
    sarif_evidence = sarif_doc["runs"][0]["results"][0]["properties"]["webvigil_finding"][
        "evidence"
    ]
    assert sarif_evidence == {
        "count": 4,
        "labels": ["body", "additional occurrence 2", "additional occurrence 3", "occurrences"],
    }

    html_body = auth_client.get(f"/api/scans/{scan_id}/report?format=html").text
    assert "127.0.0.1 first location" in html_body
    assert "127.0.0.1 second location" in html_body
    assert "127.0.0.1 third location" in html_body
    assert "observed 4 times" in html_body

    markdown_body = auth_client.get(f"/api/scans/{scan_id}/report?format=md").text
    assert "127.0.0.1 first location" in markdown_body
    assert "127.0.0.1 second location" in markdown_body
    assert "127.0.0.1 third location" in markdown_body
    assert "observed 4 times" in markdown_body


@pytest.mark.filterwarnings("error::starlette.exceptions.StarletteDeprecationWarning")
def _first_finding(auth_client: TestClient, scan_id: int) -> dict:
    """
    Args:
        auth_client (TestClient): An authenticated API client.
        scan_id (int): The scan whose findings to read.

    Returns:
        dict: The first finding item, with its ``id`` and ``fingerprint``.
    """
    return auth_client.get(f"/api/scans/{scan_id}/findings").json()["items"][0]


def _suppress(
    auth_client: TestClient, scan_id: int, *, scope: str = "single", reason: str | None = None
) -> dict:
    """
    Record a suppress on the scan's first finding.

    Args:
        auth_client (TestClient): An authenticated API client.
        scan_id (int): The scan whose first finding to act on.
        scope (str): The scope to record in.
        reason (str | None): The rationale to store.

    Returns:
        dict: The stored event, as returned by the POST.
    """
    finding = _first_finding(auth_client, scan_id)
    body: dict = {"action": "suppress"}
    if reason is not None:
        body["reason"] = reason
    response = auth_client.post(
        f"/api/scans/{scan_id}/findings/{finding['id']}/suppression?scope={scope}",
        json=body,
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_a_suppressed_finding_labels_the_json_report(auth_client: TestClient) -> None:
    """
    The Web's JSON download carries the suppression under the additive ``webvigil`` root
    key: one entry per suppressed finding, keyed by fingerprint.
    """
    scan_id = _completed_scan(auth_client)
    event = _suppress(auth_client, scan_id, reason='a <script> & "quote"')
    finding = _first_finding(auth_client, scan_id)

    document = json.loads(auth_client.get(f"/api/scans/{scan_id}/report?format=json").text)
    entry = document["webvigil"]["suppressions"][finding["fingerprint"]]
    assert entry["status"] == "suppressed"
    assert entry["reason"] == 'a <script> & "quote"'
    assert entry["username"] == "admin"
    assert entry["event_id"] == event["id"]
    assert entry["created_at"]


def test_a_suppressed_finding_labels_the_sarif_report(auth_client: TestClient) -> None:
    """The annotation joins SARIF's standard vendor home, ``tool.driver.properties``."""
    scan_id = _completed_scan(auth_client)
    _suppress(auth_client, scan_id)
    finding = _first_finding(auth_client, scan_id)

    document = json.loads(auth_client.get(f"/api/scans/{scan_id}/report?format=sarif").text)
    entry = document["runs"][0]["tool"]["driver"]["properties"]["webvigil"]["suppressions"][
        finding["fingerprint"]
    ]
    assert entry["status"] == "suppressed"


def test_unsuppressed_reports_are_the_engine_bytes(auth_client: TestClient) -> None:
    """Machine formats keep the empty key; document formats stay untouched."""
    scan_id = _completed_scan(auth_client)

    json_document = json.loads(auth_client.get(f"/api/scans/{scan_id}/report?format=json").text)
    assert json_document["webvigil"]["suppressions"] == {}

    sarif_document = json.loads(auth_client.get(f"/api/scans/{scan_id}/report?format=sarif").text)
    suppressions = sarif_document["runs"][0]["tool"]["driver"]["properties"]["webvigil"][
        "suppressions"
    ]
    assert suppressions == {}

    assert auth_client.get(f"/api/scans/{scan_id}/report?format=html").text == get_reporter(
        "html"
    ).render(FakeOrchestrator.result)
    assert auth_client.get(f"/api/scans/{scan_id}/report?format=md").text == get_reporter(
        "md"
    ).render(FakeOrchestrator.result)


def test_the_html_report_gains_the_suppression_section(auth_client: TestClient) -> None:
    """The section lands before the document's close, with the stored reason escaped."""
    scan_id = _completed_scan(auth_client)
    _suppress(auth_client, scan_id, reason="an & <em>escape</em> check")
    finding = _first_finding(auth_client, scan_id)

    body = auth_client.get(f"/api/scans/{scan_id}/report?format=html").text
    assert '<section class="suppressions">' in body
    assert body.rindex('<section class="suppressions">') < body.rindex("</body>")
    assert "Suppressed findings" in body
    assert finding["fingerprint"] in body
    # The reason is what the client stored, shown in an HTML context: escaped, not raw.
    assert "an &amp; &lt;em&gt;escape&lt;/em&gt; check" in body
    assert "<em>escape</em>" not in body


def test_the_markdown_report_gains_the_suppression_table(auth_client: TestClient) -> None:
    """The table appends to the document's end; the reason goes through the engine's escaping."""
    scan_id = _completed_scan(auth_client)
    _suppress(auth_client, scan_id, reason="a | pipe")
    finding = _first_finding(auth_client, scan_id)

    body = auth_client.get(f"/api/scans/{scan_id}/report?format=md").text
    # Per-finding enrichment inserts a suppression line under the finding heading;
    # the table still appends at the end and carries the escaped reason.
    assert "## Suppressed findings" in body
    assert "SUPPRESSED" in body
    assert finding["fingerprint"] in body
    assert "a \\| pipe" in body


def test_unknown_format_is_422(auth_client: TestClient) -> None:
    """An unknown ``format`` query value is a 422."""
    scan_id = _completed_scan(auth_client)
    assert auth_client.get(f"/api/scans/{scan_id}/report?format=pdf").status_code == 422


def test_report_on_a_missing_scan_is_404(auth_client: TestClient) -> None:
    """A report request for a scan id that does not exist is a 404."""
    assert auth_client.get("/api/scans/999/report?format=json").status_code == 404


def test_report_on_a_running_scan_is_409(web_config: WebConfig) -> None:
    """A report request while the scan is still running is a 409, not a partial report."""
    app = create_app(web_config, orchestrator_factory=BlockingOrchestrator)
    with TestClient(app) as client:
        client.post("/api/setup", json=ADMIN)
        client.post("/api/auth/login", json=ADMIN)
        scan_id = client.post("/api/scans", json={"target": "https://example.com"}).json()["id"]
        deadline = time.time() + 5
        while client.get(f"/api/scans/{scan_id}").json()["status"] != "running":
            assert time.time() < deadline
            time.sleep(0.05)

        assert client.get(f"/api/scans/{scan_id}/report?format=json").status_code == 409
        client.post(f"/api/scans/{scan_id}/cancel")


@pytest.mark.parametrize("fmt", ["json", "sarif", "html", "md"])
def test_interrupted_scan_report_discloses_missing_results(
    auth_client: TestClient, fmt: str
) -> None:
    """An interrupted scan may be exported, but every format discloses incomplete coverage."""
    scan_id = _completed_scan(auth_client)
    engine = auth_client.app.state.engine  # type: ignore[attr-defined]
    with Session(engine) as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
        scan.status = ScanStatus.INTERRUPTED
        scan.error = "server restarted during scan"
        session.add(scan)
        session.commit()

    detail = auth_client.get(f"/api/scans/{scan_id}").json()
    assert detail["has_warnings"] is True
    assert detail["error"] == "server restarted during scan"
    report = auth_client.get(f"/api/scans/{scan_id}/report?format={fmt}")
    assert report.status_code == 200
    assert "scan interrupted: server restarted before the result was stored" in report.text


def test_profile_scan_annotates_the_json_report(auth_client: TestClient) -> None:
    """A scan recorded under a profile carries the profile metadata in the JSON report."""
    scan_id = _completed_profile_scan(auth_client, "passive_only")

    document = json.loads(auth_client.get(f"/api/scans/{scan_id}/report?format=json").text)
    profile = document["webvigil"]["profile"]
    assert profile["id"] == "passive_only"
    assert profile["auth_required_on_active"] is False
    assert profile["opt_in_checks"] == []
    assert document["webvigil"]["suppressions"] == {}


def test_profile_scan_annotates_the_sarif_report(auth_client: TestClient) -> None:
    """The profile metadata joins the SARIF vendor home, next to the suppressions map."""
    scan_id = _completed_profile_scan(auth_client, "advanced_authorized")

    document = json.loads(auth_client.get(f"/api/scans/{scan_id}/report?format=sarif").text)
    profile = document["runs"][0]["tool"]["driver"]["properties"]["webvigil"]["profile"]
    assert profile["id"] == "advanced_authorized"
    assert profile["auth_required_on_active"] is True
    assert "injection.xss.stored" in profile["opt_in_checks"]


@pytest.mark.parametrize("fmt", ["html", "md"])
def test_profile_scan_gains_a_profile_section(auth_client: TestClient, fmt: str) -> None:
    """The document formats gain a profile section naming the profile id."""
    scan_id = _completed_profile_scan(auth_client, "safe_active")

    body = auth_client.get(f"/api/scans/{scan_id}/report?format={fmt}").text
    assert "Scan profile" in body
    assert "safe_active" in body


def test_unknown_profile_string_omits_the_annotation() -> None:
    """
    A stale profile id in stored options yields no ``profile`` key, not an error.

    The API rejects unknown ids at the request boundary, so a stale one can only
    reach a report through rows written before a profile was removed — the payload
    helper must fall back silently.
    """
    from webvigil.api.routes.reports import _profile_payload

    assert _profile_payload({"profile": "legacy_bogus_profile"}) == {}
    assert _profile_payload({}) == {}
    assert _profile_payload({"profile": "passive_only"})["id"] == "passive_only"


def test_json_reporter_is_deterministic() -> None:
    """The JSON reporter renders a result to byte-identical output on repeat calls."""
    result = make_result(make_finding())
    assert get_reporter("json").render(result) == get_reporter("json").render(result)


def test_per_finding_suppression_in_json_html_and_md(auth_client: TestClient) -> None:
    """
    Each suppressed finding carries its suppression status, reason, and username
    in JSON, HTML, and Markdown, while normal findings remain unlabeled.
    """
    f_suppressed = make_finding(check_id="http.headers.csp", dedup_key="csp-1")
    f_normal = make_finding(check_id="tls.https", dedup_key="no-https")
    FakeOrchestrator.result = make_result(f_suppressed, f_normal)
    scan_id = _completed_scan(auth_client)

    findings = auth_client.get(f"/api/scans/{scan_id}/findings").json()["items"]
    by_fp = {item["fingerprint"]: item for item in findings}
    suppressed_item = by_fp[f_suppressed.fingerprint]

    resp = auth_client.post(
        f"/api/scans/{scan_id}/findings/{suppressed_item['id']}/suppression?scope=single",
        json={"action": "suppress", "reason": "accepted risk"},
    )
    assert resp.status_code == 201, resp.text

    # JSON: per-finding suppression + preserved root webvigil.suppressions
    doc = json.loads(auth_client.get(f"/api/scans/{scan_id}/report?format=json").text)
    assert f_suppressed.fingerprint in doc["webvigil"]["suppressions"]
    json_findings = {f["fingerprint"]: f for f in doc["findings"]}
    assert json_findings[f_suppressed.fingerprint]["suppression"]["status"] == "suppressed"
    assert json_findings[f_suppressed.fingerprint]["suppression"]["reason"] == "accepted risk"
    assert json_findings[f_suppressed.fingerprint]["suppression"]["username"] == "admin"
    assert "suppression" not in json_findings[f_normal.fingerprint]

    # HTML: per-finding SUPPRESSED badge + preserved Suppressed findings table
    html_body = auth_client.get(f"/api/scans/{scan_id}/report?format=html").text
    assert "SUPPRESSED" in html_body
    assert "accepted risk" in html_body
    assert "Suppressed findings" in html_body
    sections = html_body.split('<section class="finding">')[1:]
    assert len(sections) == 2
    sec_texts = [s.split("</section>")[0] for s in sections]
    suppressed_secs = [s for s in sec_texts if "SUPPRESSED" in s]
    assert len(suppressed_secs) == 1
    assert "accepted risk" in suppressed_secs[0]
    assert "admin" in suppressed_secs[0]

    # Markdown: per-finding SUPPRESSED line + preserved Suppressed findings table
    md_body = auth_client.get(f"/api/scans/{scan_id}/report?format=md").text
    assert "## Suppressed findings" in md_body
    assert "SUPPRESSED" in md_body
    assert "accepted risk" in md_body
    assert md_body.count("SUPPRESSED") >= 1
    # Ensure normal finding section does not carry SUPPRESSED
    md_sections = md_body.split("\n## [")[1:]
    finding_md_sections = [s for s in md_sections if not s.startswith("Suppressed findings")]
    assert len(finding_md_sections) == 2
    assert sum(1 for s in finding_md_sections if "SUPPRESSED" in s) == 1


def test_duplicate_fingerprint_does_not_leak_suppression_across_findings() -> None:
    """
    When two findings share a fingerprint and only one has suppression metadata,
    the unsuppressed finding must not receive a suppression label.
    """
    from webvigil.api.report_enrichment import enrich

    f1 = make_finding(check_id="http.headers.csp", dedup_key="dup")
    f2 = make_finding(check_id="http.headers.csp", dedup_key="dup")
    result = make_result(f1, f2)
    fp = f1.fingerprint

    info = {
        "status": "suppressed",
        "reason": "only first suppressed",
        "username": "admin",
        "created_at": "2026-12-26T00:00:00Z",
        "event_id": 1,
    }
    payload = {
        "suppressions": {fp: info},
        "_per_finding_suppressions": [info, None],
    }

    json_out = json.loads(enrich("json", get_reporter("json").render(result), payload))
    assert json_out["findings"][0]["suppression"]["reason"] == "only first suppressed"
    assert "suppression" not in json_out["findings"][1]

    html_out = enrich("html", get_reporter("html").render(result), payload)
    html_sections = html_out.split('<section class="finding">')[1:]
    assert len(html_sections) == 2
    assert "SUPPRESSED" in html_sections[0]
    assert "SUPPRESSED" not in html_sections[1]

    md_out = enrich("md", get_reporter("md").render(result), payload)
    md_sections = [s for s in md_out.split("\n## [")[1:] if not s.startswith("Suppressed findings")]
    assert len(md_sections) == 2
    assert "SUPPRESSED" in md_sections[0]
    assert "SUPPRESSED" not in md_sections[1]


def test_sarif_per_finding_suppression_and_duplicate_fingerprint_isolation() -> None:
    """
    SARIF results carry standard suppressions + AWSS metadata only for suppressed
    findings, preserve tool.driver.properties.webvigil, and do not leak across
    duplicate fingerprints.
    """
    from webvigil.api.report_enrichment import enrich

    f_suppressed = make_finding(check_id="injection.sqli.error-based", dedup_key="dup-sqli")
    f_normal = make_finding(check_id="injection.sqli.error-based", dedup_key="dup-sqli")
    result = make_result(f_suppressed, f_normal)
    fp = f_suppressed.fingerprint

    info = {
        "status": "suppressed",
        "reason": "accepted risk",
        "username": "admin",
        "created_at": "2026-12-26T00:00:00Z",
        "event_id": 42,
        "scope": "single",
    }
    payload = {
        "suppressions": {fp: info},
        "_per_finding_suppressions": [info, None],
    }

    sarif_out = json.loads(enrich("sarif", get_reporter("sarif").render(result), payload))
    assert sarif_out["version"] == "2.1.0"
    run = sarif_out["runs"][0]
    driver_webvigil = run["tool"]["driver"]["properties"]["webvigil"]
    assert fp in driver_webvigil["suppressions"]

    results = run["results"]
    assert len(results) == 2
    assert results[0]["suppressions"] == [{"kind": "external", "justification": "accepted risk"}]
    assert results[0]["properties"]["webvigil"] == {
        "status": "suppressed",
        "reason": "accepted risk",
        "username": "admin",
        "created_at": "2026-12-26T00:00:00Z",
        "event_id": 42,
        "scope": "single",
    }
    assert "suppressions" not in results[1]
    assert "webvigil" not in results[1].get("properties", {})


def test_sarif_confidence_and_safe_evidence_summary_stage7() -> None:
    """
    Stage 7: SARIF results carry confidence (name + value) and safe evidence
    summary (count + labels only, no raw content) under properties.webvigil_finding,
    isolated from properties.webvigil and across duplicate fingerprints.
    """
    from pathlib import Path

    import jsonschema

    from webvigil.api.report_enrichment import enrich
    from webvigil.core.findings import Confidence, EvidenceItem
    from webvigil.reporting._ordering import sort_findings

    f_low = make_finding(check_id="http.headers.csp").model_copy(
        update={
            "confidence": Confidence.LOW,
            "evidence": (EvidenceItem.of("hdr-low", "SECRET_TOKEN_LOW_123"),),
        }
    )
    f_med = make_finding(check_id="http.headers.hsts", dedup_key="med").model_copy(
        update={
            "confidence": Confidence.MEDIUM,
            "evidence": (
                EvidenceItem.of("req-med", "Authorization: Bearer SECRET_BEARER"),
                EvidenceItem.of("resp-med", "Set-Cookie: sid=SECRET_SID"),
            ),
        }
    )
    f_high_dup_a = make_finding(
        check_id="injection.sqli.error-based", dedup_key="same-fp"
    ).model_copy(
        update={
            "confidence": Confidence.HIGH,
            "evidence": (EvidenceItem.of("sql-a", "RAW_SQL_PAYLOAD_A"),),
        }
    )
    f_high_dup_b = make_finding(
        check_id="injection.sqli.error-based", dedup_key="same-fp"
    ).model_copy(update={"confidence": Confidence.HIGH, "evidence": ()})
    result = make_result(f_low, f_med, f_high_dup_a, f_high_dup_b)
    ordered = sort_findings(result.findings)
    fp_dup = f_high_dup_a.fingerprint

    supp_info = {
        "status": "suppressed",
        "reason": "accepted risk",
        "username": "admin",
        "created_at": "2026-12-26T00:00:00Z",
        "event_id": 99,
        "scope": "global",
    }
    payload = {
        "suppressions": {fp_dup: supp_info},
        "_per_finding_suppressions": [None, None, supp_info, None],
        "_sarif_finding_meta": [
            {
                "confidence": {"name": f.confidence.name, "value": int(f.confidence)},
                "evidence": {
                    "count": len(f.evidence),
                    "labels": [item.label for item in f.evidence],
                },
            }
            for f in ordered
        ],
    }

    sarif_out = json.loads(enrich("sarif", get_reporter("sarif").render(result), payload))
    assert sarif_out["version"] == "2.1.0"
    schema_path = Path(__file__).parents[1] / "data" / "sarif-2.1.0.json"
    jsonschema.validate(sarif_out, json.loads(schema_path.read_text("utf-8")))

    results = sarif_out["runs"][0]["results"]
    assert len(results) == len(ordered)

    by_meta = {
        (
            r["properties"]["webvigil_finding"]["confidence"]["name"],
            r["properties"]["webvigil_finding"]["confidence"]["value"],
        ): r
        for r in results
    }
    assert ("LOW", 10) in by_meta
    assert ("MEDIUM", 20) in by_meta
    assert ("HIGH", 30) in by_meta

    for f, r in zip(ordered, results, strict=True):
        wf = r["properties"]["webvigil_finding"]
        assert wf["confidence"] == {"name": f.confidence.name, "value": int(f.confidence)}
        assert wf["evidence"] == {
            "count": len(f.evidence),
            "labels": [item.label for item in f.evidence],
        }
        assert "rank" not in r

    # Duplicate fingerprint isolation: first has suppression + evidence count 1, second does not
    dup_results = [r for r in results if r["partialFingerprints"]["webvigil/v1"] == fp_dup]
    assert len(dup_results) == 2
    assert dup_results[0]["suppressions"] == [
        {"kind": "external", "justification": "accepted risk"}
    ]
    assert dup_results[0]["properties"]["webvigil"]["event_id"] == 99
    assert dup_results[0]["properties"]["webvigil"]["scope"] == "global"
    assert dup_results[0]["properties"]["webvigil"]["status"] == "suppressed"
    assert dup_results[0]["properties"]["webvigil"]["username"] == "admin"
    assert dup_results[0]["properties"]["webvigil"]["created_at"] == "2026-12-26T00:00:00Z"
    assert dup_results[0]["properties"]["webvigil_finding"]["evidence"] == {
        "count": 1,
        "labels": ["sql-a"],
    }
    assert "suppressions" not in dup_results[1]
    assert "webvigil" not in dup_results[1]["properties"]
    assert dup_results[1]["properties"]["webvigil_finding"]["evidence"] == {
        "count": 0,
        "labels": [],
    }

    # Ensure raw evidence content never leaks anywhere in SARIF output
    raw_sarif_text = json.dumps(sarif_out)
    for leaked in ("SECRET_TOKEN_LOW_123", "SECRET_BEARER", "SECRET_SID", "RAW_SQL_PAYLOAD_A"):
        assert leaked not in raw_sarif_text


def test_duplicate_fingerprint_global_suppression_across_all_formats(
    auth_client: TestClient, web_engine: object
) -> None:
    """Two findings with identical fingerprint: one global-suppressed, one unsuppressed."""
    import re
    from datetime import datetime
    from pathlib import Path

    import jsonschema
    from sqlmodel import Session

    from webvigil.api.db import Finding as FindingRow
    from webvigil.api.db import Scan, ScanStatus, SuppressionEvent
    from webvigil.api.mapping import rows_to_result
    from webvigil.api.report_enrichment import enrich
    from webvigil.api.routes.reports import _profile_payload, _suppression_payload
    from webvigil.api.routes.suppression import load_events_for_findings
    from webvigil.api.suppression import FindingRef, resolve_many
    from webvigil.reporting import get_reporter
    from webvigil.reporting._ordering import sort_findings

    now = datetime.now(UTC)
    shared_fp = "fp-shared-dup001"
    loc = {"url": "https://example.test/search", "method": "GET", "param": "q"}

    with Session(web_engine) as session:
        scan = Scan(
            target="https://example.test",
            mode="passive",
            scope="host",
            status=ScanStatus.COMPLETED,
            options={"profile": "safe"},
            started_at=now,
            finished_at=now,
        )
        session.add(scan)
        session.commit()
        session.refresh(scan)

        row_suppressed = FindingRow(
            scan_id=scan.id,
            check_id="WV-XSS-01",
            title="Reflected XSS",
            severity=30,
            confidence=30,
            location=loc,
            fingerprint=shared_fp,
            description="Reflected input",
            remediation="Encode output before rendering.",
            evidence=[{"label": "param", "content": "EV_SUPPRESSED"}],
        )
        row_unsuppressed = FindingRow(
            scan_id=scan.id,
            check_id="WV-XSS-01",
            title="Reflected XSS",
            severity=30,
            confidence=20,
            location=loc,
            fingerprint=shared_fp,
            description="Reflected input",
            remediation="Encode output before rendering.",
            evidence=[{"label": "param", "content": "EV_UNSUPPRESSED"}],
        )
        session.add(row_suppressed)
        session.add(row_unsuppressed)
        session.commit()
        session.refresh(row_suppressed)
        session.refresh(row_unsuppressed)

        event = SuppressionEvent(
            fingerprint=shared_fp,
            action="suppress",
            scope="global",
            reason="global risk accepted",
            username="secops",
            created_at=now,
        )
        session.add(event)
        session.commit()

        # Before any override, the global event alone must reach BOTH rows.
        refs = [
            FindingRef(row_suppressed.id, row_suppressed.fingerprint),
            FindingRef(row_unsuppressed.id, row_unsuppressed.fingerprint),
        ]
        events = load_events_for_findings(session, [row_suppressed, row_unsuppressed])
        before = resolve_many(refs, events)
        for row_id in (row_suppressed.id, row_unsuppressed.id):
            assert before[row_id].status == "suppressed"
            assert before[row_id].winner.scope == "global"

        # A later single-scope unsuppress overrides the global event for one row only.
        override = SuppressionEvent(
            scan_id=scan.id,
            finding_id=row_unsuppressed.id,
            action="unsuppress",
            scope="single",
            reason="still exploitable here",
            username="secops",
            created_at=now,
        )
        session.add(override)
        session.commit()

        events = load_events_for_findings(session, [row_suppressed, row_unsuppressed])
        after = resolve_many(refs, events)
        assert row_suppressed.confidence == 30
        assert after[row_suppressed.id].status == "suppressed"
        assert after[row_suppressed.id].winner.scope == "global"
        assert row_unsuppressed.confidence == 20
        assert after[row_unsuppressed.id].status == "open"

        rows = [row_suppressed, row_unsuppressed]
        result = rows_to_result(scan, rows)
        ordered = sort_findings(result.findings)
        # Equal sort keys: the stored order is also the report order.
        payload = _suppression_payload(session, rows, ordered_rows=rows)
        profile = _profile_payload(scan.options or {})
        if profile:
            payload["profile"] = profile

    # JSON
    json_body = enrich("json", get_reporter("json").render(result), payload)
    json_doc = json.loads(json_body)
    assert json_doc["webvigil"]["suppressions"][shared_fp]["scope"] == "global"
    assert len(json_doc["findings"]) == 2
    json_by_confidence = {f["confidence"]: f for f in json_doc["findings"]}
    assert json_by_confidence[30]["evidence"][0]["content"] == "EV_SUPPRESSED"
    assert json_by_confidence[30]["suppression"]["status"] == "suppressed"
    assert json_by_confidence[30]["suppression"]["scope"] == "global"
    assert json_by_confidence[20]["evidence"][0]["content"] == "EV_UNSUPPRESSED"
    assert "suppression" not in json_by_confidence[20]

    # SARIF 2.1.0
    sarif_payload = dict(payload)
    sarif_payload["_sarif_finding_meta"] = [
        {
            "confidence": {"name": f.confidence.name, "value": int(f.confidence)},
            "evidence": {
                "count": len(f.evidence),
                "labels": [item.label for item in f.evidence],
            },
        }
        for f in ordered
    ]
    sarif_doc = json.loads(enrich("sarif", get_reporter("sarif").render(result), sarif_payload))
    schema_path = Path(__file__).parents[1] / "data" / "sarif-2.1.0.json"
    jsonschema.validate(sarif_doc, json.loads(schema_path.read_text("utf-8")))
    sarif_results = sarif_doc["runs"][0]["results"]
    assert len(sarif_results) == 2
    sarif_by_confidence = {
        r["properties"]["webvigil_finding"]["confidence"]["value"]: r for r in sarif_results
    }
    assert set(sarif_by_confidence) == {30, 20}
    kept, reopened = sarif_by_confidence[30], sarif_by_confidence[20]
    assert [s["kind"] for s in kept["suppressions"]] == ["external"]
    assert kept["suppressions"][0]["justification"] == "global risk accepted"
    assert kept["properties"]["webvigil"]["status"] == "suppressed"
    assert kept["properties"]["webvigil"]["scope"] == "global"
    assert not reopened.get("suppressions")
    assert "webvigil" not in reopened["properties"]
    assert "evidence" in kept["properties"]["webvigil_finding"]
    assert "evidence" in reopened["properties"]["webvigil_finding"]

    # HTML
    html_body = enrich("html", get_reporter("html").render(result), payload)
    sections = re.findall(r'<section class="finding">.*?</section>', html_body, re.DOTALL)
    assert len(sections) == 2
    (html_kept,) = [s for s in sections if "EV_SUPPRESSED" in s]
    (html_reopened,) = [s for s in sections if "EV_UNSUPPRESSED" in s]
    assert 'class="kv suppression-meta"' in html_kept
    assert "scope: global" in html_kept
    assert "suppression-meta" not in html_reopened
    assert "<td>global</td>" in html_body

    # Markdown
    md_body = enrich("md", get_reporter("md").render(result), payload)
    blocks = [b for b in re.split(r"(?m)^(?=## )", md_body) if b.startswith("## [")]
    assert len(blocks) == 2
    (md_kept,) = [b for b in blocks if "EV_SUPPRESSED" in b]
    (md_reopened,) = [b for b in blocks if "EV_UNSUPPRESSED" in b]
    assert "Confidence: HIGH" in md_kept
    assert "- Suppression: SUPPRESSED" in md_kept
    assert "scope: global" in md_kept
    assert "Confidence: MEDIUM" in md_reopened
    assert "- Suppression:" not in md_reopened
    assert "| global |" in md_body


@pytest.mark.parametrize("shared", [True, False], ids=["shared-fp", "distinct-fp"])
def test_suppression_follows_its_finding_when_report_order_differs(
    auth_client: TestClient, web_engine: object, shared: bool
) -> None:
    """A suppressed LOW stored before an open HIGH: no format may swap their states."""
    import re
    from datetime import datetime

    from sqlmodel import Session

    from webvigil.api.db import Finding as FindingRow
    from webvigil.api.db import Scan, ScanStatus, SuppressionEvent

    now = datetime.now(UTC)
    low_fp = "aaaaaaaaaaaaaaaa"
    high_fp = low_fp if shared else "bbbbbbbbbbbbbbbb"

    with Session(web_engine) as session:
        scan = Scan(
            target="https://example.test",
            mode="passive",
            scope="host",
            status=ScanStatus.COMPLETED,
            started_at=now,
            finished_at=now,
        )
        session.add(scan)
        session.commit()
        session.refresh(scan)
        scan_id = scan.id

        rows = []
        for tag, severity, confidence, fingerprint in (
            ("LOW", 10, 30, low_fp),
            ("HIGH", 30, 10, high_fp),
        ):
            row = FindingRow(
                scan_id=scan_id,
                check_id="WV-XSS-01",
                title="Reflected XSS",
                severity=severity,
                confidence=confidence,
                location={"url": "https://example.test/search", "param": "q"},
                fingerprint=fingerprint,
                description="Reflected input",
                remediation="Encode output.",
                evidence=[{"label": f"label-{tag}", "content": f"EV_{tag}"}],
            )
            session.add(row)
            session.commit()  # one commit each, so the stored order is LOW then HIGH
            session.refresh(row)
            rows.append(row)

        session.add(
            SuppressionEvent(
                scan_id=scan_id,
                finding_id=rows[0].id,
                action="suppress",
                scope="single",
                reason="accepted low",
                username="secops",
                created_at=now,
            )
        )
        session.commit()

    def report(fmt: str) -> str:
        response = auth_client.get(f"/api/scans/{scan_id}/report?format={fmt}")
        assert response.status_code == 200
        return response.text

    findings = json.loads(report("json"))["findings"]
    by_severity = {f["severity"]: f for f in findings}
    assert by_severity[10]["suppression"]["reason"] == "accepted low"
    assert "suppression" not in by_severity[30]

    results = json.loads(report("sarif"))["runs"][0]["results"]
    # ``level`` comes from the SARIF reporter itself, independently of the enrichment.
    by_level = {r["level"]: r for r in results}
    assert len(by_level) == 2
    low, high = by_level["note"], by_level["error"]
    assert low["suppressions"][0]["justification"] == "accepted low"
    assert not high.get("suppressions")
    for result, confidence, label in ((low, 30, "label-LOW"), (high, 10, "label-HIGH")):
        meta = result["properties"]["webvigil_finding"]
        assert meta["confidence"]["value"] == confidence
        assert meta["evidence"]["labels"] == [label]

    html_sections = re.findall(r'<section class="finding">.*?</section>', report("html"), re.DOTALL)
    md_blocks = [b for b in re.split(r"(?m)^(?=## )", report("md")) if b.startswith("## [")]
    for blocks, marker in ((html_sections, "suppression-meta"), (md_blocks, "- Suppression:")):
        assert len(blocks) == 2
        assert "EV_HIGH" in blocks[0]  # these two formats list HIGH first
        assert marker not in blocks[0]
        assert "EV_LOW" in blocks[1]
        assert marker in blocks[1]


def test_markdown_marker_ignores_heading_lines_inside_fenced_evidence(
    auth_client: TestClient, web_engine: object
) -> None:
    """Evidence shaped like a finding heading must not disturb the real SUPPRESSED marker."""
    from datetime import datetime

    from sqlmodel import Session

    from webvigil.api.db import Finding as FindingRow
    from webvigil.api.db import Scan, ScanStatus, SuppressionEvent
    from webvigil.api.report_enrichment import _md_finding_heading_ends

    now = datetime.now(UTC)
    # The inner backtick run makes the reporter open a longer fence around it.
    hostile = "```\n## [HIGH] Fake finding\n```\n~~~\n## [LOW] Another fake"

    with Session(web_engine) as session:
        scan = Scan(
            target="https://example.test",
            mode="passive",
            scope="host",
            status=ScanStatus.COMPLETED,
            started_at=now,
            finished_at=now,
        )
        session.add(scan)
        session.commit()
        session.refresh(scan)
        scan_id = scan.id

        rows = [
            FindingRow(
                scan_id=scan_id,
                check_id="WV-XSS-01",
                title=title,
                severity=severity,
                confidence=20,
                location={"url": "https://example.test/search", "param": "q"},
                fingerprint=fingerprint,
                description="Reflected input",
                remediation="Encode output.",
                evidence=[{"label": "body", "content": content}],
            )
            for title, severity, fingerprint, content in (
                ("Real high", 30, "aaaaaaaaaaaaaaaa", hostile),
                ("Real low", 10, "bbbbbbbbbbbbbbbb", "plain"),
            )
        ]
        session.add_all(rows)
        session.commit()
        session.add(
            SuppressionEvent(
                scan_id=scan_id,
                finding_id=rows[1].id,
                action="suppress",
                scope="single",
                reason="accepted low",
                username="secops",
                created_at=now,
            )
        )
        session.commit()

    body = auth_client.get(f"/api/scans/{scan_id}/report?format=md").text

    assert hostile in body  # the evidence itself is left as it was
    assert body.count("- Suppression: SUPPRESSED") == 1
    assert "## [LOW] Real low\n- Suppression: SUPPRESSED" in body

    # The reporter writes only backtick fences; the matcher skips tilde fences too.
    sample = "~~~~\n## [HIGH] fake\n~~~\n```\n## [HIGH] still fake\n~~~~\n## [LOW] real\n"
    assert [sample[:end].split("\n")[-1] for end in _md_finding_heading_ends(sample)] == [
        "## [LOW] real"
    ]
