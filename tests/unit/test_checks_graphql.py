"""Passive GraphQL endpoint inventory: no request is sent by this check."""

from __future__ import annotations

from tests.support import make_context, make_page
from webvigil.checks.graphql.check import GraphqlSurfaceCheck
from webvigil.core.findings import Severity


async def test_conventional_graphql_path_is_reported_as_info() -> None:
    page = make_page(
        url="https://example.com/api/v1/graphql",
        text='{"errors":[{"message":"query required"}]}',
        content_type="application/json",
    )
    findings = await GraphqlSurfaceCheck().run(make_context(page))
    assert len(findings) == 1
    assert findings[0].check_id == "http.graphql.endpoint"
    assert findings[0].severity is Severity.INFO
    assert "not a vulnerability" in findings[0].description
    assert "did not send a GraphQL query" in findings[0].description


async def test_graphql_response_envelope_is_detected_without_path_hint() -> None:
    page = make_page(
        url="https://example.com/api/query",
        text='{"errors":[{"message":"Cannot query field","locations":[{"line":1,"column":2}]}]}',
        content_type="application/json",
    )
    findings = await GraphqlSurfaceCheck().run(make_context(page))
    assert len(findings) == 1
    assert "GraphQL errors/message envelope" in findings[0].evidence[0].content


async def test_unrelated_json_and_html_pages_are_ignored() -> None:
    pages = [
        make_page(
            url="https://example.com/api/users",
            text='{"data":[{"id":1}]}',
            content_type="application/json",
        ),
        make_page(
            url="https://example.com/graphql-help",
            text="<html>documentation</html>",
        ),
        make_page(
            url="https://example.com/api/status",
            text='{"status":"ok"}',
            content_type="application/json",
        ),
    ]
    findings = await GraphqlSurfaceCheck().run(make_context(pages[0], pages=pages))
    assert findings == []


async def test_generic_json_errors_envelope_is_not_mistaken_for_graphql() -> None:
    """A generic REST error object is not enough to identify a GraphQL endpoint."""
    page = make_page(
        url="https://example.com/api/users",
        text='{"errors":[{"message":"invalid request"}]}',
        content_type="application/json",
    )
    assert await GraphqlSurfaceCheck().run(make_context(page)) == []


async def test_missing_conventional_path_is_not_reported_as_graphql() -> None:
    """A crawler 404 at /graphql is not evidence of a live GraphQL endpoint."""
    from dataclasses import replace

    page = replace(make_page(url="https://example.com/graphql"), status_code=404)
    assert await GraphqlSurfaceCheck().run(make_context(page)) == []


async def test_failed_pages_are_ignored_and_duplicate_urls_are_deduped() -> None:
    failed = make_page(url="https://example.com/graphql")
    from dataclasses import replace

    failed = replace(failed, error="connection refused")
    page = make_page(url="https://example.com/graphql")
    findings = await GraphqlSurfaceCheck().run(make_context(page, pages=[failed, page, page]))
    assert len(findings) == 1
