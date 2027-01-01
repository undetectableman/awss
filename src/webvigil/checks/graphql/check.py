"""
Passive GraphQL surface discovery (AWSS follow-up 2026-12-30).

This check does not send GraphQL queries, introspection requests, or mutations.
It identifies likely GraphQL endpoints only from already-fetched, in-scope pages
so the scan can disclose GraphQL coverage without adding request traffic.
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from webvigil.checks.base import PER_PAGE_FINDINGS_CAP, Check, note_more_on_page
from webvigil.checks.registry import register
from webvigil.core.context import ScanContext
from webvigil.core.findings import Category, EvidenceItem, Finding, Location, Severity

_GRAPHQL_PATH_SEGMENTS = frozenset({"graphql", "graphql.php", "graphql.json"})
_GRAPHQL_REFERENCE = "https://graphql.org/learn/serving-over-http/"


def _is_graphql_candidate(url: str, body: str, content_type: str) -> tuple[bool, str]:
    """Classify an already-fetched page as a likely GraphQL endpoint."""
    path = (urlsplit(url).path or "/").rstrip("/").lower()
    segments = {segment for segment in path.split("/") if segment}
    if segments & _GRAPHQL_PATH_SEGMENTS:
        return True, "URL path contains a conventional GraphQL endpoint segment"

    if "json" not in content_type.lower() or not body:
        return False, ""
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, RecursionError):
        return False, ""
    if isinstance(payload, dict) and isinstance(payload.get("errors"), list):
        errors = payload["errors"]
        if (
            errors
            and all(
                isinstance(item, dict) and isinstance(item.get("message"), str)
                for item in errors[:5]
            )
            and (
                "data" in payload
                or any("locations" in item or "path" in item for item in errors[:5])
            )
        ):
            return True, "JSON response contains the GraphQL errors/message envelope"
    return False, ""


@register
class GraphqlSurfaceCheck(Check):
    """Reports likely GraphQL endpoints found in responses already collected."""

    id = "http.graphql.endpoint"
    name = "GraphQL endpoint discovered"
    description = (
        "Identifies likely GraphQL endpoints from crawled URLs and response envelopes; "
        "does not execute queries or introspection."
    )
    category = Category.HTTP
    default_severity = Severity.INFO
    references = (_GRAPHQL_REFERENCE,)

    async def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()
        for page in ctx.pages:
            # A conventional path returning 404/410 is not evidence that a GraphQL
            # service exists there. Other statuses (e.g. 401/403/405) can still
            # indicate a real endpoint whose query method/auth is restricted.
            if not page.ok or page.status_code in {404, 410} or page.url in seen:
                continue
            detected, reason = _is_graphql_candidate(
                page.url, page.text, page.headers.get("content-type", "")
            )
            if not detected:
                continue
            seen.add(page.url)
            findings.append(
                self.finding(
                    title="Potential GraphQL endpoint discovered",
                    description=(
                        "AWSS identified a likely GraphQL endpoint from the URL or an "
                        "already-fetched JSON response. This is an attack-surface inventory "
                        "observation, not a vulnerability finding. AWSS did not send a "
                        "GraphQL query, request schema introspection, or execute a mutation; "
                        "schema exposure and resolver-level authorization were not assessed."
                    ),
                    remediation=(
                        "No remediation is implied by endpoint discovery alone. If GraphQL is "
                        "intended, review schema introspection policy, resolver-level "
                        "authorization, query depth/complexity limits, and rate limiting."
                    ),
                    location=Location(url=page.url, method=page.method),
                    severity=Severity.INFO,
                    dedup_key="graphql-surface",
                    evidence=(
                        EvidenceItem.of("detection", reason),
                        EvidenceItem.of("HTTP status", str(page.status_code)),
                        EvidenceItem.of(
                            "Content-Type", page.headers.get("content-type", "(absent)")
                        ),
                    ),
                )
            )
            if len(findings) >= PER_PAGE_FINDINGS_CAP:
                break
        if len(findings) == PER_PAGE_FINDINGS_CAP:
            note_more_on_page(findings, "potential GraphQL endpoints")
        return findings
