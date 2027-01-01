"""The two Stage 3 coverage gaps: partial findings on abort, and the already-read body branch."""

from __future__ import annotations

import gzip

import httpx2
import pytest

from tests.http_mock import HttpxMock
from webvigil.core.config import ScanConfig
from webvigil.core.orchestrator import Orchestrator
from webvigil.core.target import Target
from webvigil.http.client import HttpClient


@pytest.mark.asyncio
async def test_findings_survive_a_budget_abort_during_the_crawl() -> None:
    mock = HttpxMock(assert_all_responses_were_requested=False)
    page = '<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a>'
    mock.add_response(url="http://example.com/robots.txt", status_code=404)
    mock.add_response(url="http://example.com/", text=page, headers={"content-type": "text/html"})
    mock.add_response(text="<p>x</p>", headers={"content-type": "text/html"}, is_reusable=True)
    config = ScanConfig.model_validate({"http": {"max_requests": 3}})

    with mock.patched():
        result = await Orchestrator(config).run("http://example.com")

    assert result.incomplete is True
    assert any("request safety controller" in w for w in result.warnings)
    assert result.findings, "findings from the pages already fetched were dropped"
    assert len(mock.get_requests()) <= 3, "a request was sent past the budget"


@pytest.mark.asyncio
async def test_an_already_read_compressed_body_is_decoded_once_and_capped() -> None:
    plain = b"A" * 5000
    response = httpx2.Response(
        200, headers={"content-encoding": "gzip"}, content=gzip.compress(plain)
    )
    assert response.is_stream_consumed
    config = ScanConfig.model_validate({"http": {"max_body_bytes": 1024}})

    async with HttpClient(Target.parse("http://example.com"), config) as client:
        capped = await client._read_capped(response)

    assert capped.content == plain[:1024]
    assert client.stats.truncated == 1
