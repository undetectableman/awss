"""Focused Stage 3 tests for request safety, rate limiting, and TLS integration."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from unittest.mock import AsyncMock, patch

import pytest

from webvigil.core.config import HttpSection, ScanConfig
from webvigil.core.orchestrator import Orchestrator
from webvigil.core.target import Target
from webvigil.http import tls_probe
from webvigil.http.policy import (
    GlobalRequestController,
    RateLimitWaitExceeded,
    RequestBudgetExhausted,
    TooManyRateLimitsError,
    parse_retry_after,
)


def test_http_section_config_defaults_and_validation() -> None:
    cfg = HttpSection()
    assert cfg.max_rps is None
    assert cfg.max_requests is None
    assert cfg.respect_retry_after is True

    with pytest.raises(ValueError):
        HttpSection(max_rps=0)
    with pytest.raises(ValueError):
        HttpSection(max_requests=0)


def test_parse_retry_after_delta_and_http_date() -> None:
    assert parse_retry_after("5") == pytest.approx(5.0)
    assert parse_retry_after("-3") == pytest.approx(0.0)
    assert parse_retry_after("not-a-date") is None

    future_dt = datetime.now(UTC) + timedelta(seconds=10)
    future_hdr = format_datetime(future_dt, usegmt=True)
    parsed = parse_retry_after(future_hdr)
    assert parsed is not None
    assert 0.0 <= parsed <= 12.0

    past_dt = datetime.now(UTC) - timedelta(seconds=30)
    past_hdr = format_datetime(past_dt, usegmt=True)
    assert parse_retry_after(past_hdr) == pytest.approx(0.0)


@pytest.mark.asyncio
async def test_atomic_budget_and_abort_wakeup() -> None:
    controller = GlobalRequestController(max_requests=2)

    async def _worker() -> bool:
        try:
            await controller.reserve_and_pace()
            return True
        except RequestBudgetExhausted:
            return False

    results = await asyncio.gather(*(_worker() for _ in range(5)))
    assert sum(results) == 2
    assert controller.aborted is True
    assert controller.reserved_requests == 2

    # Waiters blocked on global RPS sleep wake immediately when aborted.
    paced = GlobalRequestController(max_rps=0.1, max_wait_s=120.0)
    await paced.reserve_and_pace()
    waiter = asyncio.create_task(paced.reserve_and_pace())
    await asyncio.sleep(0.02)
    await paced.abort("budget exhausted by operator")
    with pytest.raises(RequestBudgetExhausted):
        await waiter


@pytest.mark.asyncio
async def test_consecutive_429_and_cumulative_wait_cap() -> None:
    controller = GlobalRequestController(respect_retry_after=True, max_wait_s=120.0)
    assert await controller.record_response(429, retry_after_header="1") == pytest.approx(1.0)
    assert await controller.record_response(200) is None
    assert controller.snapshot().consecutive_429 == 0

    assert await controller.record_response(429) is None
    assert await controller.record_response(429) is None
    with pytest.raises(TooManyRateLimitsError):
        await controller.record_response(429)

    capped = GlobalRequestController(respect_retry_after=True, max_wait_s=120.0)
    with pytest.raises(RateLimitWaitExceeded):
        await capped.record_response(429, retry_after_header="121")

    ignored = GlobalRequestController(respect_retry_after=False, max_wait_s=120.0)
    assert await ignored.record_response(429, retry_after_header="60") is None


@pytest.mark.asyncio
async def test_tls_probe_shares_controller_and_respects_abort() -> None:
    controller = GlobalRequestController(max_requests=1)
    fake_result = tls_probe.TlsProbeResult(
        reachable=True,
        negotiated_version="TLSv1.3",
        offered_versions={"TLSv1.3": tls_probe.OK},
        peer_cert_der=None,
        error=None,
    )
    with patch.object(tls_probe, "_probe_sync", return_value=fake_result) as mock_sync:
        first = await tls_probe.probe("example.com", 443, controller=controller)
        assert first.reachable is True
        assert mock_sync.call_count == 1
        with pytest.raises(RequestBudgetExhausted):
            await tls_probe.probe("example.com", 443, controller=controller)
        assert mock_sync.call_count == 1


@pytest.mark.asyncio
async def test_orchestrator_aborted_scan_marks_incomplete_and_keeps_schema() -> None:
    config = ScanConfig()
    orchestrator = Orchestrator(config)

    async def _boom(*_args, **_kwargs):
        raise RequestBudgetExhausted("global request budget exhausted (1)")

    with patch("webvigil.core.orchestrator.HttpClient") as mock_client_cls:
        mock_client = AsyncMock()
        mock_client.__aenter__.return_value = mock_client
        mock_client.__aexit__.return_value = None
        mock_client.stats = type(
            "Stats",
            (),
            {
                "blocked_out_of_scope": 0,
                "requests": 1,
                "crafted_requests": 0,
                "retries": 0,
                "failed": 0,
                "truncated": 0,
                "blocked_address": 0,
                "deadline_reached": False,
            },
        )()
        mock_client.addresses = type(
            "Addr",
            (),
            {
                "notices": lambda self: type(
                    "Notices", (), {"internal_target": None, "left_out": ()}
                )()
            },
        )()
        mock_client_cls.return_value = mock_client

        with patch.object(orchestrator, "_log_in", side_effect=_boom):
            result = await orchestrator.run("http://example.com")

    assert result.schema_version == 1
    assert result.pass_failed is True
    assert result.incomplete is True
    assert result.findings == ()
    assert any("request safety controller" in w for w in result.warnings)


@pytest.mark.asyncio
async def test_orchestrator_cancelled_scan_propagates_cancelled_error() -> None:
    config = ScanConfig()
    orchestrator = Orchestrator(config)

    async def _cancel(*_args, **_kwargs):
        raise asyncio.CancelledError()

    with patch("webvigil.core.orchestrator.HttpClient") as mock_client_cls:
        mock_client = AsyncMock()
        mock_client.__aenter__.return_value = mock_client
        mock_client.__aexit__.return_value = None
        mock_client.stats = type(
            "Stats",
            (),
            {
                "blocked_out_of_scope": 0,
                "requests": 1,
                "crafted_requests": 0,
                "retries": 0,
                "failed": 0,
                "truncated": 0,
                "blocked_address": 0,
                "deadline_reached": False,
            },
        )()
        mock_client.addresses = type(
            "Addr",
            (),
            {
                "notices": lambda self: type(
                    "Notices", (), {"internal_target": None, "left_out": ()}
                )()
            },
        )()
        mock_client_cls.return_value = mock_client

        with (
            patch.object(orchestrator, "_log_in", side_effect=_cancel),
            pytest.raises(asyncio.CancelledError),
        ):
            await orchestrator.run("http://example.com")


@pytest.mark.asyncio
async def test_redirect_hops_and_retries_consume_shared_budget() -> None:
    import httpx2

    from webvigil.http.client import HttpClient

    controller = GlobalRequestController(max_requests=3)
    target = Target.parse("http://localhost:8080")
    config = ScanConfig()
    seen_paths: list[str] = []

    def _handler(request: httpx2.Request) -> httpx2.Response:
        seen_paths.append(request.url.path)
        if request.url.path == "/start":
            return httpx2.Response(302, headers={"location": "http://localhost:8080/hop1"})
        if request.url.path == "/hop1":
            return httpx2.Response(302, headers={"location": "http://localhost:8080/final"})
        return httpx2.Response(200, text="ok")

    transport = httpx2.MockTransport(_handler)
    async with HttpClient(target, config, transport=transport, controller=controller) as client:
        resp = await client.get("http://localhost:8080/start")
        assert resp.status_code == 200
        assert seen_paths == ["/start", "/hop1", "/final"]
        assert controller.reserved_requests == 3

        with pytest.raises(RequestBudgetExhausted):
            await client.get("http://localhost:8080/start")


@pytest.mark.asyncio
async def test_global_max_rps_across_multiple_hosts_and_cancelled_error() -> None:
    controller = GlobalRequestController(max_rps=100.0, max_wait_s=120.0)
    sleeps: list[float] = []

    async def _fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    with patch("webvigil.http.policy.asyncio.sleep", side_effect=_fake_sleep):
        await asyncio.gather(
            controller.reserve_and_pace(),
            controller.reserve_and_pace(),
            controller.reserve_and_pace(),
        )
    assert controller.reserved_requests == 3
    assert len(sleeps) >= 2

    cancellable = GlobalRequestController(max_rps=0.05, max_wait_s=120.0)
    await cancellable.reserve_and_pace()
    task = asyncio.create_task(cancellable.reserve_and_pace())
    await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert cancellable.aborted is False
