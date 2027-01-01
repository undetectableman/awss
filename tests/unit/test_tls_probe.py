"""
TLS probe: version detection and certificate retrieval — RF-19.

Runs against a real in-process TLS server (the ``tls_server`` fixture in
``tests/conftest.py``, backed by a ``trustme`` CA), so the probe does a genuine
handshake per offered version and reads a genuine peer certificate.
"""

from __future__ import annotations

import asyncio
import ssl
import threading
from collections.abc import Callable
from contextlib import AbstractContextManager

import pytest

from webvigil.http import tls_probe
from webvigil.http.tls_probe import ERROR, OK, REFUSED, _probe_version, probe

_ServerFactory = Callable[..., AbstractContextManager[object]]


async def test_probe_reports_versions_and_certificate(tls_server: _ServerFactory) -> None:
    """Against a TLS 1.2-capped server the probe reports 1.2 negotiated, 1.3 refused, and a cert."""
    with tls_server(max_version=ssl.TLSVersion.TLSv1_2) as server:
        result = await probe(server.host, server.port, timeout=3)  # type: ignore[attr-defined]

    assert result.reachable is True
    assert result.negotiated_version == "TLSv1.2"
    assert result.offered_versions["TLSv1.2"] == OK
    assert result.offered_versions["TLSv1.3"] == REFUSED
    assert result.peer_cert_der is not None


async def test_probe_on_dead_port_is_unreachable() -> None:
    """A closed port comes back unreachable, with an error and no negotiated version."""
    # Linux refuses the connection at once; Windows retries a refused loopback connect for about
    # two seconds, so there the probe ends at its timeout. Unreachable either way.
    result = await probe("127.0.0.1", 1, timeout=0.2)
    assert result.reachable is False
    assert result.error is not None
    assert result.negotiated_version is None


async def test_cancelling_probe_stops_the_worker_before_releasing_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cancellation signals the blocking thread and waits for it to exit."""
    started = threading.Event()
    finished = threading.Event()

    def _blocking(
        host: str,
        port: int,
        timeout: float,
        address: str | None = None,
        stop_event: threading.Event | None = None,
    ) -> tls_probe.TlsProbeResult:
        started.set()
        assert stop_event is not None
        stop_event.wait(timeout=1)
        finished.set()
        return tls_probe._unreachable(TimeoutError("cancelled"))

    monkeypatch.setattr(tls_probe, "_probe_sync", _blocking)
    task = asyncio.create_task(probe("example.com"))
    assert await asyncio.to_thread(started.wait, 1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert finished.is_set()


def test_a_version_probe_timeout_is_inconclusive_not_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A network timeout cannot prove that a TLS version was explicitly refused."""

    def _timeout(*_args: object, **_kwargs: object):
        raise TimeoutError("probe timed out")

    monkeypatch.setattr(tls_probe, "_handshake_version", _timeout)
    assert _probe_version("example.com", 443, 1, ssl.TLSVersion.TLSv1) == ERROR
