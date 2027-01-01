"""
Stdlib-only TLS inspection: per-version handshake probing and the peer certificate.

Deliberately small (ADR-8): version detection and the raw certificate, nothing
about cipher suites. The blocking socket work runs in a worker thread and holds
a rate-limiter slot. With an address guard, the probe connects to the address the guard
allows for the host, like every request of the scan (:mod:`webvigil.http.addresses`).
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
import ssl
import threading
import warnings
from dataclasses import dataclass

import httpcore2

from webvigil.http.addresses import AddressGuard
from webvigil.http.failures import failure_kind
from webvigil.http.policy import (
    GlobalRequestController,
    RateLimiter,
    RateLimitWaitExceeded,
    RequestBudgetExhausted,
    TooManyRateLimitsError,
)

_DEFAULT_TIMEOUT = 10.0

# Ordered oldest → newest.
_VERSIONS: dict[str, ssl.TLSVersion] = {
    "TLSv1": ssl.TLSVersion.TLSv1,
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}

# Per-version probe outcomes.
OK = "ok"
REFUSED = "refused"
UNAVAILABLE = "unavailable"  # this client's OpenSSL cannot even attempt the version
ERROR = "error"  # the attempt was inconclusive because the transport failed


@dataclass(frozen=True, slots=True)
class TlsProbeResult:
    """
    The outcome of probing one ``host:port`` for its TLS support.

    Attributes:
        reachable (bool): ``True`` when at least the initial handshake
            succeeded.
        negotiated_version (str | None): TLS version the server chose when left
            to its own preference, or ``None`` when unreachable.
        offered_versions (dict[str, str]): Per-version outcome, keyed by the
            names in ``_VERSIONS``; each value is ``OK``, ``REFUSED``,
            ``UNAVAILABLE``, or ``ERROR``.
        peer_cert_der (bytes | None): The peer certificate in DER form, or
            ``None`` when unreachable.
        error (str | None): ``"<ExceptionType>: <message>"`` when the initial
            handshake failed, else ``None``.
    """

    reachable: bool
    negotiated_version: str | None
    offered_versions: dict[str, str]
    peer_cert_der: bytes | None
    error: str | None = None


def _unverified_context() -> ssl.SSLContext:
    """
    Build an SSL context that skips hostname and chain verification.

    The check inspects what the server offers; certificate validity is a
    separate concern handled by the TLS check itself.

    Returns:
        ssl.SSLContext: A client context with verification disabled.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _handshake(
    host: str, port: int, timeout: float, context: ssl.SSLContext, address: str | None = None
) -> ssl.SSLSocket:
    """
    Open a TCP connection and wrap it in TLS.

    Args:
        host (str): Target host, sent as the TLS server name.
        port (int): Target port.
        timeout (float): Connect timeout in seconds.
        context (ssl.SSLContext): The context to wrap the socket with.
        address (str | None): The address to connect to; ``host`` itself when ``None``.

    Returns:
        ssl.SSLSocket: The connected TLS socket (the caller closes it).
    """
    raw_sock = socket.create_connection((address or host, port), timeout=timeout)
    # This handshake records the peer-selected protocol and certificate for the TLS inventory.
    # Legacy negotiation is intentional: the scanner must be able to identify weak server support.
    # It sends no HTTP or application data; the socket is closed immediately after inspection.
    # codeql[py/insecure-protocol]
    return context.wrap_socket(raw_sock, server_hostname=host)


def _handshake_version(
    host: str, port: int, timeout: float, context: ssl.SSLContext, address: str | None = None
) -> ssl.SSLSocket:
    """Perform one deliberately version-pinned TLS capability handshake."""
    raw_sock = socket.create_connection((address or host, port), timeout=timeout)
    # This isolated, version-pinned handshake detects whether a server accepts a legacy TLS version.
    # It sends only TLS handshake records, never HTTP or application data; the caller closes it.
    # codeql[py/insecure-protocol]
    return context.wrap_socket(raw_sock, server_hostname=host)


def _probe_version(
    host: str, port: int, timeout: float, version: ssl.TLSVersion, address: str | None = None
) -> str:
    """
    Attempt a handshake pinned to exactly one TLS version.

    Args:
        host (str): Target host.
        port (int): Target port.
        timeout (float): Connect timeout in seconds.
        version (ssl.TLSVersion): The single version to allow.
        address (str | None): The address to connect to; ``host`` itself when ``None``.

    Returns:
        str: ``UNAVAILABLE`` when this client's OpenSSL cannot attempt the
            version, ``OK`` when the server completed the handshake, ``REFUSED``
            when the server rejects the protocol, or ``ERROR`` when the transport
            failure makes the result inconclusive.
    """
    context = _unverified_context()
    try:
        with warnings.catch_warnings():
            # We intentionally test legacy versions; the deprecation notice is expected.
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = version
            context.maximum_version = version
    except ValueError:
        return UNAVAILABLE
    try:
        with _handshake_version(host, port, timeout, context, address):
            return OK
    except ssl.SSLError:
        return REFUSED
    except (TimeoutError, OSError):
        return ERROR


def _unreachable(exc: BaseException) -> TlsProbeResult:
    """
    Args:
        exc (BaseException): Why the first handshake could not happen.

    Returns:
        TlsProbeResult: An unreachable result carrying ``exc`` as its error.
    """
    return TlsProbeResult(
        reachable=False,
        negotiated_version=None,
        offered_versions=dict.fromkeys(_VERSIONS, UNAVAILABLE),
        peer_cert_der=None,
        error=failure_kind(exc),
    )


def _probe_sync(
    host: str,
    port: int,
    timeout: float,
    address: str | None = None,
    stop_event: threading.Event | None = None,
) -> TlsProbeResult:
    """
    Blocking implementation of :func:`probe`, meant to run in a worker thread.

    Does one open-ended handshake to capture the negotiated version and the
    certificate, then one pinned handshake per known version.

    Args:
        host (str): Target host.
        port (int): Target port.
        timeout (float): Connect timeout in seconds.
        address (str | None): The address to connect to; ``host`` itself when ``None``.
        stop_event (threading.Event | None): Set by the async caller when the probe is cancelled.

    Returns:
        TlsProbeResult: The gathered result; ``reachable=False`` with ``error``
            set when the first handshake fails.
    """
    if stop_event is not None and stop_event.is_set():
        return _unreachable(TimeoutError("TLS probe cancelled"))
    negotiated: str | None = None
    cert_der: bytes | None = None
    try:
        with _handshake(host, port, timeout, _unverified_context(), address) as tls_sock:
            negotiated = tls_sock.version()
            cert_der = tls_sock.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as exc:
        return _unreachable(exc)

    offered: dict[str, str] = {}
    for name, version in _VERSIONS.items():
        if stop_event is not None and stop_event.is_set():
            break
        offered[name] = _probe_version(host, port, timeout, version, address)
    return TlsProbeResult(
        reachable=True,
        negotiated_version=negotiated,
        offered_versions=offered,
        peer_cert_der=cert_der,
    )


async def probe(
    host: str,
    port: int = 443,
    *,
    limiter: RateLimiter | None = None,
    timeout: float = _DEFAULT_TIMEOUT,
    guard: AddressGuard | None = None,
    controller: GlobalRequestController | None = None,
) -> TlsProbeResult:
    """
    Probe ``host:port`` for offered TLS versions and its certificate.

    The blocking work is offloaded to a worker thread; when a ``limiter`` is
    given, a rate-limiter slot is held for the duration so the probe counts
    against the good-neighbour budget.

    Args:
        host (str): Target host.
        port (int): Target port. Defaults to 443.
        limiter (RateLimiter | None): The shared rate limiter, or ``None`` to
            skip rate limiting (tests).
        timeout (float): Connect timeout in seconds. Defaults to
            ``_DEFAULT_TIMEOUT``.
        guard (AddressGuard | None): The scan's address guard; the probe connects to the
            first address it allows. ``None`` connects by name (tests).
        controller (GlobalRequestController | None): Optional scan-wide controller for
            budget reservation, global pacing, and abort enforcement.

    Returns:
        TlsProbeResult: The gathered result; unreachable when the guard refuses the host.
    """
    address: str | None = None
    if guard is not None:
        try:
            async with asyncio.timeout(timeout):
                address = (await guard.addresses(host, port))[0]
        except (httpcore2.ConnectError, httpcore2.ConnectTimeout, TimeoutError) as exc:
            return _unreachable(exc)
    if controller is not None:
        try:
            await controller.reserve_and_pace()
        except (RequestBudgetExhausted, RateLimitWaitExceeded, TooManyRateLimitsError):
            raise
    if limiter is not None:
        async with limiter.slot(host):
            return await _run_worker(host, port, timeout, address)
    return await _run_worker(host, port, timeout, address)


async def _run_worker(host: str, port: int, timeout: float, address: str | None) -> TlsProbeResult:
    """Keep the limiter slot until the blocking TLS worker has observed cancellation and exited."""
    stop_event = threading.Event()
    worker = asyncio.create_task(
        asyncio.to_thread(_probe_sync, host, port, timeout, address, stop_event)
    )
    try:
        return await asyncio.shield(worker)
    except asyncio.CancelledError:
        stop_event.set()
        with contextlib.suppress(Exception):
            await asyncio.shield(worker)
        raise
