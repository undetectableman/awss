"""
The "good neighbor" rate limiter: a concurrency cap plus a per-host request delay.

Every outbound request in the engine — crawler fetches, check probes, the TLS
handshake — acquires a slot here, so RF-03 holds no matter which component is
talking to the target.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC
from email.utils import parsedate_to_datetime

MAX_RATE_LIMIT_WAIT_S = 120.0
MAX_CONSECUTIVE_429 = 3


class RequestBudgetExhausted(RuntimeError):
    """Raised when the scan-wide ``max_requests`` budget has been exhausted."""


class RateLimitWaitExceeded(RuntimeError):
    """Raised when a required rate-limit or Retry-After wait exceeds the 120s budget."""


class TooManyRateLimitsError(RuntimeError):
    """Raised when consecutive HTTP 429 responses reach the abort threshold."""


@dataclass(slots=True)
class ControllerState:
    """Snapshot of scan-wide request controller counters and abort status."""

    reserved_requests: int = 0
    consecutive_429: int = 0
    waited_s: float = 0.0
    aborted: bool = False
    abort_reason: str | None = None


def parse_retry_after(value: str | None, *, now: float | None = None) -> float | None:
    """
    Parse a ``Retry-After`` header (delta-seconds or HTTP-date) into non-negative seconds.

    Returns ``None`` when ``value`` is missing, malformed, or in the past.
    """
    if value is None:
        return None
    raw = value.strip()
    if not raw:
        return None
    try:
        seconds = float(raw)
    except ValueError:
        seconds = None
    if seconds is not None:
        if seconds != seconds or seconds in (float("inf"), float("-inf")):
            return None
        return max(0.0, seconds)
    try:
        dt = parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    # HTTP-date uses wall-clock time; keep monotonic pacing in GlobalRequestController.
    import time

    delta = dt.timestamp() - time.time()
    return max(0.0, delta) if delta > 0 else 0.0


class GlobalRequestController:
    """
    Scan-wide request budget, global RPS pacer, Retry-After tracker, and 429 circuit breaker.

    Shared by :class:`~webvigil.http.client.HttpClient` and :func:`~webvigil.http.tls_probe.probe`.
    """

    def __init__(
        self,
        *,
        max_requests: int | None = None,
        max_rps: float | None = None,
        respect_retry_after: bool = True,
        max_wait_s: float = MAX_RATE_LIMIT_WAIT_S,
        max_consecutive_429: int = MAX_CONSECUTIVE_429,
    ) -> None:
        self._max_requests = max_requests
        self._max_rps = max_rps
        self._respect_retry_after = respect_retry_after
        self._max_wait_s = max_wait_s
        self._max_consecutive_429 = max_consecutive_429
        self._lock = asyncio.Lock()
        self._reserved = 0
        self._consecutive_429 = 0
        self._waited_s = 0.0
        self._next_global_time = 0.0
        self._retry_after_until = 0.0
        self._aborted = False
        self._abort_reason: str | None = None
        self._abort_event = asyncio.Event()

    @property
    def respect_retry_after(self) -> bool:
        return self._respect_retry_after

    @property
    def aborted(self) -> bool:
        return self._aborted

    @property
    def abort_reason(self) -> str | None:
        return self._abort_reason

    @property
    def reserved_requests(self) -> int:
        return self._reserved

    @property
    def waited_s(self) -> float:
        return self._waited_s

    def snapshot(self) -> ControllerState:
        return ControllerState(
            reserved_requests=self._reserved,
            consecutive_429=self._consecutive_429,
            waited_s=self._waited_s,
            aborted=self._aborted,
            abort_reason=self._abort_reason,
        )

    async def abort(self, reason: str) -> None:
        async with self._lock:
            if not self._aborted:
                self._aborted = True
                self._abort_reason = reason
                self._abort_event.set()

    def _raise_if_aborted_locked(self) -> None:
        if not self._aborted:
            return
        reason = self._abort_reason or "request controller aborted"
        if "budget" in reason:
            raise RequestBudgetExhausted(reason)
        if "429" in reason:
            raise TooManyRateLimitsError(reason)
        raise RateLimitWaitExceeded(reason)

    async def reserve_and_pace(self, *, retry_after_s: float | None = None) -> None:
        """Reserve one budget unit, enforce the cumulative wait cap, and pace globally."""
        loop = asyncio.get_running_loop()
        async with self._lock:
            self._raise_if_aborted_locked()
            if self._max_requests is not None and self._reserved >= self._max_requests:
                reason = f"global request budget exhausted ({self._max_requests})"
                self._aborted = True
                self._abort_reason = reason
                self._abort_event.set()
                raise RequestBudgetExhausted(reason)
            self._reserved += 1

            now = loop.time()
            wait_s = 0.0
            if self._max_rps is not None and self._max_rps > 0:
                interval = 1.0 / self._max_rps
                start_at = max(now, self._next_global_time)
                self._next_global_time = start_at + interval
                wait_s = max(wait_s, start_at - now)
            if self._respect_retry_after and self._retry_after_until > now:
                wait_s = max(wait_s, self._retry_after_until - now)
            if self._respect_retry_after and retry_after_s is not None and retry_after_s > 0:
                self._retry_after_until = max(self._retry_after_until, now + retry_after_s)
                wait_s = max(wait_s, retry_after_s)

            remaining_wait = self._max_wait_s - self._waited_s
            if wait_s > remaining_wait:
                reason = (
                    f"rate-limit wait allowance exceeded ({self._waited_s + wait_s:.1f}s > "
                    f"{self._max_wait_s:.1f}s)"
                )
                self._aborted = True
                self._abort_reason = reason
                self._abort_event.set()
                raise RateLimitWaitExceeded(reason)
            self._waited_s += wait_s

        if wait_s > 0:
            abort_task = asyncio.create_task(self._abort_event.wait())
            sleep_task = asyncio.create_task(asyncio.sleep(wait_s))
            try:
                done, pending = await asyncio.wait(
                    {abort_task, sleep_task}, return_when=asyncio.FIRST_COMPLETED
                )
                for task in pending:
                    task.cancel()
                if pending:
                    await asyncio.gather(*pending, return_exceptions=True)
                if abort_task in done:
                    async with self._lock:
                        self._raise_if_aborted_locked()
            finally:
                if not abort_task.done():
                    abort_task.cancel()
                if not sleep_task.done():
                    sleep_task.cancel()

    async def record_response(
        self, status_code: int, *, retry_after_header: str | None = None
    ) -> float | None:
        """Update 429 state and return a clamped Retry-After delay when applicable."""
        loop = asyncio.get_running_loop()
        async with self._lock:
            if status_code == 429:
                self._consecutive_429 += 1
                if self._consecutive_429 >= self._max_consecutive_429:
                    reason = f"stopped after {self._consecutive_429} consecutive HTTP 429 responses"
                    self._aborted = True
                    self._abort_reason = reason
                    self._abort_event.set()
                    raise TooManyRateLimitsError(reason)
                if not self._respect_retry_after:
                    return None
                parsed = parse_retry_after(retry_after_header, now=loop.time())
                if parsed is None or parsed <= 0:
                    return None
                remaining = max(0.0, self._max_wait_s - self._waited_s)
                if parsed > remaining:
                    reason = (
                        f"Retry-After ({parsed:.1f}s) exceeds remaining 120s wait allowance "
                        f"({remaining:.1f}s)"
                    )
                    self._aborted = True
                    self._abort_reason = reason
                    self._abort_event.set()
                    raise RateLimitWaitExceeded(reason)
                self._retry_after_until = max(self._retry_after_until, loop.time() + parsed)
                return parsed
            self._consecutive_429 = 0
            return None


class RateLimiter:
    """
    Bounds in-flight requests and spaces consecutive requests to the same host.

    The concurrency cap is a shared semaphore; the delay is enforced per host
    by tracking the earliest time the next request to that host may start.
    """

    def __init__(self, concurrency: int, delay_ms: int) -> None:
        """
        Args:
            concurrency (int): Maximum requests in flight at once. Values below
                1 are clamped to 1.
            delay_ms (int): Minimum gap between consecutive requests to the same
                host, in milliseconds. Negative values are treated as 0.
        """
        self._semaphore = asyncio.Semaphore(max(1, concurrency))
        self._delay = max(0, delay_ms) / 1000
        self._next_allowed: dict[str, float] = {}
        self._lock = asyncio.Lock()

    @asynccontextmanager
    async def slot(self, host: str) -> AsyncIterator[None]:
        """
        Acquire a request slot for ``host``, waiting for the delay window if needed.

        Holds a concurrency slot for the duration of the ``async with`` block
        and, when a delay is configured, sleeps until this host's next-allowed
        time before yielding.

        Args:
            host (str): The host the caller is about to request.

        Yields:
            None: Once the slot is held and the per-host delay has elapsed.
        """
        async with self._semaphore:
            if self._delay:
                loop = asyncio.get_running_loop()
                async with self._lock:
                    now = loop.time()
                    start_at = max(now, self._next_allowed.get(host, 0.0))
                    self._next_allowed[host] = start_at + self._delay
                wait = start_at - now
                if wait > 0:
                    await asyncio.sleep(wait)
            yield
