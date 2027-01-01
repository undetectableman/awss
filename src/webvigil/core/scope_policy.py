"""
Pure, standalone scope and credential-origin policy extracted from existing target semantics.

This module encapsulates the current HTTP/HTTPS scheme, default-port, host/subdomain scope,
and credential-origin rules without mutating or wiring into :class:`~webvigil.core.target.Target`
or :mod:`webvigil.core.destination`.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlsplit

from webvigil.core.suffixes import load_rules

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}


class PolicyScope(StrEnum):
    """Scope boundary for :class:`ScopePolicy`."""

    HOST = "host"
    SUBDOMAINS = "subdomains"


@dataclass(frozen=True, slots=True)
class Endpoint:
    """Normalized ``(scheme, host, port)`` tuple for a candidate destination."""

    scheme: str
    host: str
    port: int


def is_domain_name(host: str) -> bool:
    """Return ``True`` when ``host`` is a dotted DNS name eligible for suffix widening."""
    normalized = host.lower()
    return "." in normalized and ":" not in normalized and not normalized.replace(".", "").isdigit()


def parse_endpoint(url: str, *, default_scheme: str = "https") -> Endpoint | None:
    """
    Parse an absolute URL or bare ``host[:port]`` into a normalized :class:`Endpoint`.

    Returns ``None`` when the URL has no host, uses a scheme outside :data:`ALLOWED_SCHEMES`,
    or has a malformed port.
    """
    base_scheme = default_scheme.lower()
    if base_scheme not in DEFAULT_PORTS:
        base_scheme = "https"
    candidate = url if "://" in url else f"{base_scheme}://{url}"
    try:
        parts = urlsplit(candidate)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if not host or scheme not in ALLOWED_SCHEMES:
        return None
    resolved_port = port if port is not None else DEFAULT_PORTS[scheme]
    return Endpoint(scheme=scheme, host=host, port=resolved_port)


def ports_match(
    target_scheme: str,
    target_port: int,
    candidate_scheme: str,
    candidate_port: int,
) -> bool:
    """
    Check port equivalence under existing scope rules.

    Matches exact target port, or the ``http:80`` / ``https:443`` default-port pair when the
    target itself uses its scheme's default port.
    """
    t_scheme = target_scheme.lower()
    c_scheme = candidate_scheme.lower()
    if candidate_port == target_port:
        return True
    t_default = DEFAULT_PORTS.get(t_scheme)
    c_default = DEFAULT_PORTS.get(c_scheme)
    return (
        t_default is not None
        and c_default is not None
        and target_port == t_default
        and candidate_port == c_default
    )


def host_in_scope(
    target_host: str,
    candidate_host: str,
    *,
    scope: str | PolicyScope = PolicyScope.HOST,
) -> bool:
    """
    Check hostname scope under existing ``Scope.HOST`` and ``Scope.SUBDOMAINS`` semantics.

    Single-label hosts, IP literals, and public suffixes remain exact-match only.
    """
    target = target_host.lower()
    candidate = candidate_host.lower()
    if not target or not candidate:
        return False
    if candidate == target:
        return True
    if str(scope) == PolicyScope.SUBDOMAINS and is_domain_name(target):
        base = load_rules().registrable_domain(target)
        return base is not None and (candidate == base or candidate.endswith(f".{base}"))
    return False


@dataclass(frozen=True, slots=True)
class ScopePolicy:
    """Immutable policy encapsulating existing scope and credential-origin rules."""

    scheme: str
    host: str
    port: int
    scope: str | PolicyScope = PolicyScope.HOST

    def __post_init__(self) -> None:
        normalized_scheme = self.scheme.lower()
        normalized_host = self.host.lower()
        object.__setattr__(self, "scheme", normalized_scheme)
        object.__setattr__(self, "host", normalized_host)

    @classmethod
    def from_url(
        cls, raw_url: str, *, scope: str | PolicyScope = PolicyScope.HOST
    ) -> ScopePolicy | None:
        """Build a :class:`ScopePolicy` from a URL or bare ``host[:port]`` if valid."""
        endpoint = parse_endpoint(raw_url)
        if endpoint is None:
            return None
        return cls(
            scheme=endpoint.scheme,
            host=endpoint.host,
            port=endpoint.port,
            scope=scope,
        )

    def allows_endpoint(self, endpoint: Endpoint) -> bool:
        """Return ``True`` if ``endpoint`` satisfies scheme, port, and host scope rules."""
        scheme = endpoint.scheme.lower()
        host = endpoint.host.lower()
        if scheme not in ALLOWED_SCHEMES or not host:
            return False
        if not ports_match(self.scheme, self.port, scheme, endpoint.port):
            return False
        return host_in_scope(self.host, host, scope=self.scope)

    def allows_url(self, url: str) -> bool:
        """Return ``True`` if ``url`` satisfies scope rules."""
        endpoint = parse_endpoint(url, default_scheme=self.scheme)
        if endpoint is None:
            return False
        return self.allows_endpoint(endpoint)

    def allows_credentials_for_endpoint(self, endpoint: Endpoint) -> bool:
        """
        Return ``True`` if credentials may be sent to ``endpoint``.

        Allows exact ``(scheme, host, port)`` match, or ``http:80`` upgrading to ``https:443``.
        """
        candidate = (endpoint.scheme.lower(), endpoint.host.lower(), endpoint.port)
        origin = (self.scheme, self.host, self.port)
        if candidate == origin:
            return True
        return origin == ("http", self.host, 80) and candidate == ("https", self.host, 443)

    def allows_credentials_for_url(self, url: str) -> bool:
        """Return ``True`` if credentials may be sent to ``url``."""
        endpoint = parse_endpoint(url, default_scheme=self.scheme)
        if endpoint is None:
            return False
        return self.allows_credentials_for_endpoint(endpoint)


__all__ = [
    "ALLOWED_SCHEMES",
    "DEFAULT_PORTS",
    "Endpoint",
    "PolicyScope",
    "ScopePolicy",
    "host_in_scope",
    "is_domain_name",
    "parse_endpoint",
    "ports_match",
]
