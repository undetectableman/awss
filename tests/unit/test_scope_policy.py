"""Unit tests for the standalone :mod:`webvigil.core.scope_policy` module."""

from __future__ import annotations

import pytest

from webvigil.core.scope_policy import (
    ALLOWED_SCHEMES,
    DEFAULT_PORTS,
    Endpoint,
    ScopePolicy,
    host_in_scope,
    is_domain_name,
    ports_match,
)
from webvigil.core.target import Scope


def test_allowed_schemes_and_default_ports() -> None:
    assert frozenset({"http", "https"}) == ALLOWED_SCHEMES
    assert DEFAULT_PORTS == {"http": 80, "https": 443}


@pytest.mark.parametrize(
    ("target_scheme", "target_port", "cand_scheme", "cand_port", "expected"),
    [
        ("https", 443, "https", 443, True),
        ("https", 443, "http", 80, True),
        ("http", 80, "https", 443, True),
        ("https", 443, "https", 8443, False),
        ("https", 443, "http", 8080, False),
        ("http", 8000, "http", 8000, True),
        ("http", 8000, "https", 8000, True),
        ("http", 8000, "http", 80, False),
        ("http", 8000, "https", 443, False),
        ("http", 8000, "http", 9000, False),
    ],
)
def test_ports_match_default_and_custom(
    target_scheme: str,
    target_port: int,
    cand_scheme: str,
    cand_port: int,
    expected: bool,
) -> None:
    assert ports_match(target_scheme, target_port, cand_scheme, cand_port) is expected


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("svc.example.org", True),
        ("app", False),
        ("127.0.0.1", False),
        ("2001:db8::7", False),
        ("127.0.0.1", False),
    ],
)
def test_is_domain_name_classification(host: str, expected: bool) -> None:
    assert is_domain_name(host) is expected


@pytest.mark.parametrize(
    ("target_host", "cand_host", "scope", "expected"),
    [
        # IPv4
        ("127.0.0.1", "127.0.0.1", Scope.HOST, True),
        ("127.0.0.1", "127.0.0.1", Scope.SUBDOMAINS, True),
        ("127.0.0.1", "127.0.0.2", Scope.SUBDOMAINS, False),
        # IPv6
        ("::1", "::1", Scope.HOST, True),
        ("::1", "::1", Scope.SUBDOMAINS, True),
        ("::1", "::2", Scope.SUBDOMAINS, False),
        ("2001:db8::7", "2001:db8::7", Scope.SUBDOMAINS, True),
        ("2001:db8::7", "2001:db8::8", Scope.SUBDOMAINS, False),
        # Single-label hosts
        ("app", "app", Scope.HOST, True),
        ("app", "app", Scope.SUBDOMAINS, True),
        ("app", "evil.app", Scope.SUBDOMAINS, False),
        ("app", "other", Scope.SUBDOMAINS, False),
        # Public suffixes
        ("github.io", "github.io", Scope.SUBDOMAINS, True),
        ("github.io", "alice.github.io", Scope.SUBDOMAINS, False),
        ("com", "com", Scope.SUBDOMAINS, True),
        ("com", "example.com", Scope.SUBDOMAINS, False),
        # Multi-label PSL domains and shared tenants
        ("shop.example.co.uk", "api.example.co.uk", Scope.SUBDOMAINS, True),
        ("shop.example.co.uk", "example.org.uk", Scope.SUBDOMAINS, False),
        ("www.alice.herokuapp.com", "api.alice.herokuapp.com", Scope.SUBDOMAINS, True),
        ("www.alice.herokuapp.com", "bob.herokuapp.com", Scope.SUBDOMAINS, False),
        ("www.alice.herokuapp.com", "herokuapp.com", Scope.SUBDOMAINS, False),
        # HOST vs SUBDOMAINS
        ("example.com", "api.example.com", Scope.HOST, False),
        ("example.com", "api.example.com", Scope.SUBDOMAINS, True),
        # Deceptive suffixes and unrelated domains
        ("example.com", "example.com.evil.test", Scope.SUBDOMAINS, False),
        ("example.com", "notexample.com", Scope.SUBDOMAINS, False),
        ("example.com", "evil.test", Scope.SUBDOMAINS, False),
    ],
)
def test_host_in_scope_semantics(
    target_host: str,
    cand_host: str,
    scope: Scope,
    expected: bool,
) -> None:
    assert host_in_scope(target_host, cand_host, scope=scope) is expected


@pytest.mark.parametrize(
    ("policy", "endpoint", "expected"),
    [
        # Scheme filtering
        (
            ScopePolicy("https", "example.com", 443, Scope.HOST),
            Endpoint("ftp", "example.com", 443),
            False,
        ),
        (
            ScopePolicy("https", "example.com", 443, Scope.HOST),
            Endpoint("ws", "example.com", 443),
            False,
        ),
        # Default port equivalence
        (
            ScopePolicy("https", "example.com", 443, Scope.HOST),
            Endpoint("http", "example.com", 80),
            True,
        ),
        (
            ScopePolicy("http", "example.com", 80, Scope.HOST),
            Endpoint("https", "example.com", 443),
            True,
        ),
        # Custom port matching
        (
            ScopePolicy("http", "example.com", 8000, Scope.SUBDOMAINS),
            Endpoint("https", "api.example.com", 8000),
            True,
        ),
        (
            ScopePolicy("http", "example.com", 8000, Scope.SUBDOMAINS),
            Endpoint("https", "api.example.com", 443),
            False,
        ),
        # Case normalization on policy construction
        (
            ScopePolicy("HTTPS", "EXAMPLE.COM", 443, Scope.HOST),
            Endpoint("https", "example.com", 443),
            True,
        ),
    ],
)
def test_policy_allows_endpoint(
    policy: ScopePolicy,
    endpoint: Endpoint,
    expected: bool,
) -> None:
    assert policy.allows_endpoint(endpoint) is expected


@pytest.mark.parametrize(
    ("policy", "endpoint", "expected"),
    [
        # HTTPS origin: exact only, no downgrade to HTTP
        (
            ScopePolicy("https", "example.com", 443, Scope.SUBDOMAINS),
            Endpoint("https", "example.com", 443),
            True,
        ),
        (
            ScopePolicy("https", "example.com", 443, Scope.SUBDOMAINS),
            Endpoint("http", "example.com", 80),
            False,
        ),
        (
            ScopePolicy("https", "example.com", 443, Scope.SUBDOMAINS),
            Endpoint("https", "example.com", 8443),
            False,
        ),
        (
            ScopePolicy("https", "example.com", 443, Scope.SUBDOMAINS),
            Endpoint("https", "api.example.com", 443),
            False,
        ),
        # HTTP:80 origin: allows HTTPS:443 upgrade only
        (
            ScopePolicy("http", "example.com", 80, Scope.SUBDOMAINS),
            Endpoint("http", "example.com", 80),
            True,
        ),
        (
            ScopePolicy("http", "example.com", 80, Scope.SUBDOMAINS),
            Endpoint("https", "example.com", 443),
            True,
        ),
        (
            ScopePolicy("http", "example.com", 80, Scope.SUBDOMAINS),
            Endpoint("https", "example.com", 8443),
            False,
        ),
        (
            ScopePolicy("http", "example.com", 80, Scope.SUBDOMAINS),
            Endpoint("https", "api.example.com", 443),
            False,
        ),
        # Custom port: no HTTP-to-HTTPS upgrade
        (
            ScopePolicy("http", "example.com", 8000, Scope.SUBDOMAINS),
            Endpoint("http", "example.com", 8000),
            True,
        ),
        (
            ScopePolicy("http", "example.com", 8000, Scope.SUBDOMAINS),
            Endpoint("https", "example.com", 8000),
            False,
        ),
        (
            ScopePolicy("http", "example.com", 8000, Scope.SUBDOMAINS),
            Endpoint("https", "example.com", 443),
            False,
        ),
    ],
)
def test_credential_origin_boundaries_and_http_upgrade(
    policy: ScopePolicy,
    endpoint: Endpoint,
    expected: bool,
) -> None:
    assert policy.allows_credentials_for_endpoint(endpoint) is expected
