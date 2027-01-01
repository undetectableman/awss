"""
The certificate analysis of the TLS check, on DER built in memory.

Each test builds a self-signed certificate with ``cryptography`` and, where needed, edits its
DER bytes: no socket, no TLS handshake. The handshake path is covered by ``test_checks_tls.py``.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from webvigil.checks.tls._cert import analyze

# ecdsa-with-SHA256 (1.2.840.10045.4.3.2) as a DER OID, and the same OID with its last arc
# changed to one no library knows: same length, so the rest of the DER stays valid.
_ECDSA_SHA256 = bytes.fromhex("06082A8648CE3D040302")
_UNKNOWN_SIG = bytes.fromhex("06082A8648CE3D04037F")


def _der(
    host: str = "example.com", *, include_san: bool = True, san: x509.GeneralName | None = None
) -> bytes:
    """
    Args:
        host (str): The subject and default SAN name. Defaults to ``"example.com"``.
        include_san (bool): Whether to add a subjectAltName extension. Defaults to ``True``.
        san (x509.GeneralName | None): The SAN entry to add, or the DNS name for ``host``.

    Returns:
        bytes: A valid, self-signed ECDSA certificate for ``host``, valid for 90 days.
    """
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
    )
    if include_san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([san or x509.DNSName(host)]), critical=False
        )
    cert = builder.sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


def test_a_valid_self_signed_certificate_is_only_self_signed() -> None:
    """The baseline: a fresh certificate for the host reports self-signing and nothing else."""
    assert [issue.dedup_key for issue in analyze(_der(), "example.com")] == ["cert-self-signed"]


def test_bytes_that_are_not_der_are_unparseable() -> None:
    """DER that does not load is one ``cert-unparseable`` issue."""
    assert [issue.dedup_key for issue in analyze(b"not a certificate", "example.com")] == [
        "cert-unparseable"
    ]


def test_an_unknown_signature_oid_is_unparseable_not_a_crash() -> None:
    """The DER loads, but reading the signature hash raises: still ``cert-unparseable``."""
    der = _der()
    assert der.count(_ECDSA_SHA256) == 2  # the TBS and the outer signature algorithm
    tampered = der.replace(_ECDSA_SHA256, _UNKNOWN_SIG)
    assert [issue.dedup_key for issue in analyze(tampered, "example.com")] == ["cert-unparseable"]


def test_common_name_is_not_used_when_subject_alt_name_is_absent() -> None:
    """A matching CN without SAN is not a valid modern hostname match."""
    issues = analyze(_der(include_san=False), "example.com")
    assert "cert-hostname-mismatch" in {issue.dedup_key for issue in issues}


def test_ip_host_matches_only_an_ip_address_san() -> None:
    """An IPAddress SAN matches its literal host; a dNSName SAN does not."""
    address = ipaddress.ip_address("192.0.2.10")
    matching = _der("192.0.2.10", san=x509.IPAddress(address))
    misleading = _der("192.0.2.10", san=x509.DNSName("192.0.2.10"))
    assert "cert-hostname-mismatch" not in {i.dedup_key for i in analyze(matching, str(address))}
    assert "cert-hostname-mismatch" in {i.dedup_key for i in analyze(misleading, str(address))}


def test_dns_host_does_not_match_an_ip_address_san() -> None:
    """The SAN name type must match the target type in both directions."""
    cert = _der("example.com", san=x509.IPAddress(ipaddress.ip_address("192.0.2.10")))
    assert "cert-hostname-mismatch" in {i.dedup_key for i in analyze(cert, "example.com")}
