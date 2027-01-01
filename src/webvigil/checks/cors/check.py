"""
CORS misconfiguration check (RF-20).

This check sends one extra GET with an ``Origin`` header — the most active thing
Safe Mode does (RNF-05). It is still a plain GET and still scope-guarded.
"""

from __future__ import annotations

from webvigil.checks.base import Check
from webvigil.checks.registry import register
from webvigil.core.context import ScanContext
from webvigil.core.findings import Category, EvidenceItem, Finding, Location, Severity

_PROBE_ORIGIN = "https://webvigil-cors-probe.example"


@register
class CorsCheck(Check):
    """
    Flags a permissive CORS configuration on the entry page.

    Sends one GET with a throwaway ``Origin`` and reports: the origin being
    reflected into ``Access-Control-Allow-Origin`` (HIGH with credentials, else
    MEDIUM), ``*`` combined with credentials (HIGH), and an allowed ``null``
    origin (MEDIUM).
    """

    id = "http.cors.misconfiguration"
    name = "CORS misconfiguration"
    category = Category.CORS
    default_severity = Severity.MEDIUM
    cwe = (942,)
    references = ("https://portswigger.net/web-security/cors",)

    async def run(self, ctx: ScanContext) -> list[Finding]:
        """
        Args:
            ctx (ScanContext): The scan context; sends one extra GET via
                ``ctx.http``.

        Returns:
            list[Finding]: At most one finding — the first misconfiguration
                matched — or empty when CORS is absent or safe.
        """
        url = ctx.entry.url
        response = await ctx.http.get(url, headers={"Origin": _PROBE_ORIGIN})

        acao = response.headers.get("access-control-allow-origin")
        if acao is None:
            return []
        acac = (response.headers.get("access-control-allow-credentials") or "").strip().lower()
        credentials = acac == "true"
        location = Location(url=url, header="Access-Control-Allow-Origin")
        evidence = [
            EvidenceItem.of("request", f"Origin: {_PROBE_ORIGIN}"),
            EvidenceItem.of(
                "response",
                f"Access-Control-Allow-Origin: {acao}\n"
                f"Access-Control-Allow-Credentials: {acac or '(absent)'}",
            ),
        ]

        normalized_acao = acao.strip()
        if normalized_acao == _PROBE_ORIGIN:
            return [
                self.finding(
                    title="Access-Control-Allow-Origin accepts an untrusted Origin",
                    description=(
                        "The server returned the supplied, untrusted probe Origin in "
                        "Access-Control-Allow-Origin. This confirms that this origin is accepted; "
                        "it does not by itself establish that every possible origin is accepted."
                        + (
                            " together with Access-Control-Allow-Credentials: true, which lets any "
                            "site read authenticated responses."
                            if credentials
                            else ", which effectively disables the same-origin policy for reads."
                        )
                    ),
                    remediation=(
                        "Validate Origin against an explicit allow-list and echo it only on a "
                        "match; never reflect arbitrary origins."
                    ),
                    location=location,
                    severity=Severity.HIGH if credentials else Severity.MEDIUM,
                    dedup_key="reflective-origin",
                    evidence=evidence,
                )
            ]
        if normalized_acao == "*" and credentials:
            return [
                self.finding(
                    title="Invalid CORS header combination: wildcard origin with credentials",
                    description=(
                        "The response sends 'Access-Control-Allow-Origin: *' and "
                        "'Access-Control-Allow-Credentials: true'. Browsers reject this pair, so "
                        "it does not grant credentialed cross-origin reads by itself. This is a "
                        "configuration inconsistency, not proof of an exploitable CORS issue."
                    ),
                    remediation=(
                        "Do not use '*' when credentials are allowed. Echo a validated, "
                        "allow-listed Origin instead."
                    ),
                    location=location,
                    severity=Severity.INFO,
                    dedup_key="wildcard-with-credentials",
                    evidence=evidence,
                )
            ]
        if normalized_acao.lower() == "null":
            return [
                self.finding(
                    title="Access-Control-Allow-Origin allows the 'null' origin",
                    description=(
                        "'Access-Control-Allow-Origin: null' can be reached from sandboxed iframes "
                        "and other opaque origins controlled by an attacker."
                    ),
                    remediation="Never return 'null'; use an explicit allow-list of real origins.",
                    location=location,
                    severity=Severity.MEDIUM,
                    dedup_key="null-origin",
                    evidence=evidence,
                )
            ]
        return []
