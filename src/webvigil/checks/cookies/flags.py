"""Cookie-flag check: Secure / HttpOnly / SameSite / prefixes (RF-18)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from webvigil.checks.base import PER_PAGE_FINDINGS_CAP, Check, note_more_on_page
from webvigil.checks.headers._parsing import is_https, mask_set_cookie, parse_set_cookie
from webvigil.checks.registry import register
from webvigil.core.context import Page, ScanContext
from webvigil.core.findings import Category, Confidence, EvidenceItem, Finding, Location, Severity


@register
class CookieFlagsCheck(Check):
    """
    Flags weak ``Set-Cookie`` attributes on every crawled page.

    Checks each cookie for a missing ``Secure`` (on HTTPS), missing
    ``HttpOnly``, ``SameSite=None`` without ``Secure``, an unset ``SameSite``,
    and ``__Host-`` / ``__Secure-`` prefix violations.

    Multiple findings for the same cookie weakness on different pages are
    automatically deduplicated into a single finding with evidence that lists
    all affected URLs.
    """

    id = "http.cookies.flags"
    name = "Cookie flag weaknesses"
    category = Category.COOKIES
    default_severity = Severity.MEDIUM
    cwe = (614, 1004)
    references = ("https://owasp.org/www-community/controls/SecureCookieAttribute",)

    async def run(self, ctx: ScanContext) -> list[Finding]:
        """
        Args:
            ctx (ScanContext): The scan context; every OK page's ``Set-Cookie``
                headers are inspected.

        Returns:
            list[Finding]: One finding per cookie weakness (per-cookie, per-weakness),
                deduplicated across all scanned pages. Evidence lists all URLs where the
                weak cookie was detected. Per-page findings are capped at
                ``PER_PAGE_FINDINGS_CAP`` with a note when there are more.
        """
        # key: (cookie_name, weakness_suffix) -> (evidence, urls, finding_metadata)
        aggregated: dict[
            tuple[str, str], tuple[Sequence[EvidenceItem], list[str], dict[str, Any]]
        ] = {}

        for page in ctx.pages:
            if not page.ok:
                continue

            # Build per-page findings with capping by TOTAL findings count (not unique pairs)
            page_findings: list[Finding] = []
            page_seen: set[tuple[str, str]] = set()
            page_truncated = False

            for raw in page.headers.get_list("set-cookie"):
                fresh_findings = self._inspect(page, raw)
                for finding in fresh_findings:
                    weakness_suffix = self._extract_weakness_suffix(finding)
                    cookie_name = finding.location.cookie
                    if cookie_name is None:
                        continue
                    key = (cookie_name, weakness_suffix)
                    if key in page_seen:
                        continue
                    if len(page_findings) >= PER_PAGE_FINDINGS_CAP:
                        note_more_on_page(page_findings, "cookies with weak attributes")
                        page_truncated = True
                        break
                    page_seen.add(key)
                    page_findings.append(finding)

                # Stop only after observing an actual finding beyond the cap.
                if page_truncated:
                    break

            # Now aggregate the capped page findings globally
            for finding in page_findings:
                weakness_suffix = self._extract_weakness_suffix(finding)
                cookie_name = finding.location.cookie
                if cookie_name is None:
                    continue
                key = (cookie_name, weakness_suffix)
                if key not in aggregated:
                    aggregated[key] = (
                        finding.evidence,
                        [page.url],
                        {
                            "description": finding.description,
                            "remediation": finding.remediation,
                            "severity": finding.severity,
                            "confidence": finding.confidence,
                            "location": finding.location,
                        },
                    )
                else:
                    base_evidence, urls, meta = aggregated[key]
                    if page.url not in urls:
                        urls.append(page.url)
                    aggregated[key] = (base_evidence, urls, meta)

        # Build deduplicated findings with flat evidence
        findings: list[Finding] = []
        for (cookie_name, weakness), (base_evidence, urls, meta) in aggregated.items():
            # Reconstruct a single "Set-Cookie: ***" evidence for across all pages
            unified_evidence = (
                [EvidenceItem.of("Set-Cookie", "***; Path=/")] if len(urls) > 1 else base_evidence
            )

            # Combine URLs into one location string if needed
            if len(urls) > 1:
                unified_evidence = list(unified_evidence)
                unified_evidence.append(EvidenceItem.of("affected URLs", ", ".join(sorted(urls))))
                location = Location(url=f"{', '.join(sorted(urls))}", cookie=cookie_name)
            else:
                # Single URL - use the original finding's location
                location = meta["location"]

            # Use self.finding() which computes fingerprint from dedup_key
            # Map weakness_suffix to human-readable title fragment
            weakness_title = self._weakness_to_title(weakness)
            findings.append(
                self.finding(
                    title=f"Cookie '{cookie_name}' {weakness_title}",
                    description=meta["description"],
                    remediation=meta["remediation"],
                    location=location,
                    severity=meta["severity"],
                    confidence=meta["confidence"],
                    dedup_key=f"{cookie_name}:{weakness}",
                    evidence=unified_evidence,
                )
            )

        return findings

    def _extract_weakness_suffix(self, finding: Finding) -> str:
        """
        Extract weakness suffix from a finding produced by _finding().

        Since Finding doesn't store dedup_key, we infer it from the fingerprint
        or the title pattern.
        """
        # The fingerprint was computed with dedup_key = f"{cookie}:{weakness_suffix}"
        # We can't easily reverse it, so we match from the title
        title = finding.title
        # Map known title patterns to weakness suffixes
        if "without the Secure attribute" in title:
            return "no-secure"
        if "without the HttpOnly attribute" in title:
            return "no-httponly"
        if "uses SameSite=None without Secure" in title:
            return "samesite-none-insecure"
        if "does not set SameSite" in title:
            return "samesite-unset"
        if "violates the __Host- prefix requirements" in title:
            return "host-prefix-violation"
        if "has the __Secure- prefix but is not Secure" in title:
            return "secure-prefix-violation"
        return ""

    def _weakness_to_title(self, weakness: str) -> str:
        """Map weakness suffix to human-readable title fragment."""
        mapping = {
            "no-secure": "is set without the Secure attribute",
            "no-httponly": "is set without the HttpOnly attribute",
            "samesite-none-insecure": "uses SameSite=None without Secure",
            "samesite-unset": "does not set SameSite",
            "host-prefix-violation": "violates the __Host- prefix requirements",
            "secure-prefix-violation": "has the __Secure- prefix but is not Secure",
        }
        return mapping.get(weakness, weakness)

    def _inspect(self, page: Page, raw: str) -> list[Finding]:
        """
        Inspect one ``Set-Cookie`` header value and return weak-cookie findings.

        Args:
            page (Page): The page that set the cookie.
            raw (str): One raw ``Set-Cookie`` header value.

        Returns:
            list[Finding]: One finding per weak attribute, or empty when the
                value has no pair. A cookie with no name (a pair without ``=``,
                whose text is its value) is shown as ``(no name)``.
        """
        name, attrs = parse_set_cookie(raw)
        if not raw.partition(";")[0].strip():
            return []
        name = name or "(no name)"

        secure = attrs.get("secure") is True
        http_only = attrs.get("httponly") is True
        same_site = str(attrs.get("samesite", "")).lower()
        # A missing Path defaults to the request directory in browsers; it is not equivalent
        # to an explicitly supplied Path=/ required by the __Host- prefix.
        path = str(attrs.get("path", ""))
        has_domain = "domain" in attrs
        on_https = is_https(page.url)
        # Mask the cookie value in evidence so the target's secrets don't leak
        masked_cookie = mask_set_cookie(raw)
        evidence = [EvidenceItem.of("Set-Cookie", masked_cookie)]
        location = Location(url=page.url, cookie=name)
        out: list[Finding] = []

        if on_https and not secure:
            out.append(
                self._finding(
                    cookie=name,
                    weakness_suffix="no-secure",
                    severity=Severity.MEDIUM,
                    evidence=evidence,
                    location=location,
                    title=f"Cookie '{name}' is set without the Secure attribute",
                    description="The cookie can be sent over plaintext HTTP and intercepted.",
                    remediation="Add the Secure attribute so the cookie is only sent over HTTPS.",
                )
            )
        if not http_only:
            out.append(
                self._finding(
                    cookie=name,
                    weakness_suffix="no-httponly",
                    severity=Severity.LOW,
                    evidence=evidence,
                    location=location,
                    title=f"Cookie '{name}' is set without the HttpOnly attribute",
                    description=(
                        "The cookie is readable from JavaScript, so an XSS flaw can exfiltrate it."
                    ),
                    remediation=(
                        "Add the HttpOnly attribute unless the cookie must be read by scripts."
                    ),
                )
            )
        if same_site == "none" and not secure:
            out.append(
                self._finding(
                    cookie=name,
                    weakness_suffix="samesite-none-insecure",
                    severity=Severity.MEDIUM,
                    evidence=evidence,
                    location=location,
                    title=f"Cookie '{name}' uses SameSite=None without Secure",
                    description="Browsers reject SameSite=None cookies that are not also Secure.",
                    remediation="Add the Secure attribute, or use SameSite=Lax/Strict.",
                )
            )
        if same_site == "":
            out.append(
                self._finding(
                    cookie=name,
                    weakness_suffix="samesite-unset",
                    severity=Severity.LOW,
                    evidence=evidence,
                    location=location,
                    title=f"Cookie '{name}' does not set SameSite",
                    description=(
                        "The cookie does not declare an explicit SameSite policy. Modern browsers "
                        "often apply a Lax-by-default behavior, but defaults and edge cases vary; "
                        "cross-site requests may still be possible depending on browser behavior "
                        "and the application's request flow."
                    ),
                    remediation=(
                        "Set SameSite=Lax (or Strict) explicitly and verify the application's "
                        "CSRF protections."
                    ),
                    confidence=Confidence.LOW,
                )
            )
        if name.startswith("__Host-") and (has_domain or path != "/" or not secure):
            out.append(
                self._finding(
                    cookie=name,
                    weakness_suffix="host-prefix-violation",
                    severity=Severity.MEDIUM,
                    evidence=evidence,
                    location=location,
                    title=f"Cookie '{name}' violates the __Host- prefix requirements",
                    description=(
                        "A __Host- cookie must be Secure, have Path=/, and set no Domain."
                    ),
                    remediation=(
                        "Send it as Secure, Path=/, with no Domain attribute — or drop the prefix."
                    ),
                )
            )
        elif name.startswith("__Secure-") and not secure:
            out.append(
                self._finding(
                    cookie=name,
                    weakness_suffix="secure-prefix-violation",
                    severity=Severity.MEDIUM,
                    evidence=evidence,
                    location=location,
                    title=f"Cookie '{name}' has the __Secure- prefix but is not Secure",
                    description="Browsers reject __Secure- cookies that lack the Secure attribute.",
                    remediation="Add the Secure attribute or drop the prefix.",
                )
            )
        return out

    def _finding(
        self,
        cookie: str,
        weakness_suffix: str,
        severity: Severity,
        evidence: list[EvidenceItem],
        location: Location,
        title: str,
        description: str,
        remediation: str,
        confidence: Confidence = Confidence.MEDIUM,
    ) -> Finding:
        """
        Build one cookie-weakness finding with a per-cookie, per-weakness dedup key.

        Args:
            cookie (str): Cookie name.
            weakness_suffix (str): Short key identifying the specific weakness.
            severity (Severity): Severity for this weakness.
            evidence (list[EvidenceItem]): Base evidence items from the inspection.
            location (Location): Location of the cookie setting.
            title (str): Finding title.
            description (str): Finding description.
            remediation (str): Finding remediation.
            confidence (Confidence): Strength of the evidence for the finding.

        Returns:
            Finding: The assembled finding.
        """
        return self.finding(
            title=title,
            description=description,
            remediation=remediation,
            location=location,
            severity=severity,
            confidence=confidence,
            dedup_key=f"{cookie}:{weakness_suffix}",
            evidence=evidence,
        )
