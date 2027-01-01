"""
``disclosure.session-id-in-url`` and ``disclosure.private-ip`` — passive leakage checks (spec 013).

Both read only what the crawler already fetched (``ctx.pages``) and issue no
request of their own.

* ``disclosure.session-id-in-url`` (RF-13) flags a session-token- or API-key-
  shaped parameter carried in a URL the **target produced** — navigation,
  form, resource, or refresh URLs, or a redirect ``Location`` — where it leaks into logs, the
  ``Referer`` header, and browser history. The page's own request URL is not
  inspected (it may be a scanner-crafted ``--openapi`` seed); every session value
  is redacted in the evidence and in the finding's location.
* ``disclosure.private-ip`` (RF-14) flags an RFC-1918 / loopback / link-local /
  IPv6 unique-local address literal in a response body, capped per page. The
  target's own host is never flagged.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import quote, unquote

from webvigil.checks.base import PER_PAGE_FINDINGS_CAP, Check, note_more_on_page
from webvigil.checks.disclosure import redaction
from webvigil.checks.registry import register
from webvigil.core.context import Page, ScanContext
from webvigil.core.findings import Category, Confidence, EvidenceItem, Finding, Location, Severity
from webvigil.core.html import parse_html
from webvigil.core.output import MIN_SECRET_LENGTH
from webvigil.core.urls import resolve_url

_WSTG_SESSION = (
    "https://owasp.org/www-project-web-security-testing-guide/stable/"
    "4-Web_Application_Security_Testing/06-Session_Management_Testing/"
    "04-Testing_for_Exposed_Session_Variables"
)
_CWE_598 = "https://cwe.mitre.org/data/definitions/598.html"

# Parameter names that specifically carry a session identifier or a credential. Deliberately
# narrow — a bare ``token`` / ``auth`` is too often a one-time reset or verification link.
_SESSION_KEYS = (
    "jsessionid",
    "phpsessid",
    "aspsessionid",
    "asp.net_sessionid",
    "sid",
    "sessionid",
    "session_id",
    "sessiontoken",
    "session_token",
    "authtoken",
    "auth_token",
    "access_token",
    "apikey",
    "api_key",
    "cfid",
    "cftoken",
)
_SESSION_RE = re.compile(
    rf"(?i)[?;&#]({'|'.join(re.escape(k) for k in _SESSION_KEYS)})=([^&;#\s\"'<>]+)"
)

# A full dotted quad in a private / loopback / link-local range, word-bounded so a
# version string like "10.20.30" (three octets) does not match.
_PRIVATE_V4 = re.compile(
    r"\b(?:"
    r"10(?:\.\d{1,3}){3}"
    r"|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}"
    r"|192\.168(?:\.\d{1,3}){2}"
    r"|127(?:\.\d{1,3}){3}"
    r"|169\.254(?:\.\d{1,3}){2}"
    r")\b"
)
# IPv6 loopback (``::1``) and unique-local (``fc00::/7`` — first hextet ``fc``/``fd``).
_PRIVATE_V6 = re.compile(r"(?<![:.\w])(?:::1|[fF][cCdD][0-9a-fA-F]{2}:[0-9a-fA-F:]{2,})")
_PRIVATE_V4_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
    )
)


def _is_private_address_literal(value: str) -> bool:
    """
    Return whether *value* is a valid address in one of the checked ranges.

    The regexes find candidate spellings in response text; this second check rejects
    impossible dotted quads (for example ``10.999.1.1``) and malformed IPv6 literals.
    """
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv4Address):
        return any(address in network for network in _PRIVATE_V4_NETWORKS)
    return address == ipaddress.IPv6Address("::1") or address in ipaddress.ip_network("fc00::/7")


# How many times a URL is percent-decoded to find a session parameter nested in another one.
_NESTED_DECODINGS = 2
# The most distinct session values whose copies are looked for in one URL (each is searched in
# six spellings over the whole URL); past it, everything from the URL's first parameter on is
# hidden, which hides at least as much.
_MAX_URL_VALUES = 8
_PERCENT_RE = re.compile(r"%[0-9A-F]{2}")

_PER_PAGE_CAP = 10
_CONTEXT_CHARS = 60
_MAX_IP_OCCURRENCE_SAMPLES = 3

_SESSION_DESC = (
    "A session identifier or API key appears in a URL the application handed to the browser. "
    "URLs are written to server and proxy logs, sent in the `Referer` header to other sites, "
    "kept in browser history, and shared when a user copies a link — any of which discloses "
    "the credential."
)
_SESSION_REMEDIATION = (
    "Carry the session identifier in a `Secure`, `HttpOnly` cookie, not the URL. If a token "
    "must be in a link (a one-time action link), make it single-use and short-lived."
)
_PRIVATE_IP_DESC = (
    "A response body contains an RFC 1918, loopback, link-local, or IPv6 unique-local address. "
    "This is a heuristic disclosure signal, not proof that the address identifies live internal "
    "infrastructure: it may appear in sample links, documentation, or example code. Review the "
    "surrounding response context before treating it as an exposure of the application's network."
)
_PRIVATE_IP_REMEDIATION = (
    "Remove internal addresses from HTML comments, error pages, and API responses. Strip "
    "debugging output before production and configure the framework to return generic errors."
)


def _redact(url: str) -> str:
    """
    Replace the value of every session parameter in a URL with ``***``.

    The match's own span is replaced, so a second session parameter is never left visible;
    then every other copy of each value is replaced too: as it is, and percent-encoded once or
    twice, as a URL nested in a parameter of the URL carries it (``next=%2Fa%3Fsid%3Dabc``).
    The values are read from the URL and from its decoded forms, so a session parameter that
    only appears encoded is hidden as well. If a short session value is found only inside a
    nested encoded parameter, the containing outer parameter is hidden rather than replacing
    every occurrence of a common short string in the URL.

    Args:
        url (str): A URL, possibly carrying session parameters.

    Returns:
        str: ``url`` with each ``key=value`` that :data:`_SESSION_RE` matches turned
            into ``key=***``; nested outer parameters containing short session values are
            hidden as a whole, and other copies of values of at least
            :data:`~webvigil.core.output.MIN_SECRET_LENGTH` characters are replaced too.
    """
    values: set[str] = set()
    text = url
    for _ in range(_NESTED_DECODINGS + 1):
        values.update(match.group(2) for match in _SESSION_RE.finditer(text))
        if (decoded := unquote(text)) == text:
            break
        text = decoded
    if len(values) > _MAX_URL_VALUES:  # the URL is redacted from its first parameter on
        # an encoded parameter may stand in a URL with none of its own: then all of it goes
        cut = min(
            (found for found in (url.find(char) for char in "?;#") if found != -1), default=-1
        )
        return f"{url[: cut + 1]}***"
    redacted = _SESSION_RE.sub(lambda m: f"{m.group(0)[: m.start(2) - m.start()]}***", url)
    # Short values are intentionally not replaced globally: common strings such as "id"
    # may appear elsewhere in a URL. If a short session value only appears after decoding
    # an outer query parameter, redact that entire outer parameter instead.
    before_fragment, hash_sep, fragment = redacted.partition("#")
    path, query_sep, query = before_fragment.partition("?")
    if query_sep:
        components = re.split(r"([&;])", query)
        for index in range(0, len(components), 2):
            component = components[index]
            if "=" not in component:
                continue
            decoded_component = component
            for _ in range(_NESTED_DECODINGS + 1):
                matches = list(_SESSION_RE.finditer(f"?{decoded_component}"))
                if any(len(match.group(2)) < MIN_SECRET_LENGTH for match in matches):
                    key, _, _ = component.partition("=")
                    components[index] = f"{key}=***"
                    break
                decoded = unquote(decoded_component)
                if decoded == decoded_component:
                    break
                decoded_component = decoded
        redacted = f"{path}?{''.join(components)}{hash_sep}{fragment}"
    for value in sorted(values, key=len, reverse=True):
        if len(value) < MIN_SECRET_LENGTH:
            continue
        # upper- and lower-case hex, each encoded once more as a nested URL carries it
        upper = quote(value, safe="")
        lower = _PERCENT_RE.sub(lambda m: m.group().lower(), upper)
        spellings = {value, upper, lower, quote(upper, safe=""), quote(lower, safe="")}
        for spelling in sorted(spellings, key=len, reverse=True):
            redacted = redacted.replace(spelling, "***")
    return redacted


def _session_parameter_keys(url: str) -> list[str]:
    """Find session parameter names in a URL and in its bounded decoded forms."""
    keys: list[str] = []
    text = url
    for _ in range(_NESTED_DECODINGS + 1):
        keys.extend(match.group(1) for match in _SESSION_RE.finditer(text))
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    return list(dict.fromkeys(keys))


def _link_urls(page: Page) -> list[str]:
    """
    Args:
        page (Page): A crawled page.

    Returns:
        list[str]: Absolute navigation, form, and resource URLs emitted by the
            page, plus each redirect target the server sent (``history`` hops and
            an out-of-scope ``final_location``).
    """
    urls = [hop.to_url for hop in page.history]
    if page.final_location:
        urls.append(page.final_location)
    if page.ok and page.is_html and page.text:
        selector = (
            "a[href], area[href], form[action], link[href], meta[http-equiv][content], "
            "script[src], img[src], iframe[src], frame[src], input[src], "
            "audio[src], video[src], video[poster], source[src], track[src], "
            "embed[src], object[data], button[formaction], input[formaction], "
            "img[srcset], source[srcset]"
        )
        attributes = ("href", "action", "src", "poster", "data", "formaction")
        for node in parse_html(page.text).css(selector):
            if (
                node.tag == "meta"
                and (node.attributes.get("http-equiv") or "").lower() == "refresh"
            ):
                content = node.attributes.get("content") or ""
                match = re.search(
                    r"(?:^|;)\s*url\s*=\s*(?:['\"]([^'\"]+)['\"]|([^;]+))",
                    content,
                    flags=re.IGNORECASE,
                )
                if match:
                    raw = (match.group(1) or match.group(2) or "").strip()
                    if raw and (url := resolve_url(page.url, raw)) is not None:
                        urls.append(url)
            for attribute in attributes:
                raw = (node.attributes.get(attribute) or "").strip()
                if raw and (url := resolve_url(page.url, raw)) is not None:
                    urls.append(url)
            for raw in _srcset_urls(node.attributes.get("srcset") or ""):
                if url := resolve_url(page.url, raw):
                    urls.append(url)
    return urls


def _srcset_urls(value: str) -> list[str]:
    """Extract URL tokens from an HTML srcset value without splitting data-URL commas."""
    urls: list[str] = []
    position = 0
    while position < len(value):
        while position < len(value) and (value[position].isspace() or value[position] == ","):
            position += 1
        start = position
        while position < len(value) and not value[position].isspace():
            position += 1
        token = value[start:position]
        trailing_comma = token.endswith(",")
        url = token.rstrip(",")
        if url:
            urls.append(url)
        if trailing_comma:
            continue
        depth = 0
        while position < len(value):
            char = value[position]
            if char == "(":
                depth += 1
            elif char == ")":
                depth = max(0, depth - 1)
            elif char == "," and depth == 0:
                position += 1
                break
            position += 1
    return urls


@register
class SessionIdInUrlCheck(Check):
    """
    Flags a session identifier or API key carried in a URL the target produced.

    Navigation links, form actions, resource and srcset URLs, refresh targets,
    and redirect targets are
    inspected — never the page's own request URL. Every session value is
    redacted, in the evidence and in the location (the crawler may have followed
    such a link).
    """

    id = "disclosure.session-id-in-url"
    name = "Session identifier exposed in a URL"
    category = Category.DISCLOSURE
    default_severity = Severity.MEDIUM
    cwe = (598,)
    references = (_WSTG_SESSION, _CWE_598)

    async def run(self, ctx: ScanContext) -> list[Finding]:
        """
        Args:
            ctx (ScanContext): The scan context; reads ``ctx.pages``.

        Returns:
            list[Finding]: One finding per distinct ``(key, redacted URL)``.
        """
        findings: list[Finding] = []
        seen: set[str] = set()
        for page in ctx.pages:
            findings.extend(self._page_findings(page, seen))
        return findings

    def _page_findings(self, page: Page, seen: set[str]) -> list[Finding]:
        """
        Args:
            page (Page): A crawled page.
            seen (set[str]): ``(key, redacted URL)`` pairs already reported, updated in place.

        Returns:
            list[Finding]: The page's findings, at most ``PER_PAGE_FINDINGS_CAP``; the last
                one notes when the page carries more.
        """
        findings: list[Finding] = []
        page_url = _redact(page.url)
        for url in _link_urls(page):
            redacted = _redact(url)
            for key in _session_parameter_keys(url):
                dedup = f"{key.lower()}|{redacted}"
                if dedup in seen:
                    continue
                if len(findings) >= PER_PAGE_FINDINGS_CAP:
                    note_more_on_page(findings, "URLs that carry a session identifier")
                    return findings
                seen.add(dedup)
                findings.append(
                    self.finding(
                        title=f"Session identifier '{key}' carried in a URL",
                        description=_SESSION_DESC,
                        remediation=_SESSION_REMEDIATION,
                        location=Location(url=page_url),
                        confidence=Confidence.HIGH,
                        dedup_key=dedup,
                        evidence=[
                            EvidenceItem.of("parameter", f"{key}=***"),
                            EvidenceItem.of("URL (redacted)", redacted),
                            EvidenceItem.of("seen on", page_url),
                        ],
                    )
                )
        return findings


@register
class PrivateIpInBodyCheck(Check):
    """
    Flags an RFC-1918 / loopback / link-local / IPv6 unique-local address in a body.

    The target's own host is never flagged; at most ``_PER_PAGE_CAP`` distinct
    addresses are reported per page.
    """

    id = "disclosure.private-ip"
    name = "Private IP address disclosed in a response body"
    category = Category.DISCLOSURE
    default_severity = Severity.LOW
    cwe = (200,)
    references = ("https://cwe.mitre.org/data/definitions/200.html",)

    async def run(self, ctx: ScanContext) -> list[Finding]:
        """
        Args:
            ctx (ScanContext): The scan context; reads ``ctx.pages`` and the
                target host.

        Returns:
            list[Finding]: One LOW finding per distinct ``(page URL, address)``.
        """
        own_host = ctx.target.host
        findings_by_address: dict[str, Finding] = {}
        occurrence_counts: dict[str, int] = {}
        for page in ctx.pages:
            if not (page.ok and page.text):
                continue
            for finding in self._page_findings(page, own_host):
                address = next(item.content for item in finding.evidence if item.label == "address")
                occurrence_counts[address] = occurrence_counts.get(address, 0) + 1
                existing = findings_by_address.get(address)
                if existing is None:
                    findings_by_address[address] = finding
                    continue
                if occurrence_counts[address] <= _MAX_IP_OCCURRENCE_SAMPLES:
                    context = next(
                        item.content for item in finding.evidence if item.label == "context"
                    )
                    sample = EvidenceItem.of(
                        f"additional occurrence {occurrence_counts[address]}",
                        f"{page.url}: {context}",
                    )
                    findings_by_address[address] = existing.model_copy(
                        update={"evidence": (*existing.evidence, sample)}
                    )

        findings: list[Finding] = []
        for address, finding in findings_by_address.items():
            count = occurrence_counts[address]
            if count > 1:
                note = EvidenceItem.of(
                    "occurrences",
                    f"The same address was observed {count} times across the scan; up to "
                    f"{_MAX_IP_OCCURRENCE_SAMPLES} locations are shown.",
                )
                finding = finding.model_copy(update={"evidence": (*finding.evidence, note)})
            findings.append(finding)
        return findings

    def _page_findings(self, page: Page, own_host: str) -> list[Finding]:
        """
        Args:
            page (Page): A crawled page with a body.
            own_host (str): The scan target host, excluded from matches.

        Returns:
            list[Finding]: The private-IP findings on this page, capped.
        """
        findings: list[Finding] = []
        reported: set[str] = set()
        total = 0
        for pattern in (_PRIVATE_V4, _PRIVATE_V6):
            for match in pattern.finditer(page.text):
                address = match.group(0)
                if (
                    address == own_host
                    or address in reported
                    or not _is_private_address_literal(address)
                ):
                    continue
                total += 1
                if len(reported) >= _PER_PAGE_CAP:
                    continue
                reported.add(address)
                window = page.text[
                    max(0, match.start() - _CONTEXT_CHARS) : match.end() + _CONTEXT_CHARS
                ]
                findings.append(
                    self.finding(
                        title=f"Private IP address {address} disclosed in the response body",
                        description=_PRIVATE_IP_DESC,
                        remediation=_PRIVATE_IP_REMEDIATION,
                        location=Location(url=page.url),
                        confidence=Confidence.LOW,
                        dedup_key=address,
                        evidence=[
                            EvidenceItem.of("address", address),
                            EvidenceItem.of("context", redaction.apply("generic", window)),
                        ],
                    )
                )
        if total > len(reported) and findings:
            note = (
                f"this page lists more private IP addresses ({total} distinct); "
                f"the first {len(reported)} are reported"
            )
            findings[-1] = findings[-1].model_copy(
                update={"evidence": (*findings[-1].evidence, EvidenceItem.of("note", note))}
            )
        return findings
