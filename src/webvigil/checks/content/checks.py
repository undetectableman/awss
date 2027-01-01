"""
``content.sri.missing`` and ``content.mixed`` — passive HTML-subresource checks (spec 013).

Both walk the HTML the crawler already fetched (``ctx.pages``) and issue no
request of their own.

* ``content.sri.missing`` (RF-11) flags a **cross-origin** ``<script>`` /
  ``<link rel=stylesheet>`` / ``<link rel=preload|modulepreload>`` loaded with
  no ``integrity`` attribute — or with ``integrity`` but no ``crossorigin``, so
  the browser cannot run the check. A same-origin subresource is not flagged
  (SRI's value is for third-party CDNs).
* ``content.mixed`` (RF-12) flags an ``https://`` page that references a
  subresource over plain ``http://``. Active content (script / stylesheet /
  frame / form / object / embed) is ``MEDIUM``; passive content (image / media)
  is ``LOW``. A ``//host`` protocol-relative URL inherits ``https`` and is not
  mixed content; an ``http://``-served page is skipped (nothing to downgrade).
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from selectolax.lexbor import LexborNode as Node

from webvigil.checks.base import PER_PAGE_FINDINGS_CAP, Check, note_more_on_page
from webvigil.checks.registry import register
from webvigil.core.context import Page, ScanContext
from webvigil.core.findings import Category, Confidence, EvidenceItem, Finding, Location, Severity
from webvigil.core.html import parse_html
from webvigil.core.urls import resolve_url

_EVIDENCE_TAG_CHARS = 300

_MDN_SRI = "https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity"
_MDN_MIXED = "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"

# CSS selector for script resources; link relations are filtered case-insensitively below.
_SRI_SCRIPT_SELECTOR = "script[src]"

# Font file extensions that should be excluded from SRI checks.
# SRI is for executable resources (scripts, stylesheets); font files are data.
_FONT_EXTENSIONS = (".woff", ".woff2", ".ttf", ".otf")


def _is_font_resource(url: str, node: Node) -> bool:
    """
    Check if a resource is a font file that should be excluded from SRI checks.

    Args:
        url (str): The resolved resource URL.
        node (Node): The HTML element.

    Returns:
        bool: True if this is a font resource that doesn't need SRI.
    """
    # Check URL extension
    url_lower = url.lower()
    for ext in _FONT_EXTENSIONS:
        if url_lower.endswith(ext):
            return True

    # Check preload with as="font"
    if node.tag == "link":
        rel = set((node.attributes.get("rel") or "").lower().split())
        if "preload" in rel:
            as_attr = (node.attributes.get("as") or "").lower()
            if as_attr == "font":
                return True

    return False


# Mixed-content subresource attributes, split by whether the resource is active
# (executes / styles / frames — MEDIUM) or passive (renders — LOW).
_ACTIVE_MIXED = {
    "script": "src",
    "iframe": "src",
    "form": "action",
    "object": "data",
    "embed": "src",
}
_PASSIVE_MIXED = {
    "img": "src",
    "video": "src",
    "audio": "src",
    "source": "src",
    "track": "src",
}

_SRI_MISSING_DESC = (
    "This page loads a script or stylesheet from another origin without a Subresource "
    "Integrity (`integrity`) attribute. If that third party is compromised — or the "
    "connection to it is tampered with — arbitrary code runs in this page's context. "
    "`integrity` lets the browser reject a resource whose hash does not match."
)
_SRI_NO_CROSSORIGIN_DESC = (
    "This cross-origin subresource has an `integrity` attribute but no `crossorigin` "
    "attribute, so the browser fetches it in no-cors mode and cannot read the response to "
    "verify the hash — the integrity check silently does not run."
)
_SRI_REMEDIATION = (
    'Add `integrity="sha384-..."` and `crossorigin="anonymous"` to every cross-origin '
    "`<script>` and `<link rel=stylesheet>`. Pin the exact version of the resource so the "
    "hash stays valid, or self-host it."
)
_MIXED_DESC = (
    "An HTTPS page references this resource over plain HTTP. The browser either blocks it "
    "(active content) or loads it over an interceptable channel (passive content), and the "
    "page loses its secure-context guarantees."
)
_MIXED_REMEDIATION = (
    "Serve every subresource over HTTPS. Use protocol-relative or scheme-relative URLs, or "
    "add a `Content-Security-Policy: upgrade-insecure-requests` directive as a stopgap."
)


def _origin(url: str) -> tuple[str, str, int | None]:
    """
    Args:
        url (str): An absolute URL.

    Returns:
        tuple[str, str, int | None]: Its normalized ``(scheme, hostname, port)`` origin key.
            Explicit default ports are equivalent to omitted ports.
    """
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    hostname = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        # Keep malformed authorities distinct rather than treating them as a valid origin.
        return scheme, parts.netloc.lower(), -1
    default_port = {"http": 80, "https": 443}.get(scheme)
    if port == default_port:
        port = None
    return scheme, hostname, port


def _tag_html(node: Node) -> str:
    """
    Args:
        node (Node): A parsed element.

    Returns:
        str: The element's serialized HTML, trimmed for evidence.
    """
    html = node.html or ""
    return html[:_EVIDENCE_TAG_CHARS]


def _srcset_urls(value: str) -> list[str]:
    """Extract URL tokens from srcset while preserving commas inside data URLs."""
    urls: list[str] = []
    index = 0
    while index < len(value):
        while index < len(value) and (value[index].isspace() or value[index] == ","):
            index += 1
        start = index
        is_data_url = value[index : index + 5].lower() == "data:"
        while (
            index < len(value)
            and not value[index].isspace()
            and (is_data_url or value[index] != ",")
        ):
            index += 1
        raw_url = value[start:index].rstrip(",")
        if raw_url:
            urls.append(raw_url)
        if index < len(value):
            if value[index] == ",":
                index += 1
            else:
                while index < len(value) and value[index] != ",":
                    index += 1
                if index < len(value):
                    index += 1
    return urls


def _css_url_values(css_text: str) -> list[str]:
    """Extract url() values outside CSS strings and comments."""
    css = _strip_css_comments(css_text)
    urls: list[str] = []
    index = 0
    quote: str | None = None
    escaped = False
    while index < len(css):
        char = css[index]
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            index += 1
            continue
        if char in {"'", '"'}:
            quote = char
            index += 1
            continue
        if css[index : index + 4].lower() != "url(":
            index += 1
            continue
        if index and (css[index - 1].isalnum() or css[index - 1] in "_-"):
            index += 4
            continue
        index += 4
        while index < len(css) and css[index].isspace():
            index += 1
        if index < len(css) and css[index] in {"'", '"'}:
            delimiter = css[index]
            index += 1
            value: list[str] = []
            while index < len(css) and css[index] != delimiter:
                if css[index] == "\\" and index + 1 < len(css):
                    index += 1
                value.append(css[index])
                index += 1
            raw_url = "".join(value)
            if index < len(css):
                index += 1
        else:
            start = index
            while index < len(css) and css[index] != ")":
                index += 1
            raw_url = css[start:index].strip().strip("'\"")
        if raw_url:
            urls.append(raw_url)
        while index < len(css) and css[index] != ")":
            index += 1
        if index < len(css):
            index += 1
    return urls


def _link_mixed_active(node: Node) -> bool | None:
    """Return active/passive for fetched link relations, or None for metadata-only links."""
    relations = set((node.attributes.get("rel") or "").lower().split())
    if relations & {"stylesheet", "modulepreload", "prerender"}:
        return True
    if "preload" in relations:
        return (node.attributes.get("as") or "").lower() in {"script", "style"}
    if relations & {
        "icon",
        "apple-touch-icon",
        "apple-touch-icon-precomposed",
        "manifest",
        "prefetch",
        "mask-icon",
    }:
        return False
    return None


def _strip_css_comments(css_text: str) -> str:
    """Remove CSS comments without treating comment markers inside strings as comments."""
    output: list[str] = []
    index = 0
    quote: str | None = None
    escaped = False
    while index < len(css_text):
        char = css_text[index]
        if quote is not None:
            output.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            index += 1
            continue
        if char in {"'", '"'}:
            quote = char
            output.append(char)
            index += 1
            continue
        if css_text.startswith("/*", index):
            end = css_text.find("*/", index + 2)
            if end < 0:
                break
            index = end + 2
            continue
        output.append(char)
        index += 1
    return "".join(output)


def _css_import_urls(css_text: str) -> list[str]:
    """Extract top-level @import URLs, including quoted imports and url(...) forms."""
    css = _strip_css_comments(css_text)
    urls: list[str] = []
    index = 0
    depth = 0
    quote: str | None = None
    escaped = False
    while index < len(css):
        char = css[index]
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            index += 1
            continue
        if char in {"'", '"'}:
            quote = char
            index += 1
            continue
        if char == "{":
            depth += 1
            index += 1
            continue
        if char == "}":
            depth = max(0, depth - 1)
            index += 1
            continue
        if depth or css[index : index + 7].lower() != "@import":
            index += 1
            continue
        boundary = index + 7
        if boundary < len(css) and (css[boundary].isalnum() or css[boundary] in "_-"):
            index += 7
            continue
        index = boundary
        while index < len(css) and css[index].isspace():
            index += 1
        if css[index : index + 4].lower() == "url(":
            index += 4
            while index < len(css) and css[index].isspace():
                index += 1
        if index < len(css) and css[index] in {"'", '"'}:
            delimiter = css[index]
            index += 1
            start = index
            while index < len(css) and css[index] != delimiter:
                if css[index] == "\\" and index + 1 < len(css):
                    index += 1
                index += 1
            url = css[start:index]
            if index < len(css):
                index += 1
        else:
            start = index
            while index < len(css) and not css[index].isspace() and css[index] not in ");":
                index += 1
            url = css[start:index]
        if url:
            urls.append(url)
        while index < len(css) and css[index] != ";":
            index += 1
        if index < len(css):
            index += 1
    return urls


@register
class SriMissingCheck(Check):
    """
    Flags a cross-origin ``<script>`` / ``<link>`` subresource loaded without SRI.

    Same-origin subresources are ignored. A subresource with ``integrity`` but
    no ``crossorigin`` is flagged separately — the check cannot run without it.
    """

    id = "content.sri.missing"
    name = "Subresource Integrity missing on a cross-origin resource"
    description = (
        "Cross-origin scripts and stylesheets load without Subresource Integrity, allowing "
        "arbitrary code execution if the CDN is compromised."
    )
    category = Category.CONTENT
    default_severity = Severity.MEDIUM
    cwe = (353, 1104)
    references = (_MDN_SRI,)

    async def run(self, ctx: ScanContext) -> list[Finding]:
        """
        Args:
            ctx (ScanContext): The scan context; reads ``ctx.pages``.

        Returns:
            list[Finding]: One finding per distinct cross-origin resource URL
                that is missing ``integrity`` (or ``crossorigin``).
        """
        findings: list[Finding] = []
        seen: set[str] = set()
        for page in ctx.pages:
            if not (page.ok and page.is_html and page.text):
                continue
            findings.extend(self._page_findings(page, seen))
        return findings

    def _page_findings(self, page: Page, seen: set[str]) -> list[Finding]:
        """
        Args:
            page (Page): An HTML page.
            seen (set[str]): Resource URLs already reported, updated in place.

        Returns:
            list[Finding]: The page's findings, at most ``PER_PAGE_FINDINGS_CAP``; the last
                one notes when the page lists more.
        """
        tree = parse_html(page.text)
        findings: list[Finding] = []
        nodes = list(tree.css(_SRI_SCRIPT_SELECTOR))
        nodes.extend(
            node
            for node in tree.css("link[href]")
            if set((node.attributes.get("rel") or "").lower().split())
            & {"stylesheet", "preload", "modulepreload"}
        )
        for node in nodes:
            finding = self._inspect(page, node, seen)
            if finding is None:
                continue
            if len(findings) >= PER_PAGE_FINDINGS_CAP:
                note_more_on_page(findings, "cross-origin resources without integrity")
                return findings
            findings.append(finding)
        return findings

    def _inspect(self, page: Page, node: Node, seen: set[str]) -> Finding | None:
        """
        Args:
            page (Page): The page the node is on.
            node (Node): A ``<script>`` or ``<link>`` element.
            seen (set[str]): Resource URLs already reported, updated in place.

        Returns:
            Finding | None: A finding when the subresource is cross-origin and
                lacks ``integrity`` / ``crossorigin``; ``None`` otherwise.
        """
        raw = node.attributes.get("src") or node.attributes.get("href")
        if not raw:
            return None
        resource = resolve_url(page.url, raw.strip())
        if resource is None or not resource.lower().startswith(("http://", "https://")):
            return None
        if _origin(resource) == _origin(page.url) or resource in seen:
            return None

        # Exclude font files from SRI checks — they are data, not executable code
        if _is_font_resource(resource, node):
            return None

        has_integrity = "integrity" in node.attributes
        has_crossorigin = "crossorigin" in node.attributes
        if has_integrity and has_crossorigin:
            return None
        seen.add(resource)

        if not has_integrity:
            title = f"Cross-origin resource loaded without Subresource Integrity: {resource}"
            description = _SRI_MISSING_DESC
        else:
            title = f"Subresource Integrity present but 'crossorigin' missing: {resource}"
            description = _SRI_NO_CROSSORIGIN_DESC
        return self.finding(
            title=title,
            description=description,
            remediation=_SRI_REMEDIATION,
            location=Location(url=page.url),
            confidence=Confidence.HIGH,
            dedup_key=resource,
            evidence=[
                EvidenceItem.of("element", _tag_html(node)),
                EvidenceItem.of("resource", resource),
            ],
        )


@register
class MixedContentCheck(Check):
    """
    Flags an ``https://`` page that references a subresource over plain ``http://``.

    Active content (script, stylesheet, frame, form, object, embed) is
    ``MEDIUM``; passive content (image, media) is ``LOW``. A protocol-relative
    ``//host`` URL is not mixed content.
    """

    id = "content.mixed"
    name = "Mixed content: an HTTPS page loads a resource over HTTP"
    description = (
        "An HTTPS page loads a resource (script, stylesheet, image, etc.) over plain HTTP, "
        "allowing interception and modification."
    )
    category = Category.CONTENT
    default_severity = Severity.MEDIUM
    cwe = (319,)
    references = (_MDN_MIXED,)

    async def run(self, ctx: ScanContext) -> list[Finding]:
        """
        Args:
            ctx (ScanContext): The scan context; reads ``ctx.pages``.

        Returns:
            list[Finding]: One finding per distinct ``http://`` subresource URL
                on an HTTPS page.
        """
        findings: list[Finding] = []
        seen: set[str] = set()
        for page in ctx.pages:
            if not (page.ok and page.is_html and page.text):
                continue
            if not page.url.lower().startswith("https://"):
                continue
            findings.extend(self._page_findings(page, seen))
        return findings

    def _page_findings(self, page: Page, seen: set[str]) -> list[Finding]:
        """
        Args:
            page (Page): An HTTPS page.
            seen (set[str]): ``http://`` URLs already reported, updated in place.

        Returns:
            list[Finding]: The mixed-content findings on this page, at most
                ``PER_PAGE_FINDINGS_CAP``; the last one notes when the page lists more.
        """
        tree = parse_html(page.text)
        findings: list[Finding] = []

        # Check standard HTML element attributes
        for active, attrs in ((True, _ACTIVE_MIXED), (False, _PASSIVE_MIXED)):
            for tag, attr in attrs.items():
                for node in tree.css(f"{tag}[{attr}]"):
                    raw = (node.attributes.get(attr) or "").strip()
                    if not raw:
                        continue
                    if not self._append_mixed_reference(
                        page, raw, tag, node, active, seen, findings
                    ):
                        return findings

        # Only link relations that fetch a resource are mixed content; canonical,
        # alternate, preconnect and DNS-prefetch links are metadata/connection hints.
        for node in tree.css("link[href]"):
            link_active = _link_mixed_active(node)
            if link_active is None:
                continue
            raw = (node.attributes.get("href") or "").strip()
            if raw and not self._append_mixed_reference(
                page, raw, "link", node, link_active, seen, findings
            ):
                return findings

        # Responsive image candidates and other passive fetch attributes.
        for node in tree.css("img[srcset], source[srcset]"):
            for raw in _srcset_urls(node.attributes.get("srcset") or ""):
                if not self._append_mixed_reference(
                    page, raw, node.tag or "element", node, False, seen, findings
                ):
                    return findings
        for selector, attr in (
            ("video[poster]", "poster"),
            ('input[type="image"][src]', "src"),
            ("image[href]", "href"),
        ):
            for node in tree.css(selector):
                raw = (node.attributes.get(attr) or "").strip()
                if raw and not self._append_mixed_reference(
                    page, raw, node.tag or "element", node, False, seen, findings
                ):
                    return findings

        # Check CSS url() references in <style> tags and <link rel="stylesheet">
        self._check_css_urls(page, tree, seen, findings)

        return findings

    def _append_mixed_reference(
        self,
        page: Page,
        raw: str,
        tag: str,
        node: Node,
        active: bool,
        seen: set[str],
        findings: list[Finding],
    ) -> bool:
        """Append one unique HTTP resource; return False when the page cap omits it."""
        resource = resolve_url(page.url, raw)
        if resource is None or not resource.lower().startswith("http://") or resource in seen:
            return True
        if len(findings) >= PER_PAGE_FINDINGS_CAP:
            note_more_on_page(findings, "resources over HTTP")
            return False
        seen.add(resource)
        findings.append(self._finding(page, tag, node, resource, active))
        return True

    def _check_css_urls(
        self, page: Page, tree: Any, seen: set[str], findings: list[Finding]
    ) -> None:
        """
        Check CSS url() references for mixed content.

        Looks at:
        - <style> element text content
        - External stylesheets referenced by <link rel="stylesheet"> (only inline
          CSS is checked here; external stylesheets would require fetching them)

        Args:
            page (Page): The HTTPS page.
            tree: Parsed HTML tree.
            seen (set[str]): ``http://`` URLs already reported, updated in place.
            findings (list[Finding]): Shared per-page findings, including the current cap count.

        Returns:
            None: Appends mixed-content findings to the shared per-page list.
        """
        # Check inline <style> tags
        for style_node in tree.css("style"):
            css_text = style_node.text() or ""
            for imported_url in _css_import_urls(css_text):
                if not self._append_mixed_reference(
                    page, imported_url, "style", style_node, True, seen, findings
                ):
                    return
            if self._extract_css_urls(page, css_text, "style", style_node, seen, findings):
                return

        # Check inline style="" attributes
        for node in tree.css("[style]"):
            css_text = node.attributes.get("style", "")
            for imported_url in _css_import_urls(css_text):
                if not self._append_mixed_reference(
                    page, imported_url, node.tag, node, True, seen, findings
                ):
                    return
            if self._extract_css_urls(page, css_text, node.tag, node, seen, findings):
                return

    def _extract_css_urls(
        self,
        page: Page,
        css_text: str,
        source_tag: str,
        source_node: Node,
        seen: set[str],
        findings: list[Finding],
    ) -> bool:
        """
        Extract and check http:// URLs from CSS url() references.

        Args:
            page (Page): The HTTPS page.
            css_text (str): CSS text content.
            source_tag (str): Tag name of the element containing the CSS.
            source_node: The HTML node for evidence.
            seen (set[str]): ``http://`` URLs already reported, updated in place.
            findings (list[Finding]): Shared per-page findings, including the current cap count.

        Returns:
            bool: ``True`` when the per-page cap was reached and later CSS references were omitted.
        """
        for raw_url in _css_url_values(css_text):
            raw_url = raw_url.strip()
            if not raw_url:
                continue
            if not self._append_mixed_reference(
                page, raw_url, source_tag, source_node, False, seen, findings
            ):
                return True

        return False

    def _finding(self, page: Page, tag: str, node: Node, resource: str, active: bool) -> Finding:
        """
        Args:
            page (Page): The HTTPS page.
            tag (str): The element tag name.
            node (Node): The referencing element.
            resource (str): The resolved ``http://`` URL.
            active (bool): Whether the resource is active (executes / styles /
                frames) rather than passive.

        Returns:
            Finding: MEDIUM for active content, LOW for passive.
        """
        kind = "Active" if active else "Passive"
        return self.finding(
            title=f"{kind} mixed content: <{tag}> loads {resource} over HTTP",
            description=_MIXED_DESC,
            remediation=_MIXED_REMEDIATION,
            location=Location(url=page.url),
            severity=Severity.MEDIUM if active else Severity.LOW,
            confidence=Confidence.HIGH,
            dedup_key=resource,
            evidence=[
                EvidenceItem.of("element", _tag_html(node)),
                EvidenceItem.of("resource", resource),
            ],
        )
