"""
``content.sri.missing`` and ``content.mixed`` — spec 013 RF-11, RF-12.

Pure over synthetic pages: :func:`make_page` supplies the HTML,
:func:`make_context` wraps it, and no HTTP is issued. ``content.mixed`` is
exercised against a synthesized ``https://`` page because the fixture app is
served over ``http://`` (design Resolved decision 10).
"""

from __future__ import annotations

from tests.support import make_context, make_page
from webvigil.checks.base import PER_PAGE_FINDINGS_CAP
from webvigil.checks.content.checks import MixedContentCheck, SriMissingCheck
from webvigil.core.findings import Severity


async def _sri(html: str, *, url: str = "https://shop.example/") -> list[str]:
    """
    Args:
        html (str): The page body.
        url (str): The page URL. Defaults to an HTTPS shop page.

    Returns:
        list[str]: The finding titles ``SriMissingCheck`` produces.
    """
    ctx = make_context(make_page(url=url, text=html))
    return [f.title for f in await SriMissingCheck().run(ctx)]


async def _mixed(html: str, *, url: str = "https://shop.example/") -> list[tuple[str, Severity]]:
    """
    Args:
        html (str): The page body.
        url (str): The page URL. Defaults to an HTTPS shop page.

    Returns:
        list[tuple[str, Severity]]: ``(title, severity)`` per ``content.mixed``
            finding.
    """
    ctx = make_context(make_page(url=url, text=html))
    return [(f.title, f.severity) for f in await MixedContentCheck().run(ctx)]


# ---------------------------------------------------------------------------
# content.sri.missing
# ---------------------------------------------------------------------------


async def test_cross_origin_script_without_integrity_is_flagged() -> None:
    """A CDN ``<script>`` with no ``integrity`` produces one MEDIUM finding."""
    titles = await _sri('<script src="https://cdn.other/lib.js"></script>')
    expected = (
        "Cross-origin resource loaded without Subresource Integrity: https://cdn.other/lib.js"
    )
    assert titles == [expected]


async def test_integrity_without_crossorigin_is_flagged_distinctly() -> None:
    """``integrity`` but no ``crossorigin`` is a separate, still-MEDIUM finding."""
    titles = await _sri(
        '<link rel="stylesheet" href="https://cdn.other/a.css" integrity="sha384-x">'
    )
    expected = "Subresource Integrity present but 'crossorigin' missing: https://cdn.other/a.css"
    assert titles == [expected]


async def test_same_origin_and_fully_protected_resources_are_not_flagged() -> None:
    """A same-origin script and a fully-attributed cross-origin one produce nothing."""
    html = (
        '<script src="/app.js"></script>'
        '<script src="https://cdn.other/ok.js" integrity="sha384-x" crossorigin="anonymous">'
        "</script>"
    )
    assert await _sri(html) == []


async def test_explicit_default_port_is_still_same_origin() -> None:
    """An explicit HTTPS default port does not turn a same-origin URL into a CDN URL."""
    html = '<script src="https://shop.example:443/app.js"></script>'
    assert await _sri(html) == []


async def test_non_default_port_is_a_different_origin() -> None:
    """A different port is a different origin and still requires SRI for a script."""
    html = '<script src="https://shop.example:444/app.js"></script>'
    titles = await _sri(html)
    assert titles == [
        "Cross-origin resource loaded without Subresource Integrity: https://shop.example:444/app.js"
    ]


async def test_the_same_cdn_resource_on_two_pages_is_one_finding() -> None:
    """A CDN script linked from two crawled pages collapses to a single finding."""
    tag = '<script src="https://cdn.other/x.js"></script>'
    page_a = make_page(url="https://shop.example/a", text=tag)
    page_b = make_page(url="https://shop.example/b", text=tag)
    ctx = make_context(page_a, pages=[page_a, page_b])
    assert len(await SriMissingCheck().run(ctx)) == 1


# ---------------------------------------------------------------------------
# content.mixed
# ---------------------------------------------------------------------------


async def test_active_and_passive_mixed_content_are_graded() -> None:
    """An ``http://`` script is MEDIUM; an ``http://`` image is LOW."""
    html = '<script src="http://cdn.other/x.js"></script><img src="http://cdn.other/p.png">'
    found = dict(await _mixed(html))
    assert found["Active mixed content: <script> loads http://cdn.other/x.js over HTTP"] == (
        Severity.MEDIUM
    )
    assert found["Passive mixed content: <img> loads http://cdn.other/p.png over HTTP"] == (
        Severity.LOW
    )


async def test_protocol_relative_url_is_not_mixed_content() -> None:
    """A ``//host`` subresource inherits the page scheme and is not flagged."""
    assert await _mixed('<script src="//cdn.other/x.js"></script>') == []


async def test_an_http_served_page_is_skipped() -> None:
    """A page served over HTTP has nothing to downgrade, so the check does not run."""
    html = '<script src="http://cdn.other/x.js"></script>'
    assert await _mixed(html, url="http://shop.example/") == []


async def test_plain_http_navigation_link_is_not_mixed_content() -> None:
    """An ordinary anchor navigates to HTTP; it does not load a subresource."""
    html = '<a href="http://external.example/document">open document</a>'
    assert await _mixed(html) == []


async def test_metadata_only_link_relations_are_not_mixed_content() -> None:
    """Canonical, alternate and connection-hint links do not fetch mixed subresources."""
    html = (
        '<link rel="canonical" href="http://cdn.other/canonical">'
        '<link rel="alternate" href="http://cdn.other/alternate">'
        '<link rel="preconnect" href="http://cdn.other">'
        '<link rel="dns-prefetch" href="http://cdn.other">'
    )
    assert await _mixed(html) == []


async def test_fetched_link_relations_are_classified_by_resource_type() -> None:
    """Stylesheets/scripts are active; icons and image preloads are passive."""
    html = (
        '<link rel="stylesheet" href="http://cdn.other/site.css">'
        '<link rel="modulepreload" href="http://cdn.other/module.js">'
        '<link rel="preload" as="script" href="http://cdn.other/app.js">'
        '<link rel="preload" as="image" href="http://cdn.other/hero.png">'
        '<link rel="icon" href="http://cdn.other/favicon.ico">'
    )
    found = dict(await _mixed(html))
    assert found["Active mixed content: <link> loads http://cdn.other/site.css over HTTP"] == (
        Severity.MEDIUM
    )
    assert found["Active mixed content: <link> loads http://cdn.other/module.js over HTTP"] == (
        Severity.MEDIUM
    )
    assert found["Active mixed content: <link> loads http://cdn.other/app.js over HTTP"] == (
        Severity.MEDIUM
    )
    assert found["Passive mixed content: <link> loads http://cdn.other/hero.png over HTTP"] == (
        Severity.LOW
    )
    assert found["Passive mixed content: <link> loads http://cdn.other/favicon.ico over HTTP"] == (
        Severity.LOW
    )


async def test_srcset_and_video_poster_mixed_content_are_detected() -> None:
    """Responsive image candidates and video posters are passive mixed subresources."""
    html = (
        '<img srcset="data:image/png;base64,AAAA 1x, http://cdn.other/large.png 2x">'
        '<source srcset="http://cdn.other/small.png 1x">'
        '<video poster="http://cdn.other/poster.png"></video>'
    )
    found = dict(await _mixed(html))
    assert set(found) == {
        "Passive mixed content: <img> loads http://cdn.other/large.png over HTTP",
        "Passive mixed content: <source> loads http://cdn.other/small.png over HTTP",
        "Passive mixed content: <video> loads http://cdn.other/poster.png over HTTP",
    }


async def test_srcset_without_descriptors_keeps_each_comma_separated_candidate() -> None:
    """A comma immediately after a URL is a candidate separator, not a descriptor."""
    html = '<img srcset="http://cdn.other/a.png, http://cdn.other/b.png">'
    found = dict(await _mixed(html))
    assert set(found) == {
        "Passive mixed content: <img> loads http://cdn.other/a.png over HTTP",
        "Passive mixed content: <img> loads http://cdn.other/b.png over HTTP",
    }


# ---------------------------------------------------------------------------
# content.sri.missing - font file exclusions
# ---------------------------------------------------------------------------


async def test_font_files_excluded_from_sri() -> None:
    """Font files (.woff, .woff2, .ttf, .otf) are excluded from SRI checks."""
    html = (
        '<link rel="stylesheet" href="https://cdn.other/font.woff2">'
        '<link rel="stylesheet" href="https://cdn.other/font.woff">'
        '<link rel="stylesheet" href="https://cdn.other/font.ttf">'
        '<link rel="stylesheet" href="https://cdn.other/font.otf">'
        '<link rel="preload" href="https://cdn.other/font.woff2" as="font">'
        '<link rel="preload" href="https://cdn.other/font.woff" as="font">'
        '<link REL="PRELOAD" HREF="https://cdn.other/font.bin" AS="FONT">'
        '<script src="https://cdn.other/app.js"></script>'
        '<link rel="stylesheet" href="https://cdn.other/style.css">'
        '<link REL="STYLESHEET" HREF="https://cdn.other/uppercase.css">'
    )
    titles = await _sri(html)
    # Only app.js and style.css should be flagged (font files excluded)
    expected = {
        "Cross-origin resource loaded without Subresource Integrity: https://cdn.other/app.js",
        "Cross-origin resource loaded without Subresource Integrity: https://cdn.other/style.css",
        "Cross-origin resource loaded without Subresource Integrity: https://cdn.other/uppercase.css",
    }
    assert set(titles) == expected
    assert len(titles) == 3


# ---------------------------------------------------------------------------
# content.mixed - CSS url() references
# ---------------------------------------------------------------------------


async def test_css_url_references_are_detected_as_mixed_content() -> None:
    """CSS url() references to http:// resources are flagged as passive mixed content."""
    html = """
    <style>
        @import url('http://cdn.other/style.css');
        body { background: url('http://cdn.other/bg.jpg'); }
    </style>
    <link rel="stylesheet" href="http://cdn.other/main.css">
    <img src="http://cdn.other/image.jpg">
    """
    found = dict(await _mixed(html))
    expected = {
        "Active mixed content: <style> loads http://cdn.other/style.css over HTTP": Severity.MEDIUM,
        "Passive mixed content: <style> loads http://cdn.other/bg.jpg over HTTP": Severity.LOW,
        "Active mixed content: <link> loads http://cdn.other/main.css over HTTP": Severity.MEDIUM,
        "Passive mixed content: <img> loads http://cdn.other/image.jpg over HTTP": Severity.LOW,
    }
    assert found == expected


async def test_quoted_css_import_is_active_mixed_content() -> None:
    """A quoted @import URL is a stylesheet fetch, not a passive background image."""
    html = '<style>@import "http://cdn.other/quoted.css";</style>'
    assert await _mixed(html) == [
        (
            "Active mixed content: <style> loads http://cdn.other/quoted.css over HTTP",
            Severity.MEDIUM,
        )
    ]


async def test_css_comments_and_quoted_text_are_not_treated_as_loaded_urls() -> None:
    """Commented-out URLs and @import-looking strings are not fetched by the browser."""
    html = (
        '<style>/* url(http://cdn.other/comment.png); @import "http://cdn.other/comment.css"; */ '
        "body::after{content:\"@import 'http://cdn.other/text.css' "
        'url(http://cdn.other/text.png)"; '
        "background:url(http://cdn.other/real.png)}</style>"
    )
    assert await _mixed(html) == [
        ("Passive mixed content: <style> loads http://cdn.other/real.png over HTTP", Severity.LOW)
    ]


async def test_mixed_content_page_cap_is_shared_by_html_and_css_references() -> None:
    """CSS references cannot push a page past the cap already consumed by HTML elements."""
    images = "".join(
        f'<img src="http://cdn.other/image-{index}.png">' for index in range(PER_PAGE_FINDINGS_CAP)
    )
    html = f"{images}<style>body{{background:url('http://cdn.other/extra.png')}}</style>"
    ctx = make_context(make_page(url="https://shop.example/", text=html))
    findings = await MixedContentCheck().run(ctx)

    notes = [e.content for finding in findings for e in finding.evidence if e.label == "note"]
    assert len(findings) == PER_PAGE_FINDINGS_CAP
    assert len(notes) == 1
    assert f"first {PER_PAGE_FINDINGS_CAP} are reported" in notes[0]


async def test_inline_style_attribute_css_urls_are_detected() -> None:
    """CSS url() in inline style attributes are flagged as mixed content."""
    html = """
    <div style="background: url('http://cdn.other/bg.jpg');"></div>
    <script src="http://cdn.other/script.js"></script>
    """
    found = dict(await _mixed(html))
    expected = {
        "Passive mixed content: <div> loads http://cdn.other/bg.jpg over HTTP": Severity.LOW,
        "Active mixed content: <script> loads http://cdn.other/script.js over HTTP": (
            Severity.MEDIUM
        ),
    }
    assert found == expected
