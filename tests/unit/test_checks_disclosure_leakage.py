"""
``disclosure.session-id-in-url`` and ``disclosure.private-ip`` — spec 013 RF-13, RF-14.

Pure over synthetic pages built with :func:`make_page` (and one hand-built
:class:`Page` for the redirect case). No HTTP is issued.
"""

from __future__ import annotations

import httpx2

from tests.support import make_context, make_page
from webvigil.checks.disclosure.leakage import PrivateIpInBodyCheck, SessionIdInUrlCheck
from webvigil.core.context import Page


async def _session_titles(page: Page) -> list[str]:
    """
    Args:
        page (Page): The page under test.

    Returns:
        list[str]: The ``SessionIdInUrlCheck`` finding titles.
    """
    ctx = make_context(page, target_url="https://app.example/")
    return [f.title for f in await SessionIdInUrlCheck().run(ctx)]


# ---------------------------------------------------------------------------
# disclosure.session-id-in-url
# ---------------------------------------------------------------------------


async def test_jsessionid_in_a_link_is_flagged_with_the_value_redacted() -> None:
    """A ``;jsessionid=`` path parameter in an ``<a href>`` is flagged, value masked."""
    page = make_page(
        url="https://app.example/home",
        text='<a href="/dashboard;jsessionid=SECRET123">go</a>',
    )
    findings = await SessionIdInUrlCheck().run(
        make_context(page, target_url="https://app.example/")
    )
    assert len(findings) == 1
    blob = " ".join(e.content for e in findings[0].evidence)
    assert "SECRET123" not in blob
    assert "jsessionid=***" in blob


async def test_access_token_in_a_form_action_and_a_redirect_location() -> None:
    """A ``?access_token=`` in a form action and in a redirect ``Location`` are both flagged."""
    form_page = make_page(
        url="https://app.example/a",
        text='<form action="https://app.example/cb?access_token=abc123"></form>',
    )
    redirect_page = Page(
        requested_url="https://app.example/login",
        url="https://app.example/login",
        status_code=302,
        headers=httpx2.Headers({"content-type": "text/html"}),
        text="",
        elapsed_ms=1.0,
        final_location="https://other.example/next?sid=zzz",
    )
    ctx = make_context(
        form_page, pages=[form_page, redirect_page], target_url="https://app.example/"
    )
    keys = {f.title for f in await SessionIdInUrlCheck().run(ctx)}
    assert keys == {
        "Session identifier 'access_token' carried in a URL",
        "Session identifier 'sid' carried in a URL",
    }


async def test_session_parameters_in_resource_urls_are_flagged_and_redacted() -> None:
    """A token in a fetched resource URL is exposed just as one in a link is."""
    page = make_page(
        url="https://app.example/home",
        text=(
            '<script src="/app.js?sid=SCRIPTSECRET"></script>'
            '<img src="/avatar?sessionid=IMGSECRET">'
            '<iframe src="/frame?access_token=FRAMESECRET"></iframe>'
            '<video poster="/poster?sid=POSTERSECRET"></video>'
            '<object data="/document?sid=OBJECTSECRET"></object>'
            '<link rel="stylesheet" href="/site.css?sid=CSSSECRET">'
        ),
    )
    findings = await SessionIdInUrlCheck().run(
        make_context(page, target_url="https://app.example/")
    )
    assert len(findings) == 6
    evidence = " ".join(item.content for finding in findings for item in finding.evidence)
    for secret in (
        "SCRIPTSECRET",
        "IMGSECRET",
        "FRAMESECRET",
        "POSTERSECRET",
        "OBJECTSECRET",
        "CSSSECRET",
    ):
        assert secret not in evidence
    assert evidence.count("***") >= 6


async def test_session_parameters_in_srcset_and_meta_refresh_are_flagged() -> None:
    """Responsive image candidates and meta refresh navigation are URL sources too."""
    page = make_page(
        url="https://app.example/home",
        text=(
            '<img srcset="/small.jpg?sid=SMALLSECRET 1x, '
            '/large.jpg?sid=LARGESECRET 2x">'
            '<meta http-equiv="refresh" content="0; URL=\'/next?sid=REFRESHSECRET\'">'
        ),
    )
    findings = await SessionIdInUrlCheck().run(
        make_context(page, target_url="https://app.example/")
    )
    assert len(findings) == 3
    evidence = " ".join(item.content for finding in findings for item in finding.evidence)
    for secret in ("SMALLSECRET", "LARGESECRET", "REFRESHSECRET"):
        assert secret not in evidence
    assert evidence.count("***") >= 3


async def test_a_url_the_scanner_crafted_is_not_flagged() -> None:
    """The page's own request URL (which may be an --openapi seed) is not inspected."""
    page = make_page(url="https://app.example/api/thing?sid=wvcrafted", text="<p>ok</p>")
    assert await _session_titles(page) == []


async def test_a_bare_reset_token_in_a_link_is_not_flagged() -> None:
    """A one-time ``?token=`` link (a reset / verification link) is deliberately not flagged."""
    page = make_page(
        url="https://app.example/mail",
        text='<a href="/reset/confirm?token=abc123">reset</a>',
    )
    assert await _session_titles(page) == []


async def test_a_short_value_seen_earlier_in_the_url_is_still_redacted() -> None:
    """The matched span is redacted, not the first spelling of the value in the URL."""
    page = make_page(url="https://app.example/home", text='<a href="/a?sid=a">go</a>')
    findings = await SessionIdInUrlCheck().run(
        make_context(page, target_url="https://app.example/")
    )
    redacted = {e.label: e.content for e in findings[0].evidence}["URL (redacted)"]
    assert redacted == "https://app.example/a?sid=***"


async def test_every_session_parameter_of_a_url_is_redacted() -> None:
    """A URL with two session parameters yields two findings, neither showing a value."""
    page = make_page(
        url="https://app.example/home",
        text='<a href="/x?sid=ONE&amp;sessionid=TWO">go</a>',
    )
    findings = await SessionIdInUrlCheck().run(
        make_context(page, target_url="https://app.example/")
    )
    assert len(findings) == 2
    for finding in findings:
        blob = " ".join(e.content for e in finding.evidence)
        assert "ONE" not in blob and "TWO" not in blob


async def test_the_page_url_of_a_followed_link_is_redacted() -> None:
    """A page the crawler reached through such a link is shown redacted in the location."""
    page = make_page(
        url="https://app.example/x?sid=ONE",
        text='<a href="/y?sid=ONE">next</a>',
    )
    findings = await SessionIdInUrlCheck().run(
        make_context(page, target_url="https://app.example/")
    )
    assert findings[0].location.url == "https://app.example/x?sid=***"
    assert "ONE" not in " ".join(e.content for e in findings[0].evidence)


async def _redacted_urls(href: str) -> list[str]:
    """
    Args:
        href (str): The link on the page (HTML-escaped).

    Returns:
        list[str]: The ``URL (redacted)`` evidence of each finding.
    """
    page = make_page(url="https://app.example/home", text=f'<a href="{href}">go</a>')
    findings = await SessionIdInUrlCheck().run(
        make_context(page, target_url="https://app.example/")
    )
    return [{e.label: e.content for e in f.evidence}["URL (redacted)"] for f in findings]


async def test_a_percent_encoded_copy_of_the_value_is_redacted_too() -> None:
    # the value again inside a nested URL, encoded once and twice
    urls = await _redacted_urls(
        "/a?sid=S3cr/et&amp;next=%2Fb%3Fsid%3DS3cr%252Fet&amp;back=%252Fc%253Fsid%253DS3cr%25252Fet"
    )
    assert urls == [
        "https://app.example/a?sid=***&next=%2Fb%3Fsid%3D***&back=%252Fc%253Fsid%253D***"
    ]


async def test_a_copy_encoded_in_lower_case_hex_is_redacted() -> None:
    # copies outside any session parameter, so only the value's own spellings find them
    urls = await _redacted_urls("/a?sid=S3cr/et&amp;ref=S3cr%2fet&amp;back=S3cr%252fet")
    assert urls == ["https://app.example/a?sid=***&ref=***&back=***"]


async def test_a_value_only_seen_encoded_is_redacted() -> None:
    # the plain parameter has another value: the nested one is found once decoded
    urls = await _redacted_urls("/a?sid=FIRST1&amp;next=%2Fb%3Fsid%3DOTHER2")
    assert urls == ["https://app.example/a?sid=***&next=%2Fb%3Fsid%3D***"]


async def test_short_session_values_nested_in_encoded_urls_are_fully_redacted() -> None:
    """Short secrets in decoded nested parameters hide the containing outer parameter."""
    urls = await _redacted_urls(
        "/a?sid=FIRST1&amp;next=%2Fb%3Fsid%3Dabc&amp;back=%252Fc%253Fsid%253Dxyz"
    )
    assert urls == ["https://app.example/a?sid=***&next=***&back=***"]


async def test_short_session_value_with_encoded_parameter_name_is_redacted() -> None:
    """An encoded session key must not bypass redaction just because its value is short."""
    urls = await _redacted_urls("/a?%73id=abc")
    assert urls == ["https://app.example/a?%73id=***"]


async def test_a_url_with_many_session_values_is_hidden_from_its_query_on() -> None:
    query = "&amp;".join(f"sid{n}=x&amp;sid=VALUE{n:03d}" for n in range(9))
    urls = await _redacted_urls(f"/a?{query}")
    assert urls == ["https://app.example/a?***"]


# ---------------------------------------------------------------------------
# disclosure.private-ip
# ---------------------------------------------------------------------------


async def _ip_addresses(body: str, *, target: str = "https://app.example/") -> list[str]:
    """
    Args:
        body (str): The response body.
        target (str): The scan target URL. Defaults to a hostname target.

    Returns:
        list[str]: The addresses ``PrivateIpInBodyCheck`` reported (from the
            ``address`` evidence item).
    """
    page = make_page(url=target, text=body)
    ctx = make_context(page, target_url=target)
    findings = await PrivateIpInBodyCheck().run(ctx)
    return [next(e.content for e in f.evidence if e.label == "address") for f in findings]


async def test_each_private_range_matches_and_public_addresses_do_not() -> None:
    """RFC-1918, loopback, link-local, and ``::1`` match; a public address does not."""
    body = "10.1.2.3 172.20.0.1 192.168.1.1 127.0.0.1 169.254.0.5 ::1 and 203.0.113.9"
    found = set(await _ip_addresses(body))
    assert found == {"10.1.2.3", "172.20.0.1", "192.168.1.1", "127.0.0.1", "169.254.0.5", "::1"}


async def test_invalid_ip_literals_are_not_reported() -> None:
    """Regex-shaped strings with out-of-range octets or malformed IPv6 are not IPs."""
    assert await _ip_addresses("10.999.1.1 172.32.0.1 192.168.999.1 127.999.0.1 fc00::zz") == []


async def test_private_ip_body_matches_are_low_confidence_heuristics() -> None:
    page = make_page(url="https://app.example/", text="backend address: 10.1.2.3")
    findings = await PrivateIpInBodyCheck().run(
        make_context(page, target_url="https://app.example/")
    )
    assert len(findings) == 1
    assert findings[0].confidence.value == 10
    assert "not proof" in findings[0].description


async def test_same_private_ip_across_pages_is_one_finding_with_occurrence_samples() -> None:
    """Repeated address literals are aggregated without discarding their page contexts."""
    pages = [
        make_page(url="https://app.example/docs", text="Example host: 127.0.0.1"),
        make_page(url="https://app.example/config", text="Listen address: 127.0.0.1"),
        make_page(url="https://app.example/phpinfo", text="Server address: 127.0.0.1"),
        make_page(url="https://app.example/error", text="Gateway address: 127.0.0.1"),
        make_page(url="https://app.example/peer", text="Peer address: 10.2.3.4"),
    ]
    ctx = make_context(pages[0], pages=pages, target_url="https://app.example/")
    findings = await PrivateIpInBodyCheck().run(ctx)

    assert len(findings) == 2
    by_address = {
        next(e.content for e in finding.evidence if e.label == "address"): finding
        for finding in findings
    }
    repeated = by_address["127.0.0.1"]
    assert any(
        e.label == "occurrences" and "observed 4 times" in e.content for e in repeated.evidence
    )
    samples = [e for e in repeated.evidence if e.label.startswith("additional occurrence")]
    assert len(samples) == 2
    assert "app.example/config" in samples[0].content
    assert "app.example/phpinfo" in samples[1].content


async def test_a_three_octet_version_string_is_not_a_match() -> None:
    """``10.20.30`` (three octets) is not a dotted quad and is not flagged."""
    assert await _ip_addresses("app version 10.20.30 built today") == []


async def test_the_targets_own_host_is_not_flagged() -> None:
    """Scanning ``http://10.0.0.5/`` does not report ``10.0.0.5``; another address still is."""
    body = "bound to 10.0.0.5, peer 10.0.0.6"
    assert await _ip_addresses(body, target="http://10.0.0.5/") == ["10.0.0.6"]


async def test_more_than_the_cap_is_truncated_with_a_note() -> None:
    """15 distinct private addresses → 10 findings and a note on the last one."""
    body = " ".join(f"10.0.0.{n}" for n in range(1, 16))
    page = make_page(url="https://app.example/dump", text=body)
    findings = await PrivateIpInBodyCheck().run(
        make_context(page, target_url="https://app.example/")
    )
    assert len(findings) == 10
    assert any(e.label == "note" and "15 distinct" in e.content for e in findings[-1].evidence)
