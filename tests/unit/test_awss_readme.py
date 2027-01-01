"""Structural checks for the single public AWSS README."""

from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_README = _ROOT / "README.md"
_LINK = re.compile(r"\]\(([^)\s]+)\)")


def test_awss_readme_has_the_current_product_identity() -> None:
    text = _README.read_text(encoding="utf-8")
    assert text.startswith("# AWSS")
    assert "Automated Web Security Assessment Framework" in text
    assert "README.pt-BR.md" not in text


def test_awss_readme_links_are_portable_for_package_metadata() -> None:
    text = _README.read_text(encoding="utf-8")
    relative_links = [
        target
        for target in _LINK.findall(text)
        if target and not target.startswith(("https://", "http://", "mailto:", "#"))
    ]
    assert relative_links == []
    assert "https://github.com/undetectableman/awss/blob/main/docs/scan-profiles.md" in text


def test_awss_readme_has_no_mojibake_or_replacement_characters() -> None:
    raw = _README.read_bytes()
    text = raw.decode("utf-8")
    assert not raw.startswith(b"\xef\xbb\xbf")
    assert "\ufffd" not in text
    assert "\u00e2\u20ac" not in text
    assert "\u00e2\u201d" not in text


def test_awss_brand_assets_are_preserved() -> None:
    assets = (
        "image/readme-banner.jpeg",
        "image/awss-background.webp",
        "web/public/awss-background.webp",
        "web/public/awss-logo.png",
        "web/src/app/icon.png",
        "assets/awss-brand-lockup.svg",
    )
    missing = [asset for asset in assets if not (_ROOT / asset).is_file()]
    assert missing == []
