"""
The current AWSS brand assets must stay aligned across the README, dashboard and HTML report.

The dashboard uses a small WebP derivative of the approved PNG emblem, and the app icon is a
512px PNG derivative. The README uses the SVG lockup, and the standalone HTML report embeds the
matching shield paths inline so it remains self-contained.
"""

from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_BRAND_LOCKUP = _ROOT / "assets" / "awss-brand-lockup.svg"
_PUBLIC_LOGO = _ROOT / "web" / "public" / "awss-logo.png"
_OPTIMIZED_LOGO = _ROOT / "web" / "public" / "awss-logo.webp"
_APP_ICON = _ROOT / "web" / "src" / "app" / "icon.png"
_LOGO_COMPONENT = _ROOT / "web" / "src" / "components" / "logo.tsx"
_REPORT_TEMPLATE = _ROOT / "src" / "webvigil" / "reporting" / "templates" / "report.html.j2"


def _paths_of_svg(file: Path) -> tuple[str, ...]:
    """Read the four shield path definitions in drawing order."""
    paths = tuple(re.findall(r'<path\b[^>]*\bd="([^"]+)"', file.read_text("utf-8")))
    assert len(paths) == 4, f"expected four AWSS shield paths in {file.name}, found {len(paths)}"
    return paths


def _png_dimensions(file: Path) -> tuple[int, int]:
    """Read width and height from a PNG IHDR without decoding pixel data."""
    data = file.read_bytes()
    assert data.startswith(b"\x89PNG\r\n\x1a\n"), f"{file.name} is not a PNG"
    return int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")


def test_current_brand_assets_exist() -> None:
    """All active source assets are present at their current paths."""
    for file in (
        _BRAND_LOCKUP,
        _PUBLIC_LOGO,
        _OPTIMIZED_LOGO,
        _APP_ICON,
        _LOGO_COMPONENT,
        _REPORT_TEMPLATE,
    ):
        assert file.is_file(), f"{file.relative_to(_ROOT)} is missing"


def test_dashboard_app_icon_is_an_optimized_png_derivative() -> None:
    """The app icon keeps the approved artwork in a compact 512px PNG."""
    assert _png_dimensions(_APP_ICON) == (512, 512)
    assert _APP_ICON.stat().st_size < _PUBLIC_LOGO.stat().st_size // 10


def test_dashboard_logo_component_uses_the_optimized_public_asset() -> None:
    """The shared Logo component references the approved WebP and supplies useful alt text."""
    data = _OPTIMIZED_LOGO.read_bytes()
    assert data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    assert _OPTIMIZED_LOGO.stat().st_size < 50_000
    source = _LOGO_COMPONENT.read_text("utf-8-sig")
    assert 'src="/awss-logo.webp"' in source
    assert 'sizes="48px"' in source
    assert 'alt="AWSS cybersecurity shield emblem"' in source


def test_report_and_readme_lockup_share_the_same_shield_paths() -> None:
    """The standalone report's inline shield stays aligned with the README brand lockup."""
    reference = _paths_of_svg(_BRAND_LOCKUP)
    assert _paths_of_svg(_REPORT_TEMPLATE) == reference


def test_brand_lockup_is_cropped_to_the_shield_drawing() -> None:
    """The README lockup contains the shield drawing without relying on the retired SVG asset."""
    assert 'viewBox="0 0 520 112"' in _BRAND_LOCKUP.read_text("utf-8")
