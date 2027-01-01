"""
The current AWSS brand assets must stay aligned across the README, dashboard and HTML report.

The dashboard uses the approved PNG emblem. The README uses the SVG lockup, and the standalone
HTML report embeds the matching shield paths inline so it remains self-contained.
"""

from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_BRAND_LOCKUP = _ROOT / "assets" / "awss-brand-lockup.svg"
_PUBLIC_LOGO = _ROOT / "web" / "public" / "awss-logo.png"
_APP_ICON = _ROOT / "web" / "src" / "app" / "icon.png"
_LOGO_COMPONENT = _ROOT / "web" / "src" / "components" / "logo.tsx"
_REPORT_TEMPLATE = _ROOT / "src" / "webvigil" / "reporting" / "templates" / "report.html.j2"


def _paths_of_svg(file: Path) -> tuple[str, ...]:
    """Read the four shield path definitions in drawing order."""
    paths = tuple(re.findall(r'<path\b[^>]*\bd="([^"]+)"', file.read_text("utf-8")))
    assert len(paths) == 4, f"expected four AWSS shield paths in {file.name}, found {len(paths)}"
    return paths


def test_current_brand_assets_exist() -> None:
    """All active source assets are present at their current paths."""
    for file in (_BRAND_LOCKUP, _PUBLIC_LOGO, _APP_ICON, _LOGO_COMPONENT, _REPORT_TEMPLATE):
        assert file.is_file(), f"{file.relative_to(_ROOT)} is missing"


def test_dashboard_app_icon_matches_public_logo() -> None:
    """The Next.js app icon and the dashboard's served logo use the same approved artwork."""
    assert _APP_ICON.read_bytes() == _PUBLIC_LOGO.read_bytes()


def test_dashboard_logo_component_uses_the_approved_public_asset() -> None:
    """The shared Logo component references the approved PNG and supplies useful alt text."""
    source = _LOGO_COMPONENT.read_text("utf-8-sig")
    assert 'src="/awss-logo.png"' in source
    assert 'alt="AWSS cybersecurity shield emblem"' in source


def test_report_and_readme_lockup_share_the_same_shield_paths() -> None:
    """The standalone report's inline shield stays aligned with the README brand lockup."""
    reference = _paths_of_svg(_BRAND_LOCKUP)
    assert _paths_of_svg(_REPORT_TEMPLATE) == reference


def test_brand_lockup_is_cropped_to_the_shield_drawing() -> None:
    """The README lockup contains the shield drawing without relying on the retired SVG asset."""
    assert 'viewBox="0 0 520 112"' in _BRAND_LOCKUP.read_text("utf-8")
