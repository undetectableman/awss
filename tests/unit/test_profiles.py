"""
Scan-profile policy, selection, and the elevated-risk opt-in gate.

Covers the §1 security-correction requirements: the profile check sets are
derived from the registry's real ``mode`` attribute (no phantom / misclassified
ids), CMDI can never be enabled by any profile or opt-in, stored XSS is
off-by-default and flips only on an eligible opt-in, and the API validator
rejects the unsafe profile / opt-in / authorization combinations.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from webvigil.api.db import Scan
from webvigil.api.mapping import build_scan_config
from webvigil.api.schemas import ScanCreate
from webvigil.checks.injection.engine import InjectionScanner
from webvigil.checks.registry import _REGISTRY, load_plugins
from webvigil.core.config import ScanConfig
from webvigil.core.findings import ScanMode
from webvigil.core.orchestrator import Orchestrator
from webvigil.core.target import Target
from webvigil.profiles.policy import (
    ScanProfile,
    compute_effective_disabled,
    get_profile_config,
    validate_profile_selection,
)

_CMDI = "injection.cmdi.os"
_STORED_XSS = "injection.xss.stored"


def _registry_split() -> tuple[set[str], set[str]]:
    """The live registry classified by its real ``mode``: (passive, active)."""
    load_plugins()
    passive = {cid for cid, cls in _REGISTRY.items() if cls.mode is not ScanMode.ACTIVE}
    active = {cid for cid, cls in _REGISTRY.items() if cls.mode is ScanMode.ACTIVE}
    return passive, active


def _all_ids() -> set[str]:
    load_plugins()
    return set(_REGISTRY)


# ---------------------------------------------------------------------------
# The profile check sets are derived from the registry, not hand-maintained
# ---------------------------------------------------------------------------


def test_profile_sets_match_the_registry_mode_split() -> None:
    """Every profile set is a subset of the registry and partitions by real mode."""
    passive, active = _registry_split()
    all_ids = _all_ids()

    a = get_profile_config(ScanProfile.PASSIVE_ONLY).allowed_checks
    b = get_profile_config(ScanProfile.SAFE_ACTIVE).allowed_checks
    c = get_profile_config(ScanProfile.ADVANCED_AUTHORIZED).allowed_checks

    # No phantom ids: every permitted id is actually registered.
    for profile_set in (a, b, c):
        assert profile_set <= all_ids
    # Profile A is exactly the passive set; B and C are the whole registry.
    assert a == passive
    assert b == passive | active
    assert c == passive | active
    # The two partitions are disjoint and cover the registry.
    assert a.isdisjoint(active)
    assert (passive | active) == all_ids
    # Sizes track the live registry, so a newly registered check is classified
    # too rather than silently dropped from a profile.
    assert len(a) + len(active) == len(all_ids)


def test_advanced_profile_keeps_the_full_safe_active_injection_kind_set() -> None:
    """Advanced adds bounded XSS/stored-XSS opt-ins without dropping Safe Active kinds."""
    assert get_profile_config(ScanProfile.ADVANCED_AUTHORIZED).enabled_kinds == set()


def test_previously_misclassified_ids_are_classified_by_mode() -> None:
    """
    Regression guard: envelope / CSRF / upload checks sit in the ACTIVE set.

    These are the ids the old prefix-based classifier misread as passive or
    omitted entirely; they all declare ``ScanMode.ACTIVE`` on the class.
    """
    passive, active = _registry_split()
    for check_id in (
        "http.methods.unsafe",
        "session.fixation",
        "session.logout.not-invalidated",
        "csrf.form.token-not-enforced",
        "upload.unrestricted",
        "injection.xss.reflected",
        "injection.xss.stored",
    ):
        if check_id in _all_ids():
            assert check_id in active, f"{check_id} must be ACTIVE"
            assert check_id not in passive


def test_cmdi_is_not_eligible_for_opt_in_under_any_profile() -> None:
    """CMDI can never be opted in; no profile lists it as an eligible check."""
    for profile in ScanProfile:
        assert _CMDI not in get_profile_config(profile).opt_in_checks


def test_profiles_api_excludes_cmdi_from_allowed_checks_and_enabled_kinds() -> None:
    """Regression guard: GET /api/config/profiles must not advertise CMDI as executable."""
    import asyncio
    from types import SimpleNamespace

    from webvigil.api.routes.meta import list_profiles

    payload = asyncio.run(list_profiles(SimpleNamespace(username="admin")))  # type: ignore[arg-type]
    assert len(payload) == 3
    for item in payload:
        assert _CMDI not in item.allowed_checks
        assert "cmdi" not in item.enabled_kinds


def test_engine_hard_filters_the_cmdi_kind() -> None:
    """Even a direct ``selected_kinds`` request for ``cmdi`` is dropped."""
    target = Target.parse("https://example.com")
    scanner = InjectionScanner(None, target, ScanConfig().injection, (), (), {"cmdi", "xss"})
    assert "cmdi" not in scanner.selected_kinds
    assert "xss" in scanner.selected_kinds


# ---------------------------------------------------------------------------
# Effective disabled computation: a profile restricts, it never re-enables
# ---------------------------------------------------------------------------


def test_compute_effective_disabled_with_no_profile_is_the_manual_set() -> None:
    assert compute_effective_disabled(None, ["a", "b"]) == {"a", "b"}


def test_compute_effective_disabled_restricts_non_permitted_checks() -> None:
    """A passive-only profile disables every active check."""
    passive, active = _registry_split()
    disabled = compute_effective_disabled(ScanProfile.PASSIVE_ONLY, [])
    # Everything outside the permitted (passive) set is disabled.
    assert active <= disabled
    assert not (passive & disabled)


def test_compute_effective_disabled_keeps_manual_only_within_permitted() -> None:
    """A manual disable only matters inside the permitted set; the rest stay off."""
    passive, active = _registry_split()
    chosen_manual = sorted(passive)[:1]
    disabled = compute_effective_disabled(ScanProfile.PASSIVE_ONLY, chosen_manual + list(active))
    # The manual choice of a permitted check lands in the disabled set.
    assert set(chosen_manual) <= disabled
    # Disabling an already-non-permitted active check changes nothing new.
    assert active <= disabled


# ---------------------------------------------------------------------------
# Orchestrator check selection: a profile excludes what it does not permit
# ---------------------------------------------------------------------------


def _select_by_profile(
    profile: ScanProfile | None, manual: list[str], *, mode: ScanMode
) -> set[str]:
    """
    Run the real ``_select_checks`` on a config and return the chosen check ids.

    The mode is set explicitly so each test isolates the *profile's* effect
    from the *mode's* effect: the profile narrows what is permitted, and the
    mode narrows what actually runs (``permitted ∩ mode-allowed ∩ not-disabled``).
    """
    cfg = ScanConfig()
    cfg.scan.mode = mode
    if profile is not None:
        cfg.profile = profile
    cfg.checks.disabled = manual
    orch = Orchestrator(cfg)
    warnings: list[str] = []
    return {cls.id for cls in orch._select_checks(warnings, profile)}


def test_select_checks_excludes_non_permitted_active_checks() -> None:
    """PASSIVE_ONLY excludes active checks even when the requested mode is active."""
    passive, active = _registry_split()
    chosen = _select_by_profile(ScanProfile.PASSIVE_ONLY, [], mode=ScanMode.ACTIVE)
    assert chosen == passive
    assert chosen.isdisjoint(active)


@pytest.mark.parametrize("profile", [ScanProfile.SAFE_ACTIVE, ScanProfile.ADVANCED_AUTHORIZED])
def test_select_checks_full_profile_keeps_every_registered_check(profile: ScanProfile) -> None:
    """Both active profiles keep every registered check except hard-disabled CMDI."""
    chosen = _select_by_profile(profile, [], mode=ScanMode.ACTIVE)
    assert chosen == _all_ids() - {_CMDI}
    assert _CMDI not in chosen


def test_active_profiles_share_base_checks_but_advanced_has_distinct_xss_policy() -> None:
    """The active profiles share checks; Advanced differs by XSS opt-in and hit limits."""
    safe = get_profile_config(ScanProfile.SAFE_ACTIVE)
    advanced = get_profile_config(ScanProfile.ADVANCED_AUTHORIZED)

    assert safe.allowed_checks == advanced.allowed_checks
    assert safe.enabled_kinds == advanced.enabled_kinds
    assert safe.opt_in_checks == set()
    assert advanced.opt_in_checks == {_STORED_XSS}
    assert safe.limits == {"injection.xss.reflected": 100}
    assert advanced.limits == {
        "injection.xss.reflected": 100,
        "injection.xss.stored": 50,
    }


def test_select_checks_applies_manual_disable_within_permitted() -> None:
    """A manual disable removes a permitted check; the rest of the profile holds."""
    passive, _ = _registry_split()
    removed = sorted(passive)[:1]
    assert removed
    chosen = _select_by_profile(ScanProfile.PASSIVE_ONLY, removed, mode=ScanMode.ACTIVE)
    assert set(removed) & chosen == set()
    assert (passive - set(removed)) <= chosen


# ---------------------------------------------------------------------------
# Profile / mode / authorization validation
# ---------------------------------------------------------------------------


def test_validate_rejects_passive_profile_with_active_mode() -> None:
    ok, err = validate_profile_selection(ScanProfile.PASSIVE_ONLY, "active", "team@example.com")
    assert not ok
    assert "PASSIVE_ONLY" in err and "ACTIVE" in err.upper()


def test_validate_rejects_active_mode_without_authorization() -> None:
    ok, err = validate_profile_selection(ScanProfile.SAFE_ACTIVE, "active", None)
    assert not ok
    assert "authorized_by" in err


def test_validate_accepts_active_with_authorization() -> None:
    assert validate_profile_selection(
        ScanProfile.ADVANCED_AUTHORIZED, "active", "team@example.com"
    ) == (True, "")


def test_validate_accepts_passive_profile_with_passive_mode() -> None:
    assert validate_profile_selection(ScanProfile.PASSIVE_ONLY, "passive", None) == (True, "")


def test_validate_accepts_no_profile() -> None:
    assert validate_profile_selection(None, "active", "x@example.com") == (True, "")


# ---------------------------------------------------------------------------
# Mapping layer: build_scan_config wires the opt-in end to end
# ---------------------------------------------------------------------------


def _scan(**options: object) -> Scan:
    """A minimal stored scan row carrying the options dict under test."""
    base_options = {"target": "https://example.com"}
    base_options.update(options)
    return Scan(
        target="https://example.com",
        mode="active",
        scope="host",
        authorized_by="team@example.com",
        options=base_options,  # type: ignore[arg-type]
    )


def test_stored_xss_off_by_default_for_advanced_profile() -> None:
    """Advancing the profile alone does not turn on the stored-XSS pass."""
    config = build_scan_config(_scan(profile="advanced_authorized"))
    assert config.injection.stored_xss is False


def test_valid_stored_xss_opt_in_flips_the_pass_on() -> None:
    """An eligible opt-in under ADVANCED_AUTHORIZED flips ``injection.stored_xss``."""
    config = build_scan_config(_scan(profile="advanced_authorized", opt_in_checks=[_STORED_XSS]))
    assert config.injection.stored_xss is True
    assert config.profile is ScanProfile.ADVANCED_AUTHORIZED


def test_opt_in_does_not_flip_without_a_profile() -> None:
    """Opt-ins are only honoured when a profile lists the check as eligible."""
    config = build_scan_config(_scan(opt_in_checks=[_STORED_XSS]))
    assert config.injection.stored_xss is False


def test_profile_disables_non_permitted_checks_in_config() -> None:
    """A passive-only profile disables every active check on the resulting config."""
    passive, active = _registry_split()
    config = build_scan_config(_scan(profile="passive_only"))
    assert active <= set(config.checks.disabled)
    assert not (passive & set(config.checks.disabled))


def test_profile_can_restrict_not_reenable_via_mapping() -> None:
    """A manual disable of a permitted check is kept; one of a non-permitted check adds nothing."""
    passive, active = _registry_split()
    chosen_manual = sorted(passive)[:1]
    config = build_scan_config(
        _scan(profile="passive_only", disabled_checks=chosen_manual + list(active))
    )
    assert set(chosen_manual) <= set(config.checks.disabled)
    assert active <= set(config.checks.disabled)


# ---------------------------------------------------------------------------
# API validator: the 422 rejections at the request boundary
# ---------------------------------------------------------------------------


def _scan_create(**kwargs: object) -> ScanCreate:
    base: dict[str, object] = {
        "target": "https://example.com",
        "mode": "active",
        "authorized_by": "team@example.com",
    }
    base.update(kwargs)
    return ScanCreate.model_validate(base)


def test_validator_rejects_cmdi_opt_in() -> None:
    with pytest.raises(ValidationError, match="CMDI"):
        _scan_create(profile=ScanProfile.ADVANCED_AUTHORIZED, opt_in_checks=[_CMDI])


def test_validator_rejects_non_eligible_opt_in() -> None:
    with pytest.raises(ValidationError, match="not eligible for opt-in"):
        _scan_create(
            profile=ScanProfile.ADVANCED_AUTHORIZED,
            opt_in_checks=["injection.xss.reflected"],
        )


def test_validator_rejects_active_mode_without_authorization() -> None:
    with pytest.raises(ValidationError, match="authorized_by"):
        ScanCreate.model_validate(
            {
                "target": "https://example.com",
                "mode": "active",
                "profile": ScanProfile.SAFE_ACTIVE,
            }
        )


def test_validator_rejects_passive_profile_with_active_mode() -> None:
    with pytest.raises(ValidationError, match="PASSIVE_ONLY"):
        _scan_create(profile=ScanProfile.PASSIVE_ONLY)


def test_validator_accepts_eligible_opt_in() -> None:
    scan = _scan_create(profile=ScanProfile.ADVANCED_AUTHORIZED, opt_in_checks=[_STORED_XSS])
    assert scan.opt_in_checks == [_STORED_XSS]
    options = scan.to_options()
    assert options["profile"] == "advanced_authorized"
    assert options["opt_in_checks"] == [_STORED_XSS]


def test_validator_rejects_cmdi_opt_in_without_profile() -> None:
    with pytest.raises(ValidationError, match="CMDI"):
        _scan_create(profile=None, opt_in_checks=[_CMDI])


def test_validator_rejects_stored_xss_opt_in_without_profile() -> None:
    with pytest.raises(ValidationError, match="requires an explicit profile"):
        _scan_create(profile=None, opt_in_checks=[_STORED_XSS])


def test_validator_rejects_cmdi_opt_in_under_safe_active() -> None:
    with pytest.raises(ValidationError, match="CMDI"):
        _scan_create(profile=ScanProfile.SAFE_ACTIVE, opt_in_checks=[_CMDI])


def test_validator_rejects_stored_xss_opt_in_under_safe_active() -> None:
    """Stored XSS is the explicit profile-level distinction: Advanced only."""
    with pytest.raises(ValidationError, match="not eligible for opt-in"):
        _scan_create(profile=ScanProfile.SAFE_ACTIVE, opt_in_checks=[_STORED_XSS])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("profile", "expected_cap"),
    [
        (ScanProfile.SAFE_ACTIVE, 100),
        (ScanProfile.ADVANCED_AUTHORIZED, 100),
    ],
)
async def test_orchestrator_wires_profile_specific_reflected_xss_cap(
    monkeypatch: pytest.MonkeyPatch,
    profile: ScanProfile,
    expected_cap: int | None,
) -> None:
    """Both active profiles enforce the same reflected-XSS cap in the scanner."""
    from webvigil.checks.injection.checks import ReflectedXssCheck
    from webvigil.checks.injection.models import InjectionReport
    from webvigil.core import orchestrator as orchestrator_module

    captured: dict[str, int | None] = {}

    class _CaptureScanner:
        def __init__(self, *_args: object, **kwargs: object) -> None:
            captured["max_xss_hits"] = kwargs.get("max_xss_hits")  # type: ignore[assignment]

        async def run(self) -> InjectionReport:
            return InjectionReport()

    monkeypatch.setattr(orchestrator_module, "InjectionScanner", _CaptureScanner)
    config = ScanConfig(scan={"mode": ScanMode.ACTIVE})
    config.profile = profile
    orchestrator = Orchestrator(config, check_types=[ReflectedXssCheck])

    await orchestrator._inject(
        [ReflectedXssCheck], None, Target.parse("https://example.com"), (), (), []
    )

    assert captured["max_xss_hits"] == expected_cap


def test_validator_rejects_stored_xss_opt_in_under_passive_only() -> None:
    with pytest.raises(ValidationError, match="not eligible for opt-in"):
        ScanCreate.model_validate(
            {
                "target": "https://example.com",
                "mode": "passive",
                "profile": ScanProfile.PASSIVE_ONLY,
                "opt_in_checks": [_STORED_XSS],
            }
        )


# ---------------------------------------------------------------------------
# Profile XSS limits: enforced by scanners, not advisory-only
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_injection_scanner_enforces_max_xss_hits(monkeypatch: pytest.MonkeyPatch) -> None:
    from webvigil.checks.injection import engine as engine_mod
    from webvigil.checks.injection.models import Baseline, InjectionHit, InjectionPoint
    from webvigil.core.findings import Confidence, Severity

    points = [
        InjectionPoint(
            source="query",
            method="GET",
            base_url=f"https://example.com/p{i}",
            param="q",
            original="1",
            params=(("q", "1"),),
        )
        for i in range(4)
    ]

    monkeypatch.setattr(
        engine_mod,
        "enumerate_points",
        lambda _pages, _forms, _ops, max_points: (points, []),
    )

    calls = 0

    async def fake_xss(
        point: InjectionPoint, _baseline: Baseline, _ctx: object
    ) -> list[InjectionHit]:
        nonlocal calls
        calls += 1
        return [
            InjectionHit(
                kind="xss",
                check_id="injection.xss.reflected",
                method=point.method,
                url=point.base_url,
                param=point.param,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                title=f"XSS {point.url if hasattr(point, 'url') else point.base_url}",
                payload="<x>",
                evidence=(),
            )
        ]

    monkeypatch.setitem(engine_mod._DETECTORS, "xss", fake_xss)

    scanner = InjectionScanner(
        None,
        Target.parse("https://example.com"),
        ScanConfig().injection,
        (),
        (),
        {"xss"},
        max_xss_hits=2,
    )

    async def fake_baseline(_point: InjectionPoint) -> Baseline:
        return Baseline(status=200, raw_body="ok", norm_body="ok", length=2, elapsed_ms=1.0)

    monkeypatch.setattr(scanner, "_baseline", fake_baseline)

    report = await scanner.run()
    assert len(report.hits) == 2
    assert calls == 2
    assert any("2-hit profile limit" in w for w in report.warnings)


@pytest.mark.asyncio
async def test_injection_scanner_zero_max_xss_hits_skips_detector(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from webvigil.checks.injection import engine as engine_mod
    from webvigil.checks.injection.models import Baseline, InjectionPoint

    points = [
        InjectionPoint(
            source="query",
            method="GET",
            base_url="https://example.com/p0",
            param="q",
            original="1",
            params=(("q", "1"),),
        )
    ]
    monkeypatch.setattr(
        engine_mod,
        "enumerate_points",
        lambda _pages, _forms, _ops, max_points: (points, []),
    )
    called = False

    async def fake_xss(_point: InjectionPoint, _baseline: Baseline, _ctx: object) -> list[object]:
        nonlocal called
        called = True
        return []

    monkeypatch.setitem(engine_mod._DETECTORS, "xss", fake_xss)
    scanner = InjectionScanner(
        None,
        Target.parse("https://example.com"),
        ScanConfig().injection,
        (),
        (),
        {"xss"},
        max_xss_hits=0,
    )

    async def fake_baseline(_point: InjectionPoint) -> Baseline:
        return Baseline(status=200, raw_body="ok", norm_body="ok", length=2, elapsed_ms=1.0)

    monkeypatch.setattr(scanner, "_baseline", fake_baseline)
    report = await scanner.run()
    assert report.hits == []
    assert not called
    assert any("0-hit profile limit" in w for w in report.warnings)


@pytest.mark.asyncio
async def test_stored_xss_scanner_enforces_max_hits(monkeypatch: pytest.MonkeyPatch) -> None:
    from webvigil.checks.injection import stored as stored_mod
    from webvigil.checks.injection.models import InjectionHit, InjectionPoint, StoredMarker
    from webvigil.core.context import Page
    from webvigil.core.findings import Confidence, Severity

    points = [
        InjectionPoint(
            source="query",
            method="GET",
            base_url=f"https://example.com/s{i}",
            param="q",
            original="1",
            params=(("q", "1"),),
        )
        for i in range(3)
    ]
    monkeypatch.setattr(
        stored_mod,
        "enumerate_points",
        lambda _pages, _forms, max_points: (points, []),
    )

    class _FakeCrawler:
        limit_warning = None

        def sibling(self) -> _FakeCrawler:
            return self

        async def recrawl(self, *_args: object, **_kwargs: object) -> list[Page]:
            return []

    def fake_detect(
        markers: dict[str, StoredMarker], _recrawled: list[Page], _pre: dict[str, str]
    ) -> list[InjectionHit]:
        return [
            InjectionHit(
                kind="xss-stored",
                check_id=_STORED_XSS,
                method=m.point.method,
                url=m.point.base_url,
                param=m.point.param,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                title=f"Stored XSS {m.token}",
                payload="<wvstored>",
                evidence=(),
            )
            for m in markers.values()
        ]

    monkeypatch.setattr(stored_mod, "_detect", fake_detect)
    import httpx2

    pages = (
        Page(
            requested_url="https://example.com/",
            url="https://example.com/",
            status_code=200,
            headers=httpx2.Headers({"content-type": "text/html"}),
            text="<html></html>",
            elapsed_ms=1.0,
        ),
    )
    scanner = stored_mod.StoredXssScanner(
        None,
        Target.parse("https://example.com"),
        ScanConfig(),
        pages,
        (),
        crawler=_FakeCrawler(),  # type: ignore[arg-type]
        max_hits=2,
    )

    async def fake_submit(_point: InjectionPoint, _payload: str) -> object:
        return object()

    monkeypatch.setattr(scanner, "_submit", fake_submit)
    report = await scanner.run()
    assert len(report.hits) == 2
    assert any("2-hit profile limit" in w for w in report.warnings)


@pytest.mark.asyncio
async def test_stored_xss_scanner_zero_max_hits_submits_nothing() -> None:
    from webvigil.checks.injection.stored import StoredXssScanner

    scanner = StoredXssScanner(
        None,
        Target.parse("https://example.com"),
        ScanConfig(),
        (),
        (),
        max_hits=0,
    )
    report = await scanner.run()
    assert report.markers_submitted == 0
    assert report.hits == []
    assert any("0-hit profile limit" in w for w in report.warnings)
