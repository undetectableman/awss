"""
Profile policy module for AWSS scan profiles.

Defines exact check-ID sets per profile, injection engine opt-ins, and
authorization requirements. This module is consulted by `_select_checks` in
orchestrator.py to determine which checks should run based on the selected
profile, overriding the generic `iter_checks(mode, disabled)` behavior.

The policy is designed to be additive and backward-compatible, preserving
existing manual `disabled_checks` overrides while providing reusable profile
definitions. The profile id is stored in the `Scan.options` JSON blob
(``options["profile"]``) for reporting; no dedicated DB column.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

# Import registry lazily to avoid circular import with config.py
# from webvigil.checks.registry import _REGISTRY


class ScanProfile(Enum):
    """
    Supported scan profiles with their intended use cases.

    The enum values are the lowercase profile ids used on the API wire
    (``POST /scans`` body), in ``GET /config/profiles``, and in the stored
    options blob; names are used for internal policy lookup.
    """

    PASSIVE_ONLY = "passive_only"  # Profile A - passive checks only
    SAFE_ACTIVE = "safe_active"  # Profile B - passive + safe active checks
    ADVANCED_AUTHORIZED = "advanced_authorized"  # Profile C: active checks + explicit XSS opt-ins


@dataclass(frozen=True)
class ProfileConfig:
    """
    Configuration data for a specific profile.

    Three independent gates, each enforced at a different layer — never conflate them:

    * ``allowed_checks`` — which *Check classes* may exist in ``check_types`` at all
      (enforced by ``compute_effective_disabled`` / ``Orchestrator._select_checks``). A
      check outside this set never runs, under any profile, mode, or opt-in.
    * ``enabled_kinds`` — within the generic reflected-injection engine
      (``InjectionScanner``, the ``_inject`` pass), which low-level detector *kinds*
      actually fire their payloads (enforced in ``Orchestrator._inject``). An **empty**
      set means no kind-level restriction beyond ``allowed_checks`` (PASSIVE_ONLY,
      SAFE_ACTIVE); a **non-empty** set is an exact allow-list — any kind not in it is
      dropped even if its Check class is otherwise permitted. ADVANCED_AUTHORIZED
      retains the full active detector set; elevated-risk Stored XSS remains separately
      opt-in. This gate does not reach the separate Stored-XSS
      pass (``_inject_stored``) at all; that pass has its own check-selection gate.
    * ``opt_in_checks`` — elevated-risk checks that are permitted (in ``allowed_checks``)
      but stay off unless the caller explicitly opts them in via the scan's
      ``opt_in_checks`` option (enforced in ``api/mapping.py::build_scan_config``, which
      flips ``[injection] stored_xss`` on). Currently only ``injection.xss.stored`` is
      eligible, and only for ADVANCED_AUTHORIZED.

    ``limits`` are profile-specific hit caps (e.g. for reporting / scan options), applied
    by the scanners themselves (``max_xss_hits`` / ``max_hits``), not a selection gate.
    """

    allowed_checks: set[str]
    enabled_kinds: set[str]
    limits: dict[str, int]
    auth_required_on_active: bool = False
    # Explicit opt-in checks for elevated-risk detectors (e.g., stored XSS).
    # Only populated for ADVANCED_AUTHORIZED; empty for other profiles.
    opt_in_checks: set[str] = field(default_factory=set)


# Load real check IDs from registry to build profile policies
_REAL_PASSIVE_CHECKS: set[str] = set()
_REAL_ACTIVE_CHECKS: set[str] = set()
_INJECTION_KINDS: dict[str, set[str]] = {
    "sqli": {
        "injection.sqli.time-based",
        "injection.sqli.boolean-based",
        "injection.sqli.error-based",
    },
    "xss": {"injection.xss.reflected", "injection.xss.stored"},
    "xxe": {"injection.xxe"},
    "cmdi": {"injection.cmdi.os"},
    "ssti": {"injection.ssti"},
    "el": {"injection.el"},
    "crlf": {"injection.crlf"},
    "ldap": {"injection.ldap"},
    "xpath": {"injection.xpath"},
    "ssi": {"injection.ssi"},
    "ssrf": {"injection.ssrf.metadata", "injection.ssrf.internal"},
    "traversal": {"injection.traversal.path"},
    "redirect": {"injection.redirect.open"},
}


# Populate real check sets from registry (lazy load on first call)
def _load_check_sets() -> None:
    """
    Classify every registered check by its real ``mode`` attribute.

    A check joins the active set when its ``Check.mode`` is
    ``ScanMode.ACTIVE`` (the only minimum mode besides passive); everything
    else is passive. Classifying by the declared mode — not by check-id
    prefix — keeps the profile policies in sync with the registry, including
    third-party plugins (``load_plugins`` runs first, and is idempotent).
    """
    global _REAL_PASSIVE_CHECKS, _REAL_ACTIVE_CHECKS
    # Import registry locally to avoid circular import with config.py
    from webvigil.checks.registry import _REGISTRY, load_plugins
    from webvigil.core.findings import ScanMode

    load_plugins()
    for check_id, check_cls in _REGISTRY.items():
        if check_cls.mode is ScanMode.ACTIVE:
            _REAL_ACTIVE_CHECKS.add(check_id)
        else:
            _REAL_PASSIVE_CHECKS.add(check_id)


def _ensure_check_sets_loaded() -> None:
    """Ensure check sets are populated from registry."""
    if not _REAL_PASSIVE_CHECKS and not _REAL_ACTIVE_CHECKS:
        _load_check_sets()


# Build profile configurations based on verified inventory (lazy-loaded)
def _build_profile_policies() -> dict[ScanProfile, ProfileConfig]:
    """
    Build profile policies with current check sets.

    This is called on first use to ensure check sets are loaded from registry.
    """
    _ensure_check_sets_loaded()
    return {
        # Profile A: every registered PASSIVE check; no ACTIVE checks.
        ScanProfile.PASSIVE_ONLY: ProfileConfig(
            allowed_checks=_REAL_PASSIVE_CHECKS.copy(),
            enabled_kinds=set(),
            limits={},
            auth_required_on_active=False,
        ),
        # Profile B: every registered PASSIVE and ACTIVE check, minus hard-disabled CMDI.
        ScanProfile.SAFE_ACTIVE: ProfileConfig(
            allowed_checks=_REAL_PASSIVE_CHECKS.union(_REAL_ACTIVE_CHECKS),
            enabled_kinds=set(),
            # Keep the baseline reflected-XSS detector bounded in both active
            # profiles; Advanced adds only the separately opted-in stored pass.
            limits={"injection.xss.reflected": 100},
            auth_required_on_active=True,  # Requires authorization for ACTIVE checks
        ),
        # Profile C: Safe Active coverage plus explicit, separately bounded Stored XSS.
        ScanProfile.ADVANCED_AUTHORIZED: ProfileConfig(
            allowed_checks=_REAL_PASSIVE_CHECKS.union(_REAL_ACTIVE_CHECKS),
            enabled_kinds=set(),  # Keep Safe Active kinds; Stored XSS remains explicit opt-in
            limits={
                "injection.xss.reflected": 100,
                "injection.xss.stored": 50,
            },
            auth_required_on_active=True,
            opt_in_checks={"injection.xss.stored"},  # Stored XSS only; CMDI is never opt-in
        ),
    }


# Lazy-loaded profile policies cache
_PROFILE_POLICIES: dict[ScanProfile, ProfileConfig] = {}
_POLICIES_BUILT: bool = False


def _get_profile_policies() -> dict[ScanProfile, ProfileConfig]:
    """Get profile policies, building them on first call."""
    global _PROFILE_POLICIES, _POLICIES_BUILT
    if not _POLICIES_BUILT:
        _PROFILE_POLICIES = _build_profile_policies()
        _POLICIES_BUILT = True
    return _PROFILE_POLICIES


# Mapping from profile enum to config for quick lookup
def get_profile_config(profile: ScanProfile) -> ProfileConfig:
    """
    Return the configuration for a given profile.

    Raises ValueError if profile is not recognized.
    """
    policies = _get_profile_policies()
    if profile not in policies:
        raise ValueError(f"Unknown profile: {profile}")
    return policies[profile]


# Validation helpers
def validate_profile_selection(
    profile: ScanProfile | None, mode: str, authorized_by: str | None
) -> tuple[bool, str]:
    """
    Validate profile selection against mode and authorization.

    Returns (is_valid, error_message).
    """
    if profile is None:
        return True, ""  # No profile specified - use defaults
    if mode == "active" and profile == ScanProfile.PASSIVE_ONLY:
        return False, "Profile PASSIVE_ONLY cannot be used with ACTIVE mode"
    if mode == "active" and not authorized_by:
        # Profile C or B require authorization for ACTIVE scans
        return False, "ACTIVE mode requires 'authorized_by' field"
    return True, ""


# Helper to compute effective disabled checks based on profile + manual overrides
def compute_effective_disabled(
    profile: ScanProfile | None,
    manual_disabled: list[str],
) -> set[str]:
    """
    Combine profile permitted checks with manual disabled overrides.

    Returns the final set of check IDs that should be disabled.
    """
    if profile is None:
        return set(manual_disabled)
    permitted = get_profile_config(profile).allowed_checks
    # A profile restricts, never re-enables: checks outside its permitted set
    # stay disabled, and manual disables only apply within the permitted set.
    # The registry is read live (plugins are loaded first) so newly registered
    # checks are classified too.
    from webvigil.checks.registry import _REGISTRY, load_plugins

    load_plugins()
    registry_ids = set(_REGISTRY)
    return (registry_ids - permitted) | (set(manual_disabled) & permitted) | {"injection.cmdi.os"}


# Export public API
__all__ = [
    "ProfileConfig",
    "ScanProfile",
    "compute_effective_disabled",
    "get_profile_config",
    "validate_profile_selection",
]
