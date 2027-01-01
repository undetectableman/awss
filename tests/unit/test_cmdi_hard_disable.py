"""
Focused regression test: CMDI (injection.cmdi.os) is unconditionally excluded.

This test verifies that the orchestrator's _select_checks hard-disable gate
at orchestrator.py:758 excludes injection.cmdi.os under all profiles,
even when it would otherwise be permitted by profile policy.

It does NOT run actual injection payloads or contact external targets.
"""

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from webvigil.profiles.policy import ScanProfile, compute_effective_disabled  # noqa: E402


def test_cmdi_excluded_passive_only():
    """PASSIVE_ONLY: cmdi was never in permitted checks, but verify hard-disable."""
    result = compute_effective_disabled(ScanProfile.PASSIVE_ONLY, [])
    assert (
        "injection.cmdi.os" in result
    ), "FAIL: injection.cmdi.os should be in effective_disabled for PASSIVE_ONLY"
    print("PASS: PASSIVE_ONLY - cmdi excluded")


def test_cmdi_excluded_safe_active():
    """SAFE_ACTIVE: cmdi WAS in permitted checks before this fix; now hard-disabled."""
    result = compute_effective_disabled(ScanProfile.SAFE_ACTIVE, [])
    assert "injection.cmdi.os" in result, (
        "FAIL: injection.cmdi.os should be in effective_disabled for SAFE_ACTIVE "
        "(hard-disable gate at orchestrator.py:758)"
    )
    print("PASS: SAFE_ACTIVE - cmdi excluded by hard-disable gate")


def test_cmdi_excluded_advanced_authorized():
    """ADVANCED_AUTHORIZED: cmdi WAS in permitted checks before this fix; now hard-disabled."""
    result = compute_effective_disabled(ScanProfile.ADVANCED_AUTHORIZED, [])
    assert "injection.cmdi.os" in result, (
        "FAIL: injection.cmdi.os should be in effective_disabled for "
        "ADVANCED_AUTHORIZED (hard-disable gate at orchestrator.py:758)"
    )
    print("PASS: ADVANCED_AUTHORIZED - cmdi excluded by hard-disable gate")


def test_cmdi_not_reintroduced():
    """
    Verify no code path re-enables cmdi after the hard-disable gate.

    This tests that the orchestrator's _select_checks method unconditionally
    adds cmdi to effective_disabled, regardless of profile or manual disabled list.
    """
    from webvigil.profiles.policy import get_profile_config

    # The fix adds: effective_disabled = effective_disabled | {"injection.cmdi.os"}
    # This means regardless of what permitted_checks contains, cmdi is always disabled.
    for profile in ScanProfile:
        pc = get_profile_config(profile)
        # Passive excludes CMDI at profile selection; active profiles list it
        # but the orchestrator hard-disable gate must still exclude it at runtime.
        if profile is ScanProfile.PASSIVE_ONLY:
            assert "injection.cmdi.os" not in pc.allowed_checks
        else:
            assert "injection.cmdi.os" in pc.allowed_checks
        # The key point: even when listed as allowed, the orchestrator gate excludes it.
        # We verify the orchestration logic by checking the policy module's
        # compute_effective_disabled which includes the hard-disable gate.
        result = compute_effective_disabled(profile, [])
        assert "injection.cmdi.os" in result, (
            f"FAIL: cmdi should be excluded for {profile.name} " "by the hard-disable gate"
        )

    print("PASS: cmdi not reintroduced by any profile configuration")


if __name__ == "__main__":
    test_cmdi_excluded_passive_only()
    test_cmdi_excluded_safe_active()
    test_cmdi_excluded_advanced_authorized()
    test_cmdi_not_reintroduced()
    print("\nAll CMDI regression tests passed!")
