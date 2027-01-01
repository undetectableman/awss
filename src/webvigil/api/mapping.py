"""Conversions between the engine models, the DB rows, and a rebuilt ``ScanResult``."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlmodel import Session

from webvigil.api.db import Finding as FindingRow
from webvigil.api.db import Scan, ScanStatus
from webvigil.core import (
    CheckError,
    Confidence,
    EvidenceItem,
    Finding,
    HostInventoryEntry,
    Location,
    LoginSummary,
    ScanConfig,
    ScanMetadata,
    ScanMode,
    ScanResult,
    Scope,
    Severity,
    Technology,
)
from webvigil.profiles.policy import ScanProfile, compute_effective_disabled, get_profile_config

_PAGE_CAP_WARNING = (
    "one or more checks reached a per-page findings cap; some page items were omitted"
)


def _has_page_cap_note(findings: tuple[Finding, ...] | list[Finding]) -> bool:
    return any(
        evidence.label == "note" and evidence.content.startswith("this page lists more ")
        for finding in findings
        for evidence in finding.evidence
    )


def build_scan_config(scan: Scan) -> ScanConfig:
    """
    Turn a stored ``Scan`` into the ``ScanConfig`` the engine expects.

    Maps the row's mode / scope and its stored ``options`` onto config-section
    overrides, adding an ``[active]`` attestation for an Active scan.
    Also applies profile-based check selection if a profile was specified.

    Args:
        scan (Scan): The stored scan.

    Returns:
        ScanConfig: The merged, validated engine configuration.
    """
    options = scan.options or {}
    scan_overrides: dict[str, object] = {"mode": scan.mode, "scope": scan.scope}
    for key in ("max_pages", "follow_robots"):
        if key in options:
            scan_overrides[key] = options[key]
    http_overrides: dict[str, object] = {}
    if "delay_ms" in options:
        http_overrides["delay_ms"] = options["delay_ms"]
    injection_overrides: dict[str, object] = {}

    # Apply profile-based check selection. ``compute_effective_disabled`` covers
    # both branches: with a profile it keeps only permitted checks disabled-free
    # (non-permitted checks stay disabled; manual disables apply within the
    # permitted set); without one it returns the manual list as-is.
    profile_str = options.get("profile")
    selected_profile: ScanProfile | None = None
    if profile_str:
        try:
            selected_profile = ScanProfile[profile_str.upper()]
        except (KeyError, ValueError):
            # Unknown profile - ignore and fall back to defaults
            selected_profile = None
    manual_disabled = options.get("disabled_checks") or []
    checks_overrides: dict[str, object] = {}
    effective_disabled = compute_effective_disabled(selected_profile, manual_disabled)
    if effective_disabled:
        checks_overrides["disabled"] = sorted(effective_disabled)

    # An opt-in stored-XSS check flips the injection pass on — but only for the
    # profile that lists it. CMDI can never be opted in (the API validator
    # rejects it, and it is not in any profile's eligible set), so it never
    # reaches this branch; even a direct config tamper cannot run it, the
    # engine hard-filters the "cmdi" kind.
    opt_in_checks = options.get("opt_in_checks") or []
    eligible = (
        get_profile_config(selected_profile).opt_in_checks
        if selected_profile is not None
        else frozenset()
    )
    if "injection.xss.stored" in opt_in_checks and "injection.xss.stored" in eligible:
        injection_overrides["stored_xss"] = True

    overrides: dict[str, dict[str, object]] = {
        "scan": scan_overrides,
        "http": http_overrides,
        "checks": checks_overrides,
        "injection": injection_overrides,
    }
    if scan.mode == ScanMode.ACTIVE.value:
        overrides["active"] = {"authorized_by": scan.authorized_by or ""}

    # Build base config with overrides
    config = ScanConfig().with_overrides(**overrides)

    # Apply profile as top-level field (not a section)
    if selected_profile is not None:
        config.profile = selected_profile

    return config


def store_result(session: Session, scan_id: int, result: ScanResult) -> None:
    """
    Persist a completed scan: metadata onto the row, one ``finding`` row per finding.

    Args:
        session (Session): An open session; committed here.
        scan_id (int): The scan being completed.
        result (ScanResult): The engine's result.

    Raises:
        LookupError: If the scan row has disappeared.
    """
    scan = session.get(Scan, scan_id)
    if scan is None:  # pragma: no cover - the runner always has a row
        raise LookupError(f"scan {scan_id} disappeared")
    meta = result.metadata
    scan.status = ScanStatus.COMPLETED
    scan.tool_version = meta.tool_version
    scan.started_at = meta.started_at
    scan.finished_at = meta.finished_at
    scan.pages_scanned = meta.pages_scanned
    scan.counts = dict(meta.counts)
    scan.check_errors = [error.model_dump() for error in result.errors]
    scan.warnings = list(result.warnings)
    options = dict(scan.options or {})
    if meta.authenticated or meta.login is not None:
        options["_result_metadata"] = {
            "authenticated": meta.authenticated,
            "login": meta.login.model_dump(mode="json") if meta.login is not None else None,
        }
    else:
        options.pop("_result_metadata", None)
    scan.options = options
    if _has_page_cap_note(result.findings) and not any(
        warning.startswith(_PAGE_CAP_WARNING) for warning in scan.warnings
    ):
        scan.warnings.append(_PAGE_CAP_WARNING)
    scan.technologies = [tech.model_dump(mode="json") for tech in result.technologies]
    scan.host_inventory = [entry.model_dump(mode="json") for entry in result.host_inventory]
    scan.error = None
    session.add(scan)
    for finding in result.findings:
        session.add(
            FindingRow(
                scan_id=scan_id,
                check_id=finding.check_id,
                severity=int(finding.severity),
                confidence=int(finding.confidence),
                title=finding.title,
                description=finding.description,
                location=finding.location.model_dump(),
                remediation=finding.remediation,
                evidence=[item.model_dump() for item in finding.evidence],
                cwe=list(finding.cwe),
                references=list(finding.references),
                fingerprint=finding.fingerprint,
            )
        )
    session.commit()


def rows_to_result(scan: Scan, findings: list[FindingRow]) -> ScanResult:
    """
    Rebuild the engine's ``ScanResult`` from stored rows, for the reporters (RF-19).

    Args:
        scan (Scan): The stored scan.
        findings (list[FindingRow]): Its stored findings.

    Returns:
        ScanResult: A result equivalent to what the engine produced, so any
            reporter can re-render it.
    """
    warnings = list(scan.warnings or [])
    stored_metadata = (scan.options or {}).get("_result_metadata")
    authenticated = (
        stored_metadata.get("authenticated") is True if isinstance(stored_metadata, dict) else False
    )
    login: LoginSummary | None = None
    if isinstance(stored_metadata, dict) and isinstance(stored_metadata.get("login"), dict):
        try:
            login = LoginSummary.model_validate(stored_metadata["login"])
        except ValueError:
            warnings.append("stored login metadata was invalid and could not be restored")

    metadata = ScanMetadata(
        target=scan.target,
        mode=ScanMode(scan.mode),
        scope=Scope(scan.scope),
        authorized_by=scan.authorized_by,
        tool_version=scan.tool_version or "",
        started_at=_as_utc(scan.started_at or scan.created_at),
        finished_at=_as_utc(scan.finished_at or scan.started_at or scan.created_at),
        pages_scanned=scan.pages_scanned,
        counts=dict(scan.counts or {}),
        authenticated=authenticated,
        login=login,
    )
    if ScanStatus(scan.status) == ScanStatus.INTERRUPTED:
        # Findings are committed only after the orchestrator returns. A process restart
        # therefore leaves no trustworthy partial result; make that explicit in every export.
        warnings.append("scan interrupted: server restarted before the result was stored")
    restored_findings = tuple(_row_to_finding(row) for row in findings)
    if _has_page_cap_note(restored_findings) and not any(
        warning.startswith(_PAGE_CAP_WARNING) for warning in warnings
    ):
        warnings.append(_PAGE_CAP_WARNING)
    return ScanResult(
        metadata=metadata,
        findings=restored_findings,
        technologies=tuple(Technology.model_validate(tech) for tech in (scan.technologies or [])),
        host_inventory=tuple(
            HostInventoryEntry.model_validate(entry) for entry in (scan.host_inventory or [])
        ),
        errors=tuple(CheckError(**error) for error in (scan.check_errors or [])),
        warnings=tuple(warnings),
    )


def _row_to_finding(row: FindingRow) -> Finding:
    """
    Args:
        row (FindingRow): A stored finding.

    Returns:
        Finding: The engine model, with severity / confidence integers mapped
            back to their enums.
    """
    return Finding(
        check_id=row.check_id,
        severity=Severity(row.severity),
        confidence=Confidence(row.confidence),
        title=row.title,
        description=row.description,
        location=Location(**row.location),
        remediation=row.remediation,
        evidence=tuple(EvidenceItem(**item) for item in row.evidence),
        cwe=tuple(row.cwe),
        references=tuple(row.references),
        fingerprint=row.fingerprint,
    )


def _as_utc(value: datetime) -> datetime:
    """
    Args:
        value (datetime): A datetime from SQLite (naive, but written in UTC).

    Returns:
        datetime: ``value`` made timezone-aware in UTC.
    """
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)
