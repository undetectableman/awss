"""
Request and response models for the Web API (kept separate from the DB models).

The ``*In`` models validate request bodies; the ``*Out`` models shape
responses, several with a ``from_row`` converter off the DB models.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, model_validator

from webvigil.api.db import Finding as FindingRow
from webvigil.api.db import Scan, ScanStatus
from webvigil.api.db import SuppressionEvent as SuppressionEventRow
from webvigil.core.bounded import Encodable, Text
from webvigil.core.errors import InvalidTargetError
from webvigil.core.findings import Confidence, ScanMode, Severity
from webvigil.core.result import HostInventoryEntry
from webvigil.core.secrets import Secret, SecretKind, secret_field
from webvigil.core.target import Scope, Target
from webvigil.profiles.policy import ScanProfile

# Type alias (PEP 695) for the closed set of ``fail_on`` values.
type FailOn = Literal["none", "info", "low", "medium", "high", "critical"]

# The closed suppression actions and scopes (spec 028, P0.3): a request names one of each, and
# the stored event echoes them back.
type SuppressionAction = Literal["suppress", "unsuppress"]
type SuppressionScope = Literal["single", "global"]

# The password policy, in one place: the setup and password-change bodies enforce it, and so does
# ``awss-web reset-password``, so no path can set a password the others would refuse.
PASSWORD_MIN_CHARS = 8
PASSWORD_MAX_CHARS = 256
# The longest username; the login body is capped the same way, because the throttle keeps it.
USERNAME_MAX_CHARS = 64

# A password the body sets, and one it only checks: each held as a ``Secret`` (spec 024), which a
# ``422`` never echoes and a log line never prints.
NewPassword = Annotated[
    Secret,
    secret_field(SecretKind.PASSWORD, min_length=PASSWORD_MIN_CHARS, max_length=PASSWORD_MAX_CHARS),
]
GivenPassword = Annotated[Secret, secret_field(SecretKind.PASSWORD, max_length=PASSWORD_MAX_CHARS)]

# Ceilings on a new scan's options. Every option is stored on the row and drives the runner, so
# none is left unbounded: far above any real scan, low enough that one request cannot ask for a
# crawl that never ends, a delay of days, or a row of megabytes.
MAX_PAGES_LIMIT = 10_000
DELAY_MS_LIMIT = 60_000
TARGET_MAX_CHARS = 2048
AUTHORIZED_BY_MAX_CHARS = 256
DISABLED_CHECKS_MAX_ITEMS = 200
CHECK_ID_MAX_CHARS = 128


class UserOut(BaseModel):
    """The current user, as returned by the auth endpoints."""

    id: int
    username: str
    created_at: datetime


class SetupStatusOut(BaseModel):
    """
    What the UI needs on load to route a visitor: is first-run setup pending, and
    is this request already signed in.

    ``authenticated`` is here, and not behind ``GET /api/auth/me``, so the login
    page can learn it without a 401 (which the browser logs as a console error).
    It only says whether the caller's own cookie is valid.
    """

    needs_setup: bool
    authenticated: bool


class SetupIn(BaseModel):
    """First-run setup body: the credentials for the single account."""

    username: str = Field(min_length=1, max_length=USERNAME_MAX_CHARS)
    password: NewPassword


class LoginIn(BaseModel):
    """Login body."""

    # Capped like the setup body: the login is unauthenticated, and the throttle keeps what failed.
    username: str = Field(max_length=USERNAME_MAX_CHARS)
    password: GivenPassword


class PasswordChangeIn(BaseModel):
    """Password-change body: the current password plus the new one."""

    current_password: GivenPassword
    new_password: NewPassword


class HealthOut(BaseModel):
    """The health endpoint's payload: liveness and the tool version."""

    status: str
    version: str


class CheckOut(BaseModel):
    """One registered check, for the check-catalogue endpoint."""

    id: str
    name: str
    description: str
    category: str
    mode: str
    default_severity: str
    cwe: list[int]
    references: list[str]


class ScanDefaults(BaseModel):
    """The default scan options, so the UI's new-scan form can pre-fill them."""

    mode: str
    scope: str
    max_pages: int
    delay_ms: int
    follow_robots: bool
    fail_on: str


class ScanCreate(BaseModel):
    """
    New-scan request body.

    Attributes:
        target (str): The URL to scan, at most ``TARGET_MAX_CHARS``; validated with
            :meth:`~webvigil.core.target.Target.parse`.
        mode (ScanMode): Passive (default) or Active.
        scope (Scope): Crawl breadth. Defaults to
            :attr:`~webvigil.core.target.Scope.HOST`.
        max_pages (int | None): Crawler page cap; 1 to ``MAX_PAGES_LIMIT`` when given.
        delay_ms (int | None): Delay between requests; 0 to ``DELAY_MS_LIMIT`` when given.
        follow_robots (bool | None): Honour ``robots.txt``.
        authorized_by (str | None): Required for an Active scan; at most
            ``AUTHORIZED_BY_MAX_CHARS``.
        fail_on (FailOn | None): Recorded on the scan for later report exit
            codes.
        disabled_checks (list[str]): Check ids to skip, at most ``DISABLED_CHECKS_MAX_ITEMS`` of
            at most ``CHECK_ID_MAX_CHARS`` each. Defaults to empty.
        profile (ScanProfile | None): Scan profile to use. One of: ``PASSIVE_ONLY``,
            ``SAFE_ACTIVE``, ``ADVANCED_AUTHORIZED``. When provided, it overrides
            the check selection based on the profile's allowed checks.
    """

    target: str = Field(max_length=TARGET_MAX_CHARS)
    mode: ScanMode = ScanMode.PASSIVE
    scope: Scope = Scope.HOST
    max_pages: int | None = Field(default=None, gt=0, le=MAX_PAGES_LIMIT)
    delay_ms: int | None = Field(default=None, ge=0, le=DELAY_MS_LIMIT)
    follow_robots: bool | None = None
    authorized_by: str | None = Field(default=None, max_length=AUTHORIZED_BY_MAX_CHARS)
    fail_on: FailOn | None = None
    disabled_checks: list[Annotated[str, Field(max_length=CHECK_ID_MAX_CHARS)]] = Field(
        default=[], max_length=DISABLED_CHECKS_MAX_ITEMS
    )
    profile: ScanProfile | None = None
    opt_in_checks: list[Annotated[str, Field(max_length=CHECK_ID_MAX_CHARS)]] = Field(
        default=[], max_length=DISABLED_CHECKS_MAX_ITEMS
    )

    @model_validator(mode="after")
    def _check(self) -> ScanCreate:
        """
        Reject an unparseable target, and an Active scan with no ``authorized_by``.
        Also validate profile compatibility with mode and opt-in checks.

        Returns:
            ScanCreate: ``self`` when valid.

        Raises:
            ValueError: On a bad target, a missing Active-Mode attestation, or
                an incompatible profile/mode combination (surfaced by FastAPI as a 422).
        """
        try:
            Target.parse(self.target)
        except InvalidTargetError as exc:
            raise ValueError(str(exc)) from exc
        if self.mode is ScanMode.ACTIVE and not (self.authorized_by or "").strip():
            raise ValueError("authorized_by is required for an active scan")
        # Validate profile selection against mode
        from webvigil.profiles.policy import validate_profile_selection

        is_valid, error = validate_profile_selection(
            self.profile, self.mode.value, self.authorized_by
        )
        if not is_valid:
            raise ValueError(error)
        # Validate opt-in checks unconditionally: CMDI is always prohibited, and
        # opt-ins require an explicit profile that lists them as eligible.
        if self.opt_in_checks:
            for check_id in self.opt_in_checks:
                if check_id == "injection.cmdi.os":
                    raise ValueError(
                        "Command injection (CMDI) checks can never be enabled by opt-in; "
                        "they are always disabled regardless of profile or settings."
                    )
            if self.profile is None:
                raise ValueError(
                    "opt_in_checks requires an explicit profile that lists each check as eligible."
                )
            from webvigil.profiles.policy import get_profile_config

            profile_config = get_profile_config(self.profile)
            eligible = profile_config.opt_in_checks
            for check_id in self.opt_in_checks:
                if check_id not in eligible:
                    raise ValueError(
                        f"Check {check_id} is not eligible for opt-in under profile "
                        f"{self.profile.name}. Eligible opt-in checks: {sorted(eligible)}"
                    )
        return self

    def to_options(self) -> dict[str, Any]:
        """
        Returns:
            dict[str, Any]: The non-``None`` extra options, stored verbatim on
                ``Scan.options`` and later merged into the engine config.
        """
        options: dict[str, Any] = {}
        if self.max_pages is not None:
            options["max_pages"] = self.max_pages
        if self.delay_ms is not None:
            options["delay_ms"] = self.delay_ms
        if self.follow_robots is not None:
            options["follow_robots"] = self.follow_robots
        if self.fail_on is not None:
            options["fail_on"] = self.fail_on
        if self.disabled_checks:
            options["disabled_checks"] = self.disabled_checks
        if self.profile is not None:
            options["profile"] = self.profile.name.lower()  # Store as lowercase string for DB
        if self.opt_in_checks:
            options["opt_in_checks"] = self.opt_in_checks
        return options


class LocationOut(BaseModel):
    """A finding's location in a response."""

    url: Encodable
    method: Encodable = "GET"
    param: Encodable | None = None
    header: Encodable | None = None
    cookie: Encodable | None = None


class EvidenceOut(BaseModel):
    """One labelled evidence snippet."""

    label: Encodable
    content: Encodable


class SuppressionEventOut(BaseModel):
    """
    One append-only suppression action on a finding (spec 028, P0.3), as the API returns it.

    Attributes:
        id (int): The event's primary key — the deterministic order key the
            effective state resolves on.
        scope (str): ``"single"`` (one finding) or ``"global"`` (every finding
            with the fingerprint).
        action (str): ``"suppress"`` or ``"unsuppress"``.
        scan_id (int | None): Owning scan for a single-scope event; ``None``
            for a global one.
        finding_id (int | None): Target finding for a single-scope event;
            ``None`` for a global one.
        fingerprint (str | None): The 16-hex identity a global event rules on;
            ``None`` for a single-scope event.
        reason (str | None): The free-text rationale, bounded at the API
            boundary; ``None`` when none was given.
        username (str): The account that recorded the event.
        created_at (datetime): When it was recorded (UTC).
    """

    id: int
    scope: str
    action: str
    scan_id: int | None
    finding_id: int | None
    fingerprint: str | None
    reason: str | None
    username: str
    created_at: datetime

    @classmethod
    def from_row(cls, row: SuppressionEventRow) -> SuppressionEventOut:
        """
        Args:
            row (SuppressionEventRow): A stored suppression event.

        Returns:
            SuppressionEventOut: The response model.
        """
        assert row.id is not None
        return cls(
            id=row.id,
            scope=row.scope,
            action=row.action,
            scan_id=row.scan_id,
            finding_id=row.finding_id,
            fingerprint=row.fingerprint,
            reason=row.reason,
            username=row.username,
            created_at=row.created_at,
        )


class SuppressionRequest(BaseModel):
    """
    Suppression request body (spec 028, P0.3).

    Attributes:
        action (SuppressionAction): ``"suppress"`` or ``"unsuppress"`` — a closed set,
            so anything else is a 422, not a stored row.
        reason (Text | None): Free-text rationale, truncated to the ``Text`` bound when
            given; never refused for length.
    """

    action: SuppressionAction
    reason: Text | None = None


class FindingOut(BaseModel):
    """
    One finding in a scan-detail response; severity and confidence as names, not ints.

    ``status`` and ``suppression`` are the Web layer's view (spec 028, P0.3): the effective
    state the event history resolves to, and the winning event's metadata when the finding is
    suppressed. They default open / empty, so a caller that does not resolve anything still
    builds the same response as before. ``id`` is the finding row's key — what a suppression
    action is recorded under — so the dashboard can act on a finding it listed.
    """

    id: int
    check_id: str
    severity: str
    confidence: str
    title: str
    description: str
    location: LocationOut
    remediation: str
    evidence: list[EvidenceOut]
    cwe: list[int]
    references: list[Encodable]
    fingerprint: str
    status: str = "open"
    suppression: SuppressionEventOut | None = None

    @classmethod
    def from_row(
        cls,
        row: FindingRow,
        *,
        status: str = "open",
        suppression: SuppressionEventOut | None = None,
    ) -> FindingOut:
        """
        Args:
            row (FindingRow): A stored finding.
            status (str): The finding's effective status, resolved by the caller.
            suppression (SuppressionEventOut | None): The winning event's metadata when
                suppressed; ``None`` when open.

        Returns:
            FindingOut: The response model, with the severity / confidence
                integers mapped back to their enum names.
        """
        assert row.id is not None, "a finding out of the database always has its key"
        return cls(
            id=row.id,
            check_id=row.check_id,
            severity=Severity(row.severity).name,
            confidence=Confidence(row.confidence).name,
            title=row.title,
            description=row.description,
            location=LocationOut(**row.location),
            remediation=row.remediation,
            evidence=[EvidenceOut(**item) for item in row.evidence],
            cwe=list(row.cwe),
            references=list(row.references),
            fingerprint=row.fingerprint,
            status=status,
            suppression=suppression,
        )


class ScanSummary(BaseModel):
    """A scan as it appears in the list endpoint — identity, status, severity counts."""

    id: int
    target: str
    mode: str
    scope: str
    status: str
    counts: dict[str, int]
    imported: bool = False
    has_warnings: bool = False
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None

    @classmethod
    def from_row(cls, scan: Scan) -> ScanSummary:
        """
        Args:
            scan (Scan): A stored scan (must have an ``id``).

        Returns:
            ScanSummary: The list-row model.
        """
        assert scan.id is not None
        return cls(
            id=scan.id,
            target=scan.target,
            mode=scan.mode,
            scope=scan.scope,
            status=str(scan.status),
            counts=dict(scan.counts or {}),
            imported=bool((scan.options or {}).get("imported")),
            has_warnings=bool(
                scan.warnings
                or scan.check_errors
                or ScanStatus(scan.status) == ScanStatus.INTERRUPTED
            ),
            created_at=scan.created_at,
            started_at=scan.started_at,
            finished_at=scan.finished_at,
        )


class TechnologyOut(BaseModel):
    """
    One detected client-side library (spec 004, RF-17). Detail payload only.

    Attributes:
        name (str): Library name.
        version (str | None): Detected version, or ``None``.
        detection (str): How it was found (the ``DetectionMethod`` value).
        source_url (str): URL the detection came from.
        vulnerable (bool): Whether an advisory matched.
        advisories (list[str]): Matching advisory identifiers.
    """

    name: Encodable
    version: Encodable | None
    detection: str
    source_url: Encodable
    vulnerable: bool
    advisories: list[Encodable]


class CheckErrorOut(BaseModel):
    """A check that failed: which one and why. The traceback stays in the report."""

    check_id: str
    message: Text


class ScanOut(ScanSummary):
    """
    The full scan-detail response: everything in :class:`ScanSummary` plus the extras.

    Attributes:
        authorized_by (str | None): Active-Mode attestation.
        tool_version (str | None): AWSS version that ran the scan.
        error (str | None): Failure message, when applicable.
        pages_scanned (int): Pages the crawler fetched.
        options (dict[str, Any]): The request's extra options.
        technologies (list[TechnologyOut]): The detected-technology inventory.
        host_inventory (list[HostInventoryEntry]): Hosts observed in fetched content only.
        warnings (list[str]): What the scan could not do, such as stopping at a request limit.
        check_errors (list[CheckErrorOut]): The checks that failed, so their results are missing.
    """

    authorized_by: str | None
    tool_version: str | None
    error: Text | None
    pages_scanned: int
    options: dict[str, Any]
    technologies: list[TechnologyOut]
    host_inventory: list[HostInventoryEntry]
    warnings: list[Text]
    check_errors: list[CheckErrorOut]

    @classmethod
    def from_row(cls, scan: Scan) -> ScanOut:
        """
        Args:
            scan (Scan): A stored scan.

        Returns:
            ScanOut: The detail model, built on :meth:`ScanSummary.from_row`.
        """
        base = ScanSummary.from_row(scan).model_dump()
        return cls(
            **base,
            authorized_by=scan.authorized_by,
            tool_version=scan.tool_version,
            error=scan.error,
            pages_scanned=scan.pages_scanned,
            options={
                key: value
                for key, value in (scan.options or {}).items()
                if key != "_result_metadata"
            },
            technologies=[TechnologyOut(**tech) for tech in (scan.technologies or [])],
            host_inventory=[
                HostInventoryEntry.model_validate(item) for item in (scan.host_inventory or [])
            ],
            warnings=list(scan.warnings or []),
            check_errors=[CheckErrorOut(**err) for err in (scan.check_errors or [])],
        )


class Page[T](BaseModel):
    """
    A cursor-paginated slice of a list response.

    Attributes:
        items (list[T]): The rows on this page.
        next_cursor (str | None): Opaque cursor for the next page, or ``None``
            on the last page.
    """

    items: list[T]
    next_cursor: str | None = None


class FindingPage(Page[FindingOut]):
    """
    A page of a scan's findings, with how many match the filters in all.

    Attributes:
        items (list[FindingOut]): The findings on this page.
        next_cursor (str | None): Opaque cursor for the next page, or ``None``
            on the last page.
        total (int): Every finding that matches the filters, across all pages.
    """

    total: int


class CheckCount(BaseModel):
    """
    How many findings one check produced in a scan.

    Attributes:
        check_id (str): The check.
        count (int): Its findings in the scan.
    """

    check_id: str
    count: int
