"""
The result of a scan: metadata, findings, per-check errors, and warnings.

Serialized to JSON this is the canonical report format (RF-21); every other
reporter is a pure function of a :class:`ScanResult`, and ``awss report``
reloads one from disk. A file can come from anyone, so what it says is not taken
on trust: the schema version must be an integer, the severity counts are worked
out again from the findings, and every free-text field is bounded
(:mod:`webvigil.core.bounded`).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any

from pydantic import (
    BaseModel,
    ConfigDict,
    FailFast,
    Field,
    StrictBool,
    StrictInt,
    field_validator,
    model_validator,
)

from webvigil.core.bounded import Name, Text, Url
from webvigil.core.findings import Finding, ScanMode, Severity
from webvigil.core.target import Scope
from webvigil.core.technology import Technology

# Far above the number of severities, so no report a scan wrote comes near it.
_MAX_SEVERITY_COUNTS = 64


class LoginSummary(BaseModel):
    """
    What an automated login did during a scan (spec 019) — facts only.

    Attributes:
        relogins (int): Re-authentications attempted after the first login, failed
            ones included.
        session_lost (bool): ``True`` when the session dropped and could not be recovered
            (the re-login budget ran out).
        confirmed (bool): ``False`` when the first login could not be verified (no marker,
            no ``check_url`` and an unclear page). Defaults to ``True``.
    """

    model_config = ConfigDict(frozen=True)

    relogins: StrictInt = Field(ge=0)
    session_lost: StrictBool
    confirmed: StrictBool = True


class ScanMetadata(BaseModel):
    """
    Everything about a scan except the findings themselves.

    Attributes:
        target (str): The normalized entry URL that was scanned.
        mode (ScanMode): Passive or Active.
        scope (Scope): How wide the crawl was allowed to reach.
        tool_version (str): AWSS version that produced the result.
        started_at (datetime): When the scan started (UTC).
        finished_at (datetime): When the scan finished (UTC).
        pages_scanned (int): Number of pages the crawler fetched.
        counts (dict[str, int]): Finding count per severity name, including
            zero buckets. A :class:`ScanResult` always recomputes it from its findings.
        authorized_by (str | None): Active-Mode authorization attestation, or
            ``None`` for a passive scan.
        authenticated (bool): Records only *that* cookies were supplied for an
            authenticated scan (spec 007) — never a cookie name or value.
        login (LoginSummary | None): The outcome of an automated login (spec 019), or
            ``None`` when none was configured. Never a username, a cookie or a password.
    """

    model_config = ConfigDict(frozen=True)

    target: Url
    mode: ScanMode
    scope: Scope
    tool_version: Name
    started_at: datetime
    finished_at: datetime
    pages_scanned: StrictInt = Field(ge=0)
    counts: dict[str, int]
    authorized_by: Name | None = None
    authenticated: StrictBool = False
    login: LoginSummary | None = None

    @field_validator("authorized_by", mode="before")
    @classmethod
    def _nonblank_authorization(cls, value: Any) -> Any:
        """Normalize an empty or whitespace-only attestation to ``None``."""
        return value.strip() or None if isinstance(value, str) else value

    @field_validator("started_at", "finished_at")
    @classmethod
    def _utc_timestamps(cls, value: datetime) -> datetime:
        """Canonical reports use UTC; naive legacy timestamps are interpreted as UTC."""
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)

    @field_validator("counts", mode="before")
    @classmethod
    def _few_counts(cls, value: Any) -> Any:
        """
        A mapping has no first-error mode, so its size is checked before its values.

        Args:
            value (Any): The ``counts`` of a report, as read.

        Returns:
            Any: ``value``, unchanged.

        Raises:
            ValueError: When it holds far more entries than there are severities.
        """
        if isinstance(value, dict) and len(value) > _MAX_SEVERITY_COUNTS:
            raise ValueError("too many severity counts")
        return value


class CheckError(BaseModel):
    """
    A check that raised instead of returning findings.

    Attributes:
        check_id (str): Identifier of the check that failed.
        message (str): The exception message, or its type name when empty.
        traceback (str): Formatted traceback, for the report's error section.
    """

    model_config = ConfigDict(frozen=True)

    check_id: Name
    message: Text
    traceback: Url


class HostInventoryEntry(BaseModel):
    """A hostname observed in already-fetched content; it is never a scan seed."""

    model_config = ConfigDict(frozen=True)

    host: Name
    in_scope: bool
    sources: tuple[Name, ...] = Field(default=(), max_length=8)
    source_origins: tuple[Url, ...] = Field(default=(), max_length=5)


# The version of the canonical JSON report. It is part of the compatibility promise
# (docs/stability.md): adding a field keeps it, removing or renaming one raises it.
SCHEMA_VERSION = 1


class ScanResult(BaseModel):
    """
    The complete outcome of one scan.

    Attributes:
        schema_version (int): The version of the report's JSON shape
            (:data:`SCHEMA_VERSION`). A report written by a newer AWSS version than this one
            is refused with a message that says to upgrade; one without the field is a
            pre-1.0 report and reads as version 1; a value that is not an integer is
            refused. Defaults to the current version.
        metadata (ScanMetadata): Everything about the run except the findings.
        findings (tuple[Finding, ...]): The deduplicated findings.
        technologies (tuple[Technology, ...]): Detected client-side libraries.
            Defaults to empty.
        host_inventory (tuple[HostInventoryEntry, ...]): Hostnames observed in fetched content;
            entries are descriptive only and never become crawl seeds. Defaults to empty.
        errors (tuple[CheckError, ...]): Checks that raised. Defaults to empty.
        warnings (tuple[str, ...]): Non-fatal notices raised during the scan.
            Defaults to empty.
        pass_failed (bool): Whether a scan pass raised and its results are missing. It lives
            only in memory, for the exit code: the warnings name the pass in the report, and
            the JSON shape does not change. Defaults to ``False``.
    """

    model_config = ConfigDict(frozen=True)

    schema_version: StrictInt = Field(default=SCHEMA_VERSION, ge=1)
    metadata: ScanMetadata
    # One error per bad item would cost far more memory than the file that holds them
    findings: Annotated[tuple[Finding, ...], FailFast()]
    technologies: Annotated[tuple[Technology, ...], FailFast()] = ()
    host_inventory: Annotated[tuple[HostInventoryEntry, ...], FailFast()] = ()
    errors: Annotated[tuple[CheckError, ...], FailFast()] = ()
    warnings: Annotated[tuple[Text, ...], FailFast()] = ()
    pass_failed: bool = Field(default=False, exclude=True)

    @property
    def incomplete(self) -> bool:
        """
        Returns:
            bool: ``True`` when a pass or check failed, or a documented coverage limit
                prevented part of the intended assessment from running.
        """
        # ``pass_failed`` is intentionally excluded from canonical JSON to keep the
        # report schema stable. Recover the signal from the durable warning text
        # when a report is loaded again (CLI report / API import).
        failed_pass = any(
            warning.startswith(
                (
                    "fingerprint pass failed:",
                    "disclosure probe pass failed:",
                    "active injection pass failed:",
                    "stored-XSS pass failed:",
                    "stored-XSS pass could not complete ",
                    "stored-XSS Phase A could not submit a marker ",
                    "stored-XSS re-crawl could not fetch ",
                    "CSRF confirmation pass failed:",
                    "session checks failed:",
                    "file-upload pass failed:",
                    "request-envelope pass failed:",
                    "scan stopped early by request safety controller:",
                    "the scan reached [scan] max_duration_s ",
                    "the crawl reached max_pages ",
                    "the site declared more than the crawl keeps (",
                    "robots.txt could not be read for one or more origins ",
                    "robots.txt kept the crawler from ",
                    "scan interrupted:",
                    "plugin entry point failed to load:",
                    "plugin discovery failed:",
                    "active injection tested the first ",
                    "active injection stopped at the ",
                    "active injection reached the ",
                    "active injection could not complete ",
                    "time-based injection stopped at the ",
                    "injection detector ",
                    "reflected XSS stopped at the ",
                    "stored-XSS stopped at the ",
                    "stored-XSS re-crawl stopped at the ",
                    "stored-XSS re-crawl: the crawl reached max_pages ",
                    "the technology inventory stopped at ",
                    "HAR import seeded the first ",
                    "HAR import read the first ",
                    "HAR import truncated ",
                    "HAR file contained no usable in-scope GET or POST operations",
                    "OpenAPI import seeded the first ",
                    "OpenAPI import kept the first ",
                    "OpenAPI import truncated ",
                    "OpenAPI import skipped one or more parameters or form fields "
                    "with invalid or overlong names",
                    "OpenAPI import skipped one or more operations whose URL would exceed ",
                    "OpenAPI import skipped one or more external $ref pointers",
                    "OpenAPI document declared no usable GET or POST operations",
                    "information-disclosure probing stopped at the ",
                    "information-disclosure probing limited ",
                    "information-disclosure probing could not fetch ",
                    "information-disclosure probing could not validate ",
                    "request-envelope pass stopped at the ",
                    "file-upload pass stopped at the ",
                    "file-upload pass limited a form to ",
                    "file-upload retrieval stopped at the ",
                    "file-upload pass could not complete ",
                    "request-envelope pass limited to the first ",
                    "request-envelope pass could not complete ",
                    "dependency fingerprinting stopped at ",
                    "dependency fingerprinting could not fetch ",
                    "dependency fingerprinting stopped reading inline scripts after ",
                    "dependency fingerprinting limited to ",
                    "OSV.dev ",
                    "TLS version probe was inconclusive for ",
                    "session sampling stopped:",
                    "session fixation check limited to the first ",
                    "session fixation check skipped:",
                    "session fixation check for a cookie skipped:",
                    "session fixation check inconclusive:",
                    "session logout test skipped:",
                    "session logout replay inconclusive:",
                    "session checks: the target set more than ",
                )
            )
            for warning in self.warnings
        )
        warnings_truncated = any(
            " more warnings were not kept" in warning for warning in self.warnings
        )
        page_findings_capped = any(
            evidence.label == "note" and evidence.content.startswith("this page lists more ")
            for finding in self.findings
            for evidence in finding.evidence
        )
        csrf_cap = any(
            warning.startswith("CSRF confirmation:") and ", 0 not tested (cap)" not in warning
            for warning in self.warnings
        )
        csrf_unresolved = any(
            warning.startswith("CSRF confirmation:")
            and (
                ", 0 inconclusive," not in warning
                or ", 0 skipped," not in warning
                or ", 0 not tested (cap)" not in warning
            )
            for warning in self.warnings
        )
        session_step_failed = any(
            warning.startswith("session checks: the ") and " step failed:" in warning
            for warning in self.warnings
        )
        check_cap = any(
            warning.startswith("check ")
            and " reported more than " in warning
            and " findings; the first " in warning
            and warning.endswith(" are kept")
            for warning in self.warnings
        )
        injection_points_unusable = any(
            warning.startswith("active injection found ")
            and " but could not test any of them " in warning
            for warning in self.warnings
        )
        stored_points_unusable = any(
            warning.startswith("stored-XSS found ")
            and " but Phase A could not submit a marker " in warning
            for warning in self.warnings
        )
        post_cap = any(
            warning.startswith("POST crawl:")
            and (tail := warning.rsplit(", ", 1)[-1]).endswith("not submitted (cap)")
            and tail.split(" ", 1)[0].isdigit()
            and int(tail.split(" ", 1)[0]) > 0
            for warning in self.warnings
        )
        unreachable = any(
            warning.partition(" of ")[0].isdigit()
            and " requests got no response (connection errors or timeouts): " in warning
            and "the results can be incomplete" in warning
            for warning in self.warnings
        )
        return (
            self.pass_failed
            or failed_pass
            or post_cap
            or check_cap
            or injection_points_unusable
            or stored_points_unusable
            or csrf_cap
            or csrf_unresolved
            or session_step_failed
            or warnings_truncated
            or page_findings_capped
            or unreachable
            or bool(self.errors)
        )

    @model_validator(mode="before")
    @classmethod
    def _not_from_the_future(cls, data: Any) -> Any:
        """
        Refuse a report whose schema is newer than this AWSS version understands.

        Args:
            data (Any): The raw report.

        Returns:
            Any: ``data`` unchanged when its ``schema_version`` is readable.

        Raises:
            ValueError: If ``schema_version`` is above :data:`SCHEMA_VERSION`.
        """
        if isinstance(data, dict):
            version = data.get("schema_version", SCHEMA_VERSION)
            # A string or a float is refused by the strict field type after this check.
            if isinstance(version, int) and version > SCHEMA_VERSION:
                raise ValueError(
                    f"this report uses schema {version}, but this AWSS version reads up to schema "
                    f"{SCHEMA_VERSION}: upgrade AWSS to read it"
                )
        return data

    @model_validator(mode="after")
    def _counts_from_findings(self) -> ScanResult:
        """
        Make the severity counts agree with the findings.

        A report file is read as it was written, and its counts were only ever a summary of
        its findings: a file that showed a clean table over real findings would mislead.

        Returns:
            ScanResult: ``self``, its ``metadata.counts`` recomputed when the stored counts
                disagree with the findings.
        """
        counts = self.severity_counts(self.findings)
        if self.metadata.counts != counts:
            # Pydantic keeps only ``self`` when the model is built with ``ScanResult(...)``, so
            # a returned copy would be dropped there. The model is frozen: set the field
            # directly, before anything can hash or share the instance.
            object.__setattr__(
                self, "metadata", self.metadata.model_copy(update={"counts": counts})
            )
        return self

    @staticmethod
    def severity_counts(findings: tuple[Finding, ...]) -> dict[str, int]:
        """
        Count findings per severity name, including zero buckets, for report headers.

        Args:
            findings (tuple[Finding, ...]): The findings to tally.

        Returns:
            dict[str, int]: A mapping from every :class:`~webvigil.core.findings.Severity`
                name to its count, so absent severities still show as ``0``.
        """
        counts = {level.name: 0 for level in Severity}
        for finding in findings:
            counts[finding.severity.name] += 1
        return counts
