"""
SQLModel tables, the engine factory, and the Alembic upgrade wrapper (RF-23, RF-24, RF-25).

This module is API-only. The engine never imports it.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from sqlalchemy import JSON, CheckConstraint, Column, Engine, Index, String, Text, event
from sqlmodel import Field, Session, SQLModel, create_engine

from webvigil.api.config import WebConfig

_MIGRATIONS_DIR = Path(__file__).parent / "migrations"
# The database holds the password hash, the session signing secret and every scan's findings:
# only the account that runs the server may read it. SQLite gives the -wal and -shm files it
# creates the same mode as the database file.
_PRIVATE_FILE_MODE = 0o600
_PRIVATE_DIR_MODE = 0o700
_SQLITE_SIDE_FILES = ("-wal", "-shm", "-journal")


def utcnow() -> datetime:
    """
    Returns:
        datetime: The current time, timezone-aware in UTC.
    """
    return datetime.now(UTC)


class ScanStatus(StrEnum):
    """
    Lifecycle state of a stored scan.

    Attributes:
        QUEUED (str): Waiting for the runner's execution slot.
        RUNNING (str): Currently executing.
        COMPLETED (str): Finished; findings are stored.
        FAILED (str): Ended with a controlled engine error or a crash.
        CANCELLED (str): Cancelled by the user.
        INTERRUPTED (str): Left ``RUNNING`` by a process that died; recovered on
            the next startup.
    """

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    INTERRUPTED = "interrupted"


TERMINAL_STATUSES: frozenset[ScanStatus] = frozenset(
    {
        ScanStatus.COMPLETED,
        ScanStatus.FAILED,
        ScanStatus.CANCELLED,
        ScanStatus.INTERRUPTED,
    }
)


class User(SQLModel, table=True):
    """
    The single account (first-run setup creates it).

    Attributes:
        id (int | None): Primary key.
        username (str): Unique, indexed login name.
        password_hash (str): Argon2 hash.
        created_at (datetime): When the account was created (UTC).
        updated_at (datetime): When it was last changed, e.g. a password reset.
    """

    __tablename__ = "user"

    id: int | None = Field(default=None, primary_key=True)
    username: str = Field(unique=True, index=True)
    password_hash: str
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


class Scan(SQLModel, table=True):
    """
    One scan request and its result metadata.

    Attributes:
        id (int | None): Primary key.
        target (str): The requested target URL.
        mode (str): ``"passive"`` or ``"active"``.
        scope (str): ``"host"`` or ``"subdomains"``.
        options (dict[str, Any]): The extra overrides from the request
            (``max_pages``, ``delay_ms``, ``follow_robots``, ``fail_on``,
            ``disabled_checks``).
        status (ScanStatus): Lifecycle state; stored as its string value in a
            plain, indexed ``String`` column.
        authorized_by (str | None): Active-Mode attestation.
        tool_version (str | None): AWSS version that ran the scan.
        error (str | None): Failure message, when ``status`` is ``FAILED`` /
            ``INTERRUPTED``.
        created_at (datetime): When the request was queued (indexed).
        started_at (datetime | None): When execution began.
        finished_at (datetime | None): When execution ended.
        pages_scanned (int): Pages the crawler fetched.
        counts (dict[str, int]): Finding count per severity name.
        check_errors (list[dict[str, Any]]): Serialised
            :class:`~webvigil.core.result.CheckError` entries.
        warnings (list[str]): Scan warnings.
        technologies (list[dict[str, Any]]): Detected-technology inventory
            (spec 004, RF-17); empty for pre-004 scans.
        host_inventory (list[dict[str, Any]]): Bounded hosts observed in fetched content;
            empty for scans created before migration 0004.
    """

    __tablename__ = "scan"

    id: int | None = Field(default=None, primary_key=True)
    target: str
    mode: str
    scope: str
    options: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON))
    status: ScanStatus = Field(
        default=ScanStatus.QUEUED,
        sa_column=Column("status", String, index=True, nullable=False),
    )
    authorized_by: str | None = None
    tool_version: str | None = None
    error: str | None = None
    created_at: datetime = Field(default_factory=utcnow, index=True)
    started_at: datetime | None = None
    finished_at: datetime | None = None
    pages_scanned: int = 0
    counts: dict[str, int] = Field(default_factory=dict, sa_column=Column(JSON))
    check_errors: list[dict[str, Any]] = Field(default_factory=list, sa_column=Column(JSON))
    warnings: list[str] = Field(default_factory=list, sa_column=Column(JSON))
    technologies: list[dict[str, Any]] = Field(default_factory=list, sa_column=Column(JSON))
    host_inventory: list[dict[str, Any]] = Field(default_factory=list, sa_column=Column(JSON))


class Finding(SQLModel, table=True):
    """
    One stored finding, belonging to a :class:`Scan`.

    Attributes:
        id (int | None): Primary key.
        scan_id (int): Owning scan; ``ON DELETE CASCADE``.
        check_id (str): The check that produced it.
        severity (int): The :class:`~webvigil.core.findings.Severity` integer
            value.
        confidence (int): The :class:`~webvigil.core.findings.Confidence`
            integer value.
        title (str): One-line summary.
        description (str): Full explanation.
        location (dict[str, Any]): Serialised
            :class:`~webvigil.core.findings.Location`.
        remediation (str): How to fix it.
        evidence (list[dict[str, Any]]): Serialised evidence items.
        cwe (list[int]): CWE ids.
        references (list[str]): Further-reading URLs.
        fingerprint (str): Stable dedup identity.
    """

    __tablename__ = "finding"

    id: int | None = Field(default=None, primary_key=True)
    scan_id: int = Field(foreign_key="scan.id", index=True, ondelete="CASCADE")
    check_id: str
    severity: int
    confidence: int
    title: str
    description: str
    location: dict[str, Any] = Field(sa_column=Column(JSON))
    remediation: str
    evidence: list[dict[str, Any]] = Field(default_factory=list, sa_column=Column(JSON))
    cwe: list[int] = Field(default_factory=list, sa_column=Column(JSON))
    references: list[str] = Field(default_factory=list, sa_column=Column(JSON))
    fingerprint: str


class Setting(SQLModel, table=True):
    """
    A single key/value row for process-wide settings (currently just the session secret).

    Attributes:
        key (str): Setting name (primary key).
        value (str): Its string value.
    """

    __tablename__ = "setting"

    key: str = Field(primary_key=True)
    value: str


class SuppressionEvent(SQLModel, table=True):
    """
    One append-only suppression action on a finding (spec 028, P0.3).

    The original scan result stays immutable: a suppression or unsuppression is a new row, and
    the monotonic ``id`` is the deterministic order key — effective state is the ``action`` of
    the highest-``id`` event in a finding's pool (single-scope events on it plus global events
    on its fingerprint). There are no UPDATE or DELETE paths; the write is a plain
    ``session.add`` in the route, and the ``ON DELETE SET NULL`` references let a global event
    and the whole history survive a scan deletion.

    Attributes:
        id (int | None): Primary key; the order key for precedence.
        action (str): ``"suppress"`` or ``"unsuppress"``.
        scope (str): ``"single"`` (one finding) or ``"global"`` (every finding with a
            fingerprint).
        scan_id (int | None): Owning scan for a single-scope event; ``NULL`` for global.
        finding_id (int | None): Target finding for a single-scope event; ``NULL`` for global.
        fingerprint (str | None): 16-hex identity, set only for a global event.
        reason (str | None): Free-text rationale, bounded at the API boundary.
        username (str): The account that recorded the event.
        created_at (datetime): When it was recorded (UTC, indexed).
    """

    __tablename__ = "suppression_event"
    __table_args__ = (
        CheckConstraint("action IN ('suppress','unsuppress')"),
        CheckConstraint("scope IN ('single','global')"),
        CheckConstraint("fingerprint IS NULL OR length(fingerprint) = 16"),
        CheckConstraint(
            "(scope='single' AND fingerprint IS NULL) OR "
            "(scope='global' AND fingerprint IS NOT NULL AND finding_id IS NULL "
            "AND scan_id IS NULL)"
        ),
        Index("ix_suppression_event_finding", "finding_id"),
        Index("ix_suppression_event_fingerprint", "fingerprint"),
        Index("ix_suppression_event_created_at", "created_at"),
    )

    id: int | None = Field(default=None, primary_key=True)
    action: str
    scope: str
    scan_id: int | None = Field(default=None, foreign_key="scan.id", ondelete="SET NULL")
    finding_id: int | None = Field(default=None, foreign_key="finding.id", ondelete="SET NULL")
    fingerprint: str | None = None
    reason: str | None = Field(default=None, sa_column=Column("reason", Text, nullable=True))
    username: str
    created_at: datetime = Field(default_factory=utcnow)


def secure_database_files(path: Path) -> None:
    """
    Create the database file readable by its owner only, and tighten the files already there.

    A new database is created empty with mode ``0600`` (its parent directory, when created here,
    with ``0700``) before SQLite opens it, so it is never readable by others, not even for a
    moment. An existing database, and the ``-wal``, ``-shm`` and ``-journal`` files beside it, are
    set to ``0600``, which fixes one created by an earlier version under the default umask. On
    Windows ``chmod`` only toggles the read-only flag, and the file keeps the folder's ACL.

    Args:
        path (Path): The SQLite database file.
    """
    if not path.parent.exists():
        path.parent.mkdir(mode=_PRIVATE_DIR_MODE, parents=True, exist_ok=True)
    if not path.exists():
        os.close(os.open(path, os.O_CREAT | os.O_WRONLY, _PRIVATE_FILE_MODE))
    for candidate in (path, *(path.with_name(path.name + side) for side in _SQLITE_SIDE_FILES)):
        if candidate.exists():
            candidate.chmod(_PRIVATE_FILE_MODE)


def make_engine(config: WebConfig) -> Engine:
    """
    Create the SQLite engine, enabling WAL and foreign-key enforcement per connection.

    Args:
        config (WebConfig): Supplies ``database_path``; the parent directory is
            created if needed.

    Returns:
        Engine: The configured SQLAlchemy engine.
    """
    path = config.database_path
    secure_database_files(path)
    # hide_parameters: an error names the statement, never its values (finding text, a password
    # hash), wherever it is raised or logged (spec 025, ADR-5).
    engine = create_engine(
        f"sqlite:///{path}",
        connect_args={"check_same_thread": False},
        hide_parameters=True,
    )

    @event.listens_for(engine, "connect")
    def _set_pragmas(dbapi_connection: Any, _record: Any) -> None:
        """Enable WAL journalling and foreign-key enforcement on every new connection."""
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    return engine


@contextmanager
def session_scope(engine: Engine) -> Iterator[Session]:
    """
    A transactional session context.

    Args:
        engine (Engine): The DB engine.

    Yields:
        Session: A session that commits on a clean exit and rolls back on any
            exception.
    """
    with Session(engine) as session:
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise


def run_alembic_upgrade(config: WebConfig) -> None:
    """
    Run ``alembic upgrade head`` against the configured database.

    The migration may be what creates the database, so the file is created private first.

    Args:
        config (WebConfig): Supplies ``database_path``.
    """
    secure_database_files(config.database_path)
    from alembic import command
    from alembic.config import Config as AlembicConfig

    alembic_cfg = AlembicConfig()
    alembic_cfg.set_main_option("script_location", str(_MIGRATIONS_DIR))
    alembic_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{config.database_path}")
    command.upgrade(alembic_cfg, "head")
