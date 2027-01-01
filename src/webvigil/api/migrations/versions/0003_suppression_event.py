"""add suppression_event (spec 028, P0.3 false positive suppression)

Append-only event table: the original scan result stays immutable; a suppression or
unsuppression is a new row, and its monotonic ``id`` is the deterministic order key.

``ON DELETE SET NULL`` on the scan/finding references lets global events and the whole
history survive scan deletion. The single-scope CHECK is intentionally not a strict
composite (refs NOT NULL): SQLite re-runs table CHECKs on the ``ON DELETE SET NULL``
path, which would abort ``DELETE FROM scan``. Disjointness of the two scopes is
enforced by the API write path instead (single events are always written with both
references set).

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-09

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | Sequence[str] | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "suppression_event",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("action", sa.String(length=16), nullable=False),
        sa.Column("scope", sa.String(length=8), nullable=False),
        sa.Column("scan_id", sa.Integer(), nullable=True),
        sa.Column("finding_id", sa.Integer(), nullable=True),
        sa.Column("fingerprint", sa.String(length=16), nullable=True),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scan.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["finding_id"], ["finding.id"], ondelete="SET NULL"),
        sa.CheckConstraint("action IN ('suppress', 'unsuppress')"),
        sa.CheckConstraint("scope IN ('single', 'global')"),
        sa.CheckConstraint("fingerprint IS NULL OR length(fingerprint) = 16"),
        sa.CheckConstraint(
            "(scope = 'single' AND fingerprint IS NULL) "
            "OR (scope = 'global' AND fingerprint IS NOT NULL "
            "AND finding_id IS NULL AND scan_id IS NULL)"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("suppression_event", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_suppression_event_finding"), ["finding_id"], unique=False
        )
        batch_op.create_index(
            batch_op.f("ix_suppression_event_fingerprint"), ["fingerprint"], unique=False
        )
        batch_op.create_index(
            batch_op.f("ix_suppression_event_created_at"), ["created_at"], unique=False
        )


def downgrade() -> None:
    with op.batch_alter_table("suppression_event", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_suppression_event_fingerprint"))
        batch_op.drop_index(batch_op.f("ix_suppression_event_finding"))
        batch_op.drop_index(batch_op.f("ix_suppression_event_created_at"))

    op.drop_table("suppression_event")
