"""capture deletion tombstones, gaps and lease reconciliation (ADR-049, IMP-AGT-02)

Revision ID: monagt0002
Revises: monagt0001
Create Date: 2026-12-17
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "monagt0002"
down_revision: str | None = "monagt0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

POLICY = (
    "(nullif(current_setting('app.tenant_id', true), '') IS NULL OR "
    "tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)"
)
NEW_TABLES = ("capture_deletions", "capture_gaps")


def upgrade() -> None:
    op.add_column(
        "capture_leases",
        sa.Column("reconciled_at", sa.DateTime(timezone=True), nullable=True),
    )

    op.create_table(
        "capture_deletions",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("lease_id", sa.UUID(), nullable=False),
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("device_id", sa.UUID(), nullable=False),
        sa.Column("slot_index", sa.Integer(), nullable=False),
        sa.Column("client_id", sa.UUID(), nullable=False),
        sa.Column("screenshot_id", sa.UUID(), nullable=True),
        sa.Column("slot_time", sa.DateTime(timezone=True), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("request_source", sa.String(length=16), nullable=False),
        sa.Column("signature", sa.Text(), nullable=False),
        sa.Column("blob_confirmed_deleted", sa.Boolean(), nullable=False),
        sa.Column("embedding_confirmed_deleted", sa.Boolean(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("created_by", sa.UUID(), nullable=True),
        sa.Column("updated_by", sa.UUID(), nullable=True),
        sa.CheckConstraint(
            "request_source IN ('AGENT','WEB')", name="ck_capture_deletion_source"
        ),
        sa.ForeignKeyConstraint(
            ["lease_id"],
            ["capture_leases.id"],
            name=op.f("fk_capture_deletions_lease_id_capture_leases"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_capture_deletions")),
        sa.UniqueConstraint(
            "tenant_id", "lease_id", "slot_index", name="uq_capture_deletion_slot"
        ),
        sa.UniqueConstraint(
            "tenant_id", "device_id", "client_id", name="uq_capture_deletion_client"
        ),
    )
    op.create_index(
        op.f("ix_capture_deletions_tenant_id"), "capture_deletions", ["tenant_id"], unique=False
    )
    op.create_index(
        "ix_capture_deletions_user",
        "capture_deletions",
        ["tenant_id", "user_id", "slot_time"],
        unique=False,
    )

    op.create_table(
        "capture_gaps",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("lease_id", sa.UUID(), nullable=False),
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("device_id", sa.UUID(), nullable=False),
        sa.Column("slot_index", sa.Integer(), nullable=False),
        sa.Column("slot_time", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reason", sa.String(length=32), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("created_by", sa.UUID(), nullable=True),
        sa.Column("updated_by", sa.UUID(), nullable=True),
        sa.ForeignKeyConstraint(
            ["lease_id"],
            ["capture_leases.id"],
            name=op.f("fk_capture_gaps_lease_id_capture_leases"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_capture_gaps")),
        sa.UniqueConstraint("tenant_id", "lease_id", "slot_index", name="uq_capture_gap_slot"),
    )
    op.create_index(
        op.f("ix_capture_gaps_tenant_id"), "capture_gaps", ["tenant_id"], unique=False
    )
    op.create_index(
        "ix_capture_gaps_user",
        "capture_gaps",
        ["tenant_id", "user_id", "slot_time"],
        unique=False,
    )
    op.create_index(
        "ix_capture_gaps_lease",
        "capture_gaps",
        ["tenant_id", "lease_id", "slot_time"],
        unique=False,
    )

    for table in NEW_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {table} "
            f"USING ({POLICY}) WITH CHECK ({POLICY})"
        )


def downgrade() -> None:
    for table in reversed(NEW_TABLES):
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {table}")
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_capture_gaps_lease", table_name="capture_gaps")
    op.drop_index("ix_capture_gaps_user", table_name="capture_gaps")
    op.drop_index(op.f("ix_capture_gaps_tenant_id"), table_name="capture_gaps")
    op.drop_table("capture_gaps")
    op.drop_index("ix_capture_deletions_user", table_name="capture_deletions")
    op.drop_index(op.f("ix_capture_deletions_tenant_id"), table_name="capture_deletions")
    op.drop_table("capture_deletions")
    op.drop_column("capture_leases", "reconciled_at")
