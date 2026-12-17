"""capture leases, signed receipts and screenshot verification state (ADR-049)

Revision ID: monagt0001
Revises: monrls0001
Create Date: 2026-12-17
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "monagt0001"
down_revision: str | None = "monrls0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

POLICY = (
    "(nullif(current_setting('app.tenant_id', true), '') IS NULL OR "
    "tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)"
)
NEW_TABLES = ("capture_leases", "capture_receipts")


def upgrade() -> None:
    op.create_table(
        "capture_leases",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("device_id", sa.UUID(), nullable=False),
        sa.Column("seed", sa.String(length=64), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("min_interval_seconds", sa.Integer(), nullable=False),
        sa.Column("max_interval_seconds", sa.Integer(), nullable=False),
        sa.Column("max_slots", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("chain_head_hash", sa.String(length=64), nullable=False),
        sa.Column("receipt_count", sa.Integer(), nullable=False),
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
            "status IN ('ACTIVE','CLOSED')", name="ck_capture_lease_status"
        ),
        sa.CheckConstraint("max_slots > 0", name="ck_capture_lease_slots"),
        sa.ForeignKeyConstraint(
            ["device_id"],
            ["devices.id"],
            name=op.f("fk_capture_leases_device_id_devices"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_capture_leases")),
    )
    op.create_index(
        op.f("ix_capture_leases_tenant_id"), "capture_leases", ["tenant_id"], unique=False
    )
    op.create_index(
        "ix_capture_leases_device",
        "capture_leases",
        ["tenant_id", "device_id", "status"],
        unique=False,
    )
    op.create_index(
        "ux_capture_lease_active_device",
        "capture_leases",
        ["tenant_id", "device_id"],
        unique=True,
        postgresql_where=sa.text("status = 'ACTIVE'"),
    )

    op.create_table(
        "capture_receipts",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("lease_id", sa.UUID(), nullable=False),
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("device_id", sa.UUID(), nullable=False),
        sa.Column("slot_index", sa.Integer(), nullable=False),
        sa.Column("client_capture_id", sa.UUID(), nullable=False),
        sa.Column("screenshot_id", sa.UUID(), nullable=True),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("receipt_hash", sa.String(length=64), nullable=False),
        sa.Column("signature", sa.Text(), nullable=False),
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
            name=op.f("fk_capture_receipts_lease_id_capture_leases"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_capture_receipts")),
        sa.UniqueConstraint(
            "tenant_id", "lease_id", "slot_index", name="uq_capture_receipt_slot"
        ),
        sa.UniqueConstraint(
            "tenant_id", "device_id", "client_capture_id", name="uq_capture_receipt_client"
        ),
        sa.UniqueConstraint("tenant_id", "receipt_hash", name="uq_capture_receipt_hash"),
    )
    op.create_index(
        op.f("ix_capture_receipts_tenant_id"), "capture_receipts", ["tenant_id"], unique=False
    )
    op.create_index(
        "ix_capture_receipts_lease",
        "capture_receipts",
        ["tenant_id", "lease_id", "slot_index"],
        unique=False,
    )

    for table in NEW_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {table} "
            f"USING ({POLICY}) WITH CHECK ({POLICY})"
        )

    op.add_column(
        "screenshots",
        sa.Column(
            "verification_state",
            sa.String(length=24),
            server_default="LEGACY_UNVERIFIED",
            nullable=False,
        ),
    )
    op.add_column("screenshots", sa.Column("lease_id", sa.UUID(), nullable=True))
    op.add_column("screenshots", sa.Column("slot_index", sa.Integer(), nullable=True))
    op.add_column("screenshots", sa.Column("client_capture_id", sa.UUID(), nullable=True))
    op.create_check_constraint(
        "ck_shot_verification_state",
        "screenshots",
        "verification_state IN ('VERIFIED','LEGACY_UNVERIFIED')",
    )


def downgrade() -> None:
    op.drop_constraint("ck_shot_verification_state", "screenshots", type_="check")
    op.drop_column("screenshots", "client_capture_id")
    op.drop_column("screenshots", "slot_index")
    op.drop_column("screenshots", "lease_id")
    op.drop_column("screenshots", "verification_state")
    for table in reversed(NEW_TABLES):
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {table}")
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_capture_receipts_lease", table_name="capture_receipts")
    op.drop_index(op.f("ix_capture_receipts_tenant_id"), table_name="capture_receipts")
    op.drop_table("capture_receipts")
    op.drop_index("ux_capture_lease_active_device", table_name="capture_leases")
    op.drop_index("ix_capture_leases_device", table_name="capture_leases")
    op.drop_index(op.f("ix_capture_leases_tenant_id"), table_name="capture_leases")
    op.drop_table("capture_leases")
