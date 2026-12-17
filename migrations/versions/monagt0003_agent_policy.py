"""Device agent version, heartbeat and trust-tier visibility (ADR-049, IMP-AGT-04)

Revision ID: monagt0003
Revises: monagt0002
Create Date: 2026-12-17
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "monagt0003"
down_revision: str | None = "monagt0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("devices", sa.Column("agent_version", sa.String(length=32), nullable=True))
    op.add_column(
        "devices",
        sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column("devices", sa.Column("policy_state", sa.String(length=24), nullable=True))
    op.add_column(
        "devices",
        sa.Column("policy_checked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "devices",
        sa.Column(
            "trust_level",
            sa.String(length=16),
            nullable=False,
            server_default="STANDARD",
        ),
    )
    op.create_check_constraint(
        "ck_device_trust_level",
        "devices",
        "trust_level IN ('STANDARD','MANAGED')",
    )


def downgrade() -> None:
    op.drop_constraint("ck_device_trust_level", "devices", type_="check")
    op.drop_column("devices", "trust_level")
    op.drop_column("devices", "policy_checked_at")
    op.drop_column("devices", "policy_state")
    op.drop_column("devices", "last_heartbeat_at")
    op.drop_column("devices", "agent_version")
