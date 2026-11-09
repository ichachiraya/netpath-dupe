"""targets table; index runs by (dst_input, port)

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-09
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "targets",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("host", sa.Text, nullable=False),
        sa.Column("port", sa.Integer, nullable=False),
        sa.Column("name", sa.Text, nullable=True),
        sa.Column("enabled", sa.Boolean, nullable=False),
        sa.Column("interval_s", sa.Integer, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("host", "port", name="uq_targets_host_port"),
    )
    # A target's runs are looked up by the host as asked + port.
    op.create_index("ix_runs_dst_input_port_started_at", "runs", ["dst_input", "port", "started_at"])


def downgrade() -> None:
    op.drop_index("ix_runs_dst_input_port_started_at", table_name="runs")
    op.drop_table("targets")
