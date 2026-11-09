"""full discovery: requests table, port map on targets

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-09
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("targets", sa.Column("port_map", sa.Text, nullable=True))
    op.add_column("targets", sa.Column("port_map_run_id", sa.Integer, nullable=True))
    op.add_column("targets", sa.Column("port_map_at", sa.DateTime(timezone=True), nullable=True))
    op.create_table(
        "discovery_requests",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("host", sa.Text, nullable=False),
        sa.Column("port", sa.Integer, nullable=False),
        sa.Column("target_id", sa.Integer, nullable=True),
        sa.Column("status", sa.Text, nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("dst_ip", sa.Text, nullable=True),
        sa.Column("run_id", sa.Integer, nullable=True),
        sa.Column("message", sa.Text, nullable=True),
    )
    op.create_index("ix_discovery_requests_status", "discovery_requests", ["status"])


def downgrade() -> None:
    op.drop_index("ix_discovery_requests_status", table_name="discovery_requests")
    op.drop_table("discovery_requests")
    with op.batch_alter_table("targets") as batch:
        batch.drop_column("port_map_at")
        batch.drop_column("port_map_run_id")
        batch.drop_column("port_map")
