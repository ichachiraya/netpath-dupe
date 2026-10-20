"""initial schema: runs and hops

Revision ID: 0001
Revises:
Create Date: 2026-10-20
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "runs",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("dst", sa.Text, nullable=False),
        sa.Column("dst_input", sa.Text, nullable=False),
        sa.Column("port", sa.Integer, nullable=False),
        sa.Column("src", sa.Text, nullable=False),
        sa.Column("flows", sa.Integer, nullable=False),
        sa.Column("probes_per_hop", sa.Integer, nullable=True),
        sa.Column("max_ttl", sa.Integer, nullable=True),
        sa.Column("reached", sa.Boolean, nullable=False),
        sa.Column("raw_json", sa.Text, nullable=False),
    )
    op.create_index("ix_runs_dst_port_started_at", "runs", ["dst", "port", "started_at"])

    op.create_table(
        "hops",
        sa.Column("run_id", sa.Integer, sa.ForeignKey("runs.id"), primary_key=True),
        sa.Column("sport", sa.Integer, primary_key=True),
        sa.Column("ttl", sa.Integer, primary_key=True),
        sa.Column("responder_ip", sa.Text, nullable=True),
        sa.Column("rtt_min_ms", sa.Float, nullable=True),
        sa.Column("rtt_avg_ms", sa.Float, nullable=True),
        sa.Column("rtt_max_ms", sa.Float, nullable=True),
        sa.Column("loss_pct", sa.Float, nullable=False),
        sa.Column("likely_rate_limited", sa.Boolean, nullable=False),
    )
    op.create_index("ix_hops_run_id", "hops", ["run_id"])
    op.create_index("ix_hops_responder_ip", "hops", ["responder_ip"])


def downgrade() -> None:
    op.drop_index("ix_hops_responder_ip", table_name="hops")
    op.drop_index("ix_hops_run_id", table_name="hops")
    op.drop_table("hops")
    op.drop_index("ix_runs_dst_port_started_at", table_name="runs")
    op.drop_table("runs")
