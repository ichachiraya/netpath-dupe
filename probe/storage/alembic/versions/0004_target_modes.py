"""targets: discovery mode and flow counts; index runs by started_at

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-09
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Existing targets become Quick, the new default (docs/multipath-design.md).
    op.add_column("targets", sa.Column("mode", sa.Text, nullable=False, server_default="quick"))
    op.add_column("targets", sa.Column("max_flows", sa.Integer, nullable=True))
    op.add_column("targets", sa.Column("flows", sa.Integer, nullable=True))
    # Retention prunes by age across all targets.
    op.create_index("ix_runs_started_at", "runs", ["started_at"])


def downgrade() -> None:
    op.drop_index("ix_runs_started_at", table_name="runs")
    with op.batch_alter_table("targets") as batch:
        batch.drop_column("flows")
        batch.drop_column("max_flows")
        batch.drop_column("mode")
