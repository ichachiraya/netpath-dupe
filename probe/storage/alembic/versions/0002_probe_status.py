"""runs.probe_status

Revision ID: 0002
Revises: 0001
Create Date: 2026-10-21
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # server_default fills existing rows, which all came from runs that
    # actually probed.
    op.add_column("runs", sa.Column("probe_status", sa.Text, nullable=False, server_default="ok"))


def downgrade() -> None:
    with op.batch_alter_table("runs") as batch:
        batch.drop_column("probe_status")
