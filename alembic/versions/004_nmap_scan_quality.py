"""Nmap scan-quality warnings.

Adds a nullable column to scan_stages for scan-quality concerns — output
patterns consistent with TCP interception, for example. Distinct from `error`:
the stage succeeded, but its results may not be trustworthy.

Additive only; no existing data is modified.

Revision ID: 004_nmap_quality
Revises: 003_phase_e
"""

import sqlalchemy as sa

from alembic import op

revision = "004_nmap_quality"
down_revision = "003_phase_e"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("scan_stages") as batch:
        batch.add_column(sa.Column("quality_warning", sa.Text(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("scan_stages") as batch:
        batch.drop_column("quality_warning")
