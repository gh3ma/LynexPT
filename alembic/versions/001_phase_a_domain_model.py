"""Phase A: Domain Model Correction

Add Observation and RawArtifact tables.
Add nb_occurrences, original_finding_id to findings table.
All changes are additive — existing data is preserved.

Revision ID: 001_phase_a
"""

import sqlalchemy as sa

from alembic import op

revision = "001_phase_a"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "observations",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("scan_id", sa.Integer(), nullable=False),
        sa.Column("asset_id", sa.Integer(), nullable=True),
        sa.Column("service_id", sa.Integer(), nullable=True),
        sa.Column("endpoint_id", sa.Integer(), nullable=True),
        sa.Column("tool", sa.String(100), nullable=False),
        sa.Column("observation_type", sa.String(50), nullable=False),
        sa.Column("title", sa.String(512), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("confidence", sa.String(20), server_default="high", nullable=True),
        sa.Column("raw_reference", sa.Text(), nullable=True),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"]),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"]),
        sa.ForeignKeyConstraint(["service_id"], ["services.id"]),
        sa.ForeignKeyConstraint(["endpoint_id"], ["endpoints.id"]),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "raw_artifacts",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("scan_id", sa.Integer(), nullable=False),
        sa.Column("tool", sa.String(100), nullable=False),
        sa.Column("artifact_format", sa.String(20), nullable=False),
        sa.Column("file_path", sa.String(1024), nullable=True),
        sa.Column("sha256", sa.String(64), nullable=True),
        sa.Column("size_bytes", sa.Integer(), nullable=True),
        sa.Column("target", sa.String(512), nullable=True),
        sa.Column("command", sa.Text(), nullable=True),
        sa.Column("exit_code", sa.Integer(), nullable=True),
        sa.Column("execution_time", sa.Float(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"]),
        sa.PrimaryKeyConstraint("id"),
    )

    # Add new columns to findings (additive — existing rows keep their data)
    with op.batch_alter_table("findings") as batch_op:
        batch_op.add_column(
            sa.Column("nb_occurrences", sa.Integer(), server_default="1", nullable=True)
        )
        batch_op.add_column(sa.Column("original_finding_id", sa.Integer(), nullable=True))


def downgrade() -> None:
    op.drop_table("raw_artifacts")
    op.drop_table("observations")
    with op.batch_alter_table("findings") as batch_op:
        batch_op.drop_column("original_finding_id")
        batch_op.drop_column("nb_occurrences")
