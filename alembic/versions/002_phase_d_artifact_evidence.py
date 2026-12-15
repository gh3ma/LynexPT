"""Phase D — raw artifact and evidence hardening.

Additive only. Every existing row is preserved; all new columns are nullable
or carry a server default.

Revision ID: 002_phase_d
Revises: 001_phase_a
"""

import sqlalchemy as sa

from alembic import op

revision = "002_phase_d"
down_revision = "001_phase_a"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # --- raw_artifacts: retention + truncation metadata ---
    with op.batch_alter_table("raw_artifacts") as batch:
        batch.add_column(sa.Column("retention_days", sa.Integer(), nullable=True))
        batch.add_column(
            sa.Column("truncated", sa.Boolean(), nullable=True, server_default=sa.false())
        )
        batch.add_column(sa.Column("original_size_bytes", sa.Integer(), nullable=True))

    # --- evidence: artifact references, redaction and validation state ---
    with op.batch_alter_table("evidence") as batch:
        batch.add_column(sa.Column("artifact_id", sa.Integer(), nullable=True))
        batch.add_column(sa.Column("artifact_offset", sa.Integer(), nullable=True))
        batch.add_column(sa.Column("artifact_length", sa.Integer(), nullable=True))
        batch.add_column(
            sa.Column("redacted", sa.Boolean(), nullable=True, server_default=sa.true())
        )
        batch.add_column(
            sa.Column("truncated", sa.Boolean(), nullable=True, server_default=sa.false())
        )
        batch.add_column(sa.Column("original_size", sa.Integer(), nullable=True))
        batch.add_column(
            sa.Column("validated", sa.Boolean(), nullable=True, server_default=sa.false())
        )
        batch.create_foreign_key(
            "fk_evidence_artifact_id", "raw_artifacts", ["artifact_id"], ["id"]
        )


def downgrade() -> None:
    with op.batch_alter_table("evidence") as batch:
        batch.drop_constraint("fk_evidence_artifact_id", type_="foreignkey")
        batch.drop_column("validated")
        batch.drop_column("original_size")
        batch.drop_column("truncated")
        batch.drop_column("redacted")
        batch.drop_column("artifact_length")
        batch.drop_column("artifact_offset")
        batch.drop_column("artifact_id")

    with op.batch_alter_table("raw_artifacts") as batch:
        batch.drop_column("original_size_bytes")
        batch.drop_column("truncated")
        batch.drop_column("retention_days")
