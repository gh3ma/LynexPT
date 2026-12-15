"""Phase E — deduplication redesign.

Additive only. Every existing row is preserved and none is rewritten.

Pre-Phase-E findings keep their truncated 16-character fingerprints and get
`fingerprint_algo = NULL`, which excludes them from modern dedupe without
touching historical data.

Deliberately NO unique constraint on `fingerprint`: occurrences of one identity
across scans are separate rows that intentionally share a fingerprint. Identity
is enforced in the application layer over an indexed column.

Revision ID: 003_phase_e
Revises: 002_phase_d
"""

import sqlalchemy as sa

from alembic import op

revision = "003_phase_e"
down_revision = "002_phase_d"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # --- findings: algorithm marker + dedupe indexes ---
    with op.batch_alter_table("findings") as batch:
        batch.add_column(sa.Column("fingerprint_algo", sa.String(32), nullable=True))
    op.create_index("ix_findings_fingerprint_algo", "findings", ["fingerprint_algo"])
    op.create_index("ix_findings_scan_id", "findings", ["scan_id"])
    op.create_index("ix_findings_asset_id", "findings", ["asset_id"])
    op.create_index("ix_findings_tool", "findings", ["tool"])
    op.create_index("ix_findings_original_finding_id", "findings", ["original_finding_id"])
    # Covering index for the canonical-lookup query.
    op.create_index(
        "ix_findings_identity",
        "findings",
        ["target_id", "fingerprint", "fingerprint_algo"],
    )

    # --- services: identity is (asset_id, protocol, port) ---
    op.create_index("ix_services_identity", "services", ["asset_id", "protocol", "port"])
    op.create_index("ix_services_scan_id", "services", ["scan_id"])

    # --- endpoints: canonical URL for identity ---
    with op.batch_alter_table("endpoints") as batch:
        batch.add_column(sa.Column("normalized_url", sa.String(2048), nullable=True))
    op.create_index("ix_endpoints_identity", "endpoints", ["asset_id", "normalized_url"])
    op.create_index("ix_endpoints_scan_id", "endpoints", ["scan_id"])

    # --- observations: semantic identity hash ---
    with op.batch_alter_table("observations") as batch:
        batch.add_column(sa.Column("identity_hash", sa.String(64), nullable=True))
    op.create_index("ix_observations_identity_hash", "observations", ["identity_hash"])
    op.create_index("ix_observations_identity", "observations", ["scan_id", "identity_hash"])

    # --- evidence: content hash for evidence dedupe ---
    with op.batch_alter_table("evidence") as batch:
        batch.add_column(sa.Column("content_hash", sa.String(64), nullable=True))
    op.create_index("ix_evidence_content_hash", "evidence", ["content_hash"])
    op.create_index("ix_evidence_identity", "evidence", ["finding_id", "content_hash"])


def downgrade() -> None:
    op.drop_index("ix_evidence_identity", table_name="evidence")
    op.drop_index("ix_evidence_content_hash", table_name="evidence")
    with op.batch_alter_table("evidence") as batch:
        batch.drop_column("content_hash")

    op.drop_index("ix_observations_identity", table_name="observations")
    op.drop_index("ix_observations_identity_hash", table_name="observations")
    with op.batch_alter_table("observations") as batch:
        batch.drop_column("identity_hash")

    op.drop_index("ix_endpoints_scan_id", table_name="endpoints")
    op.drop_index("ix_endpoints_identity", table_name="endpoints")
    with op.batch_alter_table("endpoints") as batch:
        batch.drop_column("normalized_url")

    op.drop_index("ix_services_scan_id", table_name="services")
    op.drop_index("ix_services_identity", table_name="services")

    op.drop_index("ix_findings_identity", table_name="findings")
    op.drop_index("ix_findings_original_finding_id", table_name="findings")
    op.drop_index("ix_findings_tool", table_name="findings")
    op.drop_index("ix_findings_asset_id", table_name="findings")
    op.drop_index("ix_findings_scan_id", table_name="findings")
    op.drop_index("ix_findings_fingerprint_algo", table_name="findings")
    with op.batch_alter_table("findings") as batch:
        batch.drop_column("fingerprint_algo")
