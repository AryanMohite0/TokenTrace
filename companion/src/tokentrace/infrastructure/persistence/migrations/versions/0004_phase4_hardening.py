"""Phase 4 hardening schema (candidate provenance table, indexes, expiration triggers).

Revision ID: 0004_phase4_hardening
Revises: 0003_phase4_correlations
Create Date: 2026-12-06
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0004_phase4_hardening"
down_revision = "0003_phase4_correlations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "ix_browser_observations_occurred_at_event_id",
        "browser_observations",
        ["occurred_at", "event_id"],
    )
    op.create_index(
        "ix_network_observations_occurred_at_event_id",
        "network_observations",
        ["occurred_at", "event_id"],
    )

    with op.batch_alter_table("exposure_correlations") as batch_op:
        batch_op.add_column(
            sa.Column("evidence_status", sa.String(length=32), nullable=False, server_default="active")
        )
        batch_op.add_column(
            sa.Column("candidates_truncated", sa.Boolean(), nullable=False, server_default="0")
        )
        batch_op.add_column(
            sa.Column("candidate_run_ids", sa.Text(), nullable=False, server_default="[]")
        )
    op.create_index(
        "ix_exposure_correlations_evidence_status",
        "exposure_correlations",
        ["evidence_status"],
    )

    op.create_table(
        "exposure_correlation_candidates",
        sa.Column("candidate_id", sa.String(length=36), nullable=False),
        sa.Column("correlation_id", sa.String(length=36), nullable=False),
        sa.Column("zeek_run_id", sa.String(length=64), nullable=False),
        sa.Column("network_observation_id", sa.String(length=36), nullable=False),
        sa.Column("zeek_uid", sa.String(length=64), nullable=True),
        sa.Column("capture_scope", sa.String(length=64), nullable=False),
        sa.Column("matched_signals", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(["correlation_id"], ["exposure_correlations.correlation_id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["zeek_run_id"], ["zeek_runs.run_id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["network_observation_id"], ["network_observations.event_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("candidate_id"),
        sa.UniqueConstraint("correlation_id", "network_observation_id", name="uq_ecc_corr_net"),
    )
    op.create_index("ix_ecc_correlation_id", "exposure_correlation_candidates", ["correlation_id"])
    op.create_index("ix_ecc_zeek_run_id", "exposure_correlation_candidates", ["zeek_run_id"])
    op.create_index("ix_ecc_network_obs_id", "exposure_correlation_candidates", ["network_observation_id"])

    op.execute(
        """
        CREATE TRIGGER IF NOT EXISTS trg_network_observations_before_delete
        BEFORE DELETE ON network_observations
        BEGIN
            UPDATE exposure_correlations
            SET
                outcome = CASE
                    WHEN outcome IN ('correlated', 'ambiguous', 'insufficient_evidence')
                    THEN 'network_telemetry_unavailable'
                    ELSE outcome
                END,
                evidence_status = 'source_expired',
                zeek_run_id = NULL,
                candidate_count = 0,
                candidates_truncated = 0,
                candidate_run_ids = '[]',
                candidate_zeek_uids = '[]',
                candidate_network_event_ids = '[]',
                unavailable_fields = '["expired_network_observations"]',
                explanation = 'Supporting Zeek network observations expired or were deleted.'
            WHERE correlation_id IN (
                SELECT DISTINCT correlation_id
                FROM exposure_correlation_candidates
                WHERE network_observation_id = OLD.event_id
            );
            DELETE FROM exposure_correlation_candidates
            WHERE correlation_id IN (
                SELECT correlation_id
                FROM exposure_correlations
                WHERE evidence_status = 'source_expired' AND candidate_count = 0
            );
        END;
        """
    )

    op.execute(
        """
        CREATE TRIGGER IF NOT EXISTS trg_zeek_runs_before_delete
        BEFORE DELETE ON zeek_runs
        BEGIN
            UPDATE exposure_correlations
            SET
                outcome = CASE
                    WHEN outcome IN ('correlated', 'ambiguous', 'insufficient_evidence')
                    THEN 'network_telemetry_unavailable'
                    ELSE outcome
                END,
                evidence_status = 'source_expired',
                zeek_run_id = NULL,
                candidate_count = 0,
                candidates_truncated = 0,
                candidate_run_ids = '[]',
                candidate_zeek_uids = '[]',
                candidate_network_event_ids = '[]',
                unavailable_fields = '["expired_zeek_run"]',
                explanation = 'Supporting Zeek run and network observations were deleted or pruned.'
            WHERE zeek_run_id = OLD.run_id
               OR correlation_id IN (
                   SELECT DISTINCT correlation_id
                   FROM exposure_correlation_candidates
                   WHERE zeek_run_id = OLD.run_id
               );
            DELETE FROM exposure_correlation_candidates
            WHERE zeek_run_id = OLD.run_id
               OR correlation_id IN (
                   SELECT correlation_id
                   FROM exposure_correlations
                   WHERE evidence_status = 'source_expired' AND candidate_count = 0
               );
        END;
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_zeek_runs_before_delete;")
    op.execute("DROP TRIGGER IF EXISTS trg_network_observations_before_delete;")
    op.drop_index("ix_ecc_network_obs_id", table_name="exposure_correlation_candidates")
    op.drop_index("ix_ecc_zeek_run_id", table_name="exposure_correlation_candidates")
    op.drop_index("ix_ecc_correlation_id", table_name="exposure_correlation_candidates")
    op.drop_table("exposure_correlation_candidates")
    op.drop_index("ix_exposure_correlations_evidence_status", table_name="exposure_correlations")
    with op.batch_alter_table("exposure_correlations") as batch_op:
        batch_op.drop_column("candidate_run_ids")
        batch_op.drop_column("candidates_truncated")
        batch_op.drop_column("evidence_status")
    op.drop_index("ix_network_observations_occurred_at_event_id", table_name="network_observations")
    op.drop_index("ix_browser_observations_occurred_at_event_id", table_name="browser_observations")
