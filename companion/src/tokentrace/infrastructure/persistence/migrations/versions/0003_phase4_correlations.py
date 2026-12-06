"""Phase 4 SQLite schema (exposure_correlations).

Revision ID: 0003_phase4_correlations
Revises: 0002_phase3_network_zeek
Create Date: 2026-12-06
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0003_phase4_correlations"
down_revision = "0002_phase3_network_zeek"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "exposure_correlations",
        sa.Column("correlation_id", sa.String(length=36), nullable=False),
        sa.Column("browser_event_id", sa.String(length=36), nullable=False),
        sa.Column("zeek_run_id", sa.String(length=64), nullable=True),
        sa.Column("schema_version", sa.String(length=16), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("outcome", sa.String(length=64), nullable=False),
        sa.Column("capture_scope", sa.String(length=64), nullable=False),
        sa.Column("rule_version", sa.String(length=32), nullable=False),
        sa.Column("time_window_seconds", sa.Integer(), nullable=False),
        sa.Column("matched_signals", sa.Text(), nullable=False),
        sa.Column("unavailable_fields", sa.Text(), nullable=False),
        sa.Column("contradictions", sa.Text(), nullable=False),
        sa.Column("candidate_zeek_uids", sa.Text(), nullable=False),
        sa.Column("candidate_network_event_ids", sa.Text(), nullable=False),
        sa.Column("candidate_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["browser_event_id"], ["browser_observations.event_id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["zeek_run_id"], ["zeek_runs.run_id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("correlation_id"),
        sa.UniqueConstraint("browser_event_id"),
    )
    op.create_index("ix_exposure_correlations_outcome", "exposure_correlations", ["outcome"])
    op.create_index("ix_exposure_correlations_capture_scope", "exposure_correlations", ["capture_scope"])
    op.create_index("ix_exposure_correlations_zeek_run_id", "exposure_correlations", ["zeek_run_id"])
    op.create_index("ix_exposure_correlations_evaluated_at", "exposure_correlations", ["evaluated_at"])


def downgrade() -> None:
    op.drop_index("ix_exposure_correlations_evaluated_at", table_name="exposure_correlations")
    op.drop_index("ix_exposure_correlations_zeek_run_id", table_name="exposure_correlations")
    op.drop_index("ix_exposure_correlations_capture_scope", table_name="exposure_correlations")
    op.drop_index("ix_exposure_correlations_outcome", table_name="exposure_correlations")
    op.drop_table("exposure_correlations")

