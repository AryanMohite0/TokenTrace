"""Phase 6 opt-in Gemini analysis persistence table.

Revision ID: 0005_phase6_ai_analyses
Revises: 0004_phase4_hardening
Create Date: 2026-12-06
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0005_phase6_ai_analyses"
down_revision = "0004_phase4_hardening"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ai_analyses",
        sa.Column("analysis_id", sa.String(length=36), nullable=False),
        sa.Column("browser_event_id", sa.String(length=36), nullable=False),
        sa.Column("correlation_id", sa.String(length=36), nullable=True),
        sa.Column("schema_version", sa.String(length=16), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("model_name", sa.String(length=64), nullable=False),
        sa.Column("preview_digest", sa.String(length=64), nullable=False),
        sa.Column("deterministic_outcome", sa.String(length=64), nullable=False),
        sa.Column("evidence_assessment", sa.String(length=64), nullable=False),
        sa.Column("provider_status", sa.String(length=32), nullable=False),
        sa.Column("consent_granted_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("cited_evidence_ids", sa.Text(), nullable=False),
        sa.Column("sanitized_payload", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(["browser_event_id"], ["browser_observations.event_id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["correlation_id"], ["exposure_correlations.correlation_id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("analysis_id"),
    )
    op.create_index("ix_ai_analyses_browser_event_id", "ai_analyses", ["browser_event_id"])
    op.create_index("ix_ai_analyses_generated_at", "ai_analyses", ["generated_at"])
    op.create_index("ix_ai_analyses_correlation_id", "ai_analyses", ["correlation_id"])


def downgrade() -> None:
    op.drop_index("ix_ai_analyses_correlation_id", table_name="ai_analyses")
    op.drop_index("ix_ai_analyses_generated_at", table_name="ai_analyses")
    op.drop_index("ix_ai_analyses_browser_event_id", table_name="ai_analyses")
    op.drop_table("ai_analyses")

