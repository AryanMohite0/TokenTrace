"""Initial Phase 2 SQLite schema (browser observations, pairing sessions, metadata).

Revision ID: 0001_initial_phase2
Revises:
Create Date: 2026-12-06
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0001_initial_phase2"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "browser_observations",
        sa.Column("event_id", sa.String(length=36), nullable=False),
        sa.Column("schema_version", sa.String(length=16), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ingested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("producer_component", sa.String(length=64), nullable=False),
        sa.Column("producer_version", sa.String(length=32), nullable=False),
        sa.Column("source_origin", sa.String(length=512), nullable=False),
        sa.Column("destination_origin", sa.String(length=512), nullable=False),
        sa.Column("request_method", sa.String(length=16), nullable=False),
        sa.Column("candidate_source", sa.String(length=32), nullable=False),
        sa.Column("candidate_kind", sa.String(length=32), nullable=False),
        sa.Column("candidate_label", sa.String(length=64), nullable=False),
        sa.Column("match_type", sa.String(length=64), nullable=False),
        sa.PrimaryKeyConstraint("event_id"),
    )
    op.create_index("ix_browser_observations_occurred_at", "browser_observations", ["occurred_at"])
    op.create_index("ix_browser_observations_ingested_at", "browser_observations", ["ingested_at"])
    op.create_index("ix_browser_observations_source_origin", "browser_observations", ["source_origin"])

    op.create_table(
        "pairing_sessions",
        sa.Column("session_id", sa.String(length=36), nullable=False),
        sa.Column("extension_id", sa.String(length=32), nullable=False),
        sa.Column("token_digest", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("session_id"),
    )
    op.create_index("ix_pairing_sessions_extension_id", "pairing_sessions", ["extension_id"])
    op.create_index("ix_pairing_sessions_token_digest", "pairing_sessions", ["token_digest"], unique=True)

    op.create_table(
        "companion_metadata",
        sa.Column("key", sa.String(length=64), nullable=False),
        sa.Column("value", sa.String(length=256), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("key"),
    )


def downgrade() -> None:
    op.drop_table("companion_metadata")
    op.drop_index("ix_pairing_sessions_token_digest", table_name="pairing_sessions")
    op.drop_index("ix_pairing_sessions_extension_id", table_name="pairing_sessions")
    op.drop_table("pairing_sessions")
    op.drop_index("ix_browser_observations_source_origin", table_name="browser_observations")
    op.drop_index("ix_browser_observations_ingested_at", table_name="browser_observations")
    op.drop_index("ix_browser_observations_occurred_at", table_name="browser_observations")
    op.drop_table("browser_observations")

