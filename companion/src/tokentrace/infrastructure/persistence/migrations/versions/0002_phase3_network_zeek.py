"""Phase 3 SQLite schema (zeek_runs, network_observations, zeek_log_checkpoints).

Revision ID: 0002_phase3_network_zeek
Revises: 0001_initial_phase2
Create Date: 2026-12-06
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0002_phase3_network_zeek"
down_revision = "0001_initial_phase2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "zeek_runs",
        sa.Column("run_id", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("zeek_version", sa.String(length=32), nullable=True),
        sa.Column("image_id", sa.String(length=128), nullable=True),
        sa.Column("capture_interface", sa.String(length=32), nullable=False),
        sa.Column("capture_mode", sa.String(length=32), nullable=False),
        sa.Column("capture_scope", sa.String(length=64), nullable=False),
        sa.Column("log_directory", sa.String(length=512), nullable=False),
        sa.Column("container_name", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("stopped_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("packet_count", sa.Integer(), nullable=True),
        sa.Column("drop_count", sa.Integer(), nullable=True),
        sa.Column("observations_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("skipped_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.PrimaryKeyConstraint("run_id"),
    )
    op.create_index("ix_zeek_runs_status", "zeek_runs", ["status"])

    op.create_table(
        "network_observations",
        sa.Column("event_id", sa.String(length=36), nullable=False),
        sa.Column("run_id", sa.String(length=64), nullable=False),
        sa.Column("schema_version", sa.String(length=16), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("zeek_uid", sa.String(length=64), nullable=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ingested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_ip", sa.String(length=45), nullable=True),
        sa.Column("source_port", sa.Integer(), nullable=True),
        sa.Column("destination_ip", sa.String(length=45), nullable=True),
        sa.Column("destination_port", sa.Integer(), nullable=True),
        sa.Column("hostname", sa.String(length=255), nullable=True),
        sa.Column("protocol", sa.String(length=32), nullable=True),
        sa.Column("service", sa.String(length=32), nullable=True),
        sa.Column("capture_scope", sa.String(length=64), nullable=False),
        sa.Column("sanitized_payload", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(["run_id"], ["zeek_runs.run_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("event_id"),
    )
    op.create_index("ix_network_observations_run_id", "network_observations", ["run_id"])
    op.create_index("ix_network_observations_event_type", "network_observations", ["event_type"])
    op.create_index("ix_network_observations_zeek_uid", "network_observations", ["zeek_uid"])
    op.create_index("ix_network_observations_hostname", "network_observations", ["hostname"])
    op.create_index("ix_network_observations_occurred_at", "network_observations", ["occurred_at"])
    op.create_index("ix_network_observations_ingested_at", "network_observations", ["ingested_at"])

    op.create_table(
        "zeek_log_checkpoints",
        sa.Column("run_id", sa.String(length=64), nullable=False),
        sa.Column("log_name", sa.String(length=64), nullable=False),
        sa.Column("file_signature", sa.String(length=64), nullable=False),
        sa.Column("byte_offset", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("records_parsed", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("records_skipped", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["run_id"], ["zeek_runs.run_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("run_id", "log_name"),
    )


def downgrade() -> None:
    op.drop_table("zeek_log_checkpoints")
    op.drop_index("ix_network_observations_ingested_at", table_name="network_observations")
    op.drop_index("ix_network_observations_occurred_at", table_name="network_observations")
    op.drop_index("ix_network_observations_hostname", table_name="network_observations")
    op.drop_index("ix_network_observations_zeek_uid", table_name="network_observations")
    op.drop_index("ix_network_observations_event_type", table_name="network_observations")
    op.drop_index("ix_network_observations_run_id", table_name="network_observations")
    op.drop_table("network_observations")
    op.drop_index("ix_zeek_runs_status", table_name="zeek_runs")
    op.drop_table("zeek_runs")

