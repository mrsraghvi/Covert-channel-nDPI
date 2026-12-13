"""Persist pending ingest records and make flow writes idempotent.

Revision ID: 0003_durable_ingest
Revises: 0002_blocklist
"""
from alembic import op

revision = "0003_durable_ingest"
down_revision = "0002_blocklist"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "ALTER TABLE flows ADD COLUMN IF NOT EXISTS ingest_id UUID"
    )
    op.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_flows_ingest_id "
        "ON flows (ingest_id)"
    )
    op.execute("""
        CREATE TABLE IF NOT EXISTS ingest_queue (
            id UUID PRIMARY KEY,
            raw_flow JSONB NOT NULL,
            enqueued_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    """)
    op.execute(
        "CREATE INDEX IF NOT EXISTS idx_ingest_queue_enqueued_at "
        "ON ingest_queue (enqueued_at, id)"
    )


def downgrade() -> None:
    raise RuntimeError(
        "The durable ingest migration is intentionally irreversible "
        "to preserve pending ingestion data."
    )
