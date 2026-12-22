"""Add tenant-scoped cryptographic inventory snapshots.

Revision ID: c1a2b3d4e5f6
Revises: f2a3b4c5d6e7
Create Date: 2026-12-22 00:00:00.000000
"""

from typing import Sequence, Union

from alembic import op

revision: str = "c1a2b3d4e5f6"
down_revision: Union[str, Sequence[str], None] = "f2a3b4c5d6e7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create the immutable CBOM snapshot store."""
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS crypto_inventory_snapshots (
            id BIGSERIAL PRIMARY KEY,
            snapshot_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            provider TEXT NOT NULL,
            generated_at TIMESTAMPTZ NOT NULL,
            payload JSONB NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            CONSTRAINT uq_crypto_snapshot_tenant_snapshot UNIQUE (tenant_id, snapshot_id),
            CONSTRAINT ck_crypto_snapshot_provider CHECK (
                provider IN ('azure', 'aws', 'gcp', 'contabo', 'generic', 'mixed', 'unknown')
            )
        )
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_crypto_snapshots_tenant_account_generated
        ON crypto_inventory_snapshots (tenant_id, account_id, generated_at DESC)
        """
    )


def downgrade() -> None:
    """Remove the cryptographic inventory snapshot store."""
    op.execute("DROP INDEX IF EXISTS ix_crypto_snapshots_tenant_account_generated")
    op.execute("DROP TABLE IF EXISTS crypto_inventory_snapshots")
