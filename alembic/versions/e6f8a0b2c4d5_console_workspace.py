"""Store console configuration, private chat history and activity records.

``workspace_items`` holds what people edit, with a version so two editors cannot
overwrite each other. ``owner`` is empty for shared items and names the user for
private ones. ``workspace_records`` holds what the server observed.

Revision ID: e6f8a0b2c4d5
Revises: d5e7f9a1b3c4
Create Date: 2026-12-22 09:00:00.000000
"""

from typing import Sequence, Union

from alembic import op

revision: str = "e6f8a0b2c4d5"
down_revision: Union[str, Sequence[str], None] = "d5e7f9a1b3c4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE workspace_items (
            collection TEXT NOT NULL,
            owner TEXT NOT NULL DEFAULT '',
            item_id TEXT NOT NULL,
            body JSONB NOT NULL,
            version INTEGER NOT NULL DEFAULT 1,
            updated_by TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
            PRIMARY KEY (collection, owner, item_id)
        );
        CREATE TABLE workspace_records (
            record_id UUID PRIMARY KEY,
            kind TEXT NOT NULL CHECK (kind IN ('call', 'model', 'delivery', 'traffic', 'change')),
            account TEXT NOT NULL DEFAULT '',
            actor TEXT NOT NULL,
            body JSONB NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
        );
        CREATE INDEX idx_workspace_records_recent ON workspace_records (kind, created_at DESC);
        """
    )


def downgrade() -> None:
    op.execute("DROP TABLE workspace_records; DROP TABLE workspace_items;")
