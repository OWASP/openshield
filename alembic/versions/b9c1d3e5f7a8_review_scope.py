"""Keep the account of a stored report, and who asked for a proposal again.

Revision ID: b9c1d3e5f7a8
Revises: a8b0c2d4e6f7
Create Date: 2026-12-22 00:00:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "b9c1d3e5f7a8"
down_revision: Union[str, Sequence[str], None] = "a8b0c2d4e6f7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Empty means the entry is not about one account.
    op.add_column("workspace_items", sa.Column("account", sa.Text(), nullable=False, server_default=""))
    # Earlier agent reports name their account in the text only.
    op.execute(
        """UPDATE workspace_items SET account = COALESCE(substring(body ->> 'text' from '\\nEnvironment: (\\S+)'), '?')
           WHERE collection = 'files' AND updated_by LIKE 'agent:%'"""
    )
    op.add_column("investigations", sa.Column("refreshed_by", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("investigations", "refreshed_by")
    op.drop_column("workspace_items", "account")
