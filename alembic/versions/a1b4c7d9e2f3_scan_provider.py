"""Identify the cloud provider of every scan.

Existing rows were all produced by the Azure scanner, so the default labels them
correctly and leaves their subscription IDs and links unchanged.

Revision ID: a1b4c7d9e2f3
Revises: f2a3b4c5d6e7
Create Date: 2026-12-21 00:00:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "a1b4c7d9e2f3"
down_revision: Union[str, Sequence[str], None] = "f2a3b4c5d6e7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("scans", sa.Column("provider", sa.Text(), nullable=False, server_default="azure"))
    op.create_check_constraint("ck_scans_provider", "scans", "provider IN ('azure', 'contabo')")


def downgrade() -> None:
    # Older code reads every scan as Azure, so dropping the column while other
    # providers have rows would mislabel their evidence.
    found = op.get_bind().execute(sa.text("SELECT 1 FROM scans WHERE provider <> 'azure' LIMIT 1")).first()
    if found:
        raise RuntimeError("Remove non-Azure scans before downgrading past a1b4c7d9e2f3")
    op.drop_constraint("ck_scans_provider", "scans", type_="check")
    op.drop_column("scans", "provider")
