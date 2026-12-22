"""Store attack tests with the scan they ran in.

Revision ID: a8b0c2d4e6f7
Revises: f7a9b1c3d5e6
Create Date: 2026-12-22 00:00:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "a8b0c2d4e6f7"
down_revision: Union[str, Sequence[str], None] = "f7a9b1c3d5e6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Who confirmed that the account may be tested. Empty means a scan without a test.
    op.add_column("scans", sa.Column("attack_authorized_by", sa.Text(), nullable=True))
    op.add_column("scans", sa.Column("attack_report", postgresql.JSONB(), nullable=True))


def downgrade() -> None:
    op.drop_column("scans", "attack_report")
    op.drop_column("scans", "attack_authorized_by")
