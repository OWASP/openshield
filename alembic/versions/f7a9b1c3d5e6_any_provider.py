"""Accept scans from any cloud provider.

Revision ID: f7a9b1c3d5e6
Revises: e6f8a0b2c4d5
Create Date: 2026-12-22 00:00:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "f7a9b1c3d5e6"
down_revision: Union[str, Sequence[str], None] = "e6f8a0b2c4d5"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.drop_constraint("ck_scans_provider", "scans", type_="check")
    op.create_check_constraint("ck_scans_provider", "scans", "provider ~ '^[a-z][a-z0-9-]{1,31}$'")


def downgrade() -> None:
    found = (
        op.get_bind().execute(sa.text("SELECT 1 FROM scans WHERE provider NOT IN ('azure', 'contabo') LIMIT 1")).first()
    )
    if found:
        raise RuntimeError("Remove scans of other providers before downgrading past f7a9b1c3d5e6")
    op.drop_constraint("ck_scans_provider", "scans", type_="check")
    op.create_check_constraint("ck_scans_provider", "scans", "provider IN ('azure', 'contabo')")
