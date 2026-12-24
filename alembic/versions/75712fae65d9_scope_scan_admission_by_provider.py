"""scope scan admission by provider

Revision ID: 75712fae65d9
Revises: b9c1d3e5f7a8
Create Date: 2026-12-23 16:40:52.954902
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# Revision identifiers, used by Alembic.
revision: str = "75712fae65d9"
down_revision: Union[str, Sequence[str], None] = "b9c1d3e5f7a8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


_LEGACY = ("uq_scans_one_active_per_subscription", "uq_scans_subscription_idempotency_key")
_ACCOUNT = ("uq_scans_one_active_per_account", "uq_scans_account_idempotency_key")


def _replace(old: tuple[str, str], new: tuple[str, str], scope: list) -> None:
    # Keep the old constraints live until both replacements are valid. An
    # interrupted concurrent build may have left an invalid index on a retry.
    with op.get_context().autocommit_block():
        for name in new:
            op.drop_index(name, if_exists=True, postgresql_concurrently=True)
        op.create_index(
            new[0],
            "scans",
            scope,
            unique=True,
            postgresql_concurrently=True,
            postgresql_where=sa.text("status IN ('pending', 'running')"),
        )
        op.create_index(
            new[1],
            "scans",
            [*scope, "idempotency_key"],
            unique=True,
            postgresql_concurrently=True,
            postgresql_where=sa.text("idempotency_key IS NOT NULL"),
        )
    # Drop the obsolete indexes and stamp the new revision atomically.
    for name in old:
        op.drop_index(name)


def upgrade() -> None:
    """Match the case-insensitive provider and account boundary used by the API."""
    _replace(_LEGACY, _ACCOUNT, ["provider", sa.text("lower(subscription_id)")])


def downgrade() -> None:
    """Do not discard scans or retry keys that cannot fit the previous schema."""
    if not op.get_context().as_sql:
        collisions = (
            op.get_bind()
            .execute(
                sa.text("""
            SELECT 1 FROM scans WHERE status IN ('pending', 'running')
              GROUP BY subscription_id HAVING count(*) > 1
            UNION ALL
            SELECT 1 FROM scans WHERE idempotency_key IS NOT NULL
              GROUP BY subscription_id, idempotency_key HAVING count(*) > 1
            LIMIT 1
        """)
            )
            .first()
        )
        if collisions:
            raise RuntimeError("Resolve conflicting active scans or cross-provider retry keys before downgrading.")
    _replace(_ACCOUNT, _LEGACY, ["subscription_id"])
