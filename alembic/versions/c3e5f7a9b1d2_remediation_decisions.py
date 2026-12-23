"""Store who decided a remediation review, when, and why.

Decisions recorded before this revision exist only in the append-only audit
log, so they are copied from there rather than left blank.

Revision ID: c3e5f7a9b1d2
Revises: a1b4c7d9e2f3
Create Date: 2026-12-21 00:10:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "c3e5f7a9b1d2"
down_revision: Union[str, Sequence[str], None] = "a1b4c7d9e2f3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_COLUMNS = ("request_note", "decision", "decision_note", "decided_by")


def upgrade() -> None:
    for name in _COLUMNS:
        op.add_column("remediation_actions", sa.Column(name, sa.Text(), nullable=True))
    op.add_column("remediation_actions", sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True))
    op.create_check_constraint(
        "ck_remediation_actions_decision",
        "remediation_actions",
        "decision IS NULL OR (decision IN ('approved', 'rejected') "
        "AND decided_by IS NOT NULL AND decided_at IS NOT NULL)",
    )
    op.execute(
        """
        UPDATE remediation_actions AS a
        SET decision = log.event, decided_by = log.actor, decided_at = log.occurred_at,
            decision_note = NULLIF(log.detail ->> 'reason', '')
        FROM (
            SELECT DISTINCT ON (action_id) action_id, event, actor, occurred_at, detail
            FROM remediation_audit_log
            WHERE event IN ('approved', 'rejected')
            ORDER BY action_id, audit_id DESC
        ) AS log
        WHERE a.action_id = log.action_id
        """
    )


def downgrade() -> None:
    # The audit log keeps every decision and its note.
    op.drop_constraint("ck_remediation_actions_decision", "remediation_actions", type_="check")
    op.drop_column("remediation_actions", "decided_at")
    for name in reversed(_COLUMNS):
        op.drop_column("remediation_actions", name)
