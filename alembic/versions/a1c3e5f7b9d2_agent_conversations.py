"""Add agent chat conversations and messages.

Revision ID: a1c3e5f7b9d2
Revises: f2a3b4c5d6e7
Create Date: 2026-12-17 00:00:00.000000

Conversations are owned by one (tenant_id, user_id) pair. Only the user's text
and the assistant's final text are stored: raw tool results are never
persisted, so scanned (untrusted) data is not replayed into later prompts and
the table stays small. ``tool_steps`` keeps a short, human-readable summary of
each tool call for the UI.
"""

from typing import Sequence, Union

from alembic import op


revision: str = "a1c3e5f7b9d2"
down_revision: Union[str, Sequence[str], None] = "f2a3b4c5d6e7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

CONVERSATIONS_DDL = """
CREATE TABLE IF NOT EXISTS agent_conversations (
    id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    title TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
)
"""

CONVERSATIONS_INDEX_DDL = """
CREATE INDEX IF NOT EXISTS ix_agent_conversations_owner
    ON agent_conversations (tenant_id, user_id, updated_at DESC)
"""

MESSAGES_DDL = """
CREATE TABLE IF NOT EXISTS agent_messages (
    id UUID PRIMARY KEY,
    conversation_id UUID NOT NULL REFERENCES agent_conversations(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
    content TEXT NOT NULL,
    tool_steps JSONB NOT NULL DEFAULT '[]'::jsonb,
    usage JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
)
"""

MESSAGES_INDEX_DDL = """
CREATE INDEX IF NOT EXISTS ix_agent_messages_conversation
    ON agent_messages (conversation_id, created_at)
"""


def upgrade() -> None:
    op.execute(CONVERSATIONS_DDL)
    op.execute(CONVERSATIONS_INDEX_DDL)
    op.execute(MESSAGES_DDL)
    op.execute(MESSAGES_INDEX_DDL)


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS agent_messages")
    op.execute("DROP TABLE IF EXISTS agent_conversations")
