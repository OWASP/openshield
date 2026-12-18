"""Conversation storage for the agent chat.

Owner-facing queries scope by tenant and user. Turn and message helpers take
an internal conversation ID that the caller must authorize first.
"""

from __future__ import annotations

import json
import logging
import uuid
from typing import Any

logger = logging.getLogger(__name__)

MAX_LIST = 100
HISTORY_MESSAGES = 20
HISTORY_CHARS = 24000
TITLE_MAX = 60


def _commit(conn) -> None:
    conn.commit()


def _rollback(conn) -> None:
    try:
        conn.rollback()
    except Exception:  # noqa: BLE001
        logger.debug("rollback failed", exc_info=True)


def create_conversation(conn, tenant_id: str, user_id: str, title: str | None) -> str:
    conversation_id = str(uuid.uuid4())
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO agent_conversations (id, tenant_id, user_id, title) VALUES (%s, %s, %s, %s)",
                (conversation_id, tenant_id, user_id, title),
            )
        _commit(conn)
    except Exception:
        _rollback(conn)
        raise
    return conversation_id


def conversation_exists(conn, tenant_id: str, user_id: str, conversation_id: str) -> bool:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT 1 FROM agent_conversations WHERE id = %s AND tenant_id = %s AND user_id = %s",
            (conversation_id, tenant_id, user_id),
        )
        return cur.fetchone() is not None


def try_acquire_turn(conn, conversation_id: str) -> bool:
    """Serialize turns across workers on the request's checked-out session."""
    with conn.cursor() as cur:
        cur.execute("SELECT pg_try_advisory_lock(hashtextextended(%s, 441))", (conversation_id,))
        return cur.fetchone()[0]


def release_turn(conn, conversation_id: str) -> None:
    # A failed read or write may have left the transaction aborted.
    conn.rollback()
    with conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_unlock(hashtextextended(%s, 441))", (conversation_id,))
        if not cur.fetchone()[0]:
            raise RuntimeError("Conversation lock was lost")


def add_message(
    conn,
    conversation_id: str,
    role: str,
    content: str,
    tool_steps: list | None = None,
    usage: dict | None = None,
) -> str:
    message_id = str(uuid.uuid4())
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO agent_messages (id, conversation_id, role, content, tool_steps, usage)"
                " VALUES (%s, %s, %s, %s, %s::jsonb, %s::jsonb)",
                (
                    message_id,
                    conversation_id,
                    role,
                    content,
                    json.dumps(tool_steps or []),
                    json.dumps(usage) if usage is not None else None,
                ),
            )
            cur.execute(
                "UPDATE agent_conversations SET updated_at = now() WHERE id = %s",
                (conversation_id,),
            )
        _commit(conn)
    except Exception:
        _rollback(conn)
        raise
    return message_id


def list_conversations(conn, tenant_id: str, user_id: str) -> list[dict]:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT id::text, title, updated_at FROM agent_conversations"
            " WHERE tenant_id = %s AND user_id = %s ORDER BY updated_at DESC LIMIT %s",
            (tenant_id, user_id, MAX_LIST),
        )
        rows = cur.fetchall()
    return [
        {"id": r[0], "title": r[1], "updated_at": r[2].isoformat() if hasattr(r[2], "isoformat") else r[2]}
        for r in rows
    ]


def get_conversation(conn, tenant_id: str, user_id: str, conversation_id: str) -> dict | None:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT id::text, title, updated_at FROM agent_conversations"
            " WHERE id = %s AND tenant_id = %s AND user_id = %s",
            (conversation_id, tenant_id, user_id),
        )
        head = cur.fetchone()
        if head is None:
            return None
        cur.execute(
            "SELECT id::text, role, content, tool_steps, created_at FROM agent_messages"
            " WHERE conversation_id = %s ORDER BY created_at ASC, id ASC",
            (conversation_id,),
        )
        rows = cur.fetchall()
    messages = []
    for mid, role, content, steps, created in rows:
        if isinstance(steps, str):
            steps = json.loads(steps)
        messages.append(
            {
                "id": mid,
                "role": role,
                "content": content,
                "tool_steps": steps or [],
                "created_at": created.isoformat() if hasattr(created, "isoformat") else created,
            }
        )
    updated = head[2]
    return {
        "id": head[0],
        "title": head[1],
        "updated_at": updated.isoformat() if hasattr(updated, "isoformat") else updated,
        "messages": messages,
    }


def delete_conversation(conn, tenant_id: str, user_id: str, conversation_id: str) -> bool:
    try:
        with conn.cursor() as cur:
            cur.execute(
                "DELETE FROM agent_conversations WHERE id = %s AND tenant_id = %s AND user_id = %s",
                (conversation_id, tenant_id, user_id),
            )
            deleted = cur.rowcount > 0
        _commit(conn)
    except Exception:
        _rollback(conn)
        raise
    return deleted


def load_history(conn, conversation_id: str) -> list[dict[str, Any]]:
    """Return recent ``{"role", "content"}`` turns, oldest first, size-capped.

    Empty messages (an aborted turn) are skipped. The newest messages win when
    the cap is hit, so the model always sees the latest context.
    """
    with conn.cursor() as cur:
        cur.execute(
            "SELECT role, content FROM agent_messages WHERE conversation_id = %s"
            " ORDER BY created_at DESC, id DESC LIMIT %s",
            (conversation_id, HISTORY_MESSAGES),
        )
        rows = cur.fetchall()
    turns: list[dict[str, Any]] = []
    total = 0
    for role, content in rows:
        if not content or not content.strip():
            continue
        total += len(content)
        if total > HISTORY_CHARS and turns:
            break
        turns.append({"role": role, "content": content})
    turns.reverse()
    # The conversation must open with a user turn.
    while turns and turns[0]["role"] != "user":
        turns.pop(0)
    return turns
