"""PostgreSQL integration tests for the agent conversation store.

Skipped when DATABASE_URL is not set. Creates the two tables from the
migration's own DDL if they are missing, and cleans up what it creates.
"""

import importlib.util
import os
import uuid
from pathlib import Path

import pytest

from api.agent import conversations as convo

_MIGRATION = Path(__file__).resolve().parent.parent / "alembic" / "versions" / "a1c3e5f7b9d2_agent_conversations.py"

pytestmark = pytest.mark.skipif(
    not os.environ.get("DATABASE_URL"),
    reason="DATABASE_URL is required for PostgreSQL integration tests",
)


@pytest.fixture
def conn():
    import psycopg2

    # Load the migration by path: "alembic" resolves to the installed library.
    spec = importlib.util.spec_from_file_location("agent_conversations_migration", _MIGRATION)
    mig = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mig)

    connection = psycopg2.connect(os.environ["DATABASE_URL"])
    with connection.cursor() as cur:
        for ddl in (mig.CONVERSATIONS_DDL, mig.CONVERSATIONS_INDEX_DDL, mig.MESSAGES_DDL, mig.MESSAGES_INDEX_DDL):
            cur.execute(ddl)
    connection.commit()
    yield connection
    connection.close()


@pytest.fixture
def tenant():
    value = f"t-{uuid.uuid4()}"
    return value


def _cleanup(conn, tenant_id):
    with conn.cursor() as cur:
        cur.execute("DELETE FROM agent_conversations WHERE tenant_id = %s", (tenant_id,))
    conn.commit()


def test_roundtrip_ordering_and_tool_steps(conn, tenant):
    try:
        cid = convo.create_conversation(conn, tenant, "alice", "first chat")
        convo.add_message(conn, cid, "user", "what is my score?")
        convo.add_message(
            conn,
            cid,
            "assistant",
            "Your score is 71.",
            tool_steps=[{"id": "t1", "name": "get_score", "ok": True, "summary": "score 71"}],
            usage={"input_tokens": 10, "output_tokens": 5},
        )
        got = convo.get_conversation(conn, tenant, "alice", cid)
        assert [m["role"] for m in got["messages"]] == ["user", "assistant"]
        assert got["messages"][1]["tool_steps"][0]["summary"] == "score 71"
        assert convo.list_conversations(conn, tenant, "alice")[0]["id"] == cid
        assert convo.load_history(conn, cid) == [
            {"role": "user", "content": "what is my score?"},
            {"role": "assistant", "content": "Your score is 71."},
        ]
    finally:
        _cleanup(conn, tenant)


def test_other_user_and_other_tenant_cannot_see_or_delete(conn, tenant):
    try:
        cid = convo.create_conversation(conn, tenant, "alice", "private")
        assert convo.get_conversation(conn, tenant, "bob", cid) is None
        assert convo.get_conversation(conn, "other-tenant", "alice", cid) is None
        assert convo.conversation_exists(conn, tenant, "bob", cid) is False
        assert convo.delete_conversation(conn, tenant, "bob", cid) is False
        assert convo.list_conversations(conn, tenant, "bob") == []
        assert convo.delete_conversation(conn, tenant, "alice", cid) is True
        assert convo.get_conversation(conn, tenant, "alice", cid) is None
    finally:
        _cleanup(conn, tenant)


def test_delete_cascades_to_messages(conn, tenant):
    try:
        cid = convo.create_conversation(conn, tenant, "alice", "t")
        convo.add_message(conn, cid, "user", "hi")
        convo.delete_conversation(conn, tenant, "alice", cid)
        with conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM agent_messages WHERE conversation_id = %s", (cid,))
            assert cur.fetchone()[0] == 0
    finally:
        _cleanup(conn, tenant)


def test_history_skips_empty_turns_and_starts_with_user(conn, tenant):
    try:
        cid = convo.create_conversation(conn, tenant, "alice", "t")
        convo.add_message(conn, cid, "user", "one")
        convo.add_message(conn, cid, "assistant", "")
        convo.add_message(conn, cid, "user", "two")
        history = convo.load_history(conn, cid)
        assert [h["content"] for h in history] == ["one", "two"]
        assert history[0]["role"] == "user"
    finally:
        _cleanup(conn, tenant)


def test_turn_lock_survives_commit_and_excludes_other_sessions(conn):
    import psycopg2

    cid = str(uuid.uuid4())
    other = psycopg2.connect(os.environ["DATABASE_URL"])
    try:
        assert convo.try_acquire_turn(conn, cid)
        conn.commit()
        assert not convo.try_acquire_turn(other, cid)
        convo.release_turn(conn, cid)
        assert convo.try_acquire_turn(other, cid)
        convo.release_turn(other, cid)
    finally:
        other.close()
