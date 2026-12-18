"""Unit tests for the chat agent's database tools, using a recording fake cursor."""

from __future__ import annotations

import uuid
from unittest.mock import MagicMock

import pytest

from api.agent import agent as agent_mod
from api.agent import tools


class FakeCursor:
    def __init__(self, results):
        self.results = list(results)
        self.executed = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.executed.append((sql, params))

    def fetchone(self):
        return self.results.pop(0)

    def fetchall(self):
        return self.results.pop(0)


class FakeConn:
    def __init__(self, results=(), fail=False):
        self.cur = FakeCursor(results)
        self.fail = fail
        self.rollbacks = 0

    def cursor(self):
        if self.fail:
            raise RuntimeError("postgres://user:pw@db.internal exploded")
        return self.cur

    def rollback(self):
        self.rollbacks += 1


SCAN = str(uuid.uuid4())
PATH_ROW = ("p1", 2, 0.9, ["can_access"], "storage", "src", "vm", "tgt")


def test_attack_paths_binds_tenant_and_subscription_in_the_hop_filter():
    conn = FakeConn([(SCAN,), [PATH_ROW]])
    out = tools.find_attack_paths(conn, "sub-1", "tenant-1")
    sql, params = conn.cur.executed[-1]
    assert "NOT EXISTS" in sql and "hop.tenant_id <>" in sql
    assert params[1] == "tenant-1" and params[2] == "tenant-1" and params[3] == "sub-1"
    assert out["count"] == 1 and out["paths"][0]["source"] == {"type": "storage", "name": "src"}


def test_attack_paths_rejects_a_non_uuid_scan_id_without_querying():
    conn = FakeConn()
    assert tools.find_attack_paths(conn, "s", "t", scan_id="x'; DROP TABLE scans;--") == {
        "error": "scan_id must be a UUID"
    }
    assert conn.cur.executed == []


def test_attack_paths_reports_no_completed_scan_instead_of_an_all_clear():
    out = tools.find_attack_paths(FakeConn([None]), "s", "t")
    assert out["status"] == "no_completed_scan"


@pytest.mark.parametrize("raw,expected", [(0, 1), (-5, 1), ("abc", 10), (10**6, tools._MAX_PATHS), (None, 10)])
def test_attack_paths_limit_is_clamped(raw, expected):
    conn = FakeConn([(SCAN,), []])
    tools.find_attack_paths(conn, "s", "t", limit=raw)
    assert conn.cur.executed[-1][1][-1] == expected


@pytest.mark.parametrize("raw,expected", [(0, 1), (-5, 1), ("abc", 10), (10**6, tools._MAX_SCANS)])
def test_list_scans_limit_is_clamped(raw, expected):
    conn = FakeConn([[]])
    tools.list_scans(conn, "sub", limit=raw)
    assert conn.cur.executed[0][1] == ("sub", expected)


def test_list_scans_scopes_to_the_subscription():
    conn = FakeConn([[]])
    tools.list_scans(conn, "sub-9")
    assert conn.cur.executed[0][1][0] == "sub-9"


@pytest.mark.parametrize(
    "call",
    [
        lambda c: tools.find_attack_paths(c, "s", "t"),
        lambda c: tools.list_scans(c, "s"),
    ],
)
def test_db_failures_roll_back_and_never_leak_the_exception(call):
    conn = FakeConn(fail=True)
    out = call(conn)
    assert out == {"error": "db_error"}
    assert conn.rollbacks == 1


@pytest.mark.parametrize("fn,attr", [(tools.get_score, "get_score"), (tools.get_cves, "get_cve_summary")])
def test_score_and_cves_roll_back_after_a_failure(fn, attr):
    manager = MagicMock()
    getattr(manager, attr).side_effect = RuntimeError("secret")
    assert fn(manager, "sub") == {"error": "db_error"}
    manager.conn.rollback.assert_called_once()


def test_dispatcher_ignores_identity_supplied_by_the_model(monkeypatch):
    seen = {}

    def fake(conn, subscription_id, tenant_id, scan_id="", limit=10):
        seen.update(subscription_id=subscription_id, tenant_id=tenant_id, scan_id=scan_id, limit=limit)
        return {"count": 0}

    monkeypatch.setattr(agent_mod._tools, "find_attack_paths", fake)
    agent_mod._dispatch_tool(
        "get_attack_paths",
        {"subscription_id": "evil-sub", "tenant_id": "evil-tenant", "scan_id": SCAN, "limit": 3},
        MagicMock(),
        "real-sub",
        "real-tenant",
    )
    assert seen == {"subscription_id": "real-sub", "tenant_id": "real-tenant", "scan_id": SCAN, "limit": 3}
