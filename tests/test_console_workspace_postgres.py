"""Saved console configuration and the agents that use it, on PostgreSQL. Models are fakes."""

import os
import re
from pathlib import Path
import time
import uuid

import psycopg2
import pytest

from api.agent import agent as agent_loop
from api.models.finding import DatabaseManager
from api.models.workspace import WorkspaceStore
from api.services import ai_provider
from api.services.model_pool import ModelPool, NoModel, candidates
from api.services.workspace_schema import DEFAULT_SETTINGS
from tests.conftest import bearer

pytestmark = pytest.mark.skipif(
    not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is required for PostgreSQL tests"
)
SUB = str(uuid.uuid4())
RULE = {
    "name": "Protect logs",
    "target": "Remediation",
    "match": "stlogs",
    "priority": 10,
    "policy": "Block",
    "enabled": True,
}
PROFILE = {"name": "Fast", "provider": "OpenAI", "model": "model-a", "limit": 60, "output": 500, "active": True}


@pytest.fixture()
def lab(scoped_app, monkeypatch):
    for name in ("AI_API_KEY", "AZURE_OPENAI_ENDPOINT", "ANTHROPIC_API_KEY", "OLLAMA_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AI_PROVIDER", "openai")
    monkeypatch.setenv("OPENAI_API_KEY", "unused")

    class Lab:
        client = scoped_app.test_client()
        admin, operator, viewer = (bearer(role, f"{role}-1", tid="t") for role in ("admin", "operator", "viewer"))
        db = DatabaseManager(os.environ["DATABASE_URL"])
        store = WorkspaceStore(db)

        def put(self, path, item, version=0, headers=None):
            body = {"item": item, "version": version}
            return self.client.put(f"/api/console/{path}", json=body, headers=headers or self.admin)

        def read(self, headers=None, query=""):
            return self.client.get(f"/api/console{query}", headers=headers or self.admin).get_json()

        def settings(self, headers=None, **patch):
            return self.client.patch("/api/console-settings", json=patch, headers=headers or self.admin)

        def preferences(self, headers, **patch):
            return self.client.patch("/api/console-preferences", json=patch, headers=headers)

        def item(self, collection, key, headers=None):
            return next((row for row in self.read(headers)["items"][collection] if row["id"] == key), None)

        def ask(self, headers=None, **body):
            body = {"question": "What is open?", "subscription_id": SUB, "agent": "main", **body}
            return self.client.post("/api/agent/query", json=body, headers=headers or self.operator)

    def clear():
        with psycopg2.connect(os.environ["DATABASE_URL"]) as conn, conn.cursor() as cur:
            cur.execute("DELETE FROM workspace_items; DELETE FROM workspace_records; DELETE FROM rate_limit_hits")

    clear()
    lab = Lab()
    yield lab
    lab.db.close()
    clear()


@pytest.fixture()
def model(monkeypatch):
    """A scripted model. Each step is a reply, or an error to raise."""

    class Model:
        steps, calls = [], []

        def __call__(self, provider, key, system, messages, tools, name=None, **options):
            seen = {"model": name, "system": system, "messages": [dict(m) for m in messages]}
            self.calls.append({**seen, "tools": [t["function"]["name"] for t in tools], **options})
            step = self.steps.pop(0) if self.steps else {"type": "text", "text": "done"}
            if isinstance(step, Exception):
                raise step
            return step

    fake = Model()
    fake.steps, fake.calls = [], []
    monkeypatch.setattr(ai_provider, "get_tool_completion", fake)
    monkeypatch.setattr(agent_loop.ai_provider, "get_tool_completion", fake)
    return fake


def use(tool, **args):
    return {"type": "tool_use", "id": "1", "name": tool, "args": args}


# Storage


def test_a_saved_entry_is_there_for_the_next_session_and_shared(lab):
    assert lab.put("policies/r1", RULE).get_json() == {"version": 1}
    assert lab.item("policies", "r1", lab.viewer) == {**RULE, "id": "r1", "version": 1}
    assert lab.read()["records"]["changes"][0]["actor"] == "admin-1"


def test_two_editors_cannot_overwrite_each_other(lab):
    lab.put("policies/r1", RULE)
    assert lab.put("policies/r1", {**RULE, "priority": 20}, 1).get_json() == {"version": 2}
    stale = lab.put("policies/r1", {**RULE, "priority": 30}, 1)
    assert (stale.status_code, stale.get_json()["code"]) == (409, "changed")
    assert lab.put("policies/r1", RULE, 0).status_code == 409
    assert lab.client.delete("/api/console/policies/r1?version=1", headers=lab.admin).status_code == 409
    assert lab.client.delete("/api/console/policies/r1?version=2", headers=lab.admin).status_code == 200
    assert lab.item("policies", "r1") is None


def test_an_unchanged_revision_returns_no_items(lab):
    revision = lab.read()["revision"]
    assert "items" not in lab.read(query=f"?revision={revision}")
    lab.put("policies/r1", RULE)
    changed = lab.read(query=f"?revision={revision}")
    assert changed["revision"] != revision and changed["items"]["policies"]
    lab.client.delete("/api/console/policies/r1?version=1", headers=lab.admin)
    assert lab.read(query=f"?revision={changed['revision']}")["items"]["policies"] == []


def test_only_an_admin_changes_shared_configuration(lab):
    file = {"name": "notes.md", "text": "x", "directory": False, "folder": ""}
    for headers in (lab.viewer, lab.operator):
        assert lab.put("policies/r1", RULE, headers=headers).status_code == 403
        assert lab.settings(headers, notifications=True).status_code == 403
    assert lab.put("files/f1", file, headers=lab.viewer).status_code == 403
    assert lab.put("files/f1", file, headers=lab.operator).status_code == 200
    assert lab.client.get("/api/console").status_code == 401


def test_shared_configuration_needs_an_admin_of_every_account(lab, monkeypatch):
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_ACCOUNTS", f"azure:{SUB},aws:123456789012")
    one = bearer("admin", "one", accounts=[f"azure:{SUB}"], tid="t")
    both = bearer("admin", "both", accounts=[f"azure:{SUB}", "aws:123456789012"], tid="t")
    assert lab.put("policies/r1", RULE, headers=one).status_code == 403
    assert lab.settings(one, readOnly=False).status_code == 403
    assert lab.put("policies/r1", RULE, headers=both).status_code == 200


def test_a_request_without_an_agent_follows_the_same_rules(lab, model, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "unused")
    lab.put("profiles/p1", PROFILE)
    lab.put("policies/r1", {**RULE, "target": "All actions", "match": "All resources"})
    model.steps = [use("get_findings"), {"type": "text", "text": "done"}]
    body = {"question": "What is open?", "subscription_id": SUB}
    assert lab.client.post("/api/agent/query", json=body, headers=lab.viewer).status_code == 200
    assert "policy_blocked" in model.calls[1]["messages"][-1]["content"]


def test_conversations_are_private_to_their_owner(lab):
    chat = {"agent": "Main", "title": "Mine", "messages": [{"role": "user", "text": "private question"}]}
    assert lab.put("conversations/c1", chat, headers=lab.viewer).status_code == 200
    assert lab.item("conversations", "c1", lab.viewer)["title"] == "Mine"
    assert lab.read(lab.admin)["items"]["conversations"] == []
    assert lab.client.delete("/api/console/conversations/c1?version=1", headers=lab.admin).status_code == 409


def test_personal_and_shared_settings_stay_apart(lab):
    assert lab.preferences(lab.viewer, interval=30).status_code == 200
    assert lab.preferences(lab.viewer, retries=4).status_code == 400
    assert lab.preferences({}, interval=30).status_code == 401
    lab.settings(retries=4)
    lab.settings(backoff=9)
    mine, theirs = lab.read(lab.viewer)["settings"], lab.read(lab.operator)["settings"]
    assert (mine["interval"], mine["retries"], mine["backoff"]) == (30, 4, 9)
    assert theirs["interval"] == DEFAULT_SETTINGS["interval"]


@pytest.mark.parametrize(
    "patch", [{"requireReview": False}, {"withinScope": False}, {"interpreter": "Managed runtime"}, {"proxy": "Direct"}]
)
def test_protections_cannot_be_switched_off_from_the_console(lab, patch):
    response = lab.settings(**patch)
    assert (response.status_code, response.get_json()["code"]) == (409, "not_provided")


@pytest.mark.parametrize(
    "path, item",
    [
        ("policies/r1", {**RULE, "policy": "Ignore"}),
        ("policies/r1", {**RULE, "secret": "x"}),
        ("policies/r1", {"name": "Missing fields"}),
        ("policies/bad id", RULE),
        ("unknown/r1", RULE),
        ("files/f1", {"name": "../x", "text": "", "directory": False, "folder": ""}),
        ("profiles/p1", {**PROFILE, "base_url": "https://elsewhere.example"}),
        ("agents/a1", {"name": "A", "trigger": "Scheduled", "schedule": "25:00"}),
        ("agents/main", {"name": "Renamed"}),
        (
            "conversations/c1",
            {"agent": "Main", "messages": [{"role": "assistant", "text": "x", "link": "https://elsewhere.example"}]},
        ),
    ],
)
def test_invalid_entries_are_refused(lab, path, item):
    assert lab.put(path, item).status_code == 400


def test_built_in_entries_are_present_and_cannot_be_removed(lab):
    items = lab.read()["items"]
    assert len(items["agents"]) == 6 and len(items["tools"]) == 6
    response = lab.client.delete("/api/console/agents/main?version=0", headers=lab.admin)
    assert response.get_json()["code"] == "not_provided"


def test_records_follow_account_scope(lab):
    other = str(uuid.uuid4())
    lab.store.record("call", "ada", {"tool": "get_findings"}, f"azure:{SUB}")
    lab.store.record("call", "ada", {"tool": "get_findings"}, f"azure:{other}")
    limited = bearer("viewer", "v", subscription_id=SUB)
    assert [row["account"] for row in lab.read(limited)["records"]["calls"]] == [f"azure:{SUB}"]
    assert lab.read(lab.operator)["records"]["changes"] == []


def test_old_records_are_pruned_but_the_change_history_is_kept(lab):
    lab.store.record("call", "ada", {})
    lab.put("policies/r1", RULE)
    with psycopg2.connect(os.environ["DATABASE_URL"]) as conn, conn.cursor() as cur:
        cur.execute("UPDATE workspace_records SET created_at = now() - interval '31 days'")
    assert lab.store.prune() == 1
    assert len(lab.read()["records"]["changes"]) == 1


# Agents


def test_a_saved_agent_answers_with_its_own_prompt_model_and_limits(lab, model):
    lab.put("profiles/p1", {**PROFILE, "temperature": 0.2})
    lab.put("agents/auditor", {"name": "Auditor", "prompt": "Check encryption first.", "wrap": "End with a list."})
    lab.settings(recording=True)
    response = lab.ask(agent="auditor", session="s1")
    assert response.get_json()["answer"] == "done"
    call = model.calls[0]
    assert (call["model"], call["max_tokens"], call["temperature"]) == ("model-a", 500, 0.2)
    assert "Check encryption first." in call["system"] and "End with a list." in call["system"]
    assert "Never invent findings" in call["system"], "the fixed safety rules always come first"
    recorded = lab.read()["records"]["recordings"][0]
    assert (recorded["session"], recorded["agent"], recorded["status"]) == ("s1", "Auditor", "Success")


def test_a_tool_that_is_switched_off_or_unassigned_cannot_be_called(lab, model):
    lab.put("profiles/p1", PROFILE)
    tool = lab.item("tools", "get_findings")
    body = {key: value for key, value in tool.items() if key not in ("id", "version")}
    lab.put("tools/get_findings", {**body, "enabled": False})
    model.steps = [use("get_findings"), {"type": "text", "text": "stopped"}]
    lab.ask()
    assert "get_findings" not in model.calls[0]["tools"]
    assert "tool_not_enabled" in model.calls[1]["messages"][-1]["content"]
    assert lab.read()["records"]["calls"][0]["status"] == "Failed"
    lab.ask(agent="goals")
    assert "scan_subscription" not in model.calls[2]["tools"]


def test_a_viewer_cannot_start_a_scan_through_an_agent(lab, model):
    lab.put("profiles/p1", PROFILE)
    model.steps = [use("scan_subscription"), {"type": "text", "text": "no"}]
    lab.ask(lab.viewer)
    assert "insufficient_permissions" in model.calls[1]["messages"][-1]["content"]


def test_an_agent_reads_only_the_skills_assigned_to_it(lab, model):
    lab.put("profiles/p1", PROFILE)
    skill = {"name": "Triage", "description": "Order work", "body": "Rank by exposure.", "bindings": ["main"]}
    lab.put("skills/s1", skill)
    lab.put("skills/s2", {"name": "Hidden", "body": "Not for this agent."})
    model.steps = [use("use_skill", name="Triage"), use("use_skill", name="Hidden"), {"type": "text", "text": "ok"}]
    lab.ask()
    assert "Triage" in model.calls[0]["system"] and "Hidden" not in model.calls[0]["system"]
    assert "Rank by exposure." in model.calls[1]["messages"][-1]["content"]
    assert "unknown_skill" in model.calls[2]["messages"][-1]["content"]
    assert [row.get("skill") for row in lab.read()["records"]["calls"]] == [None, "s1"]


def test_unavailable_agents_and_missing_models_say_why(lab, model, monkeypatch):
    assert lab.ask(agent="nobody").get_json()["code"] == "unknown_agent"
    lab.put("agents/auditor", {"name": "Auditor", "disabled": True})
    assert lab.ask(agent="auditor").get_json()["code"] == "agent_disabled"
    missing = lab.ask()
    assert (missing.status_code, missing.get_json()["code"]) == (503, "model_not_configured")
    assert model.calls == []


def test_an_agent_stops_at_its_turn_limit(lab, model):
    lab.put("profiles/p1", PROFILE)
    lab.put("agents/short", {"name": "Short", "turns": 2})
    model.steps = [use("nothing", n=n) for n in range(9)]
    assert lab.ask(agent="short").get_json()["iterations"] == 2


# Model pool


def pool(profiles, settings=None, **options):
    options = {"deadline": time.monotonic() + 60, "admit": lambda *_: True, "record": lambda _: None, **options}
    return ModelPool(profiles, {**DEFAULT_SETTINGS, **(settings or {})}, sleep=lambda _: None, **options)


def rows(*names, **extra):
    return [{**PROFILE, "id": name, "name": name, "model": name, "active": name == "a", **extra} for name in names]


def test_the_pool_retries_then_moves_to_the_next_profile(model, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "unused")
    notes = []
    model.steps = [RuntimeError("busy"), RuntimeError("busy"), {"type": "text", "text": "from b"}]
    chain = pool(rows("a", "b"), {"pool": True, "retries": 1}, record=notes.append)
    assert chain.complete("s", [], [])["text"] == "from b"
    assert [(n["model"], n["status"]) for n in notes] == [("a", "Failed"), ("a", "Failed"), ("b", "Success")]


def test_a_rejected_key_is_not_retried_and_a_used_up_limit_is_skipped(model, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "unused")
    model.steps = [ValueError("bad key"), {"type": "text", "text": "ok"}]
    pool(rows("a", "b"), {"pool": True}).complete("s", [], [])
    assert [call["model"] for call in model.calls] == ["a", "b"]
    model.calls.clear()
    pool(rows("a", "b"), {"pool": True}, admit=lambda key, _: key != "a").complete("s", [], [])
    assert [call["model"] for call in model.calls] == ["b"]


def test_profile_order_pinning_and_rotation():
    settings = {**DEFAULT_SETTINGS, "pool": True, "poolOrder": ["c", "a", "b"]}
    names = lambda **options: [row["id"] for row in candidates(rows("a", "b", "c"), **options)]  # noqa: E731
    assert names(settings=settings) == ["c", "a", "b"]
    assert names(settings=settings, pinned="b") == ["b"]
    assert names(settings={**settings, "fallback": True}, pinned="b") == ["b", "c", "a"]
    assert names(settings={**settings, "strategy": "Round robin"}, turn=1) == ["a", "b", "c"]
    assert names(settings=DEFAULT_SETTINGS) == ["a"]


def test_a_profile_without_server_credentials_is_not_used(monkeypatch):
    monkeypatch.setenv("AI_PROVIDER", "azure_openai")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(NoModel):
        pool(rows("a"))


def test_a_model_that_refuses_a_temperature_is_asked_again_without_one(monkeypatch):
    sent = []

    class Reply:
        def __init__(self, status, text, body=None):
            self.status_code, self.text, self._body = status, text, body

        def raise_for_status(self):
            assert self.status_code == 200

        def json(self):
            return self._body

    def post(url, headers, json, timeout, **_):
        sent.append(json)
        if "temperature" in json:
            return Reply(400, "Unsupported parameter: temperature")
        return Reply(200, "", {"choices": [{"message": {"content": "ok"}}]})

    monkeypatch.setattr(ai_provider.requests, "post", post)
    answer = ai_provider.get_tool_completion("openai", "k", "s", [], [], "m", temperature=0.3, max_tokens=77)
    assert answer == {"type": "text", "text": "ok"}
    assert ["temperature" in body for body in sent] == [True, False] and sent[1]["max_tokens"] == 77


def test_an_interception_rule_stops_an_agent_tool(lab, model):
    lab.put("profiles/p1", PROFILE)
    lab.put("policies/r1", {**RULE, "target": "Inventory", "match": "All resources"})
    model.steps = [use("get_findings"), {"type": "text", "text": "stopped"}]
    lab.ask()
    assert "policy_blocked" in model.calls[1]["messages"][-1]["content"]
    lab.settings(scopeTools=["get_compliance_posture"])
    model.calls.clear()
    model.steps = [use("get_findings"), {"type": "text", "text": "ok"}]
    lab.ask()
    assert "policy_blocked" not in model.calls[1]["messages"][-1]["content"], "only scoped tools follow the rules"


def test_a_saved_profile_can_be_chosen_for_an_investigation(lab, monkeypatch):
    monkeypatch.delenv("OPENSHIELD_MODEL_PROFILES", raising=False)
    monkeypatch.setenv("AI_PROVIDER", "openai")
    monkeypatch.setenv("OPENAI_API_KEY", "unused")
    lab.put("profiles/p1", PROFILE)
    lab.put("profiles/p2", {**PROFILE, "name": "No key", "provider": "Anthropic"})
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    listed = lab.client.get("/api/model-profiles", headers=lab.operator).get_json()["profiles"]
    assert [row["id"] for row in listed] == ["p1"] and "unused" not in str(listed)


def test_knowledge_search_can_be_turned_off(lab, model, monkeypatch, tmp_path):
    from ai import embed, retriever

    monkeypatch.setattr(embed, "VECTORSTORE_DIR", tmp_path)
    monkeypatch.setattr(embed, "INDEX_PATH", tmp_path / "index.json")
    monkeypatch.setattr(retriever, "INDEX_PATH", tmp_path / "index.json")
    lab.put("profiles/p1", PROFILE)

    def search():
        model.calls.clear()
        model.steps = [use("search_knowledge", query="public blob storage"), {"type": "text", "text": "ok"}]
        lab.ask()
        return model.calls[1]["messages"][-1]["content"]

    assert "knowledge_base_not_built" in search()
    embed.build_vectorstore()
    assert "source" in search() and "error" not in search().split("\n")[2][:12]
    lab.settings(knowledge="Off")
    assert "tool_not_enabled" in search() and "search_knowledge" not in model.calls[0]["tools"]


def test_a_new_server_returns_every_setting_the_console_starts_with(lab):
    """A setting the server leaves out is lost in the console, which once left every table empty."""
    source = (Path(__file__).parents[1] / "frontend/src/console/catalog.js").read_text(encoding="utf-8")
    block = re.search(r"defaultSettings = \{(.*?)\};", source, re.S).group(1)
    expected = set(re.findall(r"(\w+):", block))
    assert {"interval", "pageSize", "sendKey"} <= expected
    assert expected <= set(lab.read(lab.viewer)["settings"])
