"""Interception rules stop reviews, changes and agent tools. Azure and the model are fakes."""

import os

import psycopg2
import pytest

from api.models.workspace import WorkspaceStore
from api.services import ai_provider, interception
from tests.test_console_workspace_postgres import PROFILE
from tests.test_investigations_postgres import lab  # noqa: F401 - fixture
from tests.test_reviews_postgres import desk  # noqa: F401 - fixture

pytestmark = pytest.mark.skipif(
    not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is required for PostgreSQL tests"
)


@pytest.fixture()
def rules():
    """Save rules the way an administrator would, and remove them afterwards."""
    from api.models.finding import DatabaseManager

    db = DatabaseManager(os.environ["DATABASE_URL"])
    store = WorkspaceStore(db)

    class Rules:
        def policy(self, policy, target="Remediation", match="All resources", priority=10, enabled=True):
            body = {"name": f"{policy} rule", "target": target, "match": match}
            body |= {"priority": priority, "policy": policy, "enabled": enabled}
            store.save("policies", f"p{priority}", body, 0, "root")

        def asset(self, target, match):
            body = {"name": "Keep out", "target": target, "match": match, "policy": "Block", "enabled": True}
            store.save("exclusions", "x1", body, 0, "root")

        def settings(self, **patch):
            store.change_settings(patch, "root", personal=False)

        def reviewer(self, monkeypatch, reply):
            monkeypatch.setenv("AI_PROVIDER", "openai")
            monkeypatch.setenv("OPENAI_API_KEY", "unused")
            store.save("profiles", "m1", PROFILE, 0, "root")
            self.settings(reviewEnabled=True, retries=0)

            def complete(*_args, **_options):
                if isinstance(reply, Exception):
                    raise reply
                return {"type": "text", "text": reply}

            monkeypatch.setattr(ai_provider, "get_tool_completion", complete)

    yield Rules()
    db.close()
    with psycopg2.connect(os.environ["DATABASE_URL"]) as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM workspace_items; DELETE FROM workspace_records")


def code(response):
    return response.status_code, (response.get_json() or {}).get("code")


def test_a_blocked_finding_cannot_be_submitted_or_approved(desk, rules):  # noqa: F811
    action_id = desk.open_review()
    rules.policy("Block")
    assert code(desk.submit()) == (409, "policy_blocked")
    assert code(desk.decide(action_id)) == (409, "policy_blocked")
    assert desk.decide(action_id, "rejected").status_code == 200, "a block never prevents a rejection"


def test_allow_still_needs_a_person_to_approve(desk, rules):  # noqa: F811
    rules.policy("Allow")
    assert desk.submit().get_json()["review"]["status"] == "PROPOSED"


def test_a_block_stops_a_change_at_approval(lab, rules):  # noqa: F811
    proposal = lab.proposal()
    rules.policy("Block")
    assert code(lab.decide(proposal)) == (409, "policy_blocked")
    shown = [{key: proposal[key] for key in ("proposal_id", "content_sha256")}]
    fixed = lab.post("/api/proposals/fix", {"message": "fix it", "displayed": shown}, lab.admin)
    assert code(fixed) == (409, "policy_blocked")
    lab.work()
    assert lab.cloud.writes == 0


@pytest.mark.parametrize("change", ["policy", "asset", "read_only"])
def test_a_rule_added_after_approval_still_stops_the_worker(lab, rules, change):  # noqa: F811
    proposal = lab.proposal()
    assert lab.decide(proposal).status_code == 200
    if change == "policy":
        rules.policy("Block")
    elif change == "asset":
        rules.asset("Resource name", "STLOGS")
    else:
        rules.settings(readOnly=True)
    lab.work()
    result = lab.latest(proposal)
    expected = {"policy": "policy_blocked", "asset": "asset_blocked", "read_only": "read_only"}[change]
    assert (result["action_status"], result["reason"], lab.cloud.writes) == ("blocked", expected, 0)


def test_a_required_model_review_that_is_switched_off_stops_the_change(lab, rules):  # noqa: F811
    proposal = lab.proposal()
    rules.policy("Model review")
    assert code(lab.decide(proposal)) == (409, "model_review_unavailable")


def test_without_a_matching_rule_the_change_goes_ahead(lab, rules):  # noqa: F811
    proposal = lab.proposal()
    rules.policy("Block", match="another-account")
    rules.policy("Block", priority=11, enabled=False)
    rules.policy("Block", priority=12, target="Inventory")
    rules.asset("Resource group", "other")
    assert lab.decide(proposal).status_code == 200
    lab.work()
    assert (lab.latest(proposal)["action_status"], lab.cloud.writes) == ("verified", 1)


@pytest.mark.parametrize(
    "reply, expected",
    [
        ("PASS\nThe evidence is clear.", (200, None)),
        ("BLOCK\nThe scope is unclear.", (409, "model_review_blocked")),
        ("I think you should PASS this", (409, "model_review_blocked")),
        ("", (409, "model_review_blocked")),
        (RuntimeError("down"), (409, "model_review_unavailable")),
    ],
)
def test_a_model_review_can_stop_a_change_but_never_approve_one(lab, rules, monkeypatch, reply, expected):  # noqa: F811
    proposal = lab.proposal()
    rules.policy("Model review")
    rules.reviewer(monkeypatch, reply)
    assert code(lab.decide(proposal, headers=lab.operator))[0] == 403, "the approver's role still matters"
    assert code(lab.decide(proposal)) == expected


CONTAINER = "/subscriptions/S1/resourceGroups/RG/providers/Microsoft.Storage/storageAccounts/stlogs/blobServices/default/containers/logs"  # noqa: E501


@pytest.mark.parametrize(
    "target, match, outcome",
    [
        ("Resource ID", CONTAINER.split("/blobServices")[0], "asset_blocked"),
        ("Resource ID", CONTAINER.split("/blobServices")[0] + "2", None),
        ("Resource group", "rg", "asset_blocked"),
        ("Resource name", "logs", "asset_blocked"),
        ("Resource name", "log", None),
        ("Subscription", "azure:s1", "asset_blocked"),
        ("Subscription", "s1", "asset_blocked"),
        ("Subscription", "s2", None),
        ("Region", "uksouth", "region_unknown"),
    ],
)
def test_asset_rules_match_exactly_and_fail_closed(target, match, outcome):
    rule = {"name": "r", "target": target, "match": match, "enabled": True}
    where = interception.resource(CONTAINER, "azure", "S1")
    if outcome is None:
        assert interception.check({"exclusions": [rule]}, "Remediation", where) is None
        return
    with pytest.raises(interception.Blocked) as blocked:
        interception.check({"exclusions": [rule]}, "Remediation", where)
    assert blocked.value.code == outcome


def test_the_highest_priority_rule_wins():
    base = {"target": "All actions", "match": "all resources", "enabled": True}
    policies = [{**base, "name": "a", "priority": 1, "policy": "Block"}]
    policies.append({**base, "name": "b", "priority": 2, "policy": "Allow"})
    where = interception.resource(CONTAINER, "azure", "S1")
    assert interception.check({"policies": policies}, "Reporting", where)["name"] == "b"
