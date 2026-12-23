"""Durable approvals through the HTTP API, backed by PostgreSQL."""

import os
import threading
import uuid

import psycopg2
import pytest

from api.models.finding import DatabaseManager
from tests.conftest import bearer
from tests.test_scan_admission_migration_postgres import _HEAD, _scratch_database, _upgrade

pytestmark = pytest.mark.skipif(
    not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is required for PostgreSQL tests"
)


@pytest.fixture()
def desk(scoped_app, two_accounts):
    """Requests as account A's operator and admin, and as account B's admin."""

    class Desk:
        client = scoped_app.test_client()
        accounts = two_accounts
        finding = two_accounts.findings[two_accounts.a][1]
        operator = bearer("operator", "olivia", subscription_id=two_accounts.a)
        admin = bearer("admin", "adam", subscription_id=two_accounts.a)
        other_admin = bearer("admin", "bianca", subscription_id=two_accounts.b)

        def submit(self, finding=None, headers=None, note="please check"):
            return self.client.post(
                f"/api/findings/{finding or self.finding}/reviews",
                json={"note": note},
                headers=headers or self.operator,
            )

        def decide(self, action_id, decision="approved", headers=None, note="looks right"):
            return self.client.post(
                f"/api/reviews/{action_id}/decision",
                json={"decision": decision, "note": note},
                headers=headers or self.admin,
            )

        def open_review(self):
            return self.submit().get_json()["review"]["action_id"]

        def get(self, path, headers=None):
            return self.client.get(path, headers=headers or self.operator)

    return Desk()


def test_a_decision_is_stored_with_its_actor_note_and_audit_event(desk):
    submitted = desk.submit()
    assert submitted.status_code == 201
    action_id = submitted.get_json()["review"]["action_id"]
    decided = desk.decide(action_id)
    assert decided.status_code == 200 and decided.get_json()["outcome"] == "recorded"

    record = desk.get(f"/api/reviews/{action_id}").get_json()
    assert (record["status"], record["decision"], record["decided_by"]) == ("APPROVED", "approved", "adam")
    assert (record["proposed_by"], record["request_note"], record["decision_note"]) == (
        "olivia",
        "please check",
        "looks right",
    )
    assert record["decided_at"] and record["subscription_id"] == desk.accounts.a
    assert [(event["event"], event["actor"]) for event in record["history"]] == [
        ("proposed", "olivia"),
        ("approved", "adam"),
    ]
    from_finding = desk.get(f"/api/reviews?finding_id={desk.finding}").get_json()["reviews"]
    assert [row["action_id"] for row in from_finding] == [action_id]


def test_an_approval_never_executes_anything(desk):
    action_id = desk.open_review()
    desk.decide(action_id)
    record = desk.get(f"/api/reviews/{action_id}").get_json()
    assert record["executed_at"] is None and record["executed_by"] is None
    assert not any(event["event"].startswith("execution") for event in record["history"])
    rules = [rule.rule for rule in desk.client.application.url_map.iter_rules()]
    assert not any("execute" in rule for rule in rules)


def test_submitting_twice_returns_the_open_review(desk):
    first, second = desk.submit(), desk.submit(note="again")
    assert (first.status_code, second.status_code) == (201, 200)
    assert second.get_json()["outcome"] == "existing"
    assert second.get_json()["review"]["request_note"] == "please check"


def test_a_retried_decision_is_idempotent_and_a_different_one_conflicts(desk):
    action_id = desk.open_review()
    desk.decide(action_id)
    retry = desk.decide(action_id, note="retry")
    assert retry.status_code == 200 and retry.get_json()["outcome"] == "existing"
    assert retry.get_json()["review"]["decision_note"] == "looks right"
    changed = desk.decide(action_id, "rejected")
    assert changed.status_code == 409
    assert changed.get_json()["code"] == "already_decided" and changed.get_json()["status"] == "APPROVED"
    assert len(desk.get(f"/api/reviews/{action_id}").get_json()["history"]) == 2


def test_only_one_of_several_concurrent_reviewers_wins(desk):
    action_id = desk.open_review()
    barrier, results = threading.Barrier(4), []

    def review(index):
        headers = bearer("admin", f"reviewer-{index}", subscription_id=desk.accounts.a)
        client = desk.client.application.test_client()
        barrier.wait(timeout=10)
        decision = "approved" if index % 2 else "rejected"
        results.append(
            client.post(
                f"/api/reviews/{action_id}/decision", json={"decision": decision, "note": "mine"}, headers=headers
            ).status_code
        )

    threads = [threading.Thread(target=review, args=(index,)) for index in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == [200, 409, 409, 409]
    assert len(desk.get(f"/api/reviews/{action_id}").get_json()["history"]) == 2


def test_permissions(desk):
    viewer = bearer("viewer", "vera", subscription_id=desk.accounts.a)
    assert desk.submit(headers=viewer).status_code == 403
    action_id = desk.open_review()
    assert desk.decide(action_id, headers=desk.operator).status_code == 403
    assert desk.get(f"/api/reviews/{action_id}", headers=viewer).status_code == 200


def test_the_submitter_cannot_approve_their_own_request_by_default(desk, monkeypatch):
    action_id = desk.submit(headers=desk.admin).get_json()["review"]["action_id"]
    refused = desk.decide(action_id)
    assert refused.status_code == 409 and refused.get_json()["code"] == "self_approval"
    monkeypatch.setenv("OPENSHIELD_ALLOW_SELF_APPROVAL", "true")
    assert desk.decide(action_id).status_code == 200


def test_a_stale_finding_cannot_be_submitted_or_approved(desk):
    action_id = desk.open_review()
    desk.accounts.scan(desk.accounts.a, 1, [])
    refused = desk.decide(action_id)
    assert refused.status_code == 409 and refused.get_json()["code"] == "stale_finding"
    assert desk.decide(action_id, "rejected").status_code == 200
    assert desk.submit().get_json()["code"] == "stale_finding"


def test_a_finding_still_reported_by_a_newer_scan_can_be_approved(desk):
    action_id = desk.open_review()
    desk.accounts.scan(desk.accounts.a, 1, ["a-new"])
    assert desk.decide(action_id).status_code == 200


def test_another_account_cannot_see_or_decide_a_review(desk):
    action_id = desk.open_review()
    assert desk.submit(headers=desk.other_admin).status_code == 404
    assert desk.get(f"/api/reviews/{action_id}", headers=desk.other_admin).status_code == 404
    assert desk.decide(action_id, headers=desk.other_admin).status_code == 404
    for path in ("/api/reviews", f"/api/reviews?finding_id={desk.finding}", "/api/activity"):
        body = desk.get(path, headers=desk.other_admin).get_data(as_text=True)
        assert action_id not in body and desk.accounts.a not in body
    assert desk.get(f"/api/reviews?account=azure:{desk.accounts.a}", headers=desk.other_admin).status_code == 403


@pytest.mark.parametrize(
    "body", [{}, {"decision": "approved"}, {"decision": "maybe", "note": "x"}, {"decision": "approved", "note": "  "}]
)
def test_an_incomplete_decision_is_rejected(desk, body):
    action_id = desk.open_review()
    response = desk.client.post(f"/api/reviews/{action_id}/decision", json=body, headers=desk.admin)
    assert response.status_code == 400
    assert desk.get(f"/api/reviews/{action_id}").get_json()["status"] == "PROPOSED"


def test_a_failed_audit_write_rolls_the_decision_back(desk, monkeypatch):
    from api.models.remediation import RemediationGate

    action_id = desk.open_review()

    def broken(*args, **kwargs):
        raise RuntimeError("audit unavailable")

    monkeypatch.setattr(RemediationGate, "_audit", staticmethod(broken))
    assert desk.decide(action_id).status_code == 500
    monkeypatch.undo()
    with psycopg2.connect(os.environ["DATABASE_URL"]) as conn, conn.cursor() as cur:
        cur.execute("SELECT status, decision FROM remediation_actions WHERE action_id = %s", (action_id,))
        assert cur.fetchone() == ("PROPOSED", None)


def test_activity_lists_scans_and_reviews_newest_first(desk):
    desk.decide(desk.open_review())
    events = desk.get("/api/activity").get_json()["events"]
    assert [event["event"] for event in events[:2]] == ["approved", "proposed"]
    assert {"requested", "completed"} <= {event["event"] for event in events}
    assert {event["subscription_id"] for event in events} == {desk.accounts.a}


def test_upgrade_keeps_existing_scans_and_recovers_earlier_decisions():
    """A populated pre-upgrade database keeps its rows, links and decisions."""
    scan_id, action_id = str(uuid.uuid4()), str(uuid.uuid4())
    with _scratch_database() as dsn:
        _upgrade(dsn, "f2a3b4c5d6e7")
        with psycopg2.connect(dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO scans (scan_id, subscription_id, started_at, status) "
                "VALUES (%s, 'legacy-sub', now(), 'completed')",
                (scan_id,),
            )
            cur.execute(
                "INSERT INTO findings (scan_id, rule_id, rule_name, severity, resource_id, detected_at, finding_key) "
                "VALUES (%s, 'AZ-TEST-001', 'Legacy', 'HIGH', 'r', now(), 'k') RETURNING id",
                (scan_id,),
            )
            finding_id = cur.fetchone()[0]
            cur.execute(
                "INSERT INTO remediation_actions (action_id, finding_id, playbook, playbook_sha256, "
                "subscription_id, status, proposed_by) VALUES (%s, %s, 'p', 'h', 'legacy-sub', 'REJECTED', 'olivia')",
                (action_id, finding_id),
            )
            cur.execute(
                "INSERT INTO remediation_audit_log (action_id, event, actor, detail) VALUES "
                "(%s, 'proposed', 'olivia', '{}'), (%s, 'rejected', 'adam', '{\"reason\": \"not now\"}')",
                (action_id, action_id),
            )
        _upgrade(dsn, _HEAD)
        db = DatabaseManager(dsn)
        try:
            scan = db.get_scan(scan_id, accounts=["azure:legacy-sub"])
            assert (scan["provider"], scan["subscription_id"]) == ("azure", "legacy-sub")
            assert db.get_finding_by_id(finding_id)["scan_id"] == scan_id
        finally:
            db.close()
        with psycopg2.connect(dsn) as conn, conn.cursor() as cur:
            cur.execute("SELECT decision, decided_by, decision_note, decided_at IS NOT NULL FROM remediation_actions")
            assert cur.fetchone() == ("rejected", "adam", "not now", True)
