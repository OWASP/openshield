"""Investigations and approved changes end to end: API, worker and PostgreSQL.

Azure and the model are fakes. Everything else, including the queue, leases and
decisions, is the real code.
"""

import os
import threading
import uuid

import psycopg2
import pytest

from api.models.finding import DatabaseManager
from api.models.investigation import InvestigationStore
from scanner import investigation_worker as worker
from scanner.container_connector import CONNECTORS, ReadFailed, WriteRejected, WriteUncertain, parse_container_id
from tests.conftest import bearer
from tests.test_scan_admission_migration_postgres import _HEAD, _alembic_config, _scratch_database, _upgrade

pytestmark = pytest.mark.skipif(
    not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is required for PostgreSQL tests"
)


class Crash(BaseException):
    """The worker process dying: nothing after this point runs."""


class Cloud:
    """One fake container. ``faults`` maps an operation to errors for its next calls."""

    def __init__(self):
        self.level, self.etag = "Container", 1
        self.account = {"allow_blob_public_access": True, "public_network_access": "Enabled"}
        self.logging = {"read_logging_enabled": False}
        self.faults, self.reads, self.writes = {}, [], 0
        self.ignore_writes = False

    def _call(self, operation):
        errors = self.faults.get(operation)
        if errors:
            error = errors.pop(0) if isinstance(errors, list) else errors
            if error:
                raise error

    def change(self, level):
        self.level, self.etag = level, self.etag + 1

    # Reader

    def read_container(self):
        self.reads.append("container")
        self._call("read_container")
        return {"public_access": self.level, "etag": str(self.etag)}

    def read_storage_account(self):
        self._call("read_storage_account")
        return dict(self.account)

    def read_blob_access_logging(self):
        self._call("read_blob_access_logging")
        return dict(self.logging)

    # Writer

    def set_private(self):
        self._call("before_write")
        self.writes += 1
        if not self.ignore_writes:
            self.change("None")
        self._call("after_write")


@pytest.fixture()
def lab(scoped_app, two_accounts, monkeypatch):
    cloud = Cloud()
    monkeypatch.setitem(
        CONNECTORS,
        "azure",
        {"parse": parse_container_id, "reader": lambda _ref: cloud, "writer": lambda _ref: cloud},
    )
    monkeypatch.setenv("OPENSHIELD_APPLY_CHANGES", "true")
    monkeypatch.setenv("OPENSHIELD_REMEDIATION_CLIENT_ID", "remediator")
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS", f"{two_accounts.a},{two_accounts.b}")
    monkeypatch.delenv("OPENSHIELD_MODEL_PROFILES", raising=False)
    monkeypatch.delenv("OPENSHIELD_ALLOW_SELF_APPROVAL", raising=False)

    class Lab:
        client = scoped_app.test_client()
        a, b = two_accounts.a, two_accounts.b
        accounts = two_accounts
        operator = bearer("operator", "olivia", subscription_id=a)
        admin = bearer("admin", "adam", subscription_id=a)
        viewer = bearer("viewer", "vera", subscription_id=a)
        other_admin = bearer("admin", "bianca", subscription_id=b)
        db = DatabaseManager(os.environ["DATABASE_URL"])
        store = InvestigationStore(db)

        def container(self, name="app-logs", account=None):
            return (
                f"/subscriptions/{account or self.a}/resourceGroups/rg/providers/Microsoft.Storage"
                f"/storageAccounts/stlogs/blobServices/default/containers/{name}"
            )

        def post(self, path, body=None, headers=None, **extra):
            return self.client.post(path, json=body or {}, headers={**(headers or self.operator), **extra})

        def get(self, path, headers=None):
            return self.client.get(path, headers=headers or self.operator)

        def start(self, **body):
            response = self.post(
                "/api/investigations", {"resource_id": self.container(), "goal": "Check exposure", **body}
            )
            assert response.status_code == 202, response.get_json()
            return response.get_json()["run_id"]

        def run(self, run_id):
            return self.get(f"/api/investigations/{run_id}").get_json()

        def sql(self, statement, *params):
            with psycopg2.connect(os.environ["DATABASE_URL"]) as conn, conn.cursor() as cur:
                cur.execute(statement, params)
                return cur.fetchall() if cur.description else None

        def due_now(self):
            """Skip backoff waits without changing any other state."""
            self.sql("UPDATE investigations SET next_attempt_at = now() WHERE next_attempt_at > now()")
            self.sql("UPDATE change_actions SET next_attempt_at = now() WHERE next_attempt_at > now()")

        def lose_worker(self):
            """What a restart looks like once the dead worker's claim has expired."""
            self.sql("UPDATE investigations SET lease_expires_at = now() - interval '1 second' WHERE lease_owner <> ''")
            self.sql("UPDATE change_actions SET lease_expires_at = now() - interval '1 second' WHERE lease_owner <> ''")

        def work(self, limit=60):
            """Run the worker until nothing is due, ignoring backoff waits."""
            for _ in range(limit):
                self.due_now()
                if not (worker.advance_action(self.store, "w") | worker.advance_run(self.store, "w")):
                    return
            raise AssertionError("the worker never became idle")

        def proposal(self, **body):
            run_id = self.start(**body)
            self.work()
            return self.run(run_id)["proposals"][0]

        def decide(self, proposal, decision="approved", headers=None, **body):
            return self.post(
                f"/api/proposals/{proposal['proposal_id']}/decision",
                {"decision": decision, "note": "agreed", "content_sha256": proposal["content_sha256"], **body},
                headers or self.admin,
            )

        def latest(self, proposal):
            return self.run(proposal["run_id"])["proposals"][0]

        def events(self, run_id):
            return [event["event"] for event in self.run(run_id)["events"]]

    lab = Lab()
    lab.cloud = cloud
    yield lab
    lab.db.close()
    tables = ("investigation_events", "change_proposals", "investigation_evidence")
    with psycopg2.connect(os.environ["DATABASE_URL"]) as conn, conn.cursor() as cur:
        for table in tables:
            cur.execute(f"ALTER TABLE {table} DISABLE TRIGGER USER")
        cur.execute("UPDATE investigations SET current_proposal_id = NULL")
        for table in (tables[0], "change_actions", tables[1], "investigation_steps", tables[2], "investigations"):
            cur.execute(f"DELETE FROM {table}")
        for table in tables:
            cur.execute(f"ALTER TABLE {table} ENABLE TRIGGER USER")


# Durable, restartable, read-only runs


def test_a_run_survives_a_worker_restart_and_keeps_its_evidence(lab):
    run_id = lab.start()
    worker.advance_run(lab.store, "first")
    before = lab.run(run_id)
    assert before["status"] == "running" and before["steps_finished"] == 1

    lab.cloud.faults["read_container"] = [Crash()]
    with pytest.raises(Crash):
        worker.advance_run(lab.store, "first")
    assert not worker.advance_run(lab.store, "second"), "a live claim must not be taken over"
    lab.lose_worker()
    lab.work()

    after = lab.run(run_id)
    assert after["status"] == "completed" and after["issue"] == "open" and after["gaps"] == 0
    assert after["evidence"][0] == before["evidence"][0]
    assert [row["operation"] for row in after["evidence"]] == [
        "read_storage_account",
        "read_container",
        "read_blob_access_logging",
    ]
    assert lab.cloud.writes == 0


def test_a_step_that_keeps_killing_its_worker_is_bounded(lab):
    run_id = lab.start(limits={"attempts": 2})
    lab.cloud.faults["read_container"] = Crash()
    worker.advance_run(lab.store, "w")
    for _ in range(2):
        with pytest.raises(Crash):
            worker.advance_run(lab.store, "w")
        lab.lose_worker()
    lab.work()
    assert (lab.run(run_id)["status"], lab.run(run_id)["stop_reason"]) == ("stopped", "retry_limit")


def test_pause_resume_and_cancel(lab):
    run_id = lab.start()
    worker.advance_run(lab.store, "w")
    assert lab.post(f"/api/investigations/{run_id}/pause").get_json()["status"] == "paused"
    lab.work()
    assert lab.run(run_id)["steps_finished"] == 1
    assert lab.post(f"/api/investigations/{run_id}/pause").status_code == 409
    assert lab.post(f"/api/investigations/{run_id}/resume").get_json()["status"] == "running"
    worker.advance_run(lab.store, "w")
    assert lab.post(f"/api/investigations/{run_id}/cancel").get_json()["status"] == "cancelled"
    lab.work()
    final = lab.run(run_id)
    assert final["status"] == "cancelled" and final["proposals"] == [] and len(final["evidence"]) == 2


def test_cancelling_during_a_step_discards_its_result(lab):
    run_id = lab.start()

    class CancelsMidRead(Cloud):
        def read_storage_account(self):
            assert lab.post(f"/api/investigations/{run_id}/cancel").status_code == 200
            return {}

    CONNECTORS["azure"]["reader"] = lambda _ref: CancelsMidRead()
    worker.advance_run(lab.store, "w")
    assert lab.run(run_id)["status"] == "cancelled" and lab.run(run_id)["evidence"] == []


def test_an_idempotency_key_starts_one_run(lab):
    body = {"resource_id": lab.container(), "goal": "Check"}
    first = lab.post("/api/investigations", body, **{"Idempotency-Key": "k1"})
    again = lab.post("/api/investigations", body, **{"Idempotency-Key": "k1"})
    assert (first.status_code, again.status_code) == (202, 200)
    assert first.get_json()["run_id"] == again.get_json()["run_id"]
    other = lab.post("/api/investigations", {**body, "goal": "Different"}, **{"Idempotency-Key": "k1"})
    assert other.get_json()["code"] == "request_key_reused"


# Permissions, rate limits and budgets


def test_missing_permission_on_the_container_stops_with_a_reason(lab):
    lab.cloud.faults["read_container"] = ReadFailed("permission_denied")
    run_id = lab.start()
    lab.work()
    run = lab.run(run_id)
    assert (run["status"], run["stop_reason"], run["issue"]) == ("stopped", "permission_denied", "unknown")
    assert len(lab.cloud.reads) == 1, "a refused read is not retried"
    assert run["proposals"] == [] and len(run["evidence"]) == 1


def test_missing_optional_evidence_is_a_gap_and_the_proposal_says_so(lab):
    lab.cloud.faults["read_storage_account"] = ReadFailed("permission_denied")
    lab.cloud.faults["read_blob_access_logging"] = ReadFailed("unsupported")
    run_id = lab.start()
    lab.work()
    run = lab.run(run_id)
    assert run["status"] == "completed" and run["gaps"] == 2
    gaps = {step["step"]: step["detail"]["code"] for step in run["steps"] if step["status"] == "gap"}
    assert gaps == {"storage_account": "permission_denied", "access_logging": "unsupported"}
    assert any("could not be determined" in line for line in run["proposals"][0]["content"]["unknowns"])


def test_rate_limits_are_retried_with_backoff_and_then_stop(lab):
    limited = ReadFailed("rate_limited", transient=True, retry_after=60)
    lab.cloud.faults["read_container"] = [limited, None]
    recovered = lab.start()
    worker.advance_run(lab.store, "w")
    worker.advance_run(lab.store, "w")
    [(wait,)] = lab.sql("SELECT EXTRACT(EPOCH FROM next_attempt_at - now()) FROM investigations")
    assert 50 < wait <= 60, "the provider's Retry-After is respected"
    assert not worker.advance_run(lab.store, "w")
    lab.work()
    assert lab.run(recovered)["status"] == "completed"

    lab.cloud.reads.clear()
    lab.cloud.faults["read_container"] = limited
    exhausted = lab.start(limits={"attempts": 3})
    lab.work()
    assert (lab.run(exhausted)["status"], lab.run(exhausted)["stop_reason"]) == ("stopped", "rate_limited")
    assert len(lab.cloud.reads) == 3


def test_the_time_limit_stops_the_run_but_not_while_paused(lab):
    run_id = lab.start(limits={"minutes": 5})
    worker.advance_run(lab.store, "w")
    lab.post(f"/api/investigations/{run_id}/pause")
    lab.sql(
        "UPDATE investigations SET paused_at = paused_at - interval '1 hour', "
        "deadline_at = deadline_at - interval '1 hour'"
    )
    lab.post(f"/api/investigations/{run_id}/resume")
    worker.advance_run(lab.store, "w")
    assert lab.run(run_id)["status"] == "running"
    lab.sql("UPDATE investigations SET deadline_at = now() - interval '1 second'")
    lab.work()
    run = lab.run(run_id)
    assert (run["status"], run["stop_reason"]) == ("stopped", "time_limit") and len(run["evidence"]) == 2


# Models


PROFILE = (
    '[{"id": "local", "provider": "openai_compatible", "model": "m", '
    '"base_url": "http://model.test/v1", "api_key_env": "MODEL_KEY"}]'
)


def use_model(monkeypatch, *answers):
    asked = []

    def complete(_profile, system, messages, tools):
        asked.append({"system": system, "messages": list(messages), "tools": [t["function"]["name"] for t in tools]})
        answer = answers[min(len(asked), len(answers)) - 1]
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setenv("OPENSHIELD_MODEL_PROFILES", PROFILE)
    monkeypatch.setenv("MODEL_KEY", "not-shown-anywhere")
    monkeypatch.setattr(worker.model_profiles, "complete", complete)
    return asked


def analysis(run):
    return next(step for step in run["steps"] if step["step"] == "analysis")


def test_a_model_that_disconnects_mid_run_leaves_the_checks_complete(lab, monkeypatch):
    read = {"type": "tool_use", "name": "read_container", "args": {"resource_id": lab.container()}}
    use_model(monkeypatch, read, RuntimeError("connection lost"))
    run_id = lab.start(model_profile="local")
    lab.work()
    run = lab.run(run_id)
    assert run["status"] == "completed" and run["issue"] == "open" and len(run["proposals"]) == 1
    assert (analysis(run)["status"], analysis(run)["detail"]["code"]) == ("gap", "model_unavailable")
    assert run["model_calls"] <= run["limits"]["model_calls"]


def test_a_model_can_only_use_listed_reads_on_the_container_under_review(lab, monkeypatch):
    def use(name, args):
        return {"type": "tool_use", "name": name, "args": args}

    asked = use_model(
        monkeypatch,
        use("set_private", {"resource_id": lab.container()}),
        use("read_container", {"resource_id": lab.container("payroll")}),
        use("read_container", {"resource_id": lab.container(), "extra": 1}),
        use("read_container", {"resource_id": lab.container()}),
        {"type": "text", "text": "Anonymous access is configured."},
    )
    run_id = lab.start(model_profile="local", limits={"model_calls": 5})
    lab.work()
    run = lab.run(run_id)
    assert analysis(run)["detail"] == {"text": "Anonymous access is configured.", "profile": "local"}
    tools = [event["event"] for event in run["events"] if event["event"].startswith("model_tool")]
    assert tools == ["model_tool_refused"] * 3 + ["model_tool_read"]
    assert lab.cloud.writes == 0
    assert all(name.startswith("read_") for name in asked[0]["tools"])
    assert "not-shown-anywhere" not in str(run) + str(asked)


def test_a_model_that_never_answers_stops_at_the_call_limit(lab, monkeypatch):
    use_model(monkeypatch, {"type": "tool_use", "name": "read_container", "args": {"resource_id": lab.container()}})
    run_id = lab.start(model_profile="local", limits={"model_calls": 2})
    lab.work()
    assert analysis(lab.run(run_id))["detail"]["code"] == "model_call_limit"
    assert lab.run(run_id)["model_calls"] == 2


def test_profiles_hide_endpoints_and_credentials(lab, monkeypatch):
    use_model(monkeypatch)
    listed = lab.get("/api/model-profiles", lab.viewer).get_json()["profiles"]
    assert listed == [{"id": "local", "name": "local", "provider": "openai_compatible", "model": "m"}]
    unknown = {"resource_id": lab.container(), "goal": "x", "model_profile": "other"}
    assert lab.post("/api/investigations", unknown).status_code == 400


# Proposals and who may decide them


def test_the_proposal_is_exact_versioned_and_immutable(lab):
    proposal = lab.proposal()
    content = proposal["content"]
    assert (content["observed"], content["intended"]) == ({"public_access": "Container"}, {"public_access": "None"})
    assert content["target"]["resource_id"] == lab.container() and not proposal["expired"]
    for statement in (
        "UPDATE change_proposals SET version = 9",
        "DELETE FROM change_proposals",
        "TRUNCATE change_proposals CASCADE",
    ):
        with pytest.raises(psycopg2.Error, match="cannot be changed"):
            lab.sql(statement)

    assert lab.post(f"/api/investigations/{proposal['run_id']}/refresh").status_code == 200
    assert lab.decide(proposal).get_json()["code"] == "proposal_replaced"
    lab.work()
    versions = lab.run(proposal["run_id"])["proposals"]
    assert [(row["version"], row["current"]) for row in versions] == [(2, True), (1, False)]
    assert lab.decide(proposal).get_json()["code"] == "proposal_replaced"
    assert lab.decide(versions[0]).status_code == 200


def test_a_private_container_gets_no_proposal(lab):
    lab.cloud.change("None")
    run_id = lab.start()
    lab.work()
    assert lab.run(run_id)["issue"] == "none" and lab.run(run_id)["proposals"] == []


def test_an_unreported_level_is_unknown_not_a_pass(lab):
    lab.cloud.change(None)
    run_id = lab.start()
    lab.work()
    assert lab.run(run_id)["issue"] == "unknown" and lab.run(run_id)["proposals"] == []


def test_another_account_cannot_see_or_touch_a_run(lab):
    proposal = lab.proposal()
    run_path, proposal_path = f"/api/investigations/{proposal['run_id']}", f"/api/proposals/{proposal['proposal_id']}"
    other = lab.other_admin
    assert lab.get(run_path, other).status_code == 404
    assert lab.get("/api/investigations", other).get_json()["count"] == 0
    assert lab.get("/api/proposals", other).get_json()["proposals"] == []
    for command in ("pause", "cancel", "refresh"):
        assert lab.post(f"{run_path}/{command}", headers=other).status_code == 404
    assert lab.decide(proposal, headers=other).status_code == 404
    assert lab.post(f"{proposal_path}/check", headers=other).status_code == 404
    shown = {"proposal_id": proposal["proposal_id"], "content_sha256": proposal["content_sha256"]}
    fixed = lab.post("/api/proposals/fix", {"message": "fix it", "displayed": [shown]}, other)
    assert fixed.get_json()["code"] == "none_displayed"
    foreign = {"resource_id": lab.container(account=lab.b), "goal": "x"}
    assert lab.post("/api/investigations", foreign).status_code == 403
    foreign_finding = {"resource_id": lab.container(), "goal": "x", "finding_id": lab.accounts.findings[lab.b][0]}
    assert lab.post("/api/investigations", foreign_finding).status_code == 400
    lab.work()
    assert lab.cloud.writes == 0


def test_only_an_admin_who_did_not_ask_may_approve(lab):
    proposal = lab.proposal()
    assert lab.decide(proposal, headers=lab.viewer).status_code == 403
    assert lab.decide(proposal, headers=lab.operator).status_code == 403
    same_person = bearer("admin", "olivia", subscription_id=lab.a)
    assert lab.decide(proposal, headers=same_person).get_json()["code"] == "self_approval"
    assert lab.post("/api/investigations", {"resource_id": lab.container(), "goal": "x"}, lab.viewer).status_code == 403


def test_whoever_asked_for_a_proposal_again_may_not_approve_it(lab):
    first = lab.proposal()
    run_id = first["run_id"]
    assert lab.post(f"/api/investigations/{run_id}/refresh", {}, lab.admin).status_code < 300
    lab.work()
    proposal = lab.get(f"/api/investigations/{run_id}").get_json()["proposals"][0]
    assert proposal["version"] == first["version"] + 1
    refused = lab.decide(proposal)
    assert (refused.status_code, refused.get_json()["code"]) == (409, "self_approval")
    lab.work()
    assert lab.cloud.writes == 0


def test_a_change_needs_a_listed_account(lab, monkeypatch):
    waiting = lab.proposal()
    monkeypatch.delenv("OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS")
    monkeypatch.delenv("OPENSHIELD_AUTHORIZED_ACCOUNTS", raising=False)
    refused = lab.decide(waiting)
    assert (refused.status_code, refused.get_json()["code"]) == (409, "account_not_listed")
    lab.work()
    assert lab.cloud.writes == 0


def test_a_decision_is_bound_to_the_displayed_content(lab):
    proposal = lab.proposal()
    assert lab.decide(proposal, content_sha256="0" * 64).get_json()["code"] == "proposal_mismatch"
    lab.sql("ALTER TABLE change_proposals DISABLE TRIGGER USER")
    lab.sql("UPDATE change_proposals SET expires_at = now() - interval '1 second'")
    lab.sql("ALTER TABLE change_proposals ENABLE TRIGGER USER")
    assert lab.decide(proposal).get_json()["code"] == "proposal_expired"


def test_nothing_can_be_approved_where_changes_are_not_enabled(lab, monkeypatch):
    proposal = lab.proposal()
    monkeypatch.delenv("OPENSHIELD_APPLY_CHANGES")
    assert lab.decide(proposal).get_json()["code"] == "apply_disabled"
    assert lab.run(proposal["run_id"])["apply_available"] is False
    assert lab.decide(proposal, "rejected").status_code == 200


def test_fix_it_needs_one_displayed_proposal(lab):
    first, second = lab.proposal(), lab.proposal(resource_id=lab.container("exports"))
    shown = [{key: row[key] for key in ("proposal_id", "content_sha256")} for row in (first, second)]

    def say(message, displayed):
        return lab.post("/api/proposals/fix", {"message": message, "displayed": displayed}, lab.admin)

    assert say("fix it", []).get_json()["code"] == "none_displayed"
    assert say("fix it", shown).get_json()["code"] == "ambiguous"
    for message in ("do not fix it", "should we fix it?", "fix it tomorrow", "fix"):
        assert say(message, shown[:1]).get_json()["code"] == "not_understood"
    assert lab.post("/api/proposals/fix", {"message": "fix it", "displayed": shown[:1]}).status_code == 403
    approved = say("Yes, please fix it!", shown[:1])
    assert approved.status_code == 200 and approved.get_json()["proposal"]["note"] == "Yes, please fix it!"
    assert say("fix it", shown[:1]).get_json()["outcome"] == "existing"
    assert lab.latest(second)["decision"] is None


# Applying once, and verifying


def test_an_approved_change_is_applied_once_and_verified_by_a_fresh_check(lab):
    proposal = lab.proposal()
    assert lab.decide(proposal).get_json()["outcome"] == "recorded"
    assert lab.cloud.writes == 0, "the API never writes"
    worker.advance_action(lab.store, "w")
    assert lab.latest(proposal)["action_status"] == "applied"
    assert lab.run(proposal["run_id"])["issue"] == "open", "applied is not the same as fixed"
    lab.work()
    done, run = lab.latest(proposal), lab.run(proposal["run_id"])
    assert (done["action_status"], run["issue"], lab.cloud.writes) == ("verified", "closed", 1)
    evidence = {row["evidence_id"]: row for row in run["evidence"]}
    assert evidence[done["before_evidence_id"]]["observed"]["public_access"] == "Container"
    assert evidence[done["after_evidence_id"]]["observed"]["public_access"] == "None"
    actors = [(row["event"], row["actor"]) for row in run["events"]][-4:]
    assert actors == [
        ("approved", "adam"),
        ("write_started", "worker"),
        ("change_applied", "worker"),
        ("verified_fixed", "worker"),
    ]
    assert lab.decide(proposal).get_json()["outcome"] == "existing"
    assert lab.decide(proposal, "rejected").get_json()["code"] == "already_decided"
    lab.work()
    assert lab.cloud.writes == 1


def test_simultaneous_approvals_record_one_decision(lab):
    proposal = lab.proposal()
    reviewers = [bearer("admin", f"admin-{n}", subscription_id=lab.a) for n in range(6)]
    results, barrier = [], threading.Barrier(len(reviewers))

    def approve(headers):
        barrier.wait()
        results.append(
            lab.client.application.test_client()
            .post(
                f"/api/proposals/{proposal['proposal_id']}/decision",
                json={"decision": "approved", "note": "n", "content_sha256": proposal["content_sha256"]},
                headers=headers,
            )
            .status_code
        )

    threads = [threading.Thread(target=approve, args=(headers,)) for headers in reviewers]
    [thread.start() for thread in threads]
    [thread.join() for thread in threads]
    assert sorted(results) == [200] + [409] * 5
    lab.work()
    assert lab.cloud.writes == 1


def test_a_crash_after_the_provider_accepted_the_write_does_not_repeat_it(lab):
    proposal = lab.proposal()
    lab.decide(proposal)
    lab.cloud.faults["after_write"] = [Crash()]
    with pytest.raises(Crash):
        worker.advance_action(lab.store, "w")
    assert lab.latest(proposal)["action_status"] == "applying"
    assert not worker.advance_action(lab.store, "second"), "the claim is still held"
    lab.lose_worker()
    worker.advance_action(lab.store, "second")
    assert (lab.latest(proposal)["action_status"], lab.latest(proposal)["reason"]) == (
        "applied",
        "confirmed_after_uncertain_write",
    )
    lab.work()
    assert lab.latest(proposal)["action_status"] == "verified" and lab.cloud.writes == 1


def test_a_crash_before_the_write_reached_the_provider_is_retried(lab):
    proposal = lab.proposal()
    lab.decide(proposal)
    lab.cloud.faults["before_write"] = [Crash()]
    with pytest.raises(Crash):
        worker.advance_action(lab.store, "w")
    lab.lose_worker()
    lab.work()
    done = lab.latest(proposal)
    assert (done["action_status"], done["write_attempts"], lab.cloud.writes) == ("verified", 2, 1)


def test_a_lost_answer_is_read_back_before_anything_else(lab):
    proposal = lab.proposal()
    lab.decide(proposal)
    lab.cloud.faults["after_write"] = [WriteUncertain()]
    lab.work()
    assert lab.latest(proposal)["action_status"] == "verified" and lab.cloud.writes == 1


def test_an_unreadable_target_after_a_write_is_reported_as_unknown(lab):
    proposal = lab.proposal()
    lab.decide(proposal)
    lab.cloud.faults["after_write"] = [WriteUncertain()]
    worker.advance_action(lab.store, "w")
    lab.cloud.faults["read_container"] = ReadFailed("provider_unavailable", transient=True)
    lab.work()
    done = lab.latest(proposal)
    assert (done["action_status"], done["reason"]) == ("blocked", "outcome_unknown")
    lab.cloud.faults.clear()
    assert lab.post(f"/api/proposals/{proposal['proposal_id']}/check").status_code == 200
    lab.work()
    assert lab.latest(proposal)["action_status"] == "verified" and lab.cloud.writes == 1


@pytest.mark.parametrize("level", ["Container", "Blob"])
def test_a_target_that_changed_since_the_proposal_is_not_written(lab, level):
    proposal = lab.proposal()
    lab.decide(proposal)
    lab.cloud.change(level)
    lab.work()
    done = lab.latest(proposal)
    assert (done["action_status"], done["reason"], lab.cloud.writes) == ("blocked", "target_changed", 0)
    assert lab.run(proposal["run_id"])["issue"] == "open"


def test_a_change_someone_else_already_made_is_verified_without_a_write(lab):
    proposal = lab.proposal()
    lab.decide(proposal)
    lab.cloud.change("None")
    lab.work()
    done = lab.latest(proposal)
    assert (done["action_status"], done["write_attempts"], lab.cloud.writes) == ("verified", 0, 0)


def test_the_worker_checks_the_deployment_again_before_writing(lab, monkeypatch):
    disabled = lab.proposal()
    lab.decide(disabled)
    monkeypatch.delenv("OPENSHIELD_APPLY_CHANGES")
    lab.work()
    assert (lab.latest(disabled)["action_status"], lab.latest(disabled)["reason"]) == ("blocked", "apply_disabled")

    monkeypatch.setenv("OPENSHIELD_APPLY_CHANGES", "true")
    removed = lab.proposal()
    lab.decide(removed)
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS", lab.b)
    lab.work()
    monkeypatch.delenv("OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS")
    assert lab.latest(removed)["reason"] == "account_not_authorized"
    assert lab.cloud.writes == 0


def test_only_allowlisted_operations_are_applied(lab, monkeypatch):
    proposal = lab.proposal()
    lab.decide(proposal)
    monkeypatch.setattr(worker, "APPLY_ALLOWLIST", frozenset())
    lab.work()
    done = lab.latest(proposal)
    assert (done["action_status"], done["reason"], lab.cloud.writes) == ("blocked", "not_allowed", 0)


def test_a_refused_write_is_blocked_and_a_rate_limited_one_is_retried(lab):
    refused = lab.proposal()
    lab.decide(refused)
    lab.cloud.faults["before_write"] = [WriteRejected("permission_denied")]
    lab.work()
    assert (lab.latest(refused)["action_status"], lab.latest(refused)["reason"]) == ("blocked", "permission_denied")
    limited = lab.proposal()
    lab.decide(limited)
    lab.cloud.faults["before_write"] = [WriteRejected("rate_limited")]
    lab.work()
    assert lab.latest(limited)["action_status"] == "verified" and lab.cloud.writes == 1


def test_a_write_that_did_not_take_effect_leaves_the_issue_open(lab):
    lab.cloud.ignore_writes = True
    proposal = lab.proposal()
    lab.decide(proposal)
    lab.work()
    done = lab.latest(proposal)
    assert (done["action_status"], done["reason"]) == ("failed", "still_public")
    assert lab.run(proposal["run_id"])["issue"] == "open" and lab.cloud.writes == 1


def test_an_inconclusive_check_leaves_the_issue_open_until_checked_again(lab):
    proposal = lab.proposal()
    lab.decide(proposal)
    worker.advance_action(lab.store, "w")
    lab.cloud.faults["read_container"] = ReadFailed("provider_unavailable", transient=True)
    lab.work()
    assert lab.latest(proposal)["action_status"] == "verification_pending"
    assert lab.run(proposal["run_id"])["issue"] == "open"
    lab.cloud.faults.clear()
    lab.post(f"/api/proposals/{proposal['proposal_id']}/check")
    lab.work()
    assert lab.run(proposal["run_id"])["issue"] == "closed"
    assert lab.post(f"/api/proposals/{proposal['proposal_id']}/check").status_code == 409


def test_evidence_cannot_be_refreshed_while_a_change_is_in_progress(lab):
    proposal = lab.proposal()
    lab.decide(proposal)
    path = f"/api/investigations/{proposal['run_id']}/refresh"
    assert lab.post(path).get_json()["code"] == "change_in_progress"
    lab.work()
    assert lab.post(path).status_code == 200


def test_run_events_appear_in_account_activity(lab):
    proposal = lab.proposal()
    rows = lab.get("/api/activity").get_json()["events"]
    assert {row["event"] for row in rows if row["run_id"] == proposal["run_id"]} == {
        "requested",
        "proposed",
        "completed",
    }
    assert not any(row["run_id"] for row in lab.get("/api/activity", lab.other_admin).get_json()["events"])


def test_the_migration_reverses(lab):
    from alembic import command

    with _scratch_database() as dsn:
        _upgrade(dsn, _HEAD)
        previous = os.environ["DATABASE_URL"]
        os.environ["DATABASE_URL"] = dsn
        try:
            command.downgrade(_alembic_config(), "c3e5f7a9b1d2")
        finally:
            os.environ["DATABASE_URL"] = previous
        with psycopg2.connect(dsn) as conn, conn.cursor() as cur:
            cur.execute("SELECT to_regclass('investigations'), to_regclass('change_actions')")
            assert cur.fetchone() == (None, None)
        _upgrade(dsn, _HEAD)


def test_unusable_requests_are_refused(lab):
    good = {"resource_id": lab.container(), "goal": "x"}
    for change in (
        {"goal": ""},
        {"resource_id": "/subscriptions/x"},
        {"limits": {"minutes": 0}},
        {"limits": {"attempts": True}},
        {"limits": {"model_calls": 99}},
        {"extra": 1},
    ):
        assert lab.post("/api/investigations", {**good, **change}).status_code == 400, change
    assert lab.get(f"/api/investigations/{uuid.uuid4()}").status_code == 404
