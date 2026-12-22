"""Attack tests and bucket fixes through the API, the queue, the worker and PostgreSQL."""

import os
import uuid

import pytest

from api.agent import tools
from api.models.finding import DatabaseManager
from api.models.investigation import InvestigationStore
from scanner import attack_test, investigation_worker
from scanner.cloud.base import Check, CloudEngine, Hit, Rule
from scanner.container_connector import CONNECTORS
from tests.conftest import bearer
from tests.test_multicloud_postgres import Client, aws, run_worker_once  # noqa: F401

BUCKET = Rule("AWS-S3-001", "S3 bucket is public", "CRITICAL", "Storage", "Details", "Block public access")
ARN = "arn:aws:s3:::files"


def engine(_provider, account):
    client = Client(account)
    client.partition = "aws"
    hit = Hit(BUCKET, ARN, "files", "AWS::S3::Bucket", {"region": "eu-west-1"})
    return CloudEngine(account, client, [Check((BUCKET,), lambda *_: [hit])])


@pytest.fixture
def listed(aws, monkeypatch):  # noqa: F811
    client, account, ref, _ = aws
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_ACCOUNTS", ref)
    monkeypatch.setattr(attack_test, "_try_listing", lambda _probe: ("open", "Listed"))
    return client, account, ref


def test_an_attack_test_needs_an_admin_and_a_listed_account(aws, monkeypatch):  # noqa: F811
    client, _, ref, _ = aws
    send = lambda role, value=True: client.post(  # noqa: E731
        "/api/scans/trigger", json={"account": ref, "attack_test": value}, headers=bearer(role, accounts=[ref])
    )
    monkeypatch.delenv("OPENSHIELD_AUTHORIZED_ACCOUNTS", raising=False)
    monkeypatch.delenv("OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS", raising=False)
    assert send("operator").status_code == 403
    assert send("admin").get_json()["code"] == "account_not_listed"
    assert send("admin", "yes").status_code == 400
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_ACCOUNTS", ref)
    assert send("operator", False).status_code == 202
    # The running scan has no test, so returning it would be misleading.
    assert send("admin").get_json()["code"] == "scan_in_progress"


def test_an_attack_test_is_stored_with_its_scan(listed, monkeypatch):
    client, account, ref = listed
    admin = bearer("admin", "ada", accounts=[ref])
    asked = client.post("/api/scans/trigger", json={"account": ref, "attack_test": True}, headers=admin)
    scan_id = asked.get_json()["scan_id"]
    run_worker_once(monkeypatch, engine)
    scan = client.get(f"/api/scans/{scan_id}", headers=admin).get_json()
    assert scan["status"] == "completed" and scan["attack_test"] is True and "attack_authorized_by" not in scan
    assert [route["resource_id"] for route in scan["attack_report"]["routes"]] == [ARN]

    db = DatabaseManager(os.environ["DATABASE_URL"])
    conn = db._get_conn()
    answer = tools.get_attack_paths(conn, "", account, "t", cloud="aws")
    assert answer["scan_id"] == scan_id and len(answer["confirmed_routes"]) == 1
    assert tools.get_attack_paths(conn, scan_id, "000000000000", "t", cloud="aws")["status"] == "no_completed_scan"
    db.close()


def test_the_worker_checks_the_authorization_again(listed, monkeypatch):
    client, _, ref = listed
    admin = bearer("admin", "ada", accounts=[ref])
    asked = client.post("/api/scans/trigger", json={"account": ref, "attack_test": True}, headers=admin)
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_ACCOUNTS", "aws:000000000000")
    monkeypatch.setattr(attack_test, "run", lambda *_: pytest.fail("tested"))
    run_worker_once(monkeypatch, engine)
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_ACCOUNTS", ref)
    scan = client.get(f"/api/scans/{asked.get_json()['scan_id']}", headers=admin).get_json()
    assert scan["status"] == "failed" and "no longer be attack tested" in scan["error_message"]


def test_a_public_bucket_is_fixed_after_approval_and_verified(listed, monkeypatch):
    client, account, ref = listed
    monkeypatch.setenv("OPENSHIELD_APPLY_CHANGES", "true")
    monkeypatch.setenv("OPENSHIELD_AWS_REMEDIATION_ROLE_NAME", "fixer")
    monkeypatch.delenv("OPENSHIELD_ALLOW_SELF_APPROVAL", raising=False)

    class Bucket:
        level, writes = "Public", 0

        def read_container(self):
            return {"public_access": self.level, "own_blocks": {}, "public_policy": True, "public_acl": False}

        def read_storage_account(self):
            return {"account_blocks": {}}

        def read_blob_access_logging(self):
            return {"read_logging_enabled": True}

        def set_private(self):
            self.level, self.writes = "None", self.writes + 1

    bucket, targets = Bucket(), []

    def connect(ref):
        targets.append(ref)
        return bucket

    monkeypatch.setitem(CONNECTORS, "aws", {**CONNECTORS["aws"], "reader": connect, "writer": connect})
    operator = bearer("operator", "olivia", accounts=[ref])
    admin = bearer("admin", "ada", accounts=[ref])
    body = {"resource_id": ARN, "goal": "Close it"}
    start = lambda **more: client.post("/api/investigations", json=body | more, headers=operator)  # noqa: E731
    assert start().status_code == 400
    assert start(account="aws:000000000000").status_code == 403
    assert start(account="oracle:x1").status_code == 400
    run_id = start(account=ref).get_json()["run_id"]

    db = DatabaseManager(os.environ["DATABASE_URL"])
    store, owner = InvestigationStore(db), str(uuid.uuid4())
    try:
        for _ in range(12):
            investigation_worker.advance_run(store, owner)
        run = client.get(f"/api/investigations/{run_id}", headers=admin).get_json()
        assert run["status"] == "completed" and run["issue"] == "open" and run["apply_available"]
        proposal = run["proposals"][0]
        assert bucket.writes == 0
        decided = client.post(
            f"/api/proposals/{proposal['proposal_id']}/decision",
            json={"decision": "approved", "note": "ok", "content_sha256": proposal["content_sha256"]},
            headers=admin,
        )
        assert decided.status_code == 200
        for _ in range(6):
            investigation_worker.advance_action(store, owner)
        run = client.get(f"/api/investigations/{run_id}", headers=admin).get_json()
        assert (run["issue"], run["proposals"][0]["action_status"], bucket.writes) == ("closed", "verified", 1)
        assert {(row.account, row.container) for row in targets} == {(account, "files")}
    finally:
        db.close()
