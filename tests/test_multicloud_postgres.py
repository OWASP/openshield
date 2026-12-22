"""Accounts of other clouds through the API, the queue, the worker and the agent."""

import os
import uuid

import pytest

from api.agent import tools
from api.models.finding import DatabaseManager
from scanner import hosted_cloud, worker
from scanner.hosted_cloud.base import Check, CloudEngine, Hit, Rule, ScanUnavailable
from tests.conftest import bearer

RULE = Rule("AWS-T-1", "Test rule", "HIGH", "Storage", "Details", "Fix it")
BROKEN = Rule("AWS-T-2", "Broken rule", "LOW", "Storage", "Details", "Fix it")


@pytest.fixture
def aws(scoped_app, two_accounts, monkeypatch):
    account = str(uuid.uuid4().int)[:12]
    ref = f"aws:{account}"
    headers = bearer(accounts=[ref])
    client = scoped_app.test_client()
    yield client, account, ref, headers
    db = DatabaseManager(os.environ["DATABASE_URL"])
    with db._get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "DELETE FROM findings WHERE scan_id IN (SELECT scan_id FROM scans WHERE subscription_id = %s)", (account,)
        )
        cur.execute("DELETE FROM scans WHERE subscription_id = %s", (account,))
    db.close()


class Stop(BaseException):
    pass


def run_worker_once(monkeypatch, engine):
    """Run the real loop until it is idle."""
    monkeypatch.setattr(worker, "cloud_engine", engine)
    opened = []

    def connect(url):
        opened.append(DatabaseManager(url))
        return opened[-1]

    monkeypatch.setattr(worker, "DatabaseManager", connect)

    def idle(_):
        raise Stop

    monkeypatch.setattr(worker.time, "sleep", idle)
    with pytest.raises(Stop):
        worker.run_worker()
    for db in opened:
        db.close()


class Client:
    nothing_read = "Nothing could be read."

    def __init__(self, account):
        self.account = account

    def connect(self):
        pass


def broken(client, _region):
    raise RuntimeError("secret detail")


def test_an_aws_scan_runs_from_request_to_findings(aws, monkeypatch):
    client, account, ref, headers = aws
    asked = client.post("/api/scans/trigger", json={"account": ref}, headers=headers)
    assert asked.status_code == 202
    scan_id = asked.get_json()["scan_id"]
    again = client.post("/api/scans/trigger", json={"account": ref}, headers=headers)
    assert again.get_json()["scan_id"] == scan_id

    def engine(provider, account_id):
        assert (provider, account_id) == ("aws", account)
        hit = Hit(RULE, "arn:aws:s3:::b", "b", "AWS::S3::Bucket", {"open": True})
        return CloudEngine(account_id, Client(account_id), [Check((RULE,), lambda *_: [hit]), Check((BROKEN,), broken)])

    run_worker_once(monkeypatch, engine)
    scan = client.get(f"/api/scans/{scan_id}", headers=headers).get_json()
    assert (scan["status"], scan["provider"], scan["cve_enrichment_status"]) == ("completed", "aws", None)
    assert scan["compliance_mapping_snapshot"]["_scan_rule_outcomes"]["failed_rule_ids"] == ["AWS-T-2"]
    rows = client.get(f"/api/findings?account={ref}", headers=headers).get_json()["findings"]
    assert [(row["rule_id"], row["provider"], row["resource_name"]) for row in rows] == [("AWS-T-1", "aws", "b")]
    listed = client.get("/api/accounts", headers=headers).get_json()["accounts"]
    assert [(row["ref"], row["capabilities"]) for row in listed] == [(ref, ["scan", "findings"])]

    db = DatabaseManager(os.environ["DATABASE_URL"])
    conn = db._get_conn()
    with conn.cursor() as cur:
        for table in ("enrichment_jobs", "lifecycle_jobs"):
            cur.execute(f"SELECT count(*) FROM {table} WHERE scan_id = %s", (scan_id,))
            assert cur.fetchone()[0] == 0
    # The agent reads the account of the right cloud, even when another one has the same ID.
    assert [row["rule_id"] for row in tools.get_findings(conn, account, "t", cloud="aws")] == ["AWS-T-1"]
    assert tools.get_findings(conn, account, "t", cloud="contabo")["status"] == "no_completed_scan"
    assert tools.explain_finding(conn, rows[0]["id"], account, "t", cloud="aws")["remediation"] == "Fix it"
    assert tools.explain_finding(conn, rows[0]["id"], account, "t") is None
    assert "error" in tools.get_compliance_posture(db, "cis", account, "t", cloud="aws")
    assert "error" in tools.scan_subscription(db, "x", "t", cloud="contabo")
    db.close()


@pytest.mark.parametrize(
    "failure, shown",
    [(ScanUnavailable("AWS said no."), "AWS said no."), (RuntimeError("secret detail"), "An internal error occurred")],
)
def test_a_scan_that_cannot_run_says_why_without_internal_details(aws, monkeypatch, failure, shown):
    client, _, ref, headers = aws
    scan_id = client.post("/api/scans/trigger", json={"account": ref}, headers=headers).get_json()["scan_id"]

    def engine(*_):
        raise failure

    run_worker_once(monkeypatch, engine)
    scan = client.get(f"/api/scans/{scan_id}", headers=headers).get_json()
    assert scan["status"] == "failed" and scan["error_message"].startswith(shown)
    assert "secret" not in scan["error_message"]


def test_scan_requests_are_limited_to_the_callers_accounts(aws):
    client, _, ref, headers = aws
    send = lambda body, who=headers: client.post("/api/scans/trigger", json=body, headers=who).status_code  # noqa: E731
    assert send({"account": "aws:000000000000"}) == 403
    assert send({"account": ref}, bearer("viewer", accounts=[ref])) == 403
    assert send({"account": "aws:12"}) == 400
    assert send({"account": 7}) == 400
    assert send({"account": ref, "subscription_id": str(uuid.uuid4())}) == 400
    assert send({"account": "oracle:x1"}, bearer(accounts=["oracle:x1"])) == 400


def test_results_of_any_cloud_are_stored_and_listed(scoped_app, two_accounts):
    from tests.test_ocsf import event
    from openshield.ocsf import convert

    account = "tenancy-" + uuid.uuid4().hex[:8]
    ref = f"oracle:{account}"
    document = convert([event(cloud={})], ref)
    client, headers = scoped_app.test_client(), bearer(accounts=[ref])
    assert client.post("/api/collections", json=document, headers=headers).status_code == 201
    assert client.post("/api/collections", json=document, headers=headers).get_json()["outcome"] == "existing"
    listed = client.get("/api/accounts", headers=headers).get_json()["accounts"]
    assert [(row["ref"], row["capabilities"]) for row in listed] == [(ref, ["findings"])]
    assert client.get("/api/findings", headers=headers).get_json()["findings"][0]["provider"] == "oracle"


def test_an_unknown_provider_has_no_scanner():
    with pytest.raises(ScanUnavailable):
        hosted_cloud.cloud_engine("oracle", "x")
