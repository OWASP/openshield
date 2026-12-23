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


@pytest.fixture()
def native_contabo(scoped_app, two_accounts, monkeypatch):
    from scanner import contabo_client
    from tests.test_provider_contabo import Session

    session = Session()
    del session.data["object-storages"]
    customer = "customer-" + uuid.uuid4().hex[:10]
    for pages in session.data.values():
        for page in pages:
            for item in page["data"]:
                item["customerId"] = customer
    reference = "contabo:" + customer
    monkeypatch.setenv("OPENSHIELD_CONTABO_CUSTOMER_ID", customer)
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_ACCOUNTS", reference + ",contabo:import-only")
    monkeypatch.setattr(contabo_client, "connect", lambda: contabo_client.Contabo(session, {}))
    two_accounts.scans[customer] = []
    return scoped_app.test_client(), reference, bearer(accounts=[reference]), session, two_accounts.scans[customer]


def test_pinned_contabo_scope_and_incomplete_scan_preserve_last_snapshot(native_contabo, monkeypatch):
    client, ref, headers, session, scans = native_contabo
    trigger = "/api/scans/trigger"

    def run():
        response = client.post(trigger, json={"account": ref}, headers=headers)
        assert response.status_code == 202
        scan_id = response.get_json()["scan_id"]
        scans.append(scan_id)
        run_worker_once(monkeypatch, hosted_cloud.cloud_engine)
        return client.get(f"/api/scans/{scan_id}", headers=headers).get_json()

    def get(path):
        return client.get(path, headers=headers).get_json()

    other = bearer(accounts=["contabo:import-only"])
    assert client.post(trigger, json={"account": ref}, headers=other).status_code == 403
    assert client.post(trigger, json={"account": "contabo:import-only"}, headers=other).status_code == 400
    assert client.post(trigger, json={"account": ref, "attack_test": True}, headers=headers).status_code == 400
    account = get("/api/accounts")["accounts"][0]
    assert account["capabilities"] == ["scan", "findings"] and account["inventory_mode"]
    monkeypatch.setenv("OPENSHIELD_CONTABO_OWNER_TAGS", "team-private")
    monkeypatch.setenv("OPENSHIELD_MAX_SNAPSHOT_AGE_DAYS", "7")
    monkeypatch.setenv("OPENSHIELD_MIN_SNAPSHOT_VALID_DAYS", "2")
    complete = run()
    assert complete["status"] == "completed", complete["error_message"]
    summary = complete["compliance_mapping_snapshot"]["_scan_rule_outcomes"]["coverage"]
    assert summary["controls_selected"] == 18 and summary["servers"]["discovered"] == 2
    assert "private" not in str(summary) and ref.split(":")[1] not in str(summary)
    assert get("/api/score?account=" + ref)["status"] == "OK"
    findings = get("/api/findings?account=" + ref)["findings"]
    assert all(hit["provider"] == "contabo" and hit["scan_id"] == scans[0] for hit in findings)
    assert len(get("/api/findings?category=Governance")["findings"]) == 2
    assert "team-private" not in str(findings)
    assert client.get("/api/scans/" + scans[0], headers=other).status_code == 404

    session.data["firewalls"] = [403]
    partial = run()
    assert partial["status"] == "incomplete" and partial["score"] is None
    outcome = partial["compliance_mapping_snapshot"]["_scan_rule_outcomes"]
    assert outcome["coverage"]["gaps"] and outcome["failed_rule_ids"]
    assert get("/api/score?account=" + ref)["status"] == "INCOMPLETE"
    assert {hit["scan_id"] for hit in get("/api/findings")["findings"]} == {scans[0]}
    assert {hit["scan_id"] for hit in get("/api/findings?scan_id=" + scans[1])["findings"]} == {scans[1]}
    db = DatabaseManager(os.environ["DATABASE_URL"])
    assert any(row["status"] == "ERROR" for row in db.get_rule_evaluations(scans[1]))
    db.close()


def test_worker_rejects_wrong_customer_without_cross_account_evidence(native_contabo, monkeypatch):
    client, ref, headers, session, scans = native_contabo
    for pages in session.data.values():
        for page in pages:
            for entry in page["data"]:
                entry["customerId"] = "another-private-customer"
    scan_id = client.post("/api/scans/trigger", json={"account": ref}, headers=headers).get_json()["scan_id"]
    scans.append(scan_id)
    run_worker_once(monkeypatch, hosted_cloud.cloud_engine)
    scan = client.get("/api/scans/" + scan_id, headers=headers).get_json()
    assert scan["status"] == "failed" and "private" not in str(scan)
    assert client.get("/api/findings?scan_id=" + scan_id, headers=headers).get_json()["findings"] == []


def test_completed_cli_export_can_be_imported_once(native_contabo, tmp_path):
    import json

    from openshield.report import export_collection
    from scanner.contabo_client import Contabo
    from scanner.engine import ScanEngine

    client, ref, headers, session, scans = native_contabo
    path = tmp_path / "scan.json"
    result = ScanEngine(inventory=Contabo(session, {}).inventory(ref.split(":")[1])).run_scan()
    path.write_text(json.dumps(result))
    document = export_collection(str(path), ref)
    scans.append(document["scan_id"])
    assert (
        client.post("/api/collections", json=document, headers=bearer(accounts=["contabo:import-only"])).status_code
        == 403
    )
    assert client.post("/api/collections", json=document, headers=headers).status_code == 201
    assert client.post("/api/collections", json=document, headers=headers).get_json()["outcome"] == "existing"
    findings = client.get("/api/findings?account=" + ref, headers=headers).get_json()["findings"]
    assert len(findings) == len(document["findings"]) > 0
    assert {f["scan_id"] for f in findings} == set(scans)


@pytest.mark.parametrize("ref", ["aws:123456789012", "gcp:demo-project"])
def test_opt_in_inventory_profiles_use_the_verified_hosted_session(scoped_app, two_accounts, monkeypatch, ref):
    from scanner.hosted_cloud import aws, gcp
    from tests.test_provider_aws import Estate
    from tests.test_provider_gcp import Session

    provider, account = ref.split(":")
    client, headers = scoped_app.test_client(), bearer(accounts=[ref])
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_ACCOUNTS", ref)
    monkeypatch.setenv("OPENSHIELD_INVENTORY_PROVIDERS", "aws, gcp")
    if provider == "aws":
        monkeypatch.setenv("OPENSHIELD_AWS_REGIONS", "us-east-1")
        monkeypatch.setenv("OPENSHIELD_AWS_OWNER_TAGS", "Company")
        monkeypatch.delenv("OPENSHIELD_AWS_ROLE_NAME", raising=False)
        session = Estate()
        session.get_caller_identity = lambda: {"Account": account, "Arn": f"arn:aws:iam::{account}:user/scan"}
        monkeypatch.setattr(aws.boto3.session, "Session", lambda: session)
    else:
        monkeypatch.setenv(gcp.CREDENTIALS_ENV, "synthetic")
        monkeypatch.setattr(gcp, "session_from_key", lambda raw: Session())
    assert client.get("/api/accounts", headers=headers).get_json()["accounts"][0]["inventory_mode"]
    response = client.post("/api/scans/trigger", json={"account": ref}, headers=headers)
    assert response.status_code == 202
    scan_id = response.get_json()["scan_id"]
    two_accounts.scans[account] = [scan_id]
    run_worker_once(monkeypatch, hosted_cloud.cloud_engine)
    scan = client.get(f"/api/scans/{scan_id}", headers=headers).get_json()
    assert scan["status"] == "completed", scan["error_message"]
    coverage = scan["compliance_mapping_snapshot"]["_scan_rule_outcomes"]["coverage"]
    assert coverage["controls_with_decisions"] and coverage["directly_assessed"] > 0
    hits = client.get("/api/findings?account=" + ref, headers=headers).get_json()["findings"]
    assert "NET-001" in {hit["rule_id"] for hit in hits}
    assert all(hit["provider"] == provider for hit in hits)
    if provider == "aws":
        assert "GOV-011" in {hit["rule_id"] for hit in hits}
        assert coverage["inventory_only"] and scan["score"] is None
        assert coverage["regions"] == ["us-east-1"] and coverage["excluded_regions"] == ["us-west-2"]
        assert client.get("/api/score?account=" + ref, headers=headers).get_json()["status"] == "INCOMPLETE"
    else:
        assert coverage["read_time"] == "2025-11-01T00:00:00Z"
