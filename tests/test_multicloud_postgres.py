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


@pytest.mark.parametrize("profile", ["", "aws"])
def test_worker_rechecks_cloud_authorization_before_connecting(aws, monkeypatch, profile):
    from unittest.mock import Mock

    client, account, ref, headers = aws
    monkeypatch.setenv("OPENSHIELD_INVENTORY_PROVIDERS", profile)
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_ACCOUNTS", ref)
    scan_id = client.post("/api/scans/trigger", json={"account": ref}, headers=headers).get_json()["scan_id"]
    # Between admission and execution only a different provider remains authorized.
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_ACCOUNTS", "contabo:" + account)
    engine = Mock(side_effect=AssertionError("unexpected cloud access"))
    run_worker_once(monkeypatch, engine)
    engine.assert_not_called()
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_ACCOUNTS", ref)
    scan = client.get("/api/scans/" + scan_id, headers=headers).get_json()
    assert scan["status"] == "failed" and "authorized" in scan["error_message"]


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
    plan = {"client": "Synthetic", "targets": [{"account": ref, "name": "Imported"}]}
    result = client.post("/api/scans/report", json=plan, headers=headers).get_json()
    assert result["status"] == "incomplete" and result["summary"]["findings"] == len(findings)
    assert "Coverage unknown" in result["text"] and "0 of 0" not in result["text"]
    assert result["priorities"][0]["rule_id"] == "CONTABO collection findings"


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
    target = {"name": "Shop", "account": ref, "required_controls": ["NET-001"]}
    if provider == "aws":
        target.update(regions=["us-east-1"], expected_servers=2)
    plan = {"client": "Synthetic", "targets": [target], "max_scan_age_days": 7}
    report = client.post("/api/scans/report", json=plan, headers=headers).get_json()
    assert report["summary"]["findings"] == len(hits)
    assert report["summary"]["directly_assessed"] == coverage["directly_assessed"]
    assert report["targets"][0]["required_without_decision"] == []
    assert ref not in report["text"] and account not in report["text"]
    if provider == "aws":
        assert report["status"] == "completed" and report["summary"]["servers"] == 2
        assert report["targets"][0]["scanned_regions"] == ["us-east-1"]
        target["regions"] = ["us-west-2"]
        assert client.post("/api/scans/report", json=plan, headers=headers).status_code == 400
        assert "GOV-011" in {hit["rule_id"] for hit in hits}
        assert coverage["inventory_only"] and scan["score"] is None
        assert coverage["regions"] == ["us-east-1"] and coverage["excluded_regions"] == ["us-west-2"]
        assert client.get("/api/score?account=" + ref, headers=headers).get_json()["status"] == "INCOMPLETE"
    else:
        assert coverage["read_time"] == "2025-11-01T00:00:00Z"
        assert report["status"] == "incomplete" and "age limit" in report["text"]


def test_hosted_report_applies_the_plan_before_returning_any_account_data(native_contabo, monkeypatch):
    client, ref, headers, session, scans = native_contabo
    endpoint = "/api/scans/report"
    approved = {"name": "Orders", "account": ref, "owner": "Operations", "critical": True, "expected_servers": 2}
    plan = {"client": "Synthetic", "targets": [approved], "max_scan_age_days": 1}
    viewer = bearer("viewer", accounts=[ref])

    def report():
        response = client.post(endpoint, json=plan, headers=viewer)
        assert response.status_code == 200
        assert ref not in response.text and "private" not in response.text and "contabo://" not in response.text
        return response.get_json()

    def run():
        scan_id = client.post("/api/scans/trigger", json={"account": ref}, headers=headers).get_json()["scan_id"]
        scans.append(scan_id)
        run_worker_once(monkeypatch, hosted_cloud.cloud_engine)

    assert report()["targets"][0]["status"] == "missing"
    run()
    first = report()
    assert first["status"] == "completed" and first["summary"]["servers"] == 2
    assert first["summary"]["findings"] > 0 and first["priorities"][0]["owners"] == ["Operations"]
    assert "Orders" in first["text"] and "Priorities" in first["text"]
    approved["required_controls"] = ["BAK-011"]
    assert report()["targets"][0]["required_without_decision"] == ["BAK-011"]
    del approved["required_controls"]
    plan["targets"].append({"name": "Forbidden", "account": "aws:123456789012"})
    denied = client.post(endpoint, json=plan, headers=viewer)
    assert denied.status_code == 403 and "Orders" not in denied.text
    plan["targets"].pop()
    assert client.post(endpoint, json={**plan, "path": "arbitrary-file"}, headers=viewer).status_code == 400
    assert client.post(endpoint, json=plan).status_code == 401
    session.data["firewalls"] = [403]
    run()
    partial = report()
    assert partial["status"] == "incomplete" and partial["summary"]["findings"] > 0
    assert "NET-001" in partial["targets"][0]["unresolved_controls"]
    session.data["users"] = [401]
    run()
    assert any("newer attempt" in gap for gap in report()["targets"][0]["gaps"])


def test_hosted_report_counts_every_finding_without_leaking_another_account(scoped_app, two_accounts):
    import psycopg2

    account = two_accounts.a
    scan = two_accounts.scans[account][-1]
    with psycopg2.connect(os.environ["DATABASE_URL"]) as conn, conn.cursor() as cur:
        cur.execute(
            """INSERT INTO findings (scan_id, rule_id, rule_name, severity, category, resource_id,
                                     resource_name, resource_type, playbook, detected_at, finding_key)
               SELECT %s, 'AZ-NET-001', 'hidden-name', 'HIGH', 'Network', 'private-' || id,
                      'hidden-resource', 'network', '', CURRENT_TIMESTAMP, 'unique-' || id
               FROM generate_series(1, 1001) AS id""",
            (scan,),
        )
        cur.execute("UPDATE scans SET total_findings = 1002 WHERE scan_id = %s", (scan,))
    client = scoped_app.test_client()
    plan = {"client": "Sample", "targets": [{"account": "azure:" + account, "name": "Azure production"}]}
    response = client.post("/api/scans/report", json=plan, headers=bearer(accounts=["azure:" + account]))
    assert response.status_code == 200
    result = response.get_json()
    assert result["summary"]["findings"] == 1002 and result["status"] == "incomplete"
    assert result["priorities"][0]["findings"] == 1001 and result["priorities"][0]["rule_id"] == "NET-001"
    assert all(
        value not in response.text for value in (two_accounts.b, account, "hidden-", "private-", "a-new", "b-new")
    )
