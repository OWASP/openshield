"""Two accounts share one deployment; neither can reach the other's records.

These run the real routes against PostgreSQL because the boundary lives in SQL.
"""

import os
import uuid

import pytest

from tests.conftest import bearer

pytestmark = pytest.mark.skipif(
    not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is required for PostgreSQL tests"
)


COLLECTIONS = [
    "/api/scans",
    "/api/findings",
    "/api/resources",
    "/api/prioritization",
    "/api/drift",
    "/api/score",
    "/api/score/cve-summary",
    "/api/compliance/cis",
    "/api/accounts",
]


@pytest.mark.parametrize("path", COLLECTIONS)
def test_collections_and_aggregates_never_mention_the_other_account(scoped_app, two_accounts, path):
    response = scoped_app.test_client().get(path, headers=bearer(subscription_id=two_accounts.a))
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert two_accounts.b not in body and "b-new" not in body and "b-old" not in body
    for scan_id in two_accounts.scans[two_accounts.b]:
        assert scan_id not in body


@pytest.mark.parametrize("path", [path for path in COLLECTIONS if path != "/api/accounts"])
def test_naming_the_other_account_is_refused(scoped_app, two_accounts, path):
    client, headers = scoped_app.test_client(), bearer(subscription_id=two_accounts.a)
    assert client.get(f"{path}?subscription_id={two_accounts.b}", headers=headers).status_code == 403
    assert client.get(f"{path}?account=azure:{two_accounts.b}", headers=headers).status_code == 403
    assert client.get(f"{path}?account=azure:{two_accounts.a}", headers=headers).status_code == 200


def test_changing_an_id_in_the_url_does_not_reveal_a_record(scoped_app, two_accounts):
    client, headers = scoped_app.test_client(), bearer(subscription_id=two_accounts.a)
    own, other = two_accounts.findings[two_accounts.a][0], two_accounts.findings[two_accounts.b][0]
    assert client.get(f"/api/findings/{own}", headers=headers).status_code == 200
    assert client.get(f"/api/findings/{other}", headers=headers).status_code == 404
    assert client.get(f"/api/findings/{other}/playbook", headers=headers).status_code == 404
    assert client.get(f"/api/scans/{two_accounts.scans[two_accounts.a][0]}", headers=headers).status_code == 200
    assert client.get(f"/api/scans/{two_accounts.scans[two_accounts.b][0]}", headers=headers).status_code == 404
    listed = client.get(f"/api/findings?scan_id={two_accounts.scans[two_accounts.b][0]}", headers=headers)
    assert listed.get_json()["findings"] == []


def test_writes_cannot_target_the_other_account(scoped_app, two_accounts):
    client, headers = scoped_app.test_client(), bearer(subscription_id=two_accounts.a)
    trigger = client.post("/api/scans/trigger", json={"subscription_id": two_accounts.b}, headers=headers)
    assert trigger.status_code == 403
    assert client.post(f"/api/scans/{two_accounts.scans[two_accounts.b][0]}/enrich", headers=headers).status_code == 404


def test_aggregates_count_only_the_callers_records(scoped_app, two_accounts):
    client, headers = scoped_app.test_client(), bearer(subscription_id=two_accounts.a)
    assert client.get("/api/findings", headers=headers).get_json()["count"] == 1
    resources = client.get("/api/resources", headers=headers).get_json()
    assert [row["name"] for row in resources["resources"]] == ["a-new"]
    assert resources["summary"]["total"] == 1
    drift = client.get("/api/drift", headers=headers).get_json()["summary"]
    assert (drift["added"], drift["removed"], drift["accounts_compared"]) == (1, 1, 1)
    ranking = client.get("/api/prioritization", headers=headers).get_json()
    assert sum(row["affected_resources"] for row in ranking["matrix"]) == 1


def test_a_multi_account_token_sees_the_latest_scan_of_each_account(scoped_app, two_accounts):
    headers = bearer(accounts=[f"azure:{two_accounts.a}", f"azure:{two_accounts.b}"])
    client = scoped_app.test_client()
    names = {row["resource_name"] for row in client.get("/api/findings", headers=headers).get_json()["findings"]}
    assert names == {"a-new", "b-new", "b-extra"}
    drift = client.get("/api/drift", headers=headers).get_json()["summary"]
    assert drift["accounts_compared"] == 2
    only_a = client.get(f"/api/findings?account=azure:{two_accounts.a}", headers=headers).get_json()
    assert {row["resource_name"] for row in only_a["findings"]} == {"a-new"}


def test_a_clean_scan_replaces_the_previous_findings(scoped_app, two_accounts):
    two_accounts.scan(two_accounts.a, 1, [])
    client, headers = scoped_app.test_client(), bearer(subscription_id=two_accounts.a)
    assert client.get("/api/findings", headers=headers).get_json()["findings"] == []
    resources = client.get("/api/resources", headers=headers).get_json()
    assert resources["resources"] == [] and resources["assessments"]
    assert client.get("/api/drift", headers=headers).get_json()["summary"]["removed"] == 1


def test_the_deployment_allowlist_limits_a_token_claim(scoped_app, two_accounts, monkeypatch):
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS", two_accounts.b.upper())
    client = scoped_app.test_client()
    assert client.get("/api/findings", headers=bearer(subscription_id=two_accounts.a)).get_json()["count"] == 0
    unclaimed = client.get("/api/findings", headers=bearer()).get_json()["findings"]
    assert {row["subscription_id"] for row in unclaimed} == {two_accounts.b}


def test_an_empty_or_malformed_account_claim_never_widens_access(scoped_app, two_accounts):
    client = scoped_app.test_client()
    assert client.get("/api/scans", headers=bearer(accounts=[])).get_json() == []
    for claim in ("all", [f"aws:{two_accounts.a}"], ["not-a-uuid"], [None]):
        assert client.get("/api/scans", headers=bearer(accounts=claim)).status_code == 401


def test_a_tenant_that_contradicts_the_deployment_sees_nothing(scoped_app, two_accounts, monkeypatch):
    monkeypatch.setenv("OPENSHIELD_TENANT_ID", "tenant-one")
    client = scoped_app.test_client()
    assert client.get("/api/scans", headers=bearer(tid="tenant-two")).get_json() == []
    assert client.get("/api/scans", headers=bearer(tid="tenant-one")).get_json() != []


def test_the_same_account_id_under_two_providers_stays_separate(scoped_app, two_accounts):
    contabo_scan = two_accounts.scan(two_accounts.a, 5, ["contabo-server"], provider="contabo")
    client = scoped_app.test_client()
    azure = bearer(accounts=[f"azure:{two_accounts.a}"])
    assert contabo_scan not in client.get("/api/scans", headers=azure).get_data(as_text=True)
    assert client.get("/api/findings", headers=azure).get_json()["count"] == 1
    contabo = client.get("/api/findings", headers=bearer(accounts=[f"contabo:{two_accounts.a}"])).get_json()
    assert {row["resource_name"] for row in contabo["findings"]} == {"contabo-server"}


def test_accounts_include_authorized_accounts_that_were_never_scanned(scoped_app, two_accounts):
    unscanned = str(uuid.uuid4())
    headers = bearer(role="viewer", accounts=[f"azure:{two_accounts.a}", f"azure:{unscanned}"])
    body = scoped_app.test_client().get("/api/accounts", headers=headers).get_json()
    accounts = {row["account_id"]: row for row in body["accounts"]}
    assert set(accounts) == {two_accounts.a, unscanned}
    assert accounts[unscanned]["latest_status"] is None
    assert accounts[two_accounts.a]["latest_scan_id"] == two_accounts.scans[two_accounts.a][-1]
    assert body["restricted"] is True and body["role"] == "viewer"


@pytest.fixture()
def demo_app(scoped_app, monkeypatch):
    monkeypatch.setenv("OPENSHIELD_PUBLIC_DEMO", "true")
    from api.app import create_app

    return create_app()


def test_public_demo_honours_its_account_list_and_still_scopes_signed_in_callers(demo_app, two_accounts, monkeypatch):
    monkeypatch.setenv("OPENSHIELD_PUBLIC_DEMO_ACCOUNTS", two_accounts.a)
    client = demo_app.test_client()
    anonymous = client.get("/api/findings").get_json()["findings"]
    assert {row["subscription_id"] for row in anonymous} == {two_accounts.a}
    assert client.get("/api/accounts").status_code == 401
    assert client.get("/api/worker").status_code == 401
    signed_in = client.get("/api/findings", headers=bearer(subscription_id=two_accounts.b)).get_json()["findings"]
    assert {row["subscription_id"] for row in signed_in} == {two_accounts.b}
    assert client.get("/api/findings", headers={"Authorization": "Bearer expired"}).status_code == 401


def test_worker_status_follows_its_heartbeat(scoped_app, two_accounts):
    from api.models.finding import DatabaseManager

    db = DatabaseManager(os.environ["DATABASE_URL"])
    worker_id = f"isolation-{uuid.uuid4()}"
    client = scoped_app.test_client()
    try:
        with db._get_conn().cursor() as cur:
            cur.execute("DELETE FROM worker_heartbeats")
        db._get_conn().commit()
        assert client.get("/api/worker", headers=bearer()).get_json() == {"available": False, "last_seen_at": None}
        db.record_worker_heartbeat(worker_id, "scan")
        assert client.get("/api/worker", headers=bearer()).get_json()["available"] is True
    finally:
        with db._get_conn().cursor() as cur:
            cur.execute("DELETE FROM worker_heartbeats WHERE worker_id = %s", (worker_id,))
        db._get_conn().commit()
        db.close()
