"""Two accounts share one deployment; neither can reach the other's records.

These run the real routes against PostgreSQL because the boundary lives in SQL.
"""

import os
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import psycopg2
import pytest

SECRET = "test-secret-key-for-ci-only-32chars"

pytestmark = pytest.mark.skipif(
    not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is required for PostgreSQL tests"
)


def _headers(role="operator", sub="user-a", **claims):
    now = datetime.now(timezone.utc)
    payload = {"sub": sub, "role": role, "iat": now, "exp": now + timedelta(hours=1), **claims}
    return {"Authorization": f"Bearer {jwt.encode(payload, SECRET, algorithm='HS256')}"}


@pytest.fixture()
def app(monkeypatch):
    monkeypatch.setenv("JWT_SECRET", SECRET)
    monkeypatch.setenv("OPENSHIELD_AUTH_MODE", "shared_secret")
    for name in (
        "AZURE_SUBSCRIPTION_ID",
        "AZURE_TENANT_ID",
        "OPENSHIELD_TENANT_ID",
        "OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS",
        "OPENSHIELD_AUTHORIZED_ACCOUNTS",
        "OPENSHIELD_PUBLIC_DEMO",
        "OPENSHIELD_PUBLIC_DEMO_ACCOUNTS",
    ):
        monkeypatch.delenv(name, raising=False)
    from api.app import create_app

    return create_app()


@pytest.fixture()
def world():
    """Seed two completed scans per account, then remove exactly those rows."""

    class World:
        pass

    w = World()
    w.a, w.b = str(uuid.uuid4()), str(uuid.uuid4())
    w.scans, w.findings = {w.a: [], w.b: []}, {w.a: [], w.b: []}
    dsn = os.environ["DATABASE_URL"]
    now = datetime.now(timezone.utc)

    def scan(account, minutes_ago, resources, provider="azure", status="completed"):
        scan_id = str(uuid.uuid4())
        started = now - timedelta(minutes=minutes_ago)
        with psycopg2.connect(dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO scans (scan_id, provider, subscription_id, started_at, completed_at, status, "
                "total_findings) VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (scan_id, provider, account, started, started, status, len(resources)),
            )
            for name in resources:
                cur.execute(
                    "INSERT INTO findings (scan_id, rule_id, rule_name, severity, category, resource_id, "
                    "resource_name, resource_type, playbook, detected_at, finding_key) VALUES "
                    "(%s, 'AZ-STOR-001', 'Public blob access', 'HIGH', 'Storage', %s, %s, 'Storage', "
                    "'playbooks/cli/fix_az_stor_001.sh', %s, %s) RETURNING id",
                    (
                        scan_id,
                        f"/subscriptions/{account}/resourceGroups/rg/providers/Microsoft.Storage/{name}",
                        name,
                        started,
                        uuid.uuid4().hex,
                    ),
                )
                w.findings.setdefault(account, []).append(cur.fetchone()[0])
        w.scans.setdefault(account, []).append(scan_id)
        return scan_id

    w.scan = scan
    scan(w.a, 60, ["a-old"])
    scan(w.a, 50, ["a-new"])
    # B always scanned most recently, so an unscoped "latest" would be B's.
    scan(w.b, 20, ["b-old"])
    scan(w.b, 10, ["b-new", "b-extra"])
    yield w

    scan_ids = [scan_id for ids in w.scans.values() for scan_id in ids]
    with psycopg2.connect(dsn) as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM findings WHERE scan_id = ANY(%s::uuid[])", (scan_ids,))
        cur.execute("DELETE FROM scans WHERE scan_id = ANY(%s::uuid[])", (scan_ids,))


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
def test_collections_and_aggregates_never_mention_the_other_account(app, world, path):
    response = app.test_client().get(path, headers=_headers(subscription_id=world.a))
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert world.b not in body and "b-new" not in body and "b-old" not in body
    for scan_id in world.scans[world.b]:
        assert scan_id not in body


@pytest.mark.parametrize("path", [path for path in COLLECTIONS if path != "/api/accounts"])
def test_naming_the_other_account_is_refused(app, world, path):
    client, headers = app.test_client(), _headers(subscription_id=world.a)
    assert client.get(f"{path}?subscription_id={world.b}", headers=headers).status_code == 403
    assert client.get(f"{path}?account=azure:{world.b}", headers=headers).status_code == 403
    assert client.get(f"{path}?account=azure:{world.a}", headers=headers).status_code == 200


def test_changing_an_id_in_the_url_does_not_reveal_a_record(app, world):
    client, headers = app.test_client(), _headers(subscription_id=world.a)
    own, other = world.findings[world.a][0], world.findings[world.b][0]
    assert client.get(f"/api/findings/{own}", headers=headers).status_code == 200
    assert client.get(f"/api/findings/{other}", headers=headers).status_code == 404
    assert client.get(f"/api/findings/{other}/playbook", headers=headers).status_code == 404
    assert client.get(f"/api/scans/{world.scans[world.a][0]}", headers=headers).status_code == 200
    assert client.get(f"/api/scans/{world.scans[world.b][0]}", headers=headers).status_code == 404
    listed = client.get(f"/api/findings?scan_id={world.scans[world.b][0]}", headers=headers)
    assert listed.get_json()["findings"] == []


def test_writes_cannot_target_the_other_account(app, world):
    client, headers = app.test_client(), _headers(subscription_id=world.a)
    trigger = client.post("/api/scans/trigger", json={"subscription_id": world.b}, headers=headers)
    assert trigger.status_code == 403
    assert client.post(f"/api/scans/{world.scans[world.b][0]}/enrich", headers=headers).status_code == 404


def test_aggregates_count_only_the_callers_records(app, world):
    client, headers = app.test_client(), _headers(subscription_id=world.a)
    assert client.get("/api/findings", headers=headers).get_json()["count"] == 1
    resources = client.get("/api/resources", headers=headers).get_json()
    assert [row["name"] for row in resources["resources"]] == ["a-new"]
    assert resources["summary"]["total"] == 1
    drift = client.get("/api/drift", headers=headers).get_json()["summary"]
    assert (drift["added"], drift["removed"], drift["accounts_compared"]) == (1, 1, 1)
    ranking = client.get("/api/prioritization", headers=headers).get_json()
    assert sum(row["affected_resources"] for row in ranking["matrix"]) == 1


def test_a_multi_account_token_sees_the_latest_scan_of_each_account(app, world):
    headers = _headers(accounts=[f"azure:{world.a}", f"azure:{world.b}"])
    client = app.test_client()
    names = {row["resource_name"] for row in client.get("/api/findings", headers=headers).get_json()["findings"]}
    assert names == {"a-new", "b-new", "b-extra"}
    drift = client.get("/api/drift", headers=headers).get_json()["summary"]
    assert drift["accounts_compared"] == 2
    only_a = client.get(f"/api/findings?account=azure:{world.a}", headers=headers).get_json()
    assert {row["resource_name"] for row in only_a["findings"]} == {"a-new"}


def test_a_clean_scan_replaces_the_previous_findings(app, world):
    world.scan(world.a, 1, [])
    client, headers = app.test_client(), _headers(subscription_id=world.a)
    assert client.get("/api/findings", headers=headers).get_json()["findings"] == []
    resources = client.get("/api/resources", headers=headers).get_json()
    assert resources["resources"] == [] and resources["assessments"]
    assert client.get("/api/drift", headers=headers).get_json()["summary"]["removed"] == 1


def test_the_deployment_allowlist_limits_a_token_claim(app, world, monkeypatch):
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS", world.b.upper())
    client = app.test_client()
    assert client.get("/api/findings", headers=_headers(subscription_id=world.a)).get_json()["count"] == 0
    unclaimed = client.get("/api/findings", headers=_headers()).get_json()["findings"]
    assert {row["subscription_id"] for row in unclaimed} == {world.b}


def test_an_empty_or_malformed_account_claim_never_widens_access(app, world):
    client = app.test_client()
    assert client.get("/api/scans", headers=_headers(accounts=[])).get_json() == []
    for claim in ("all", [f"aws:{world.a}"], ["not-a-uuid"], [None]):
        assert client.get("/api/scans", headers=_headers(accounts=claim)).status_code == 401


def test_a_tenant_that_contradicts_the_deployment_sees_nothing(app, world, monkeypatch):
    monkeypatch.setenv("OPENSHIELD_TENANT_ID", "tenant-one")
    client = app.test_client()
    assert client.get("/api/scans", headers=_headers(tid="tenant-two")).get_json() == []
    assert client.get("/api/scans", headers=_headers(tid="tenant-one")).get_json() != []


def test_the_same_account_id_under_two_providers_stays_separate(app, world):
    contabo_scan = world.scan(world.a, 5, ["contabo-server"], provider="contabo")
    client = app.test_client()
    azure = _headers(accounts=[f"azure:{world.a}"])
    assert contabo_scan not in client.get("/api/scans", headers=azure).get_data(as_text=True)
    assert client.get("/api/findings", headers=azure).get_json()["count"] == 1
    contabo = client.get("/api/findings", headers=_headers(accounts=[f"contabo:{world.a}"])).get_json()
    assert {row["resource_name"] for row in contabo["findings"]} == {"contabo-server"}


def test_accounts_include_authorized_accounts_that_were_never_scanned(app, world):
    unscanned = str(uuid.uuid4())
    headers = _headers(role="viewer", accounts=[f"azure:{world.a}", f"azure:{unscanned}"])
    body = app.test_client().get("/api/accounts", headers=headers).get_json()
    accounts = {row["account_id"]: row for row in body["accounts"]}
    assert set(accounts) == {world.a, unscanned}
    assert accounts[unscanned]["latest_status"] is None
    assert accounts[world.a]["latest_scan_id"] == world.scans[world.a][-1]
    assert body["restricted"] is True and body["role"] == "viewer"


@pytest.fixture()
def demo_app(app, monkeypatch):
    monkeypatch.setenv("OPENSHIELD_PUBLIC_DEMO", "true")
    from api.app import create_app

    return create_app()


def test_public_demo_honours_its_account_list_and_still_scopes_signed_in_callers(demo_app, world, monkeypatch):
    monkeypatch.setenv("OPENSHIELD_PUBLIC_DEMO_ACCOUNTS", world.a)
    client = demo_app.test_client()
    anonymous = client.get("/api/findings").get_json()["findings"]
    assert {row["subscription_id"] for row in anonymous} == {world.a}
    assert client.get("/api/accounts").status_code == 401
    assert client.get("/api/worker").status_code == 401
    signed_in = client.get("/api/findings", headers=_headers(subscription_id=world.b)).get_json()["findings"]
    assert {row["subscription_id"] for row in signed_in} == {world.b}
    assert client.get("/api/findings", headers={"Authorization": "Bearer expired"}).status_code == 401


def test_worker_status_follows_its_heartbeat(app, world):
    from api.models.finding import DatabaseManager

    db = DatabaseManager(os.environ["DATABASE_URL"])
    worker_id = f"isolation-{uuid.uuid4()}"
    client = app.test_client()
    try:
        with db._get_conn().cursor() as cur:
            cur.execute("DELETE FROM worker_heartbeats")
        db._get_conn().commit()
        assert client.get("/api/worker", headers=_headers()).get_json() == {"available": False, "last_seen_at": None}
        db.record_worker_heartbeat(worker_id, "scan")
        assert client.get("/api/worker", headers=_headers()).get_json()["available"] is True
    finally:
        with db._get_conn().cursor() as cur:
            cur.execute("DELETE FROM worker_heartbeats WHERE worker_id = %s", (worker_id,))
        db._get_conn().commit()
        db.close()
