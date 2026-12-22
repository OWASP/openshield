"""Provider collection contract, checked with a hand-written Contabo fixture.

The fixture is illustrative. It was not captured from Contabo, so these tests
show that the contract and storage work, not that a live collection does.
A collector can reuse ``parse_collection`` to check its own output.
"""

import copy
import json
import os
import uuid
from pathlib import Path

import pytest

from openshield.collection import CONTRACT, CollectionError, parse_collection
from tests.conftest import bearer

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "contabo_collection.json").read_text(encoding="utf-8"))
FAILURE = {
    "status": "failed",
    "findings": [],
    "errors": [{"code": "auth_failed", "message": "Contabo rejected the credentials", "capability": "compute"}],
}


def _document(**changes):
    return {**copy.deepcopy(FIXTURE), **changes}


def test_the_fixture_satisfies_the_contract():
    parsed = parse_collection(FIXTURE)
    assert parsed["provider"] == "contabo" and len(parsed["findings"]) == 2
    assert set(FIXTURE) == set(CONTRACT["collection"]["required"])
    assert parse_collection(_document(**FAILURE))["errors"][0]["code"] == "auth_failed"


@pytest.mark.parametrize(
    "changes",
    [
        {"contract_version": "2.0.0"},
        {"provider": "azure"},
        {"provider": ["contabo"]},
        {"account_id": "has spaces"},
        {"scan_id": "not-a-uuid"},
        {"scan_id": 7},
        {"started_at": "2026-12-20T09:00:00"},
        {"completed_at": "2026-12-19T09:00:00+00:00"},
        {"status": "partial"},
        {"capabilities": ["billing"]},
        {"status": "failed"},
        {"status": "failed", "findings": [], "errors": []},
        {"errors": FAILURE["errors"]},
        {"findings": [FIXTURE["findings"][0]] * 2},
        {"findings": [{**FIXTURE["findings"][0], "severity": "URGENT"}]},
        {"findings": [{**FIXTURE["findings"][0], "evidence": "text"}]},
        {"findings": [{**FIXTURE["findings"][0], "resource_name": "bad\x00name"}]},
        {"findings": [{**FIXTURE["findings"][0], "resource_id": ""}]},
        {"extra": True},
    ],
)
def test_documents_outside_the_contract_are_rejected(changes):
    with pytest.raises(CollectionError):
        parse_collection(_document(**changes))


def test_every_required_field_is_enforced():
    for name in CONTRACT["collection"]["required"]:
        document = _document()
        del document[name]
        with pytest.raises(CollectionError, match=name):
            parse_collection(document)


needs_database = pytest.mark.skipif(not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is required")


@pytest.fixture()
def contabo(scoped_app, two_accounts):
    """Post collections for a fresh Contabo account next to seeded Azure accounts."""
    account = f"customer-{uuid.uuid4().hex[:12]}"
    two_accounts.scans[account] = []

    class Contabo:
        client = scoped_app.test_client()
        ref = f"contabo:{account}"
        headers = bearer(accounts=[f"contabo:{account}", f"azure:{two_accounts.a}"])

        def send(self, headers=None, **changes):
            document = _document(**{"account_id": account, "scan_id": str(uuid.uuid4()), **changes})
            response = self.client.post("/api/collections", json=document, headers=headers or self.headers)
            if response.status_code == 201:
                two_accounts.scans[account].append(document["scan_id"])
            return response, document

        def get(self, path):
            return self.client.get(path, headers=self.headers).get_json()

    return Contabo()


@needs_database
def test_a_collection_is_stored_once_and_readable_by_its_native_id(contabo):
    response, document = contabo.send()
    assert response.status_code == 201
    retry, _ = contabo.send(scan_id=document["scan_id"])
    assert (retry.status_code, retry.get_json()["outcome"]) == (200, "existing")
    findings = contabo.get(f"/api/findings?account={contabo.ref}")["findings"]
    assert {(row["provider"], row["resource_id"]) for row in findings} == {("contabo", "100200300")}
    assert findings[0]["metadata"]
    detail = contabo.get(f"/api/findings/{findings[0]['id']}")
    assert detail["scan_id"] == document["scan_id"] and detail["subscription_id"] == contabo.ref.split(":")[1]


@needs_database
def test_a_failed_collection_is_reported_while_azure_results_stay_visible(contabo, two_accounts):
    contabo.send()
    failed, document = contabo.send(
        **FAILURE, started_at="2026-12-21T09:00:00+00:00", completed_at="2026-12-21T09:00:05+00:00"
    )
    assert failed.status_code == 201

    accounts = {row["ref"]: row for row in contabo.get("/api/accounts")["accounts"]}
    assert accounts[contabo.ref]["latest_status"] == "failed"
    assert accounts[contabo.ref]["latest_error"] == "auth_failed: Contabo rejected the credentials"
    assert accounts[contabo.ref]["last_completed_at"] is not None
    assert accounts[f"azure:{two_accounts.a}"]["latest_status"] == "completed"
    assert contabo.get(f"/api/scans/{document['scan_id']}")["status"] == "failed"

    # The failure neither hides Azure nor clears the last good Contabo result.
    names = {row["resource_name"] for row in contabo.get("/api/findings")["findings"]}
    assert names == {"a-new", "sample-vps-1"}


@needs_database
def test_a_collector_can_only_write_its_own_account(contabo, two_accounts):
    outsider = bearer(accounts=["contabo:someone-else"])
    assert contabo.send(headers=outsider)[0].status_code == 403
    assert contabo.send(headers=bearer("viewer", accounts=[contabo.ref]))[0].status_code == 403
    taken, _ = contabo.send(scan_id=two_accounts.scans[two_accounts.b][0])
    assert taken.status_code == 409


@needs_database
def test_azure_compliance_never_uses_a_contabo_collection(contabo):
    contabo.send()
    assert contabo.get(f"/api/compliance/cis?account={contabo.ref}")["status"] == "NO_SCAN_DATA"


@needs_database
def test_the_scan_worker_ignores_other_providers(two_accounts):
    from api.models.finding import DatabaseManager

    scan_id = two_accounts.scan("worker-check", 0, [], provider="contabo", status="pending")
    db = DatabaseManager(os.environ["DATABASE_URL"])
    try:
        assert db.claim_next_pending_scan("test-worker", 30, scan_id) is None
    finally:
        db.close()
