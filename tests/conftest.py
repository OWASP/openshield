"""Shared pytest fixtures for the OpenShield test suite."""

import os
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import psycopg2
import pytest

from tests.helpers.mock_azure import MockAzureClient

collect_ignore = ["smoke_test.py"]

_TEST_JWT_SECRET = secrets.token_urlsafe(32)


@pytest.fixture
def app():
    from api.app import create_app

    application = create_app()
    application.config["TESTING"] = True
    application.config["JWT_SECRET"] = _TEST_JWT_SECRET

    # In tests the verifier runs in shared_secret mode which always sets
    # tenant=None.  Add a before_request hook that upgrades the principal to
    # include a synthetic test tenant so agent-route tests can pass the
    # empty-tenant guard without needing real OIDC configuration.
    from flask import g as _g

    @application.before_request
    def _inject_test_tenant():
        # Only patch if g.user is already set (i.e., auth passed) and tenant is None
        try:
            if _g.user.get("tenant") is None:
                _g.user = {**_g.user, "tenant": "test-tenant-001"}
        except AttributeError:
            pass

    return application


@pytest.fixture
def app_no_tenant_inject():
    """App fixture without the synthetic tenant injection hook.

    Used by tests that specifically validate the empty-tenant 403 guard.
    """
    from api.app import create_app

    application = create_app()
    application.config["TESTING"] = True
    application.config["JWT_SECRET"] = _TEST_JWT_SECRET
    return application


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def auth_headers():
    import jwt

    payload = {
        "sub": "test-user",
        "role": "admin",
        "tenant": "test-tenant-001",
        "iat": int(time.time()),
        "exp": int(time.time()) + 3600,
    }
    token = jwt.encode(payload, _TEST_JWT_SECRET, algorithm="HS256")
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


@pytest.fixture
def mock_azure() -> MockAzureClient:
    """Return a clean MockAzureClient with no resources configured."""
    return MockAzureClient()


@pytest.fixture
def subscription_id() -> str:
    """Return a fake Azure subscription ID for use in scan() calls."""
    return "00000000-0000-0000-0000-000000000001"


# --- Two accounts in one deployment (PostgreSQL) ---


def bearer(role="operator", sub="user-a", **claims):
    now = datetime.now(timezone.utc)
    payload = {"sub": sub, "role": role, "iat": now, "exp": now + timedelta(hours=1), **claims}
    return {"Authorization": f"Bearer {jwt.encode(payload, _TEST_JWT_SECRET, algorithm='HS256')}"}


@pytest.fixture()
def scoped_app(monkeypatch):
    """An app with no deployment-wide account configuration."""
    monkeypatch.setenv("JWT_SECRET", _TEST_JWT_SECRET)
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
def two_accounts():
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
        # Only this teardown switches the append-only triggers off, and only to
        # remove its own rows.
        actions = "SELECT action_id FROM remediation_actions WHERE finding_id = ANY(%s)"
        finding_ids = [finding_id for ids in w.findings.values() for finding_id in ids]
        cur.execute("ALTER TABLE remediation_audit_log DISABLE TRIGGER USER")
        cur.execute(f"DELETE FROM remediation_audit_log WHERE action_id IN ({actions})", (finding_ids,))
        cur.execute("ALTER TABLE remediation_audit_log ENABLE TRIGGER USER")
        cur.execute("DELETE FROM remediation_actions WHERE finding_id = ANY(%s)", (finding_ids,))
        cur.execute("DELETE FROM rule_evaluations WHERE scan_id = ANY(%s::uuid[])", (scan_ids,))
        cur.execute("DELETE FROM findings WHERE scan_id = ANY(%s::uuid[])", (scan_ids,))
        cur.execute("DELETE FROM scans WHERE scan_id = ANY(%s::uuid[])", (scan_ids,))
