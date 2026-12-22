"""Offline Contabo API and S3 compatibility checks."""

import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from scanner.engine import ScanEngine

from scanner import contabo_client as contabo
from scanner.cloud import AuthenticationFailed

ALLOW = {
    "status": "active",
    "action": "accept",
    "protocol": "tcp",
    "destPorts": '["80", "3380-3390"]',
    "srcCidr": {"ipv6": ["AnyIPv6"]},
}
FIREWALL = {
    "status": "active",
    "firewallId": "fw",
    "instanceStatus": [{"instanceId": 1, "status": "ok"}],
    "instances": [{"instanceId": 1}],
    "rules": {"inbound": [ALLOW]},
}
STORAGE = {"objectStorageId": "object", "s3Url": "https://eu2.contabostorage.com"}
GROUP = {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"}


def payload(items: list, page: int = 1, pages: int = 1, total: int | None = None) -> dict:
    return {
        "data": [{"customerId": "test", **item} for item in items],
        "_pagination": {"page": page, "totalPages": pages, "totalElements": len(items) if total is None else total},
    }


class Session:
    def __init__(self) -> None:
        self.data = {
            "users": [payload([{"userId": "user", "enabled": True, "totp": False, "email": "private"}])],
            "firewalls": [payload([FIREWALL])],
            "compute/instances": [payload([{"instanceId": 1}], 1, 2, 2), payload([{"instanceId": 2}], 2, 2, 2)],
            "compute/instances/1/snapshots": [payload([{"snapshotId": "snap", "instanceId": 1}])],
            "object-storages": [payload([STORAGE])],
        }

    def get(self, url: str, params: dict, headers: dict, timeout: tuple, allow_redirects: bool):
        assert url.startswith("https://api.contabo.com/v1/") and not allow_redirects
        assert headers["x-request-id"] and timeout
        path = url.removeprefix(contabo.API + "/")
        body = self.data.get(path, [payload([])])[params["page"] - 1]
        return SimpleNamespace(status_code=body if isinstance(body, int) else 200, json=lambda: body)


def test_partial_storage_allocation_discovery_preserves_bucket_checks_and_reports_gaps(monkeypatch):
    session = Session()
    session.data["object-storages"] = [payload([STORAGE], 1, 2, 2), 403]
    s3 = Mock()
    s3.list_buckets.return_value = {"Buckets": [{"Name": "first"}]}
    s3.get_bucket_acl.return_value = {"Grants": [{"Grantee": {"Type": "CanonicalUser"}}]}
    s3.get_bucket_versioning.return_value = {"Status": "Enabled"}
    s3.get_bucket_policy.return_value = {"Policy": json.dumps({"Statement": [{"Effect": "Deny"}]})}
    monkeypatch.setattr(contabo, "storage_client", lambda *args: s3)
    result = ScanEngine(inventory=contabo.Contabo(session, {"object": {}}).inventory()).run_scan()
    assert result["status"] == "incomplete" and result["score"] is None
    assert {"object-storages", "s3/bucket"} <= {gap["resource_type"] for gap in result["coverage"]["gaps"]}
    checks = [e for e in result["evaluations"] if e["resource_type"] == "s3/bucket"]
    rules = {e["rule_id"] for e in checks}
    assert {"STOR-011", "STOR-013"} <= rules <= set(result["failed_rule_ids"])
    for rule in rules:
        assert [e["status"] for e in checks if e["rule_id"] == rule] == ["PASS", "ERROR"]


def test_native_scan_and_bucket_metadata(monkeypatch) -> None:
    s3 = Mock()
    s3.list_buckets.side_effect = [
        {"Buckets": [{"Name": "public"}], "ContinuationToken": "second"},
        {"Buckets": [{"Name": "private-bucket"}]},
    ]
    s3.get_bucket_acl.side_effect = [
        {"Grants": [{"Grantee": GROUP}]},
        {"Grants": [{"Grantee": {"Type": "CanonicalUser"}}]},
    ]
    s3.get_bucket_versioning.side_effect = [{}, {"Status": "Enabled"}]
    monkeypatch.setattr(contabo, "storage_client", lambda *args: s3)
    result = ScanEngine(inventory=contabo.Contabo(Session(), {"object": {}}).inventory()).run_scan()
    assert result["scope"] == "contabo://test"
    assert result["status"] == "completed"
    assert "email" not in json.dumps(result)
    assert {f["rule_id"] for f in result["findings"]} == {
        "NET-002",
        "NET-028",
        "IDN-007",
        "BAK-008",
        "STOR-013",
        "STOR-011",
    }
    assert result["coverage"]["evaluations"] == {"PASS": 5, "FAIL": 6}
    s3.list_buckets.assert_called_with(ContinuationToken="second")


def test_compliant_firewall_and_user() -> None:
    session = Session()
    session.data["users"] = [
        payload([{"enabled": True, "userId": "a", "totp": True}, {"enabled": False, "userId": "b"}])
    ]
    session.data["firewalls"] = [payload([dict(FIREWALL, rules={"inbound": [dict(ALLOW, destPorts=["443"])]})])]
    session.data["object-storages"] = [payload([])]
    result = ScanEngine(inventory=contabo.Contabo(session, {}).inventory()).run_scan()
    assert result["status"] == "completed"
    assert {f["rule_id"] for f in result["findings"]} == {"BAK-008", "NET-028"}
    assert result["coverage"]["evaluations"]["NOT_APPLICABLE"] == 3


def test_firewall_denial_and_no_storage_keys(monkeypatch) -> None:
    session = Session()
    session.data["firewalls"] = [403]
    s3 = Mock()
    monkeypatch.setattr(contabo, "storage_client", s3)
    result = ScanEngine(inventory=contabo.Contabo(session, {}).inventory()).run_scan()
    assert result["status"] == "incomplete" and result["score"] is None
    assert {f["rule_id"] for f in result["findings"]} == {"IDN-007", "BAK-008"}
    assert "NET-028" in result["failed_rule_ids"]
    assert "S3_CREDENTIALS_REQUIRED" in str(result["coverage"])
    s3.assert_not_called()


@pytest.mark.parametrize(
    "bad",
    [
        403,
        {},
        payload([], 1, 2, 10),
        payload([{"instanceId": 3}], 1, 2, 2),
        payload([{"instanceId": 2, "customerId": "different"}], 2, 2, 2),
    ],
)
def test_partial_instances(bad) -> None:
    session = Session()
    session.data["compute/instances"][1] = bad
    result = ScanEngine(inventory=contabo.Contabo(session, {}).inventory()).run_scan()
    assert result["status"] == "incomplete"
    assert "BAK-008" in result["failed_rule_ids"]
    assert any(item["resource_id"].endswith("/instances/1") for item in result["inventory"])
    assert "different" not in str(result)


def test_unauthorized_token() -> None:
    session = Session()
    session.data["users"] = [401]
    with pytest.raises(AuthenticationFailed):
        contabo.Contabo(session, {}).inventory()


def test_credentials_only_sent_to_fixed_token_endpoint(monkeypatch) -> None:
    monkeypatch.delenv("CONTABO_ACCESS_TOKEN", raising=False)
    monkeypatch.delenv("CONTABO_S3_CREDENTIALS", raising=False)
    for name in ("CLIENT_ID", "CLIENT_SECRET", "API_USER", "API_PASSWORD"):
        monkeypatch.setenv("CONTABO_" + name, "private")
    session = Mock()
    session.post.return_value.status_code = 200
    session.post.return_value.json.return_value = {"access_token": "test"}
    monkeypatch.setattr(contabo.requests, "Session", lambda: session)
    contabo.connect()
    assert session.post.call_args.args == (contabo.TOKEN_URL,)
    assert not session.post.call_args.kwargs["allow_redirects"]
    assert session.post.call_args.kwargs["data"]["grant_type"] == "password"
    session.headers.update.assert_called_once_with({"Authorization": "Bearer test"})


def test_untrusted_storage_endpoint_rejected_before_sdk_import() -> None:
    with pytest.raises(ValueError):
        contabo.storage_client({"s3Url": "https://eu2.contabostorage.com.example.org"}, {})
