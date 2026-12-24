"""Offline Contabo API and S3 compatibility checks."""

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from scanner.engine import ScanEngine

from scanner import contabo_client as contabo
from scanner.cloud import AuthenticationFailed, ScopeUnavailable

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
            "users": [
                payload(
                    [
                        {
                            "userId": "user",
                            "enabled": True,
                            "totp": False,
                            "emailVerified": True,
                            "roles": [],
                            "email": "private",
                        }
                    ]
                )
            ],
            "firewalls": [payload([FIREWALL])],
            "compute/instances": [payload([{"instanceId": 1}], 1, 2, 2), payload([{"instanceId": 2}], 2, 2, 2)],
            "compute/instances/1/snapshots": [
                payload(
                    [
                        {
                            "snapshotId": "snap",
                            "instanceId": 1,
                            "createdDate": "2022-01-01T00:00:00Z",
                            "autoDeleteDate": "2999-01-01T00:00:00Z",
                        }
                    ]
                )
            ],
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
    s3.get_bucket_policy.return_value = {"Policy": json.dumps({"Statement": [{"Effect": "Deny"}]})}
    monkeypatch.setattr(contabo, "storage_client", lambda *args: s3)
    result = ScanEngine(inventory=contabo.Contabo(Session(), {"object": {}}).inventory()).run_scan()
    assert result["scope"] == "contabo://test"
    assert result["status"] == "completed"
    assert '"email"' not in json.dumps(result) and '"private"' not in json.dumps(result)
    assert {f["rule_id"] for f in result["findings"]} == {
        "NET-002",
        "NET-028",
        "IDN-007",
        "BAK-008",
        "STOR-013",
        "STOR-011",
    }
    assert result["coverage"]["evaluations"] == {"PASS": 12, "FAIL": 6, "NOT_APPLICABLE": 2}
    s3.list_buckets.assert_called_with(ContinuationToken="second")


def test_compliant_firewall_and_user() -> None:
    session = Session()
    session.data["users"] = [
        payload(
            [
                {"enabled": True, "userId": "a", "totp": True, "emailVerified": True, "roles": []},
                {"enabled": False, "userId": "b"},
            ]
        )
    ]
    session.data["firewalls"] = [payload([dict(FIREWALL, rules={"inbound": [dict(ALLOW, destPorts=["443"])]})])]
    session.data["object-storages"] = [payload([])]
    result = ScanEngine(inventory=contabo.Contabo(session, {}).inventory()).run_scan()
    assert result["status"] == "completed"
    assert {f["rule_id"] for f in result["findings"]} == {"BAK-008", "NET-028"}
    assert result["coverage"]["evaluations"]["NOT_APPLICABLE"] == 9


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


@pytest.mark.parametrize("value", ["", "  ", "{}"])
def test_optional_storage_credentials_can_be_blank(monkeypatch, value):
    monkeypatch.setenv("CONTABO_ACCESS_TOKEN", "test")
    monkeypatch.setenv("CONTABO_S3_CREDENTIALS", value)
    assert contabo.connect().keys == {}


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


def report(session, max_age=None, **options):
    session.data.pop("object-storages", None)
    return ScanEngine(inventory=contabo.Contabo(session, {}).inventory("test", max_age, **options)).run_scan()


def test_server_inventory_links_customer_services_without_disclosing_records():
    session = Session()
    session.data["compute/instances"][0]["data"][0].update(
        imageId="custom", region="EU", osType="Linux", productName="Core VPS"
    )
    session.data["compute/images"] = [payload([{"imageId": "custom", "url": "private-url"}])]
    session.data["tags"] = [payload([{"tagId": "tag", "name": "not exported"}])]
    session.data["tags/tag/assignments"] = [payload([{"tagId": "tag", "resourceType": "instance", "resourceId": "1"}])]
    session.data["vips"] = [payload([{"vipId": "vip", "resourceType": "instances", "resourceId": 1}])]
    session.data["private-networks"] = [payload([{"privateNetworkId": 14, "instances": [{"instanceId": 1}]}])]
    session.data["dns/zones"] = [payload([{"zoneName": "example.org"}])]
    session.data["domains"] = [
        payload([{"domain": "example.org", "locked": False, "status": "ready", "dnssecKeys": ["fixture"]}])
    ]
    session.data["dns/zones/example.org/records"] = [payload([{"recordId": 2, "data": "secret-txt", "type": "TXT"}])]
    session.data["roles"] = [payload([{"roleId": "role"}])]
    session.data["users"][0]["data"][0]["roles"] = [{"admin": "true", "roleId": "role"}]
    result = report(session)
    assert result["status"] == "completed" and result["score"] is None
    assert {"IDN-026", "NET-031"} <= {f["rule_id"] for f in result["findings"]}
    servers = {e["resource_id"]: e for e in result["inventory"] if "related_resource_ids" in e}
    first = "contabo://test/compute/instances/1"
    assert len(servers) == 2 and servers[first]["attributes"]["region"] == "EU"
    assert set(servers[first]["related_resource_ids"]) == {
        "contabo://test/" + suffix
        for suffix in [
            "compute/images/custom",
            "tags/tag",
            "private-networks/14",
            "vips/vip",
            "firewalls/fw",
            "compute/instances/1/snapshots/snap",
        ]
    }
    grant = next(f for f in result["findings"] if f["rule_id"] == "NET-002")
    assert grant["metadata"]["related_server_ids"] == [first]
    assert not any(word in json.dumps(result) for word in ("secret-txt", "private-url", "not exported"))
    assert any(e["resource_type"] == "dns/records" and e["attributes"] == {"type": "TXT"} for e in result["inventory"])


def test_scope_discovery_never_switches_and_wrong_customer_aborts():
    session = Session()
    session.data["me/accounts"] = [payload([{"customerId": "one"}, {"customerId": "two"}])]
    client = contabo.Contabo(session, {})
    assert list(client.customers()) == ["one", "two"] and client.customer is None
    session.get = Mock(wraps=session.get)
    with pytest.raises(ScopeUnavailable):
        client.inventory("other")
    assert session.get.call_count == 1


@pytest.mark.parametrize(
    "age,expiry,expected", [(2, 1, ["PASS", "PASS"]), (8, 1, ["PASS", "FAIL"]), (8, -1, ["FAIL", "NOT_APPLICABLE"])]
)
def test_snapshot_age_and_expiry(age, expiry, expected):
    session = Session()
    now = datetime.now(timezone.utc)
    session.data["compute/instances/1/snapshots"][0]["data"][0].update(
        createdDate=(now - timedelta(days=age)).isoformat(), autoDeleteDate=(now + timedelta(days=expiry)).isoformat()
    )
    result = report(session, 7)
    assert [
        e["status"]
        for e in result["evaluations"]
        if e["rule_id"] in {"BAK-008", "BAK-009"} and e["resource_id"].endswith("/instances/1")
    ] == expected
    assert result["coverage"]["max_snapshot_age_days"] == 7


def test_snapshot_metadata_gaps_and_ineligible_products():
    session = Session()
    session.data["compute/instances/1/snapshots"][0]["data"][0]["createdDate"] = "invalid"
    session.data["compute/instances"][1]["data"][0].update(productName="Storage VPS 10")
    session.data["compute/instances/2/snapshots"] = [403]
    result = report(session)
    assert result["status"] == "incomplete"
    assert [e["status"] for e in result["evaluations"] if e["rule_id"] == "BAK-008"] == ["UNKNOWN", "NOT_APPLICABLE"]
    assert "BAK-009" not in result["coverage"]["control_ids"]


def test_public_and_conditional_storage_grants():
    client = Mock()
    grant = {"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": "s3:GetObject", "Resource": "example"}
    client.get_bucket_policy.return_value = {"Policy": json.dumps({"Statement": [grant]})}
    assert contabo.bucket_public_policy(client, "example") is True
    grant["Condition"] = {"example": "restriction"}
    client.get_bucket_policy.return_value = {"Policy": json.dumps({"Statement": grant})}
    assert contabo.bucket_public_policy(client, "example") is contabo.Unavailable.MISSING


def test_malformed_permission_retains_both_confirmed_ports_and_flags_incomplete_evidence():
    session = Session()
    good = dict(ALLOW, destPorts=["22", "3389"])
    bad = dict(ALLOW, destPorts="[malformed")
    session.data["firewalls"] = [payload([dict(FIREWALL, rules={"inbound": [bad, good]})])]
    scan = report(session)
    assert scan["status"] == "incomplete" and scan["score"] is None
    assert {"NET-001", "NET-002"} <= {finding["rule_id"] for finding in scan["findings"]}
    assert [gap["reason_code"] for gap in scan["coverage"]["gaps"]] == ["PARTIAL_EVIDENCE"]


@pytest.mark.parametrize(
    "product", ["Cloud VDS XL", "VDS", "Max Performance VPS 20", "Storage VPS 10", "Dedicated Server X"]
)
def test_known_product_exclusions_do_not_attempt_snapshots(product):
    session = Session()
    session.data["compute/instances"] = [payload([{"instanceId": 1, "productName": product}])]
    session.get = Mock(wraps=session.get)
    scan = report(session, 7)
    assert all(not call.args[0].endswith("/snapshots") for call in session.get.call_args_list)
    checks = {e["rule_id"]: e["status"] for e in scan["evaluations"]}
    assert checks["BAK-008"] == checks["BAK-009"] == "NOT_APPLICABLE"
    assert checks["NET-028"] == ("NOT_APPLICABLE" if product.startswith("Dedicated") else "PASS")


def test_shared_firewall_and_private_server_metadata():
    session = Session()
    session.data["compute/instances"][0]["data"][0].update(
        ipConfig={"v4": {"ip": "192.0.2.22"}, "v6": {"ip": "2001:db8::4"}},
        cpuCores=4,
        ramMb="4096",
        defaultUser="private",
    )
    session.data["firewalls"] = [
        payload(
            [
                dict(
                    FIREWALL,
                    instances=[{"instanceId": 1}, {"instanceId": 2}],
                    instanceStatus=[{"instanceId": 1, "status": "ok"}, {"instanceId": 2, "status": "ok"}],
                )
            ]
        )
    ]
    scan = report(session)
    findings = [finding for finding in scan["findings"] if finding["rule_id"] == "NET-002"]
    assert len(findings) == 1
    assert findings[0]["metadata"]["related_server_ids"] == [
        "contabo://test/compute/instances/1",
        "contabo://test/compute/instances/2",
    ]
    first = next(e for e in scan["inventory"] if e["resource_id"].endswith("instances/1"))
    assert first["attributes"]["ipv4_assigned"] and first["attributes"]["ipv6_assigned"]
    assert first["attributes"]["cpuCores"] == 4 and first["attributes"]["ramMb"] == "4096"
    assert not any(value in str(scan) for value in ("192.0.2.22", "2001:db8::4", "defaultUser"))


def test_contabo_admin_booleans_and_expired_snapshot_preflight():
    assert not contabo.direct_admin({"enabled": True, "roles": [{"admin": "false"}]})
    assert contabo.direct_admin({"enabled": True, "admin": True, "roles": []})
    assert contabo.direct_admin({"enabled": False, "admin": True}) is contabo.Unavailable.NOT_APPLICABLE
    session = Session()
    client = contabo.Contabo(session, {})
    assert client.has_snapshot("1")
    snapshot = session.data["compute/instances/1/snapshots"][0]["data"][0]
    snapshot["autoDeleteDate"] = "2022-02-01T00:00:00Z"
    assert not client.has_snapshot("1")
    snapshot["autoDeleteDate"] = "bad"
    with pytest.raises(ValueError):
        client.has_snapshot("1")


def test_denied_customer_discovery_preserves_current_scope_but_reports_partial():
    session = Session()
    session.data["me/accounts"] = [403]
    accounts = contabo.Contabo(session, {}).customers()
    assert next(accounts) == "test"
    with pytest.raises(PermissionError):
        next(accounts)


@pytest.mark.parametrize(
    "admin,access,verified,role_status,email_status",
    [
        ("false", "true", False, "FAIL", "FAIL"),
        (False, False, True, "PASS", "PASS"),
        (True, True, True, "NOT_APPLICABLE", "PASS"),
        (False, "unknown", "true", "UNKNOWN", "UNKNOWN"),
    ],
)
def test_enabled_user_identity_and_scope(admin, access, verified, role_status, email_status):
    session = Session()
    session.data["users"][0]["data"][0].update(
        emailVerified=verified, roles=[{"admin": admin, "accessAllResources": access}]
    )
    scan = report(session)
    checks = {e["rule_id"]: e["status"] for e in scan["evaluations"] if e["resource_type"] == "users"}
    assert checks["IDN-031"] == role_status and checks["IDN-030"] == email_status
    assert '"private"' not in json.dumps(scan)


@pytest.mark.parametrize(
    "status,keys,expected",
    [
        ("ready", '["private-key-metadata"]', "PASS"),
        ("ready", "[]", "FAIL"),
        ("ready", None, "UNKNOWN"),
        ("ready", "invalid", "UNKNOWN"),
        ("ready", [None], "UNKNOWN"),
        ("processing", [], "NOT_APPLICABLE"),
        ("error", [], "UNKNOWN"),
    ],
)
def test_domain_key_presence_uses_only_ready_domains(status, keys, expected):
    session = Session()
    session.data["domains"] = [
        payload([{"domain": "example.org", "status": status, "locked": True, "dnssecKeys": keys}])
    ]
    scan = report(session)
    assert [e["status"] for e in scan["evaluations"] if e["rule_id"] == "NET-034"] == [expected]
    assert "private-key-metadata" not in str(scan)


@pytest.mark.parametrize(
    "expires,expected",
    [
        ([-1], "NOT_APPLICABLE"),
        ([1, 2], "FAIL"),
        ([1, 10], "PASS"),
        ([1, None], "UNKNOWN"),
        ([10, None], "PASS"),
    ],
)
def test_remaining_snapshot_lifetime_is_independent_of_snapshot_age(expires, expected):
    session = Session()
    now = datetime.now(timezone.utc)
    snapshots = [
        {
            "instanceId": 1,
            "snapshotId": str(index),
            "createdDate": (now - timedelta(days=10)).isoformat(),
            "autoDeleteDate": (now + timedelta(days=days)).isoformat() if days is not None else None,
        }
        for index, days in enumerate(expires)
    ]
    session.data["compute/instances/1/snapshots"] = [payload(snapshots)]
    scan = report(session, 7, valid_days=5)
    checks = {e["rule_id"]: e for e in scan["evaluations"] if e["resource_id"].endswith("/instances/1")}
    lifetime = checks["BAK-011"]
    assert lifetime["status"] == expected
    if expected in ("PASS", "FAIL"):
        assert lifetime["evidence"]["min_snapshot_valid_days"] == 5
        assert lifetime["evidence"]["last_expiry_at"] == max(s["autoDeleteDate"] or "" for s in snapshots)
        assert checks["BAK-009"]["status"] == "FAIL"
    assert scan["coverage"]["min_snapshot_valid_days"] == 5


@pytest.mark.parametrize("partial", [True, False])
def test_owner_tags_preserve_known_assignments_on_a_later_denial(partial):
    session = Session()
    session.data["tags"] = [payload([{"tagId": "a", "name": "Private Ops"}, {"tagId": "b", "name": "Finance"}])]
    session.data["tags/a/assignments"] = [payload([{"tagId": "a", "resourceType": "instance", "resourceId": 1}])]
    session.data["tags/b/assignments"] = [403 if partial else payload([])]
    scan = report(session, owner_tags=["Private Ops", "Finance"])
    rows = [e["status"] for e in scan["evaluations"] if e["rule_id"] == "GOV-011"]
    assert rows == ["PASS", "ERROR" if partial else "FAIL"]
    assert "Private Ops" not in str(scan) and "Finance" not in str(scan)
    assert "owner_tag" not in contabo.READERS["compute/instances"]
    assert scan["status"] == ("incomplete" if partial else "completed")


def test_service_grants_preserve_port_and_source_pairing_and_ignore_inactive_rules():
    session = Session()
    inbound = [
        dict(ALLOW, destPorts='["6379","27017","2049"]', srcCidr={"ipv4": ["AnyIPv4"]}),
        dict(ALLOW, destPorts=["1-65535"], srcCidr={"ipv4": ["192.0.2.0/24"]}),
        dict(ALLOW, destPorts=["445", "5432"], action="drop"),
        dict(ALLOW, destPorts=["1-65535"], status="inactive"),
    ]
    session.data["firewalls"] = [payload([dict(FIREWALL, rules={"inbound": inbound})])]
    scan = report(session)
    evidence = {f["rule_id"]: f["metadata"] for f in scan["findings"] if "unrestricted_ports" in f["metadata"]}
    assert {k: m["unrestricted_ports"] for k, m in evidence.items()} == {"NET-032": [6379, 27017], "NET-033": [2049]}
    assert all(len(m["related_server_ids"]) == 1 for m in evidence.values())
