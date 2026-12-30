"""Google project and Cloud Asset Inventory behavior using synthetic responses."""

from types import SimpleNamespace

import pytest

from scanner.engine import ScanEngine
from scanner.cloud import Inventory

from scanner.cloud import AuthenticationFailed, InvalidConfiguration, ScopeUnavailable
from scanner.gcp_client import ASSETS, MANAGER, GoogleCloud, READERS

ALLOW = {"direction": "INGRESS", "allowed": [{"IPProtocol": "tcp", "ports": ["21-25"]}]}
EXAMPLE = {"projectId": "demo-project", "name": "projects/123", "state": "ACTIVE"}
CASES = {
    ("cloudresourcemanager.googleapis.com/ProjectIamPolicy", "IDN-027"): (
        {"bindings": [{"members": ["group:ops@example.org"]}]},
        {"bindings": [{"members": ["allAuthenticatedUsers"]}]},
    ),
    ("iam.googleapis.com/ServiceAccountKey", "IDN-028"): ({"keyType": "SYSTEM_MANAGED"}, {"keyType": "USER_MANAGED"}),
    ("compute.googleapis.com/Firewall", "NET-001"): (dict(ALLOW, sourceRanges=["192.0.2.0/24"]), ALLOW),
    ("compute.googleapis.com/Instance", "NET-016"): ({"canIpForward": False}, {"canIpForward": True}),
    ("compute.googleapis.com/Subnetwork", "NET-012"): ({"logConfig": {"enable": True}}, {"enableFlowLogs": False}),
    ("storage.googleapis.com/Bucket", "STOR-014"): (
        {"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}}},
        {"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": False}}},
    ),
    ("storage.googleapis.com/Bucket", "STOR-015"): (
        {"iamConfiguration": {"publicAccessPrevention": "enforced"}},
        {"iamConfiguration": {"publicAccessPrevention": "inherited"}},
    ),
    ("sqladmin.googleapis.com/Instance", "BAK-007"): (
        {"settings": {"backupConfiguration": {"enabled": True}}},
        {"settings": {"backupConfiguration": {"enabled": False}}},
    ),
    ("sqladmin.googleapis.com/Instance", "DB-001"): (
        {"settings": {"ipConfiguration": {"ipv4Enabled": False}}},
        {"settings": {"ipConfiguration": {"ipv4Enabled": True}}},
    ),
    ("sqladmin.googleapis.com/Instance", "DB-003"): (
        {"settings": {"ipConfiguration": {"sslMode": "ENCRYPTED_ONLY"}}},
        {"settings": {"ipConfiguration": {"sslMode": "ALLOW_UNENCRYPTED_AND_ENCRYPTED"}}},
    ),
    ("container.googleapis.com/Cluster", "K8S-002"): ({"legacyAbac": {}}, {"legacyAbac": {"enabled": True}}),
    ("container.googleapis.com/Cluster", "K8S-001"): (
        {"privateClusterConfig": {"enablePrivateEndpoint": True}},
        {
            "controlPlaneEndpointsConfig": {
                "ipEndpointsConfig": {
                    "enabled": True,
                    "enablePublicEndpoint": True,
                    "authorizedNetworksConfig": {"enabled": True, "cidrBlocks": [{"cidrBlock": "0.0.0.0/0"}]},
                }
            }
        },
    ),
    ("cloudkms.googleapis.com/CryptoKey", "KEY-001"): (
        {"purpose": "ENCRYPT_DECRYPT", "rotationPeriod": "3600s", "nextRotationTime": "2026-12-31T00:00:00Z"},
        {"purpose": "ENCRYPT_DECRYPT"},
    ),
    ("secretmanager.googleapis.com/Secret", "SEC-001"): ({"rotation": {"rotationPeriod": "3600s"}}, {"name": "secret"}),
}


@pytest.mark.parametrize("kind,rule_id", CASES)
def test_gcp_controls(kind: str, rule_id: str) -> None:
    good, bad = CASES[kind, rule_id]
    inventory = Inventory("gcp", "test", {kind: READERS[kind]}, ())
    inventory.collect("test", kind, [("good", good), ("bad", bad)])
    report = ScanEngine(inventory=inventory).run_scan()
    results = [e["status"] for e in report["evaluations"] if e["rule_id"] == rule_id]
    assert results == ["PASS", "FAIL"]
    assert any(f["rule_id"] == rule_id and f["resource_id"].endswith("/bad") for f in report["findings"])


def asset(kind: str, data: dict) -> dict:
    return {
        "name": "//" + kind.split("/")[0] + "/projects/demo-project/items/test",
        "assetType": kind,
        "ancestors": ["projects/123"],
        "resource": {"data": data},
    }


class Session:
    def __init__(self) -> None:
        self.project = EXAMPLE
        self.policy = {"bindings": [{"members": ["group:ops@example.org"]}]}
        self.second = {
            "readTime": "2025-11-01T00:00:00Z",
            "assets": [asset("compute.googleapis.com/Instance", {"canIpForward": False})],
        }

    def request(self, method: str, url: str, **kwargs):
        assert kwargs["timeout"] and not kwargs["allow_redirects"]
        if url == MANAGER + "/demo-project":
            body = self.project
        elif url == MANAGER + "/demo-project:getIamPolicy":
            assert method == "POST" and kwargs["json"]["options"]["requestedPolicyVersion"] == 3
            body = self.policy
        elif url == MANAGER + ":search":
            body = {"projects": [EXAMPLE]} if "pageToken" in kwargs["params"] else {"nextPageToken": "more"}
        else:
            assert method == "GET" and url == ASSETS + "/demo-project/assets"
            assert kwargs["params"]["contentType"] == "RESOURCE"
            body = (
                self.second
                if "pageToken" in kwargs["params"]
                else {
                    "readTime": "2025-11-01T00:00:00Z",
                    "assets": [asset("compute.googleapis.com/Firewall", ALLOW)],
                    "nextPageToken": "next",
                }
            )
        return SimpleNamespace(status_code=body if isinstance(body, int) else 200, json=lambda: body)


def test_gcp_project_search_and_default_scope() -> None:
    client = GoogleCloud(Session(), "demo-project")
    assert list(client.projects()) == ["demo-project"]
    result = ScanEngine(inventory=client.inventory(None)).run_scan()
    assert result["status"] == "completed"
    assert result["coverage"]["evaluations"]["PASS"] == 3
    assert result["total_findings"] == 1 and result["findings"][0]["rule_id"] == "NET-001"


@pytest.mark.parametrize(
    "second",
    [
        403,
        {},
        {"readTime": "changed"},
        {"readTime": "2025-11-01T00:00:00Z", "assets": {}},
        {"readTime": "2025-11-01T00:00:00Z", "nextPageToken": "next"},
        {
            "readTime": "2025-11-01T00:00:00Z",
            "assets": [dict(asset("compute.googleapis.com/Instance", {}), ancestors=["projects/456"])],
        },
    ],
)
def test_partial_asset_inventory_preserves_finding(second) -> None:
    session = Session()
    session.second = second
    result = ScanEngine(inventory=GoogleCloud(session, None).inventory("demo-project")).run_scan()
    assert result["status"] == "incomplete" and result["score"] is None
    assert result["total_findings"] == 1
    assert "NET-001" in result["failed_rule_ids"]
    assert "IDN-027" not in result["failed_rule_ids"]
    assert "projects/456" not in str(result)


def test_iam_denied_and_unknown_asset() -> None:
    session = Session()
    session.second = {
        "readTime": "2025-11-01T00:00:00Z",
        "assets": [asset("example.googleapis.com/Queue", {"private": "sensitive"})],
    }
    session.policy = 403
    result = ScanEngine(inventory=GoogleCloud(session, None).inventory("demo-project")).run_scan()
    assert result["failed_rule_ids"] == ["IDN-027"]
    assert result["coverage"]["unsupported"] == {"example.googleapis.com/Queue": 1}
    assert "sensitive" not in str(result)


def test_invalid_target_and_failed_preflight() -> None:
    session = Session()
    client = GoogleCloud(session, None)
    with pytest.raises(InvalidConfiguration):
        client.inventory("../../other")
    session.project = 401
    with pytest.raises(AuthenticationFailed):
        client.inventory("demo-project")
    session.project = dict(EXAMPLE, projectId="unexpected")
    with pytest.raises(ScopeUnavailable):
        client.inventory("demo-project")
