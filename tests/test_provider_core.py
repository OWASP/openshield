"""Regression tests for evidence loss and false clean scans."""

import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from playbooks.cli import fix_cloud
from scanner import aws_client, contabo_client, gcp_client
from scanner.cloud import Ingress, Inventory, unrestricted
from scanner.engine import ScanEngine
from scanner.rules import az_net_001, az_net_002


def inventory() -> Inventory:
    return Inventory("aws", "aws://test", {"disk": {"encrypted": lambda d: d["encrypted"]}}, ())


def test_later_page_error_preserves_finding_and_redacts_exception() -> None:
    def broken_page():
        yield "a", {"encrypted": False, "details": "private"}
        raise RuntimeError("private provider error")

    scan = inventory()
    scan.collect(scan.scope, "disk", broken_page())
    result = ScanEngine(inventory=scan).run_scan()
    assert result["status"] == "incomplete"
    assert result["score"] is None
    assert result["failed_rule_ids"] == ["ENC-001"]
    assert result["findings"][0]["resource_id"] == "aws://test/disk/a"
    assert result["coverage"]["evaluations"] == {"FAIL": 1, "ERROR": 1}
    assert "private" not in json.dumps(result)


@pytest.mark.parametrize("bad", [{}, {"encrypted": "false"}, {"encrypted": None}])
def test_malformed_evidence_is_unknown(bad: dict) -> None:
    scan = inventory()
    scan.collect(scan.scope, "disk", [("a", bad)])
    result = ScanEngine(inventory=scan).run_scan()
    assert result["evaluations"][0]["status"] == "UNKNOWN"
    assert result["status"] == "incomplete" and result["score"] is None


def test_unchecked_assets_and_empty_inventory_do_not_earn_a_clean_score() -> None:
    scan = inventory()
    scan.collect(scan.scope, "disk", [])
    scan.collect(scan.scope, "unknown", [("item", {})])
    result = ScanEngine(inventory=scan).run_scan()
    assert result["evaluations"][0]["status"] == "NOT_APPLICABLE"
    assert result["coverage"]["unsupported"] == {"unknown": 1}
    assert result["status"] == "incomplete" and result["score"] is None


def test_omitted_collector_reports_missing_coverage() -> None:
    assert ScanEngine(inventory=inventory()).run_scan()["failed_rule_ids"] == ["ENC-001"]


def test_admin_ranges_and_both_address_families() -> None:
    assert Ingress("tcp", ["::/0"], ["20-22"]).opens(22) and Ingress("tcp", ["::/0"], ["80,3388-3390"]).opens(3389)
    assert not Ingress("tcp", ["::/0"], ["23-3388"]).opens(3389)
    assert unrestricted(["0.0.0.0/0"]) and unrestricted(["::/0"])
    assert not unrestricted(["192.0.2.0/24", "2001:db8::/32"])
    with pytest.raises(ValueError):
        Ingress("tcp", ["::/0"], ["300-20"]).opens(22)


@pytest.mark.parametrize(
    "start,end,expected",
    [(20, 23, {"NET-001"}), (3389, 3389, {"NET-002"}), (22, 3389, {"NET-001", "NET-002"}), (443, 443, set())],
)
def test_four_providers_share_network_decisions(
    mock_azure, subscription_id, start: int, end: int, expected: set[str]
) -> None:
    port_range = str(start) if start == end else f"{start}-{end}"
    grant = SimpleNamespace(
        name="rule",
        direction="Inbound",
        access="Allow",
        protocol="Tcp",
        source_address_prefix="::/0",
        destination_port_range=port_range,
    )
    mock_azure.set_network_security_groups([SimpleNamespace(name="nsg", id="nsg", security_rules=[grant])])
    azure = [f for module in (az_net_001, az_net_002) for f in module.scan(mock_azure, subscription_id)]
    assert {f["rule_id"] for f in azure} == {"AZ-" + rule_id for rule_id in expected}
    for provider, reader, raw in (
        (
            "aws",
            aws_client.ingress,
            {
                "IpPermissions": [
                    {"IpProtocol": "tcp", "Ipv6Ranges": [{"CidrIpv6": "::/0"}], "FromPort": start, "ToPort": end}
                ]
            },
        ),
        (
            "gcp",
            gcp_client.ingress,
            {
                "direction": "INGRESS",
                "sourceRanges": ["::/0"],
                "allowed": [{"IPProtocol": "tcp", "ports": [port_range]}],
            },
        ),
        (
            "contabo",
            contabo_client.ingress,
            {
                "status": "active",
                "rules": {
                    "inbound": [
                        {
                            "action": "accept",
                            "status": "active",
                            "protocol": "tcp",
                            "srcCidr": {"ipv6": ["AnyIPv6"]},
                            "destPorts": port_range,
                        }
                    ]
                },
            },
        ),
    ):
        inv = Inventory(provider, "test", {"firewall": {"ingress": reader}}, ())
        inv.record(inv.scope, "firewall", "example", raw)
        report = ScanEngine(inventory=inv).run_scan()
        assert report["status"] == "completed"
        assert {f["rule_id"] for f in report["findings"]} == expected
        for finding in report["findings"]:
            original = next(f for f in azure if f["rule_id"] == "AZ-" + finding["rule_id"])
            assert finding["severity"] == original["severity"]
            assert finding["frameworks"] == {k: v for k, v in original["frameworks"].items() if k != "CIS"}
            assert "az_" not in finding["playbook"]
            assert finding["metadata"]["port"] == (22 if finding["rule_id"] == "NET-001" else 3389)


def test_failing_bucket_lookup_preserves_independent_versioning_evidence() -> None:
    def denied() -> None:
        raise PermissionError("sensitive")

    inv = Inventory("contabo", "contabo://test", {"s3/bucket": contabo_client.READERS["s3/bucket"]}, ())
    inv.record(
        inv.scope,
        "s3/bucket",
        "bucket",
        {"acl": denied, "policy": lambda: False, "versioning": lambda: {"Status": "Suspended"}},
    )
    result = ScanEngine(inventory=inv).run_scan()
    assert result["failed_rule_ids"] == ["STOR-013"]
    assert result["findings"][0]["rule_id"] == "STOR-011"
    assert "sensitive" not in json.dumps(result)


@pytest.mark.parametrize(
    "rule,target",
    [
        ("STOR-011", "aws://123456789012/s3/bucket/demo"),
        ("STOR-011", "contabo://test/object-storages/allocation/s3/bucket/demo"),
        ("STOR-011", "gcp://projects/demo-project/storage.googleapis.com/Bucket/storage.googleapis.com/demo"),
        ("BAK-008", "contabo://test/compute/instances/27"),
        ("CMP-008", "aws://123456789012/us-east-1/ec2/instance/i-1234"),
        ("KEY-001", "aws://123456789012/us-east-1/kms/key/key-id"),
        ("STOR-012", "aws://123456789012/s3/bucket/demo"),
    ],
)
def test_preview_uses_no_credentials(monkeypatch, capsys, rule, target) -> None:
    connect = Mock(side_effect=AssertionError("Preview cannot authenticate"))
    for client in (aws_client, contabo_client, gcp_client):
        monkeypatch.setattr(client, "connect", connect)
    assert fix_cloud.main([rule, target]) == 0
    assert "Preview only" in capsys.readouterr().out
    connect.assert_not_called()


@pytest.mark.parametrize("flag", ["--a", "--ap", "--app", "--appl"])
def test_no_abbreviation_can_trigger_changes(monkeypatch, flag):
    handler = Mock()
    monkeypatch.setattr(fix_cloud, "change_aws", handler)
    with pytest.raises(SystemExit) as error:
        fix_cloud.main(["STOR-011", "aws://123456789012/s3/bucket/demo", flag])
    assert error.value.code == 2
    handler.assert_not_called()


def test_aws_change_scope_and_owner_guard(monkeypatch) -> None:
    client = Mock(account="123456789012")
    connect = Mock(return_value=client)
    monkeypatch.setattr(aws_client, "connect", connect)
    args = ["--apply", "--profile", "lab"]
    assert fix_cloud.main(["STOR-011", "aws://000000000000/s3/bucket/demo", *args]) == 2
    client.client.assert_not_called()
    for rule in ("STOR-011", "STOR-012"):
        assert fix_cloud.main([rule, "aws://123456789012/s3/bucket/demo", *args]) == 0
    connect.assert_called_with("lab")
    sdk = client.client.return_value
    sdk.put_bucket_versioning.assert_called_once_with(
        Bucket="demo", ExpectedBucketOwner=client.account, VersioningConfiguration={"Status": "Enabled"}
    )
    blocks = sdk.put_public_access_block.call_args.kwargs
    assert blocks["ExpectedBucketOwner"] == client.account and all(blocks["PublicAccessBlockConfiguration"].values())
    assert fix_cloud.main(["CMP-008", "aws://123456789012/us-east-1/ec2/instance/i-1234", *args]) == 0
    client.client.assert_called_with("ec2", "us-east-1")
    sdk.modify_instance_metadata_options.assert_called_once_with(InstanceId="i-1234", HttpTokens="required")
    assert fix_cloud.main(["KEY-001", "aws://123456789012/us-west-2/kms/key/key-id", *args]) == 0
    client.client.assert_called_with("kms", "us-west-2")
    sdk.enable_key_rotation.assert_called_once_with(KeyId="key-id")


def test_contabo_change_verifies_customer_and_tenant_buckets(monkeypatch) -> None:
    client = Mock(customer="customer", keys={"alloc": {}})
    client.records.return_value = [{"objectStorageId": "alloc"}]
    s3 = Mock()
    s3.list_buckets.return_value = {"Buckets": [{"Name": "demo"}]}
    monkeypatch.setattr(contabo_client, "connect", lambda: client)
    monkeypatch.setattr(contabo_client, "storage_client", lambda *args: s3)
    for customer, bucket in [("different", "demo"), ("customer", "different")]:
        assert (
            fix_cloud.main(["STOR-011", f"contabo://{customer}/object-storages/alloc/s3/bucket/{bucket}", "--apply"])
            == 2
        )
    s3.put_bucket_versioning.assert_not_called()
    assert fix_cloud.main(["STOR-011", "contabo://customer/object-storages/alloc/s3/bucket/demo", "--apply"]) == 0
    s3.put_bucket_versioning.assert_called_once_with(Bucket="demo", VersioningConfiguration={"Status": "Enabled"})
    client.records.return_value = [{"instanceId": 27}]
    args = ["BAK-008", "contabo://customer/compute/instances/27", "--apply"]
    client.has_snapshot.return_value = True
    assert fix_cloud.main(args) == 2
    client.session.post.assert_not_called()
    client.has_snapshot.return_value = False
    client.session.post.return_value.status_code = 201
    assert fix_cloud.main(args) == 0
    request = client.session.post.call_args
    assert request.args == (contabo_client.API + "/compute/instances/27/snapshots",)
    assert request.kwargs["allow_redirects"] is False


def test_google_change_checks_project_and_metageneration(monkeypatch) -> None:
    client = Mock()
    client.project_name.return_value = "projects/123"
    monkeypatch.setattr(gcp_client, "connect", lambda: client)
    metadata = client.session.get.return_value
    metadata.status_code = 200
    args = [
        "STOR-011",
        "gcp://projects/demo-project/storage.googleapis.com/Bucket/storage.googleapis.com/demo",
        "--apply",
    ]
    metadata.json.return_value = {"projectNumber": "456", "metageneration": "7"}
    assert fix_cloud.main(args) == 2
    client.session.patch.assert_not_called()
    metadata.json.return_value = {"projectNumber": "123", "metageneration": "7"}
    client.session.patch.return_value.status_code = 200
    assert fix_cloud.main(args) == 0
    request = client.session.patch.call_args
    assert request.args == ("https://storage.googleapis.com/storage/v1/b/demo",)
    assert request.kwargs["params"] == {"ifMetagenerationMatch": "7"}
    assert request.kwargs["json"] == {"versioning": {"enabled": True}}
    assert request.kwargs["allow_redirects"] is False


def test_manual_and_malformed_actions_never_apply(monkeypatch, capsys) -> None:
    connect = Mock()
    monkeypatch.setattr(aws_client, "connect", connect)
    assert fix_cloud.main(["NET-001", "aws://123456789012/us-east-1/ec2/security-group/sg-1", "--apply"]) == 2
    assert "Manual review required" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        fix_cloud.main(["STOR-011", "aws://123456789012/s3/bucket/../other", "--apply"])
    connect.assert_not_called()
