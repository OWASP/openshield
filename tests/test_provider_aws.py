"""AWS contract fixtures are synthetic. No credential lookup or network I/O."""

from types import SimpleNamespace

import pytest

from scanner.engine import ScanEngine
from scanner.cloud import Inventory, Unavailable

from scanner.aws_client import AWS, READERS, pages, public_block, public_policy, user_mfa

PUBLIC_BLOCK = dict.fromkeys(
    ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True
)
KEY = {"KeyManager": "CUSTOMER", "KeySpec": "SYMMETRIC_DEFAULT", "Origin": "AWS_KMS", "KeyState": "Enabled"}
OPEN = {"IpProtocol": "tcp", "FromPort": 20, "ToPort": 23, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}


def cluster(public: bool) -> dict:
    return {
        "details": lambda: {
            "cluster": {"resourcesVpcConfig": {"endpointPublicAccess": public, "publicAccessCidrs": ["0.0.0.0/0"]}}
        }
    }


def key(enabled: bool) -> dict:
    return {"details": lambda: {"KeyMetadata": KEY}, "rotation": lambda: enabled}


CASES = {
    ("iam/account", "IDN-007"): ({"AccountMFAEnabled": 1}, {"AccountMFAEnabled": 0}),
    ("iam/user", "IDN-007"): ({"mfa": lambda: True}, {"mfa": lambda: False}),
    ("iam/user", "IDN-026"): (
        {"policies": lambda: []},
        {"policies": lambda: [{"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]},
    ),
    ("s3/bucket", "STOR-012"): ({"block": lambda: PUBLIC_BLOCK}, {"block": lambda: None}),
    ("s3/bucket", "IDN-027"): ({"policy": lambda: False}, {"policy": lambda: True}),
    ("ec2/vpc", "NET-012"): ({"logging": True}, {"logging": False}),
    ("s3/bucket", "STOR-011"): (
        {"versioning": lambda: {"Status": "Enabled"}},
        {"versioning": lambda: {"Status": "Suspended"}},
    ),
    ("ec2/security-group", "NET-001"): ({"IpPermissions": [dict(OPEN, IpProtocol="udp")]}, {"IpPermissions": [OPEN]}),
    ("ec2/instance", "CMP-008"): (
        {"MetadataOptions": {"State": "applied", "HttpTokens": "required", "HttpEndpoint": "enabled"}},
        {"MetadataOptions": {"State": "applied", "HttpTokens": "optional", "HttpEndpoint": "enabled"}},
    ),
    ("ec2/volume", "ENC-001"): ({"Encrypted": True}, {"Encrypted": False}),
    ("rds/db", "DB-001"): ({"PubliclyAccessible": False}, {"PubliclyAccessible": True}),
    ("rds/db", "ENC-001"): ({"StorageEncrypted": True}, {"StorageEncrypted": False}),
    ("rds/db", "BAK-007"): ({"BackupRetentionPeriod": 7}, {"BackupRetentionPeriod": 0}),
    ("rds/cluster", "BAK-007"): ({"BackupRetentionPeriod": 1}, {"BackupRetentionPeriod": 0}),
    ("rds/cluster", "ENC-001"): ({"StorageEncrypted": True}, {"StorageEncrypted": False}),
    ("eks/cluster", "K8S-001"): (cluster(False), cluster(True)),
    ("kms/key", "KEY-001"): (key(True), key(False)),
    ("secretsmanager/secret", "SEC-001"): ({"RotationEnabled": True}, {"RotationEnabled": False}),
    ("cloudtrail/region", "LOG-001"): ({"logging": True}, {"logging": False}),
}


@pytest.mark.parametrize("kind,rule_id", CASES)
def test_aws_controls(kind: str, rule_id: str) -> None:
    good, bad = CASES[kind, rule_id]
    inventory = Inventory("aws", "test", {kind: READERS[kind]}, ())
    inventory.collect("test", kind, [("good", good), ("bad", bad)])
    report = ScanEngine(inventory=inventory).run_scan()
    results = [e["status"] for e in report["evaluations"] if e["rule_id"] == rule_id]
    assert results == ["PASS", "FAIL"]
    assert any(f["rule_id"] == rule_id and f["resource_id"].endswith("/bad") for f in report["findings"])


class Client:
    region_name = "us-east-1"

    def __init__(self, denied: bool = False) -> None:
        self.denied = denied
        self.bucket_calls = 0

    def client(self, service: str, region_name: str, config: object) -> "Client":
        return self

    def get_caller_identity(self) -> dict:
        return {"Account": "123456789012"}

    def get_account_summary(self) -> dict:
        return {"SummaryMap": {"AccountMFAEnabled": 1}}

    def describe_regions(self) -> dict:
        return {"Regions": [{"RegionName": "us-east-1"}, {"RegionName": "us-west-2"}]}

    def describe_trails(self, **kwargs) -> dict:
        return {"trailList": [{"TrailARN": "trail", "HomeRegion": "us-east-1"}]}

    def get_trail_status(self, **kwargs) -> dict:
        return {"IsLogging": True}

    def get_public_access_block(self, **kwargs) -> dict:
        assert kwargs["ExpectedBucketOwner"] == "123456789012"
        if self.denied:
            raise PermissionError("do-not-print")
        return {"PublicAccessBlockConfiguration": PUBLIC_BLOCK}

    def get_bucket_acl(self, **kwargs) -> dict:
        return {"Grants": [{"Grantee": {"Type": "CanonicalUser"}}]}

    def get_bucket_versioning(self, **kwargs) -> dict:
        return {"Status": "Enabled"}

    def get_bucket_policy_status(self, **kwargs) -> dict:
        assert kwargs["ExpectedBucketOwner"] == "123456789012"
        return {"PolicyStatus": {"IsPublic": False}}

    def get_login_profile(self, UserName) -> dict:
        return {"LoginProfile": {"UserName": UserName}}

    def get_paginator(self, operation: str) -> SimpleNamespace:
        def paginate(**kwargs):
            if operation == "list_buckets":
                self.bucket_calls += 1
                yield {"Buckets": [{"Name": "bucket"}]}
            elif operation == "describe_volumes":
                yield {"Volumes": [{"VolumeId": "v1", "Encrypted": False}], "NextToken": "next"}
                if self.denied:
                    raise PermissionError("do-not-print")
                yield {"Volumes": [{"VolumeId": "v2", "Encrypted": True}]}
            elif operation == "describe_vpcs":
                yield {"Vpcs": [{"VpcId": "vpc-a"}]}
            elif operation == "describe_flow_logs":
                yield {"FlowLogs": [{"ResourceId": "vpc-a", "FlowLogStatus": "ACTIVE"}]}
            elif operation == "list_users":
                yield {"Users": [{"UserName": "lab", "UserId": "user"}]}
            elif operation == "list_mfa_devices":
                assert kwargs == {"UserName": "lab"}
                yield {"MFADevices": [{"SerialNumber": "private-serial"}]}
            else:
                keys = {
                    "list_attached_user_policies": "AttachedPolicies",
                    "list_keys": "Keys",
                    "list_clusters": "clusters",
                    "describe_security_groups": "SecurityGroups",
                    "describe_instances": "Reservations",
                    "describe_db_instances": "DBInstances",
                    "describe_db_clusters": "DBClusters",
                    "list_secrets": "SecretList",
                    "get_resources": "ResourceTagMappingList",
                }
                yield {keys[operation]: []}

        return SimpleNamespace(paginate=paginate)


@pytest.mark.parametrize("malformed_first", [True, False])
@pytest.mark.parametrize(
    "bad",
    [
        {"IpProtocol": "tcp", "FromPort": 1, "ToPort": 65535},
        dict(OPEN, FromPort=100, ToPort=10),
        dict(OPEN, Ipv6Ranges=[{"CidrIpv6": "invalid"}]),
        None,
    ],
)
def test_partial_ingress_keeps_confirmed_violations(malformed_first, bad):
    kind = "ec2/security-group"
    inventory = Inventory("aws", "test", {kind: READERS[kind]}, ())
    permissions = [bad, OPEN] if malformed_first else [OPEN, bad]
    inventory.record(inventory.scope, kind, "group", {"IpPermissions": permissions})
    result = ScanEngine(inventory=inventory).run_scan()
    assert result["status"] == "incomplete" and result["score"] is None
    assert result["failed_rule_ids"] == ["NET-002"]
    assert {e["rule_id"]: e["status"] for e in result["evaluations"]} == {"NET-001": "FAIL", "NET-002": "UNKNOWN"}
    assert [f["rule_id"] for f in result["findings"]] == ["NET-001"]
    assert result["findings"][0]["metadata"]["partial"] is True


def test_all_regions_once_per_account_and_region_scoped_ids() -> None:
    client = Client()
    result = ScanEngine(inventory=AWS(client, None).inventory()).run_scan()
    assert result["status"] == "completed" and client.bucket_calls == 1
    assert result["total_findings"] == 2
    assert len({f["resource_id"] for f in result["findings"]}) == 2
    assert result["score"] < 100
    assert "private-serial" not in str(result)


def test_missing_login_profile_or_policy_differs_from_permission_denial() -> None:
    class Missing(Exception):
        def __init__(self, code):
            self.response = {"Error": {"Code": code}}

    def no_profile(**kwargs):
        raise Missing("NoSuchEntity")

    def no_policy(**kwargs):
        raise Missing("NoSuchBucketPolicy")

    def denied(**kwargs):
        raise Missing("AccessDenied")

    assert user_mfa(SimpleNamespace(get_login_profile=no_profile), "app") is Unavailable.NOT_APPLICABLE
    assert not public_policy(SimpleNamespace(get_bucket_policy_status=no_policy))
    with pytest.raises(Missing):
        user_mfa(SimpleNamespace(get_login_profile=denied), "app")
    with pytest.raises(Missing):
        public_policy(SimpleNamespace(get_bucket_policy_status=denied))


def test_denial_and_later_page_failure_preserve_other_controls() -> None:
    result = ScanEngine(inventory=AWS(Client(denied=True), None).inventory(["us-west-2"])).run_scan()
    assert result["status"] == "incomplete" and result["score"] is None
    assert result["failed_rule_ids"] == ["ENC-001", "STOR-012"]
    assert result["coverage"]["excluded_regions"] == ["us-east-1"]
    assert result["total_findings"] == 1
    assert "do-not-print" not in str(result)


def test_unavailable_region_cannot_pass() -> None:
    result = ScanEngine(inventory=AWS(Client(), None).inventory(["eu-west-1"])).run_scan()
    assert result["status"] == "incomplete"
    assert result["coverage"]["gaps"][0]["reason_code"] == "REGION_UNAVAILABLE"


def test_missing_public_block_differs_from_denial() -> None:
    class Missing(Exception):
        response = {"Error": {"Code": "NoSuchPublicAccessBlockConfiguration"}}

    def missing() -> None:
        raise Missing

    assert public_block(SimpleNamespace(get_public_access_block=missing)) is None


@pytest.mark.parametrize("bad", [{"Users": None}, {"Users": [], "IsTruncated": True}, {"Users": [], "Marker": "a"}])
def test_bad_pagination(bad: dict) -> None:
    client = SimpleNamespace(get_paginator=lambda name: SimpleNamespace(paginate=lambda: [bad, bad]))
    with pytest.raises(ValueError):
        list(pages(client, "list_users", "Users"))
