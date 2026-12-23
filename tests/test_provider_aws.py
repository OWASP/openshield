"""AWS contract fixtures are synthetic. No credential lookup or network I/O."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from scanner.engine import ScanEngine
from scanner.cloud import Inventory, Unavailable

from scanner.aws_client import AWS, READERS, REGIONAL_LISTS, pages, public_block, public_policy, user_mfa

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


def role(principal: str) -> dict:
    statement = {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": principal}}
    return {"AssumeRolePolicyDocument": {"Statement": [statement]}}


def distribution(policy: str) -> dict:
    return {
        "DefaultCacheBehavior": {"ViewerProtocolPolicy": "redirect-to-https"},
        "CacheBehaviors": {"Quantity": 1, "Items": [{"ViewerProtocolPolicy": policy}]},
    }


def patch_state(missing=0, failed=0) -> dict:
    return {"OperationEndTime": datetime.now(timezone.utc), "MissingCount": missing, "FailedCount": failed}


CASES = {
    ("ec2/elastic-ip", "NET-006"): ({"AssociationId": "assoc"}, {"AllocationId": "addr"}),
    ("ec2/volume", "STOR-016"): ({"State": "in-use"}, {"State": "available", "Attachments": []}),
    ("rds/db", "DB-009"): ({"DeletionProtection": True}, {"DeletionProtection": False}),
    ("rds/cluster", "DB-009"): ({"DeletionProtection": True}, {"DeletionProtection": False}),
    ("backup/backup-vault", "BAK-010"): ({"Locked": True}, {"Locked": False}),
    ("ec2/security-group", "NET-032"): (
        {"IpPermissions": [OPEN]},
        {"IpPermissions": [dict(OPEN, FromPort=5432, ToPort=5432)]},
    ),
    ("ec2/security-group", "NET-033"): (
        {"IpPermissions": [OPEN]},
        {"IpPermissions": [dict(OPEN, FromPort=445, ToPort=445)]},
    ),
    ("route53domains/domain", "NET-031"): ({"TransferLock": True}, {"TransferLock": False}),
    ("redshift/cluster", "DB-001"): ({"PubliclyAccessible": False}, {"PubliclyAccessible": True}),
    ("redshift/cluster", "ENC-001"): ({"Encrypted": True}, {"Encrypted": False}),
    ("efs/file-system", "ENC-001"): ({"Encrypted": True}, {"Encrypted": False}),
    ("iam/account", "IDN-029"): ({"AccountAccessKeysPresent": 0}, {"AccountAccessKeysPresent": 1}),
    ("iam/role", "IDN-027"): (role("arn:aws:iam::123456789012:root"), role("*")),
    ("cloudfront/distribution", "NET-030"): (distribution("https-only"), distribution("allow-all")),
    ("ec2/volume", "BAK-008"): ({"snapshots": True}, {"snapshots": False}),
    ("ec2/subnet", "NET-029"): ({"MapPublicIpOnLaunch": False}, {"MapPublicIpOnLaunch": True}),
    ("ec2/snapshot", "ENC-001"): ({"Encrypted": True}, {"Encrypted": False}),
    ("ssm/managed-instance", "CMP-009"): ({"patch_state": patch_state()}, {"patch_state": patch_state(1)}),
    ("elasticache/replicationgroup", "DB-003"): (
        {"TransitEncryptionEnabled": True, "TransitEncryptionMode": "required"},
        {"TransitEncryptionEnabled": True, "TransitEncryptionMode": "preferred"},
    ),
    ("elasticache/replicationgroup", "ENC-001"): (
        {"AtRestEncryptionEnabled": True},
        {"AtRestEncryptionEnabled": False},
    ),
    ("ecr/repository", "CMP-010"): ({"imageTagMutability": "IMMUTABLE"}, {"imageTagMutability": "MUTABLE"}),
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
        return {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}}

    def get_account_password_policy(self) -> dict:
        return {"PasswordPolicy": {"MinimumPasswordLength": 14}}

    def get_ebs_encryption_by_default(self) -> dict:
        return {"EbsEncryptionByDefault": True}

    def describe_addresses(self) -> dict:
        return {"Addresses": []}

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
                yield {"Volumes": [{"VolumeId": "v1", "Encrypted": False, "State": "in-use"}], "NextToken": "next"}
                if self.denied:
                    raise PermissionError("do-not-print")
                yield {"Volumes": [{"VolumeId": "v2", "Encrypted": True, "State": "in-use"}]}
            elif operation == "describe_vpcs":
                yield {"Vpcs": [{"VpcId": "vpc-a"}]}
            elif operation == "describe_snapshots" and "RestorableByUserIds" in kwargs:
                assert kwargs == {"OwnerIds": ["self"], "RestorableByUserIds": ["all"]}
                yield {"Snapshots": []}
            elif operation == "describe_snapshots":
                assert kwargs == {"OwnerIds": ["self"]}
                yield {
                    "Snapshots": [
                        {
                            "SnapshotId": "snap-" + key,
                            "VolumeId": key,
                            "Encrypted": True,
                            "State": "completed",
                            "StartTime": datetime.now(timezone.utc) - timedelta(days=1),
                        }
                        for key in ("v1", "v2")
                    ]
                }
            elif operation == "list_distributions":
                yield {"DistributionList": {"Quantity": 0, "IsTruncated": False}}
            elif operation == "list_clusters":
                yield {"clusters": [], "clusterArns": []}
            elif operation == "describe_load_balancers":
                yield {"LoadBalancers": [], "LoadBalancerDescriptions": []}
            elif operation == "describe_flow_logs":
                yield {"FlowLogs": [{"ResourceId": "vpc-a", "FlowLogStatus": "ACTIVE"}]}
            elif operation == "list_users":
                yield {"Users": [{"UserName": "lab", "UserId": "user"}]}
            elif operation == "list_mfa_devices":
                assert kwargs == {"UserName": "lab"}
                yield {"MFADevices": [{"SerialNumber": "private-serial"}]}
            else:
                keys = {
                    **{op: key for op, key, _ in REGIONAL_LISTS.values()},
                    "list_attached_user_policies": "AttachedPolicies",
                    "list_access_keys": "AccessKeyMetadata",
                    "list_keys": "Keys",
                    "list_roles": "Roles",
                    "list_domains": "Domains",
                    "list_queues": "QueueUrls",
                    "list_hosted_zones": "HostedZones",
                    "describe_images": "Images",
                    "describe_instance_information": "InstanceInformationList",
                    "list_resources": "Resources",
                    "list_tables": "TableNames",
                    "describe_instances": "Reservations",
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
    assert result["failed_rule_ids"] == ["NET-002", "NET-032", "NET-033"]
    assert {e["rule_id"]: e["status"] for e in result["evaluations"]} == {
        "NET-001": "FAIL",
        "NET-002": "UNKNOWN",
        "NET-032": "UNKNOWN",
        "NET-033": "UNKNOWN",
    }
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
    assert result["failed_rule_ids"] == ["BAK-008", "ENC-001", "STOR-012", "STOR-016"]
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


class Estate(Client):
    """Two servers with a shared policy and separate disks, repeated in two regions."""

    def __init__(self):
        super().__init__()
        self.now = datetime.now(timezone.utc)
        self.lb = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/test/1"
        self.tg = "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/test/2"
        self.overrides = {
            "describe_instances": {
                "Reservations": [
                    {
                        "Instances": [
                            {
                                "InstanceId": "i-" + key,
                                "InstanceType": "t3.micro",
                                "State": {"Name": "running"},
                                "SecurityGroups": [{"GroupId": "sg-shared"}],
                                "BlockDeviceMappings": [{"Ebs": {"VolumeId": "v" + key}}],
                                "MetadataOptions": {"HttpEndpoint": "disabled", "State": "applied"},
                                "VpcId": "vpc-a",
                                "SubnetId": "subnet-a",
                                "NetworkInterfaces": [{"NetworkInterfaceId": "eni-" + key}],
                                "Tags": [{"Key": "client", "Value": "redact-this-tag"}],
                                "PublicIpAddress": "192.0.2.42",
                            }
                            for key in ("1", "2")
                        ]
                    }
                ]
            },
            "describe_subnets": {"Subnets": [{"SubnetId": "subnet-a", "MapPublicIpOnLaunch": True}]},
            "describe_network_interfaces": {
                "NetworkInterfaces": [{"NetworkInterfaceId": "eni-1"}, {"NetworkInterfaceId": "eni-2"}]
            },
            "describe_security_groups": {"SecurityGroups": [{"GroupId": "sg-shared", "IpPermissions": [OPEN]}]},
            "describe_load_balancers": {
                "LoadBalancers": [{"LoadBalancerArn": self.lb}],
                "LoadBalancerDescriptions": [],
            },
            "describe_target_groups": {
                "TargetGroups": [{"TargetType": "instance", "TargetGroupArn": self.tg, "LoadBalancerArns": [self.lb]}]
            },
            "describe_instance_information": {"InstanceInformationList": [{"InstanceId": "i-1"}]},
            "describe_instance_patch_states": {"InstancePatchStates": [{"InstanceId": "i-1", **patch_state(failed=2)}]},
            "list_protected_resources": {
                "Results": [{"ResourceArn": "arn:aws:ec2:us-east-1:123456789012:volume/v1", "LastBackupTime": self.now}]
            },
        }

    def describe_target_health(self, **kwargs):
        assert kwargs == {"TargetGroupArn": self.tg}
        return {"TargetHealthDescriptions": [{"Target": {"Id": "i-1"}}]}

    def describe_addresses(self):
        return {"Addresses": [{"AllocationId": "eip-a", "NetworkInterfaceId": "eni-1", "PublicIp": "192.0.2.42"}]}

    def get_paginator(self, operation):
        if operation not in self.overrides:
            return super().get_paginator(operation)

        def paginate(**kwargs):
            if operation == "describe_snapshots" and "RestorableByUserIds" in kwargs:
                assert kwargs == {"OwnerIds": ["self"], "RestorableByUserIds": ["all"]}
                return [{"Snapshots": []}]
            if operation == "list_resources":
                assert kwargs["Filters"]["FilterString"] == "accountid:123456789012 region:us-east-1,global"
                assert 1 <= kwargs["MaxResults"] < 1000
            page = self.overrides[operation]
            if isinstance(page, Exception):
                raise page
            return [page]

        return SimpleNamespace(paginate=paginate)


def estate_report(client, days=None):
    return ScanEngine(inventory=AWS(client, None).inventory(["us-east-1"], days)).run_scan()


def test_server_associations_are_scoped_and_deduplicate_shared_findings():
    client = Estate()
    report = estate_report(client)
    assert report["status"] == "completed" and report["score"] is None
    assert "redact-this-tag" not in str(report) and "192.0.2.42" not in str(report)
    scope = "aws://123456789012/us-east-1/"
    first, second = (scope + "ec2/instance/i-" + str(i) for i in (1, 2))
    servers = {e["resource_id"]: e for e in report["inventory"] if "related_resource_ids" in e}
    assert set(servers) == {first, second}
    assert servers[first]["attributes"]["patch_evidence"] == "reported"
    assert servers[second]["attributes"]["patch_evidence"] == "not_observed"
    assert servers[first]["attributes"]["public_ipv4_assigned"]
    assert set(servers[first]["related_resource_ids"]) == {
        scope + kind
        for kind in (
            "ec2/volume/v1",
            "ec2/snapshot/snap-v1",
            "ec2/security-group/sg-shared",
            "ec2/network-interface/eni-1",
            "ec2/subnet/subnet-a",
            "ec2/vpc/vpc-a",
            "ec2/elastic-ip/eip-a",
            "ssm/managed-instance/i-1",
            "elasticloadbalancing/loadbalancer/" + client.lb,
            "elasticloadbalancing/targetgroup/" + client.tg,
            "backup/protected/arn:aws:ec2:us-east-1:123456789012:volume/v1",
        )
    }
    grants = [f for f in report["findings"] if f["rule_id"] == "NET-001"]
    assert len(grants) == 1 and grants[0]["metadata"]["related_server_ids"] == [first, second]
    disk = next(f for f in report["findings"] if f["rule_id"] == "ENC-001")
    assert disk["metadata"]["related_server_ids"] == [first]
    patch = next(f for f in report["findings"] if f["rule_id"] == "CMP-009")
    assert patch["metadata"]["related_server_ids"] == [first] and patch["metadata"]["FailedCount"] == 2
    instances = client.overrides["describe_instances"]["Reservations"][0]["Instances"]
    instances[0]["BlockDeviceMappings"], instances[1]["BlockDeviceMappings"] = (
        instances[1]["BlockDeviceMappings"],
        instances[0]["BlockDeviceMappings"],
    )
    moved = next(f for f in estate_report(client)["findings"] if f["rule_id"] == "ENC-001")
    assert moved["metadata"]["related_server_ids"] == [second]


def test_identical_instance_ids_in_different_regions_never_cross_link():
    client = Estate()
    for key in ("list_protected_resources", "describe_load_balancers", "describe_target_groups"):
        del client.overrides[key]
    result = ScanEngine(inventory=AWS(client, None).inventory()).run_scan()
    assert result["status"] == "completed"
    grants = [f for f in result["findings"] if f["rule_id"] == "NET-001"]
    assert len(grants) == 2
    for finding in grants:
        region_scope = finding["resource_id"].split("/ec2/")[0]
        assert finding["metadata"]["related_server_ids"] == [
            region_scope + "/ec2/instance/i-" + key for key in ("1", "2")
        ]


def test_snapshot_state_and_age_only_count_completed_snapshots():
    client = Estate()
    old = client.now - timedelta(days=31)
    client.overrides["describe_snapshots"] = {
        "Snapshots": [
            {"VolumeId": "v1", "SnapshotId": "snap-1", "State": "completed", "StartTime": old, "Encrypted": True},
            {"VolumeId": "v1", "SnapshotId": "snap-2", "State": "pending", "StartTime": client.now, "Encrypted": True},
            {"VolumeId": "v2", "SnapshotId": "snap-3", "State": "error", "StartTime": client.now, "Encrypted": True},
        ]
    }
    report = estate_report(client, 7)
    assert report["status"] == "completed"
    findings = {f["rule_id"]: f for f in report["findings"]}
    assert findings["BAK-008"]["resource_id"].endswith("/v2")
    assert findings["BAK-009"]["metadata"]["max_snapshot_age_days"] == 7
    assert findings["BAK-009"]["metadata"]["latest_snapshot_at"] == old.isoformat()
    assert findings["BAK-009"]["metadata"]["snapshot_count"] == 1
    assert "BAK-009" not in estate_report(client)["coverage"]["control_ids"]


@pytest.mark.parametrize(
    "operation,control",
    [
        ("describe_snapshots", "BAK-008"),
        ("describe_instance_patch_states", "CMP-009"),
        ("describe_instance_information", "CMP-009"),
    ],
)
def test_denied_server_evidence_never_counts_as_a_clean_scan_or_false_finding(operation, control):
    client = Estate()
    client.overrides[operation] = PermissionError("private-api-body")
    report = estate_report(client, 7)
    assert report["status"] == "incomplete" and report["score"] is None
    assert control in report["failed_rule_ids"] and "private-api-body" not in str(report)
    assert control not in {f["rule_id"] for f in report["findings"]}
    assert any(f["rule_id"] == "ENC-001" for f in report["findings"])


def test_resource_explorer_and_tagging_deduplicate_and_enforce_account_and_region():
    client = Estate()
    arn = "arn:aws:sqs:us-east-1:123456789012:queue"
    item = {
        "OwningAccountId": "123456789012",
        "Region": "us-east-1",
        "Arn": arn,
        "ResourceType": "sqs:queue",
        "Properties": [{"Data": "private-data"}],
    }
    client.overrides["list_resources"] = {
        "Resources": [
            item,
            dict(item, Arn="arn:aws:ec2:us-east-1:123456789012:volume/v1", ResourceType="ec2:volume"),
            dict(item, Arn="arn:aws:sqs:us-east-1:000000000000:other", OwningAccountId="000000000000"),
            dict(item, Arn="arn:aws:sqs:us-east-2:123456789012:other", Region="us-east-2"),
            dict(item, Arn="arn:aws:s3:::bucket", Region="global", ResourceType="s3:bucket"),
        ]
    }
    client.overrides["get_resources"] = {
        "ResourceTagMappingList": [
            {"ResourceARN": arn, "Tags": [{"Key": "private-tag"}]},
            {"ResourceARN": "arn:aws:ec2:us-east-1:123456789012:volume/v1"},
            {"ResourceARN": "arn:aws:s3:::bucket"},
            {"ResourceARN": "arn:aws:glue:us-east-1:123456789012:database/example"},
            {"ResourceARN": "arn:aws:glue:us-east-2:123456789012:database/excluded"},
            {"ResourceARN": "arn:aws:glue:us-east-1:000000000000:database/foreign"},
        ]
    }
    result = estate_report(client)
    assert result["status"] == "completed" and result["score"] is None
    assert not any(key in str(result) for key in ("private-data", "private-tag", "000000000000", "us-east-2"))
    discovered = {
        e["resource_type"]: e["attributes"]["discovered_by"]
        for e in result["inventory"]
        if "discovered_by" in e.get("attributes", {})
    }
    assert discovered == {"sqs/queue": "resource-explorer-2", "glue/database": "tagging"}
    assert result["coverage"]["unsupported"]["sqs/queue"] == 1
    assert sum(item["resource_type"] == "ec2/volume" for item in result["inventory"]) == 2


def test_missing_explorer_view_keeps_native_and_tagged_resources():
    client = Estate()
    client.overrides["list_resources"] = PermissionError("private-error")
    client.overrides["get_resources"] = {
        "ResourceTagMappingList": [{"ResourceARN": "arn:aws:ec2:us-east-1:123456789012:volume/v3"}]
    }
    result = estate_report(client)
    assert result["status"] == "incomplete" and result["score"] is None
    assert result["coverage"]["gaps"][0]["reason_code"] == "RESOURCE_EXPLORER_UNAVAILABLE"
    assert result["coverage"]["unsupported"]["ec2/volume"] == 1
    assert "private-error" not in str(result)
    assert not any(e["resource_id"].endswith("v3") for e in result["evaluations"])
    assert any(f["rule_id"] == "ENC-001" for f in result["findings"])


def test_patch_evidence_is_batched_and_missing_states_do_not_pass():
    client = Estate()
    client.overrides["describe_instance_information"] = {
        "InstanceInformationList": [{"InstanceId": f"i-{i}"} for i in range(51)]
    }
    calls = []
    original = client.get_paginator

    def paginate(InstanceIds):
        calls.append(len(InstanceIds))
        yield {"InstancePatchStates": []}

    client.get_paginator = lambda operation: (
        SimpleNamespace(paginate=paginate) if operation == "describe_instance_patch_states" else original(operation)
    )
    result = estate_report(client)
    assert calls == [50, 1]
    assert result["status"] == "incomplete" and "CMP-009" in result["failed_rule_ids"]
    assert [e["status"] for e in result["evaluations"] if e["rule_id"] == "CMP-009"] == ["UNKNOWN"] * 51


@pytest.mark.parametrize(
    "kind,rule_id,data",
    [
        ("iam/account", "IDN-029", {"AccountAccessKeysPresent": "0"}),
        (
            "iam/role",
            "IDN-027",
            {
                "AssumeRolePolicyDocument": {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": "sts:AssumeRole",
                            "Principal": "*",
                            "Condition": {"restricted": True},
                        }
                    ]
                }
            },
        ),
        ("cloudfront/distribution", "NET-030", dict(distribution("https-only"), CacheBehaviors={"Quantity": 1})),
        ("elasticache/replicationgroup", "DB-003", {"TransitEncryptionEnabled": True}),
        ("ecr/repository", "CMP-010", {"imageTagMutability": "IMMUTABLE_WITH_EXCLUSION"}),
        ("ssm/managed-instance", "CMP-009", {"patch_state": patch_state(-1)}),
    ],
)
def test_ambiguous_settings_do_not_pass(kind, rule_id, data):
    scan = Inventory("aws", "test", {kind: READERS[kind]}, ())
    scan.record(scan.scope, kind, "target", data)
    report = ScanEngine(inventory=scan).run_scan()
    assert [e["status"] for e in report["evaluations"] if e["rule_id"] == rule_id] == ["UNKNOWN"]


def test_subnet_route_precedence_and_server_dependencies():
    client = Estate()
    overrides = client.overrides
    overrides["describe_subnets"]["Subnets"][0]["VpcId"] = "vpc-a"
    overrides["describe_route_tables"] = {
        "RouteTables": [
            {
                "RouteTableId": "rt-main",
                "VpcId": "vpc-a",
                "Associations": [{"Main": True}],
                "Routes": [{"GatewayId": "igw-1", "State": "active"}],
            },
            {
                "RouteTableId": "rt-private",
                "VpcId": "vpc-a",
                "Associations": [{"SubnetId": "subnet-a", "Main": False}],
                "Routes": [{"NatGatewayId": "nat-1", "State": "active"}, {"GatewayId": "igw-1", "State": "blackhole"}],
            },
        ]
    }
    overrides["describe_internet_gateways"] = {"InternetGateways": [{"InternetGatewayId": "igw-1"}]}
    overrides["describe_nat_gateways"] = {"NatGateways": [{"NatGatewayId": "nat-1"}]}
    overrides["describe_network_acls"] = {
        "NetworkAcls": [{"NetworkAclId": "acl-1", "Associations": [{"SubnetId": "subnet-a"}]}]
    }
    overrides["describe_auto_scaling_groups"] = {
        "AutoScalingGroups": [{"AutoScalingGroupARN": "asg-a", "Instances": [{"InstanceId": "i-1"}]}]
    }
    overrides["describe_load_balancers"]["LoadBalancerDescriptions"] = [
        {"LoadBalancerName": "classic", "Instances": [{"InstanceId": "i-2"}]}
    ]

    def links(report):
        return {
            s["resource_id"].rsplit("/", 1)[1]: {r.rsplit("/", 1)[1] for r in s["related_resource_ids"]}
            for s in report["inventory"]
            if "related_resource_ids" in s
        }

    report = estate_report(client)
    assert report["status"] == "completed"
    assert report["coverage"]["servers"] == {
        "discovered": 2,
        "with_findings": 2,
        "patch_evidence": {"reported": 1, "not_observed": 1},
    }
    assert report["coverage"]["resource_counts"]["ec2/instance"] == 2
    first = links(report)
    assert {"rt-private", "nat-1", "acl-1", "asg-a"} <= first["i-1"]
    assert not first["i-1"].intersection({"igw-1", "rt-main", "classic"})
    assert "classic" in first["i-2"] and "asg-a" not in first["i-2"]
    overrides["describe_route_tables"]["RouteTables"][1]["Associations"] = []
    second = links(estate_report(client))
    assert {"rt-main", "igw-1"} <= second["i-1"] and "rt-private" not in second["i-1"]


def test_unresolved_disk_or_policy_is_a_coverage_gap():
    client = Estate()
    client.overrides["describe_security_groups"] = {"SecurityGroups": []}
    client.overrides["describe_volumes"] = {"Volumes": [{"VolumeId": "v1", "Encrypted": False, "State": "in-use"}]}
    report = estate_report(client)
    assert report["status"] == "incomplete"
    assert {"BAK-008", "ENC-001", "NET-001", "NET-002"} <= set(report["failed_rule_ids"])
    assert {
        gap["scope"].rsplit("/", 1)[1]
        for gap in report["coverage"]["gaps"]
        if gap["reason_code"] == "ATTACHMENT_NOT_IN_INVENTORY"
    } == {"v2", "sg-shared"}
    assert any(f["rule_id"] == "ENC-001" for f in report["findings"])


def test_secondary_service_coverage_and_scope_boundaries():
    client = Estate()
    overrides = client.overrides
    overrides["list_domains"] = {"Domains": [{"DomainName": "example.org", "TransferLock": False}]}
    overrides["list_roles"] = {
        "Roles": [{"RoleId": "role", "Arn": "arn:aws:iam::123456789012:role/admin", **role("*")}]
    }
    overrides["list_hosted_zones"] = {
        "HostedZones": [{"Id": "/hostedzone/zone"}],
        "Marker": "echo",
        "IsTruncated": False,
    }
    overrides["list_distributions"] = {
        "DistributionList": {
            "Quantity": 1,
            "Items": [{"Id": "cf-1", **distribution("allow-all")}],
            "IsTruncated": False,
        }
    }
    overrides["list_queues"] = {"QueueUrls": ["https://sqs.us-east-1.amazonaws.com/123456789012/example"]}
    overrides["list_tables"] = {"TableNames": ["table"]}
    overrides["list_clusters"] = {"clusters": [], "clusterArns": ["arn:aws:ecs:us-east-1:123456789012:cluster/example"]}
    overrides["list_services"] = {"serviceArns": ["arn:aws:ecs:us-east-1:123456789012:service/example/web"]}
    overrides["list_stacks"] = {
        "StackSummaries": [
            {"StackId": "deleted-stack", "StackStatus": "DELETE_COMPLETE"},
            {"StackId": "present", "StackStatus": "CREATE_COMPLETE"},
        ]
    }
    overrides["list_protected_resources"]["Results"].append(
        {"ResourceArn": "arn:aws:ec2:us-west-1:000000000000:instance/foreign-value"}
    )
    overrides["get_resources"] = {
        "ResourceTagMappingList": [
            {"ResourceARN": a}
            for a in (
                "arn:aws:sqs:us-east-1:123456789012:example",
                "arn:aws:iam::123456789012:role/admin",
                "arn:aws:route53:::hostedzone/zone",
                "arn:aws:cloudfront::123456789012:distribution/cf-1",
            )
        ]
    }
    report = estate_report(client)
    assert report["status"] == "completed" and report["score"] is None
    assert {"IDN-027", "NET-030", "NET-031"} <= {f["rule_id"] for f in report["findings"]}
    assert all(
        report["coverage"]["resource_counts"][kind] == 1
        for kind in (
            "sqs/queue",
            "dynamodb/table",
            "cloudformation/stack",
            "iam/role",
            "route53/hostedzone",
            "ecs/service",
            "ecs/cluster",
            "cloudfront/distribution",
            "backup/protected",
        )
    )
    assert "deleted-stack" not in str(report) and "foreign-value" not in str(report)


def test_failed_managed_node_pagination_preserves_earlier_patch_evidence():
    client = Estate()
    original = client.get_paginator

    def incomplete(**kwargs):
        yield {"InstanceInformationList": [{"InstanceId": "i-1"}], "NextToken": "next"}
        raise PermissionError("private-error")

    client.get_paginator = lambda op: (
        SimpleNamespace(paginate=incomplete) if op == "describe_instance_information" else original(op)
    )
    report = estate_report(client)
    assert report["status"] == "incomplete" and "CMP-009" in report["failed_rule_ids"]
    assert {"FAIL", "ERROR"} == {e["status"] for e in report["evaluations"] if e["rule_id"] == "CMP-009"}
    assert "private-error" not in str(report)


def test_late_patch_page_failure_retains_reported_results_and_marks_remaining_nodes():
    client = Estate()
    client.overrides["describe_instance_information"] = {
        "InstanceInformationList": [{"InstanceId": "i-1"}, {"InstanceId": "i-2"}]
    }
    original = client.get_paginator

    def incomplete(**kwargs):
        yield {"InstancePatchStates": [{"InstanceId": "i-1", **patch_state(failed=1)}], "NextToken": "next"}
        raise PermissionError("private-error")

    client.get_paginator = lambda op: (
        SimpleNamespace(paginate=incomplete) if op == "describe_instance_patch_states" else original(op)
    )
    result = estate_report(client)
    assert result["status"] == "incomplete" and result["score"] is None
    assert [e["status"] for e in result["evaluations"] if e["rule_id"] == "CMP-009"] == ["FAIL", "ERROR"]
    assert result["coverage"]["servers"]["patch_evidence"] == {"reported": 1, "unknown": 1}
    assert "private-error" not in str(result)


@pytest.mark.parametrize(
    "quantity,finish,expected",
    [
        (1, True, ["FAIL", "PASS"]),
        (2, True, ["FAIL", "PASS"]),
        (1, False, ["FAIL", "ERROR"]),
        (3, True, ["FAIL", "PASS", "ERROR"]),
    ],
)
def test_distribution_pagination_keeps_known_results(quantity, finish, expected):
    client = Client()
    original = client.get_paginator

    def listing():
        yield {
            "DistributionList": {
                "Quantity": quantity,
                "IsTruncated": True,
                "NextMarker": "more",
                "Items": [{"Id": "one", **distribution("allow-all")}],
            }
        }
        if finish:
            yield {
                "DistributionList": {
                    "Quantity": quantity,
                    "IsTruncated": False,
                    "Marker": "more",
                    "Items": [{"Id": "two", **distribution("https-only")}],
                }
            }

    client.get_paginator = lambda op: SimpleNamespace(paginate=listing) if op == "list_distributions" else original(op)
    report = estate_report(client)
    assert [e["status"] for e in report["evaluations"] if e["rule_id"] == "NET-030"] == expected
    assert any(f["rule_id"] == "NET-030" and f["resource_id"].endswith("/one") for f in report["findings"])
    assert report["status"] == ("incomplete" if "ERROR" in expected else "completed")


@pytest.mark.parametrize(
    ("kind", "rule", "data", "expected"),
    [
        (
            "rds/db",
            "DB-009",
            {"DBInstanceIdentifier": "member", "DBClusterIdentifier": "cluster", "DeletionProtection": False},
            "NOT_APPLICABLE",
        ),
        ("rds/cluster", "DB-009", {}, "UNKNOWN"),
        ("backup/backup-vault", "BAK-010", {"Locked": "false"}, "UNKNOWN"),
        ("ec2/volume", "STOR-016", {"State": "creating"}, "NOT_APPLICABLE"),
        ("ec2/volume", "STOR-016", {"State": "error"}, "UNKNOWN"),
        ("ec2/volume", "STOR-016", {"State": "available", "Attachments": [{"InstanceId": "vm"}]}, "UNKNOWN"),
        ("ec2/elastic-ip", "NET-006", {"NetworkInterfaceId": "eni-1"}, "PASS"),
        ("ec2/elastic-ip", "NET-006", {"InstanceId": 123}, "UNKNOWN"),
    ],
)
def test_aws_lifecycle_decisions_require_unambiguous_evidence(kind, rule, data, expected):
    inventory = Inventory("aws", "test", {kind: READERS[kind]}, ())
    inventory.record("test", kind, "asset", data)
    result = ScanEngine(inventory=inventory).run_scan()
    assert [e["status"] for e in result["evaluations"] if e["rule_id"] == rule] == [expected]


@pytest.mark.parametrize(
    "tags,expected",
    [
        ([], "FAIL"),
        ([{"Key": "client", "Value": "  "}], "FAIL"),
        ([{"Key": "Client", "Value": "test"}], "FAIL"),
        ([{"Key": "client", "Value": 1}], "UNKNOWN"),
        ([{"Key": "Team", "Value": "private-team"}], "PASS"),
    ],
)
def test_owner_tag_is_opt_in_scoped_and_redacted(tags, expected):
    client = Estate()
    instances = client.overrides["describe_instances"]["Reservations"][0]["Instances"]
    instances[1]["Tags"] = tags
    aws = AWS(client, None)
    inventory = aws.inventory(["us-east-1"], owner_tags=["client", "Team"])
    result = ScanEngine(inventory=inventory).run_scan()
    assert [e["status"] for e in result["evaluations"] if e["rule_id"] == "GOV-011"] == ["PASS", expected]
    assert "redact-this-tag" not in str(result) and "private-team" not in str(result)
    assert "owner_tag" not in READERS["ec2/instance"]


def test_shared_group_correlates_each_service_finding_to_both_servers_once():
    client = Estate()
    rules = [
        dict(OPEN, FromPort=3305, ToPort=3307),
        dict(OPEN, FromPort=5432, ToPort=5432),
        dict(OPEN, FromPort=3306, ToPort=3306),
        dict(OPEN, FromPort=445, ToPort=445),
        dict(OPEN, FromPort=1, ToPort=65535, Ipv6Ranges=[{"CidrIpv6": "2001:db8::/32"}]),
        dict(OPEN, IpProtocol="udp", FromPort=1, ToPort=65535),
        None,
    ]
    client.overrides["describe_security_groups"]["SecurityGroups"][0]["IpPermissions"] = rules
    result = estate_report(client)
    assert result["status"] == "incomplete"
    issues = [f for f in result["findings"] if f["rule_id"] in ("NET-032", "NET-033")]
    assert len(issues) == 2
    for finding in issues:
        evidence = finding["metadata"]
        assert evidence["partial"] and len(evidence["related_server_ids"]) == 2
        assert evidence["unrestricted_ports"] == ([3306, 5432] if finding["rule_id"] == "NET-032" else [445])


def test_inventory_reuses_hosted_password_key_and_snapshot_checks():
    class Missing(Exception):
        response = {"Error": {"Code": "NoSuchEntity"}}

    class Unsafe(Estate):
        def get_account_password_policy(self):
            raise Missing

        def get_account_summary(self):
            return {"SummaryMap": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1}}

        def get_ebs_encryption_by_default(self):
            return {"EbsEncryptionByDefault": False}

        def get_paginator(self, operation):
            standard = super().get_paginator(operation)
            if operation != "describe_snapshots":
                return standard

            def snapshots(**kwargs):
                if "RestorableByUserIds" not in kwargs:
                    return standard.paginate(**kwargs)
                assert kwargs == {"OwnerIds": ["self"], "RestorableByUserIds": ["all"]}
                return [{"Snapshots": [{"SnapshotId": "snap-v1", "OwnerId": "123456789012"}]}]

            return SimpleNamespace(paginate=snapshots)

    client = Unsafe()
    client.overrides["list_access_keys"] = {
        "AccessKeyMetadata": [
            {"Status": "Active", "CreateDate": client.now - timedelta(days=91), "AccessKeyId": "PRIVATE-KEY-ID"}
        ]
    }
    result = estate_report(client)
    assert result["status"] == "completed" and "PRIVATE-KEY-ID" not in str(result)
    hits = {finding["rule_id"]: finding for finding in result["findings"]}
    assert {"IDN-032", "IDN-033", "STOR-017", "ENC-002"} <= hits.keys()
    assert all(hits[rule]["severity"] == "CRITICAL" for rule in ("IDN-007", "IDN-029", "STOR-017"))
    assert hits["STOR-017"]["metadata"]["related_server_ids"] == ["aws://123456789012/us-east-1/ec2/instance/i-1"]
    assert sum(row["rule_id"] == "ENC-002" for row in result["evaluations"]) == 1
    assert [row["status"] for row in result["evaluations"] if row["rule_id"] == "STOR-017"] == ["FAIL", "PASS"]


@pytest.mark.parametrize("malformed", [False, True])
def test_unavailable_configuration_does_not_suppress_independent_disk_evidence(malformed):
    class Incomplete(Estate):
        def get_account_password_policy(self):
            if malformed:
                return {"PasswordPolicy": {"MinimumPasswordLength": True}}
            raise PermissionError("SENSITIVE-PROVIDER-DETAIL")

        def get_ebs_encryption_by_default(self):
            if malformed:
                return {"EbsEncryptionByDefault": "false"}
            raise PermissionError("SENSITIVE-PROVIDER-DETAIL")

        def get_paginator(self, operation):
            standard = super().get_paginator(operation)
            if operation != "describe_snapshots":
                return standard

            def snapshots(**kwargs):
                if "RestorableByUserIds" not in kwargs:
                    return standard.paginate(**kwargs)
                if malformed:
                    return [{"Snapshots": [{"OwnerId": "other", "SnapshotId": "snap-v1"}]}]
                raise PermissionError("SENSITIVE-PROVIDER-DETAIL")

            return SimpleNamespace(paginate=snapshots)

    client = Incomplete()
    client.overrides["list_access_keys"] = (
        {"AccessKeyMetadata": [{"Status": "Active", "CreateDate": "yesterday"}]}
        if malformed
        else PermissionError("SENSITIVE-PROVIDER-DETAIL")
    )
    result = estate_report(client)
    assert (
        result["status"] == "incomplete" and result["score"] is None and "SENSITIVE-PROVIDER-DETAIL" not in str(result)
    )
    assert set(result["failed_rule_ids"]) == {"IDN-032", "IDN-033", "STOR-017", "ENC-002"}
    assert {row["status"] for row in result["evaluations"] if row["rule_id"] == "BAK-008"} == {"PASS"}
    assert {row["status"] for row in result["evaluations"] if row["rule_id"] == "IDN-007"} == {"PASS"}


@pytest.mark.parametrize("age,expected", [(90, "PASS"), (91, "FAIL"), (-1, "UNKNOWN")])
def test_active_access_key_age_boundaries(age, expected):
    from scanner.aws_client import oldest_active_key

    client = Estate()
    active = {"Status": "Active", "CreateDate": client.now - timedelta(days=age)}
    client.overrides["list_access_keys"] = {"AccessKeyMetadata": [{"Status": "Inactive"}, active]}
    assert [e["status"] for e in estate_report(client)["evaluations"] if e["rule_id"] == "IDN-033"] == [expected]
    assert oldest_active_key([{"Status": "Expired"}, {"Status": "Inactive"}], client.now) is None
    with pytest.raises(ValueError):
        oldest_active_key([{"Status": "invalid"}], client.now)


def test_encryption_defaults_apply_only_in_regions_with_volumes():
    client = Estate()
    client.overrides["describe_volumes"] = {"Volumes": []}
    result = estate_report(client)
    assert [e["status"] for e in result["evaluations"] if e["rule_id"] == "ENC-002"] == ["NOT_APPLICABLE"]
    client.overrides["describe_volumes"] = PermissionError()
    assert "ENC-002" in estate_report(client)["failed_rule_ids"]


@pytest.mark.parametrize("protocol,low", [("-1", 0), ("tcp", 1), ("6", 0)])
def test_all_tcp_is_critical_but_distinct_public_ports_do_not_imply_all_ports(protocol, low):
    kind = "ec2/security-group"
    inv = Inventory("aws", "test", {kind: READERS[kind]}, ())
    inv.record("test", kind, "all", {"IpPermissions": [dict(OPEN, IpProtocol=protocol, FromPort=low, ToPort=65535)]})
    inv.record("test", kind, "some", {"IpPermissions": [OPEN, dict(OPEN, FromPort=3389, ToPort=3389)]})
    hits = ScanEngine(inventory=inv).run_scan()["findings"]
    assert {f["severity"] for f in hits if f["resource_name"] == "all"} == {"CRITICAL"}
    assert {f["severity"] for f in hits if f["resource_name"] == "some"} == {"HIGH"}
    assert all(f["metadata"].get("all_tcp", False) == (f["resource_name"] == "all") for f in hits)
