"""AWS and Google Cloud checks against recorded shapes. No request leaves the test."""

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from urllib.parse import quote

import boto3
import google.auth
import pytest
from botocore.exceptions import ClientError
from botocore.validate import ParamValidator

from scanner.hosted_cloud import ScanUnavailable, aws, base, cloud_engine, gcp

ACCOUNT = "123456789012"
NOW = datetime.now(timezone.utc)
OLD = NOW - timedelta(days=200)
OPEN = [{"CidrIp": "0.0.0.0/0"}]


def ec2_group(name, protocol="tcp", low=None, high=None, ranges=OPEN, v6=()):
    rule = {"IpProtocol": protocol, "IpRanges": ranges, "Ipv6Ranges": [{"CidrIpv6": ip} for ip in v6]}
    if low is not None:
        rule |= {"FromPort": low, "ToPort": high}
    return {"GroupId": "sg-" + name, "GroupName": name, "IpPermissions": [rule]}


def managed(name):
    return {"PolicyName": name, "PolicyArn": f"arn:aws:iam::aws:policy/{name}"}


def user_detail(name, groups=(), managed=()):
    policies = [{"PolicyName": n, "PolicyArn": f"arn:aws:iam::aws:policy/{n}"} for n in managed]
    arn = f"arn:aws:iam::{ACCOUNT}:user/{name}"
    return {"UserName": name, "Arn": arn, "GroupList": list(groups), "AttachedManagedPolicies": policies}


def role_detail(name, principal, **more):
    statement = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole", **more}
    trust = quote(json.dumps({"Version": "2012-10-17", "Statement": [statement]}))
    return {"RoleName": name, "Arn": f"arn:aws:iam::{ACCOUNT}:role/{name}", "AssumeRolePolicyDocument": trust}


def bad_account():
    """One of every problem, next to a resource without it."""
    return {
        "GetCallerIdentity": {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:user/scan"},
        "DescribeRegions": {"Regions": [{"RegionName": "eu-west-1"}]},
        "GetAccountSummary": {"SummaryMap": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1}},
        "GetAccountPasswordPolicy": "NoSuchEntity",
        "ListUsers": {
            "Users": [
                {
                    "UserName": n,
                    "Arn": f"arn:aws:iam::{ACCOUNT}:user/{n}",
                    "Path": "/",
                    "UserId": "A" * 16,
                    "CreateDate": OLD,
                }
                for n in ("bare", "safe", "robot")
            ],
            "IsTruncated": False,
        },
        "GetAccountAuthorizationDetails": {
            "UserDetailList": [
                user_detail("boss", managed=["AdministratorAccess"]),
                user_detail("member", groups=["admins"]),
                user_detail("reader", managed=["ReadOnlyAccess"], groups=["staff"]),
            ],
            "GroupDetailList": [
                {"GroupName": "admins", "AttachedManagedPolicies": [managed("AdministratorAccess")]},
                {"GroupName": "staff", "AttachedManagedPolicies": []},
            ],
            "RoleDetailList": [
                role_detail("anyone", {"AWS": "*"}),
                role_detail("vendor", {"AWS": ["arn:aws:iam::999999999999:root", "AIDADELETEDUSER"]}),
                role_detail("checked", {"AWS": "999999999999"}, Condition={"StringEquals": {"sts:ExternalId": "x"}}),
                role_detail("own", {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}),
                role_detail("service", {"Service": "ec2.amazonaws.com"}),
                role_detail("denied", "*", Effect="Deny"),
            ],
        },
        "GetLoginProfile": lambda p: (
            "NoSuchEntity"
            if p["UserName"] == "robot"
            else {"LoginProfile": {"UserName": p["UserName"], "CreateDate": OLD}}
        ),
        "ListMFADevices": lambda p: {
            "MFADevices": []
            if p["UserName"] == "bare"
            else [{"UserName": "safe", "SerialNumber": "arn:mfa/1", "EnableDate": OLD}]
        },
        "ListAccessKeys": lambda p: {
            "AccessKeyMetadata": [
                {"Status": "Active", "CreateDate": OLD if p["UserName"] == "robot" else NOW},
                {"Status": "Inactive", "CreateDate": OLD},
            ]
        },
        "GetPublicAccessBlock": lambda p: (
            "NoSuchPublicAccessBlockConfiguration"
            if p.get("Bucket") != "closed"
            else {"PublicAccessBlockConfiguration": dict.fromkeys(aws.BLOCKS, True)}
        ),
        "ListBuckets": {
            "Buckets": [{"Name": n, "BucketRegion": "eu-west-1"} for n in ("policy", "acl", "closed", "denied")]
        },
        "GetBucketPolicyStatus": lambda p: {
            "policy": {"PolicyStatus": {"IsPublic": True}},
            "denied": "AccessDenied",
        }.get(p["Bucket"], {"PolicyStatus": {"IsPublic": True}} if p["Bucket"] == "closed" else "NoSuchBucketPolicy"),
        "GetBucketAcl": lambda p: {
            "Grants": [{"Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"}}]
            if p["Bucket"] in ("acl", "closed")
            else [{"Grantee": {"Type": "CanonicalUser", "ID": "me"}}]
        },
        "DescribeTrails": {
            "trailList": [{"IsMultiRegionTrail": True, "HomeRegion": "us-east-1", "TrailARN": "arn:trail/a"}]
        },
        "GetTrailStatus": {"IsLogging": False},
        "DescribeSecurityGroups": {
            "SecurityGroups": [
                ec2_group("ssh", low=20, high=30),
                ec2_group("v6", low=3389, high=3389, ranges=[], v6=["::/0"]),
                ec2_group("all", "-1"),
                ec2_group("web", low=443, high=443),
                ec2_group("office", low=22, high=22, ranges=[{"CidrIp": "10.0.0.0/8"}]),
            ]
        },
        "DescribeInstances": {
            "Reservations": [
                {
                    "Instances": [
                        {
                            "InstanceId": "i-" + tokens,
                            "State": {"Name": state},
                            "MetadataOptions": {"HttpTokens": tokens, "HttpEndpoint": "enabled"},
                            "Tags": [{"Key": "Name", "Value": "web"}],
                        }
                        for tokens, state in (
                            ("optional", "running"),
                            ("required", "running"),
                            ("optional", "terminated"),
                        )
                    ]
                }
            ]
        },
        "DescribeSnapshots": {"Snapshots": [{"SnapshotId": "snap-1"}]},
        "GetEbsEncryptionByDefault": {"EbsEncryptionByDefault": False},
        "DescribeVolumes": {"Volumes": [{"VolumeId": "vol-1"}]},
        "DescribeDBInstances": {
            "DBInstances": [
                {
                    "DBInstanceIdentifier": n,
                    "DBInstanceArn": "arn:db/" + n,
                    "PubliclyAccessible": bad,
                    "StorageEncrypted": not bad,
                }
                for n, bad in (("shop", True), ("safe", False))
            ]
        },
    }


@pytest.fixture
def amazon(monkeypatch):
    """Answer real boto3 clients. Requests and answers are checked against the AWS service model."""
    for name in (aws.ROLE_ENV, aws.EXTERNAL_ID_ENV, aws.REGIONS_ENV, "AWS_PROFILE", "AWS_DEFAULT_REGION"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test")
    lab = SimpleNamespace(answers=bad_account(), calls=[])
    original = boto3.session.Session.client

    def answer(model, params, context, **_):
        sent = context["sent"]
        lab.calls.append((model.name, sent))
        value = lab.answers[model.name]
        value = value(sent) if callable(value) else value
        if isinstance(value, str):
            raise ClientError({"Error": {"Code": value, "Message": value}}, model.name)
        if model.output_shape:
            report = ParamValidator().validate(value, model.output_shape)
            assert not report.has_errors(), f"{model.name}: {report.generate_report()}"
        return SimpleNamespace(status_code=200, raw=None), dict(value)

    def client(self, *args, **kwargs):
        made = original(self, *args, **kwargs)
        made.meta.events.register("provide-client-params.*.*", lambda params, context, **_: context.update(sent=params))
        made.meta.events.register("before-call.*.*", answer)
        return made

    monkeypatch.setattr(boto3.session.Session, "client", client)
    lab.scan = lambda: cloud_engine("aws", ACCOUNT).run_scan("s1")
    return lab


def reported(result):
    return sorted((f["rule_id"], f["resource_name"]) for f in result["findings"])


def test_aws_reports_each_problem_and_leaves_safe_resources_out(amazon):
    result = amazon.scan()
    assert reported(result) == [
        ("AWS-EC2-001", "ssh"),
        ("AWS-EC2-001", "v6"),
        ("AWS-EC2-002", "all"),
        ("AWS-EC2-003", "web"),
        ("AWS-EC2-004", "snap-1"),
        ("AWS-EC2-005", "EBS defaults in eu-west-1"),
        ("AWS-IAM-001", "root"),
        ("AWS-IAM-002", "root"),
        ("AWS-IAM-003", "Password policy"),
        ("AWS-IAM-004", "bare"),
        ("AWS-IAM-005", "robot"),
        ("AWS-IAM-006", "anyone"),
        ("AWS-IAM-006", "vendor"),
        ("AWS-IAM-007", "boss"),
        ("AWS-IAM-007", "member"),
        ("AWS-LOG-001", "CloudTrail"),
        ("AWS-RDS-001", "shop"),
        ("AWS-RDS-002", "shop"),
        ("AWS-S3-001", "acl"),
        ("AWS-S3-001", "policy"),
        ("AWS-S3-002", "acl"),
        ("AWS-S3-002", "policy"),
    ]
    # One bucket refused the read, so both bucket rules are incomplete.
    assert result["failed_rule_ids"] == ["AWS-S3-001", "AWS-S3-002"]
    assert all(name.startswith(("Get", "List", "Describe")) for name, _ in amazon.calls)


def test_aws_settings_that_are_right_are_not_reported(amazon):
    amazon.answers |= {
        "GetAccountSummary": {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}},
        "GetAccountPasswordPolicy": {"PasswordPolicy": {"MinimumPasswordLength": 14, "ExpirePasswords": False}},
        "GetTrailStatus": {"IsLogging": True},
        "DescribeVolumes": {"Volumes": []},
        "GetPublicAccessBlock": {"PublicAccessBlockConfiguration": dict.fromkeys(aws.BLOCKS, True)},
    }
    rules = {rule for rule, _ in reported(amazon.scan())}
    assert not rules & {
        "AWS-IAM-001",
        "AWS-IAM-002",
        "AWS-IAM-003",
        "AWS-LOG-001",
        "AWS-EC2-005",
        "AWS-S3-001",
        "AWS-S3-002",
    }


def test_a_refused_check_is_incomplete_and_never_a_pass(amazon, monkeypatch):
    monkeypatch.setenv(aws.REGIONS_ENV, "eu-west-1, us-east-1")
    amazon.answers["DescribeDBInstances"] = "AccessDenied"
    result = amazon.scan()
    assert {"AWS-RDS-001", "AWS-RDS-002"} <= set(result["failed_rule_ids"])
    assert not any(f["rule_id"].startswith("AWS-RDS") for f in result["findings"])
    assert sum(rule == "AWS-EC2-004" for rule, _ in reported(result)) == 2

    for name in set(amazon.answers) - {"GetCallerIdentity"}:
        amazon.answers[name] = "AccessDenied"
    with pytest.raises(ScanUnavailable, match="SecurityAudit"):
        amazon.scan()


def test_aws_uses_a_role_in_the_target_account_and_checks_where_it_landed(amazon, monkeypatch):
    amazon.answers["GetCallerIdentity"] = {"Account": "999999999999", "Arn": "arn:aws:iam::999999999999:user/scan"}
    with pytest.raises(ScanUnavailable, match="another account"):
        amazon.scan()
    monkeypatch.setenv(aws.ROLE_ENV, "openshield-reader")
    monkeypatch.setenv(aws.EXTERNAL_ID_ENV, "x-1")
    keys = {"AccessKeyId": "A" * 16, "SecretAccessKey": "s", "SessionToken": "t", "Expiration": NOW}

    def assume(sent):
        amazon.answers["GetCallerIdentity"] = {"Account": ACCOUNT, "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/x/y"}
        return {"Credentials": keys}

    amazon.answers["AssumeRole"] = assume
    assert amazon.scan()["findings"]
    sent = next(sent for name, sent in amazon.calls if name == "AssumeRole")
    assert (sent["RoleArn"], sent["ExternalId"]) == (f"arn:aws:iam::{ACCOUNT}:role/openshield-reader", "x-1")
    amazon.answers["AssumeRole"] = "AccessDenied"
    with pytest.raises(ScanUnavailable, match="did not accept"):
        amazon.scan()


# Google Cloud

PROJECT = "my-project-1"
EVERYONE = {"role": "roles/viewer", "members": ["allUsers"]}
SA = f"robot@{PROJECT}.iam.gserviceaccount.com"


def firewall(name, **fields):
    allowed = [{"IPProtocol": "tcp", "ports": ["22"]}]
    return {"name": name, "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"], "allowed": allowed, **fields}


def bad_project():
    bucket = {
        "iamConfiguration": {"publicAccessPrevention": "inherited", "uniformBucketLevelAccess": {"enabled": True}}
    }
    default = {"email": "42-compute@developer.gserviceaccount.com", "scopes": gcp._SCOPES}
    networks = [{"value": "0.0.0.0/0"}]
    return {
        f"/v3/projects/{PROJECT}": {"name": "projects/42"},
        f"/v3/projects/{PROJECT}:getIamPolicy": {
            "bindings": [
                EVERYONE,
                {
                    "role": "roles/editor",
                    "members": ["user:a@example.com", "user:me@gmail.com", "serviceAccount:" + SA],
                },
            ]
        },
        f"/v1/projects/{PROJECT}/serviceAccounts": {
            "accounts": [{"uniqueId": "7", "email": SA, "name": f"projects/{PROJECT}/serviceAccounts/{SA}"}]
        },
        f"/v1/projects/{PROJECT}/serviceAccounts/7/keys": {
            "keys": [
                {"validAfterTime": OLD.strftime("%Y-%m-%dT%H:%M:%SZ")},
                {"validAfterTime": "2001-01-01T00:00:00Z", "disabled": True},
            ]
        },
        "/storage/v1/b": {
            "items": [
                {"name": "open", **bucket},
                {"name": "mine", **bucket},
                {"name": "lists", "iamConfiguration": {"publicAccessPrevention": "enforced"}},
            ]
        },
        "/storage/v1/b/open/iam": {"bindings": [EVERYONE]},
        "/storage/v1/b/mine/iam": {"bindings": []},
        f"/compute/v1/projects/{PROJECT}/global/firewalls": {
            "items": [
                firewall("ssh"),
                firewall("all", allowed=[{"IPProtocol": "all"}]),
                firewall("web", allowed=[{"IPProtocol": "tcp", "ports": ["80", "443"]}, {"IPProtocol": "icmp"}]),
                firewall("off", disabled=True),
                firewall("out", direction="EGRESS"),
                firewall("office", sourceRanges=["10.0.0.0/8"]),
            ]
        },
        f"/compute/v1/projects/{PROJECT}/aggregated/instances": {
            "items": {
                "zones/a": {"instances": [{"name": "vm", "serviceAccounts": [default]}, {"name": "plain"}]},
                "zones/b": {"warning": {"code": "NO_RESULTS_ON_PAGE"}},
            }
        },
        f"/v1/projects/{PROJECT}/instances": {
            "items": [
                {"name": "db", "settings": {"ipConfiguration": {"ipv4Enabled": True, "authorizedNetworks": networks}}},
                {"name": "tls", "settings": {"ipConfiguration": {"ipv4Enabled": True, "sslMode": "ENCRYPTED_ONLY"}}},
                {"name": "private", "settings": {"ipConfiguration": {"ipv4Enabled": False}}},
            ]
        },
    }


@pytest.fixture
def google_cloud(monkeypatch):
    monkeypatch.delenv(gcp.CREDENTIALS_ENV, raising=False)
    monkeypatch.setattr(gcp.time, "sleep", lambda _: None)
    monkeypatch.setattr(google.auth, "default", lambda scopes: (object(), None))
    lab = SimpleNamespace(answers=bad_project(), calls=[])

    class Session:
        def __init__(self, credentials):
            pass

        def request(self, method, url, params=None, json=None, **options):
            assert url.startswith("https://") and options["allow_redirects"] is False
            path = "/" + url.split("/", 3)[3]
            lab.calls.append((method, path, dict(params or {})))
            value = lab.answers[path]
            if isinstance(value, list):
                value = value.pop(0)
            status, body = value if isinstance(value, tuple) else (200, value)
            return SimpleNamespace(status_code=status, json=lambda: body)

    monkeypatch.setattr(gcp, "AuthorizedSession", Session)
    lab.scan = lambda: cloud_engine("gcp", PROJECT).run_scan()
    return lab


def test_google_cloud_reports_each_problem_and_leaves_safe_resources_out(google_cloud):
    result = google_cloud.scan()
    assert reported(result) == [
        ("GCP-IAM-001", PROJECT),
        ("GCP-IAM-002", SA),
        ("GCP-IAM-003", SA),
        ("GCP-IAM-004", "me@gmail.com"),
        ("GCP-NET-001", "ssh"),
        ("GCP-NET-002", "all"),
        ("GCP-SQL-001", "db"),
        ("GCP-SQL-002", "db"),
        ("GCP-STO-001", "open"),
        ("GCP-STO-002", "lists"),
        ("GCP-VM-001", "vm"),
    ]
    assert result["failed_rule_ids"] == []
    assert [path for method, path, _ in google_cloud.calls if method != "GET"] == [
        f"/v3/projects/{PROJECT}:getIamPolicy"
    ]


def test_an_unused_api_is_empty_but_a_refused_one_is_incomplete(google_cloud):
    disabled = {"error": {"details": [{"reason": "SERVICE_DISABLED"}]}}
    google_cloud.answers[f"/v1/projects/{PROJECT}/instances"] = (403, disabled)
    google_cloud.answers[f"/compute/v1/projects/{PROJECT}/aggregated/instances"] = (403, disabled)
    google_cloud.answers[f"/compute/v1/projects/{PROJECT}/global/firewalls"] = (
        403,
        {"error": {"errors": [{"reason": "forbidden"}]}},
    )
    google_cloud.answers["/storage/v1/b/open/iam"] = (403, "not json shaped")
    result = google_cloud.scan()
    assert result["failed_rule_ids"] == ["GCP-NET-001", "GCP-NET-002", "GCP-STO-001"]
    assert ("GCP-STO-002", "lists") in reported(result)


def test_google_cloud_reads_every_page_and_retries_a_busy_service(google_cloud):
    path = "/storage/v1/b"
    page = google_cloud.answers[path]
    google_cloud.answers[path] = [(503, {}), {"items": [], "nextPageToken": "n"}, page]
    assert ("GCP-STO-001", "open") in reported(google_cloud.scan())
    assert [params.get("pageToken") for _, seen, params in google_cloud.calls if seen == path] == [None, None, "n"]


@pytest.mark.parametrize("answer", [(403, {}), (401, {"error": {}})])
def test_a_project_that_cannot_be_read_fails_with_a_reason(google_cloud, answer):
    google_cloud.answers[f"/v3/projects/{PROJECT}"] = answer
    with pytest.raises(ScanUnavailable, match="did not allow"):
        google_cloud.scan()


def test_bad_credentials_never_appear_in_the_message(monkeypatch):
    monkeypatch.setenv(gcp.CREDENTIALS_ENV, '{"type": "service_account", "private_key": "SECRET"}')
    with pytest.raises(ScanUnavailable) as refused:
        cloud_engine("gcp", PROJECT).run_scan()
    assert "SECRET" not in str(refused.value)


def test_rule_ids_are_unique_and_named_for_their_cloud():
    for prefix, checks in (("AWS-", aws.CHECKS), ("GCP-", gcp.CHECKS)):
        ids = [rule.id for check in checks for rule in check.rules]
        assert len(ids) == len(set(ids)) and all(rule.startswith(prefix) for rule in ids)
    assert base.exposed_ports(1, 100) == [22]
