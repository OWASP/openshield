"""AWS checks. Every call is a read, covered by the AWS managed policy ``SecurityAudit``."""

import os
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterator, List

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from scanner.hosted_cloud.base import ANYWHERE, Check, Hit, Rule, ScanUnavailable, Unread, exposed_ports

ROLE_ENV = "OPENSHIELD_AWS_ROLE_NAME"
EXTERNAL_ID_ENV = "OPENSHIELD_AWS_EXTERNAL_ID"
REGIONS_ENV = "OPENSHIELD_AWS_REGIONS"
KEY_MAX_AGE = timedelta(days=90)
_CONFIG = Config(connect_timeout=10, read_timeout=30, retries={"mode": "standard", "max_attempts": 5})


class AwsClient:
    nothing_read = "AWS refused every check. Attach the SecurityAudit policy to the scanning identity."

    def __init__(self, account_id: str, role_env: str = ROLE_ENV, config: Config = _CONFIG) -> None:
        self.account_id = account_id
        self.partition = "aws"
        self._role_env = role_env
        self._config = config
        self._session = None
        self._clients: Dict[tuple, Any] = {}
        self._regions: List[str] = []

    def connect(self) -> None:
        """Use the server's identity, or a role in the target account when one is named."""
        try:
            self._session = boto3.session.Session()
            role, external_id = os.environ.get(self._role_env, "").strip(), os.environ.get(EXTERNAL_ID_ENV, "").strip()
            identity = self.client("sts").get_caller_identity()
            if role:
                self.partition = identity["Arn"].split(":")[1]
                credentials = self.client("sts").assume_role(
                    RoleArn=f"arn:{self.partition}:iam::{self.account_id}:role/{role}",
                    RoleSessionName="openshield-scan",
                    **({"ExternalId": external_id} if external_id else {}),
                )["Credentials"]
                self._session = boto3.session.Session(
                    aws_access_key_id=credentials["AccessKeyId"],
                    aws_secret_access_key=credentials["SecretAccessKey"],
                    aws_session_token=credentials["SessionToken"],
                    region_name=self._session.region_name,
                )
                self._clients.clear()
                identity = self.client("sts").get_caller_identity()
        except (BotoCoreError, ClientError) as exc:
            raise ScanUnavailable("AWS did not accept the server's credentials or role.") from exc
        self.partition = identity["Arn"].split(":")[1]
        if identity["Account"] != self.account_id:
            raise ScanUnavailable(f"The server's AWS credentials belong to another account. Set {self._role_env}.")

    @property
    def ready(self) -> bool:
        return self._session is not None

    def inventory_client(self):
        """Share the verified role session with the standalone inventory reader."""
        from scanner.aws_client import AWS

        self.connect()
        reader = AWS(self._session, self._config)
        if reader.account != self.account_id:
            raise ScanUnavailable("The AWS account changed while preparing the inventory.")
        return reader

    def client(self, service: str, region: str = "") -> Any:
        region = region or self._session.region_name or "us-east-1"
        key = (service, region)
        if key not in self._clients:
            self._clients[key] = self._session.client(service, region_name=region, config=self._config)
        return self._clients[key]

    def pages(self, service: str, operation: str, result: str, region: str = "", **arguments: Any) -> Iterator[Any]:
        for page in self.client(service, region).get_paginator(operation).paginate(**arguments):
            yield from page.get(result, [])

    def regions(self) -> List[str]:
        if not self._regions:
            chosen = [name.strip() for name in os.environ.get(REGIONS_ENV, "").split(",") if name.strip()]
            try:
                self._regions = chosen or sorted(
                    row["RegionName"] for row in self.client("ec2").describe_regions()["Regions"]
                )
            except (BotoCoreError, ClientError) as exc:
                raise ScanUnavailable("AWS did not list the account's regions. " + self.nothing_read) from exc
        return self._regions

    def arn(self, service: str, region: str, resource: str) -> str:
        return f"arn:{self.partition}:{service}:{region}:{self.account_id}:{resource}"


def unless(call: Any, missing: str, default: Any, **arguments: Any) -> Any:
    """Return ``default`` when AWS answers that the setting does not exist."""
    try:
        return call(**arguments)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == missing:
            return default
        raise


ROOT_MFA = Rule(
    "AWS-IAM-001",
    "Root user has no MFA",
    "CRITICAL",
    "Identity",
    "The root user can do anything in the account, and a password alone protects it.",
    "Sign in as the root user, open Security credentials, and assign an MFA device.",
)
ROOT_KEYS = Rule(
    "AWS-IAM-002",
    "Root user has access keys",
    "CRITICAL",
    "Identity",
    "Root access keys give unrestricted API access and cannot be limited by a policy.",
    "Move any use of the key to an IAM role, then delete the root access keys.",
)
PASSWORD_POLICY = Rule(
    "AWS-IAM-003",
    "Password policy is missing or allows short passwords",
    "MEDIUM",
    "Identity",
    "IAM users can choose passwords shorter than 14 characters.",
    "In IAM, open Account settings and require passwords of at least 14 characters.",
)
USER_MFA = Rule(
    "AWS-IAM-004",
    "Console user has no MFA",
    "HIGH",
    "Identity",
    "This user signs in to the console with a password alone.",
    "Assign an MFA device to the user, or remove the console password.",
)
OLD_KEYS = Rule(
    "AWS-IAM-005",
    "Access key is older than 90 days",
    "MEDIUM",
    "Identity",
    "A long-lived access key stays useful to anyone who has copied it.",
    "Create a new key, update its users, then deactivate and delete the old key. Prefer roles.",
)


def _account_summary(aws: AwsClient, _region: str) -> Iterator[Any]:
    summary = aws.client("iam").get_account_summary()["SummaryMap"]
    root = aws.arn("iam", "", "root")
    if not summary["AccountMFAEnabled"]:
        yield Hit(ROOT_MFA, root, "root", "AWS::IAM::Root")
    if summary["AccountAccessKeysPresent"]:
        yield Hit(ROOT_KEYS, root, "root", "AWS::IAM::Root")


def _password_policy(aws: AwsClient, _region: str) -> Iterator[Any]:
    answer = unless(aws.client("iam").get_account_password_policy, "NoSuchEntity", {"PasswordPolicy": {}})
    length = answer["PasswordPolicy"].get("MinimumPasswordLength", 0)
    if length < 14:
        yield Hit(
            PASSWORD_POLICY,
            aws.arn("iam", "", "password-policy"),
            "Password policy",
            "AWS::IAM::AccountPasswordPolicy",
            {"minimum_length": length or "no policy"},
        )


def _users(aws: AwsClient, _region: str) -> Iterator[Any]:
    iam = aws.client("iam")
    now = datetime.now(timezone.utc)
    for user in aws.pages("iam", "list_users", "Users"):
        name, arn = user["UserName"], user["Arn"]
        if unless(iam.get_login_profile, "NoSuchEntity", None, UserName=name):
            if not iam.list_mfa_devices(UserName=name)["MFADevices"]:
                yield Hit(USER_MFA, arn, name, "AWS::IAM::User")
        keys = aws.pages("iam", "list_access_keys", "AccessKeyMetadata", UserName=name)
        ages = [(now - key["CreateDate"]).days for key in keys if key["Status"] == "Active"]
        if ages and max(ages) > KEY_MAX_AGE.days:
            yield Hit(OLD_KEYS, arn, name, "AWS::IAM::User", {"oldest_key_days": max(ages)})


OUTSIDE_TRUST = Rule(
    "AWS-IAM-006",
    "Role can be used from outside the account without a condition",
    "HIGH",
    "Identity",
    "Everyone or another AWS account can take this role. Intruders add such a role to keep access after a break-in.",
    "Confirm who needs the role. Remove unknown accounts, and require an external ID or your organization ID.",
)
ADMIN_USER = Rule(
    "AWS-IAM-007",
    "User has permanent administrator access",
    "HIGH",
    "Identity",
    "This user always has full control. Intruders create such users to keep access after a break-in.",
    "Confirm who uses it. Remove AdministratorAccess and use a role with temporary credentials.",
)
_ADMIN = "AdministratorAccess"


def _as_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else [value]


def _outsiders(document: Dict[str, Any], account_id: str) -> List[str]:
    """Accounts other than ``account_id`` that a trust policy admits without any condition."""
    found = set()
    for statement in _as_list(document.get("Statement", [])):
        principal = statement.get("Principal", {})
        if statement.get("Effect") != "Allow" or statement.get("Condition"):
            continue
        for value in _as_list(principal if isinstance(principal, str) else principal.get("AWS", [])):
            account = value.split(":")[4] if value.startswith("arn:") else value
            # Anything else is the ID of a deleted principal, which nobody can use.
            if account == "*" or (account.isdigit() and account != account_id):
                found.add("everyone" if account == "*" else account)
    return sorted(found)


def _access(aws: AwsClient, _region: str) -> Iterator[Any]:
    users: List[Dict[str, Any]] = []
    admin_groups = set()
    pages = aws.client("iam").get_paginator("get_account_authorization_details")
    for page in pages.paginate(Filter=["User", "Role", "Group"]):
        users += page.get("UserDetailList", [])
        for group in page.get("GroupDetailList", []):
            if any(row["PolicyName"] == _ADMIN for row in group.get("AttachedManagedPolicies", [])):
                admin_groups.add(group["GroupName"])
        for role in page.get("RoleDetailList", []):
            outsiders = _outsiders(role.get("AssumeRolePolicyDocument") or {}, aws.account_id)
            if outsiders:
                yield Hit(OUTSIDE_TRUST, role["Arn"], role["RoleName"], "AWS::IAM::Role", {"trusts": outsiders})
    for user in users:
        direct = any(row["PolicyName"] == _ADMIN for row in user.get("AttachedManagedPolicies", []))
        groups = sorted(admin_groups & set(user.get("GroupList", [])))
        if direct or groups:
            yield Hit(ADMIN_USER, user["Arn"], user["UserName"], "AWS::IAM::User", {"direct": direct, "groups": groups})


PUBLIC_BUCKET = Rule(
    "AWS-S3-001",
    "S3 bucket is public",
    "CRITICAL",
    "Storage",
    "A bucket policy or access list gives everyone access, and no public access block stops it.",
    "Turn on all four Block Public Access settings, then remove the public policy or access list entry.",
)
BLOCK_PUBLIC = Rule(
    "AWS-S3-002",
    "S3 Block Public Access is not fully on",
    "MEDIUM",
    "Storage",
    "A later policy or access list change could make this bucket public.",
    "Turn on all four Block Public Access settings for the bucket or the whole account.",
)
BLOCKS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
PUBLIC_GROUPS = ("/groups/global/AllUsers", "/groups/global/AuthenticatedUsers")


def _buckets(aws: AwsClient, _region: str) -> Iterator[Any]:
    missing = "NoSuchPublicAccessBlockConfiguration"
    empty: Dict[str, Any] = {"PublicAccessBlockConfiguration": {}}
    account = unless(aws.client("s3control").get_public_access_block, missing, empty, AccountId=aws.account_id)[
        "PublicAccessBlockConfiguration"
    ]
    # A page size makes AWS include each bucket's region.
    for bucket in aws.pages("s3", "list_buckets", "Buckets", PaginationConfig={"PageSize": 1000}):
        name = bucket["Name"]
        s3 = aws.client("s3", bucket.get("BucketRegion", ""))
        # One bucket can deny reads in its own policy, so the others still get a result.
        try:
            own = unless(s3.get_public_access_block, missing, empty, Bucket=name)["PublicAccessBlockConfiguration"]
            blocked = {key: bool(account.get(key) or own.get(key)) for key in BLOCKS}
            policy = unless(s3.get_bucket_policy_status, "NoSuchBucketPolicy", {}, Bucket=name)
            grants = s3.get_bucket_acl(Bucket=name)["Grants"]
        except (BotoCoreError, ClientError):
            yield Unread((PUBLIC_BUCKET, BLOCK_PUBLIC))
            continue
        by_policy = policy.get("PolicyStatus", {}).get("IsPublic", False) and not blocked["RestrictPublicBuckets"]
        by_acl = not blocked["IgnorePublicAcls"] and any(
            grant["Grantee"].get("URI", "").endswith(PUBLIC_GROUPS) for grant in grants
        )
        arn, where = f"arn:{aws.partition}:s3:::{name}", {"region": bucket.get("BucketRegion", "")}
        if by_policy or by_acl:
            yield Hit(PUBLIC_BUCKET, arn, name, "AWS::S3::Bucket", {**where, "by_policy": by_policy, "by_acl": by_acl})
        if not all(blocked.values()):
            off = [key for key, on in blocked.items() if not on]
            yield Hit(BLOCK_PUBLIC, arn, name, "AWS::S3::Bucket", {**where, "off": off})


ADMIN_OPEN = Rule(
    "AWS-EC2-001",
    "Security group opens SSH or RDP to the internet",
    "HIGH",
    "Network",
    "Anyone can reach a remote administration port on resources that use this group.",
    "Limit the rule to known addresses, or use AWS Systems Manager Session Manager.",
)
ALL_OPEN = Rule(
    "AWS-EC2-002",
    "Security group opens every port to the internet",
    "CRITICAL",
    "Network",
    "Anyone can reach every port on resources that use this group.",
    "Remove the rule and allow only the ports and sources the service needs.",
)
IMDS = Rule(
    "AWS-EC2-003",
    "Instance accepts IMDSv1",
    "MEDIUM",
    "Compute",
    "A request forgery flaw in an application could read the instance's credentials.",
    "Set the instance metadata option HttpTokens to required.",
)
PUBLIC_SNAPSHOT = Rule(
    "AWS-EC2-004",
    "EBS snapshot is public",
    "CRITICAL",
    "Storage",
    "Any AWS account can copy this snapshot and read the disk.",
    "Change the snapshot permissions to private.",
)
EBS_DEFAULT = Rule(
    "AWS-EC2-005",
    "New EBS volumes are not encrypted by default",
    "MEDIUM",
    "Storage",
    "This region has volumes, and new ones are unencrypted unless someone asks for encryption.",
    "In EC2 settings for the region, turn on Always encrypt new EBS volumes.",
)


def _security_groups(aws: AwsClient, region: str) -> Iterator[Any]:
    for group in aws.pages("ec2", "describe_security_groups", "SecurityGroups", region):
        ports, everything = set(), False
        for rule in group["IpPermissions"]:
            sources = [row["CidrIp"] for row in rule.get("IpRanges", [])]
            sources += [row["CidrIpv6"] for row in rule.get("Ipv6Ranges", [])]
            if not set(sources) & set(ANYWHERE):
                continue
            low, high = rule.get("FromPort", 0), rule.get("ToPort", 65535)
            if rule["IpProtocol"] == "-1" or (rule["IpProtocol"] == "tcp" and low <= 1 and high == 65535):
                everything = True
            elif rule["IpProtocol"] == "tcp":
                ports.update(exposed_ports(low, high))
        if everything or ports:
            yield Hit(
                ALL_OPEN if everything else ADMIN_OPEN,
                aws.arn("ec2", region, "security-group/" + group["GroupId"]),
                group["GroupName"],
                "AWS::EC2::SecurityGroup",
                {"region": region, "ports": "all" if everything else sorted(ports)},
            )


def _instances(aws: AwsClient, region: str) -> Iterator[Any]:
    for reservation in aws.pages("ec2", "describe_instances", "Reservations", region):
        for instance in reservation["Instances"]:
            options = instance.get("MetadataOptions", {})
            gone = instance["State"]["Name"] in ("terminated", "shutting-down")
            if gone or options.get("HttpEndpoint") == "disabled":
                continue
            if options.get("HttpTokens") != "required":
                names = [tag["Value"] for tag in instance.get("Tags", []) if tag["Key"] == "Name" and tag["Value"]]
                arn = aws.arn("ec2", region, "instance/" + instance["InstanceId"])
                name = names[0] if names else instance["InstanceId"]
                yield Hit(IMDS, arn, name, "AWS::EC2::Instance", {"region": region})


def _snapshots(aws: AwsClient, region: str) -> Iterator[Any]:
    query = {"OwnerIds": ["self"], "RestorableByUserIds": ["all"]}
    for snapshot in aws.pages("ec2", "describe_snapshots", "Snapshots", region, **query):
        name = snapshot["SnapshotId"]
        arn = f"arn:{aws.partition}:ec2:{region}::snapshot/{name}"
        yield Hit(PUBLIC_SNAPSHOT, arn, name, "AWS::EC2::Snapshot", {"region": region})


def _ebs_default(aws: AwsClient, region: str) -> Iterator[Any]:
    ec2 = aws.client("ec2", region)
    if not ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]:
        if ec2.describe_volumes(MaxResults=5)["Volumes"]:
            where = aws.arn("ec2", region, "ebs-encryption-by-default")
            yield Hit(EBS_DEFAULT, where, f"EBS defaults in {region}", "AWS::EC2::EBSDefaults", {"region": region})


PUBLIC_DATABASE = Rule(
    "AWS-RDS-001",
    "RDS instance has a public address",
    "HIGH",
    "Database",
    "The database can be reached from the internet if its security group allows it.",
    "Set Publicly accessible to No and connect through the VPC.",
)
PLAIN_DATABASE = Rule(
    "AWS-RDS-002",
    "RDS storage is not encrypted",
    "MEDIUM",
    "Database",
    "The database, its backups and its snapshots are stored without encryption.",
    "Copy a snapshot with encryption turned on and restore the database from it.",
)


def _databases(aws: AwsClient, region: str) -> Iterator[Any]:
    for database in aws.pages("rds", "describe_db_instances", "DBInstances", region):
        for rule, broken in (
            (PUBLIC_DATABASE, database["PubliclyAccessible"]),
            (PLAIN_DATABASE, not database["StorageEncrypted"]),
        ):
            if broken:
                name = database["DBInstanceIdentifier"]
                yield Hit(rule, database["DBInstanceArn"], name, "AWS::RDS::DBInstance", {"region": region})


NO_TRAIL = Rule(
    "AWS-LOG-001",
    "No CloudTrail trail records every region",
    "HIGH",
    "Security Operations",
    "Activity in some regions leaves no lasting record to investigate.",
    "Create a multi-region CloudTrail trail and start logging.",
)


def _trail(aws: AwsClient, _region: str) -> Iterator[Any]:
    for trail in aws.client("cloudtrail").describe_trails()["trailList"]:
        if trail.get("IsMultiRegionTrail"):
            home = aws.client("cloudtrail", trail["HomeRegion"])
            if home.get_trail_status(Name=trail["TrailARN"])["IsLogging"]:
                return
    yield Hit(NO_TRAIL, aws.arn("cloudtrail", "", "trail"), "CloudTrail", "AWS::CloudTrail::Trail")


CHECKS = (
    Check((ROOT_MFA, ROOT_KEYS), _account_summary),
    Check((PASSWORD_POLICY,), _password_policy),
    Check((USER_MFA, OLD_KEYS), _users),
    Check((OUTSIDE_TRUST, ADMIN_USER), _access),
    Check((PUBLIC_BUCKET, BLOCK_PUBLIC), _buckets),
    Check((NO_TRAIL,), _trail),
    Check((ADMIN_OPEN, ALL_OPEN), _security_groups, regional=True),
    Check((IMDS,), _instances, regional=True),
    Check((PUBLIC_SNAPSHOT,), _snapshots, regional=True),
    Check((EBS_DEFAULT,), _ebs_default, regional=True),
    Check((PUBLIC_DATABASE, PLAIN_DATABASE), _databases, regional=True),
)
