"""Read AWS account-wide APIs once and regional APIs in each selected enabled region."""

import re
from collections.abc import Iterator
from functools import partial
from typing import Any

from scanner.cloud import (
    AuthenticationFailed,
    InvalidConfiguration,
    Inventory,
    Row,
    Ingress,
    parse_grants,
    Readers,
    Unavailable,
    boolean,
    identifier,
    rows,
    bucket_versioning,
    public_acl,
    unrestricted,
)

LIMITS = (
    "Current AWS account only. Use a profile for each additional account.",
    "Discovery beyond the listed checks is limited to tagged or previously tagged resources.",
    "Bucket controls assess local configuration. Effective access also depends on account policies.",
    "Root MFA is the IAM summary flag. Check centralized root access before enrolling credentials.",
    "AdministratorAccess checks direct managed policies only. Security group grants do not prove reachability.",
    "Flow logs check VPC-level configuration, not subnet or network interface coverage or delivery.",
)


def connect(profile: str | None) -> "AWS":
    import boto3
    from botocore.config import Config
    from botocore.exceptions import BotoCoreError, ClientError, ProfileNotFound

    try:
        session = boto3.Session(profile_name=profile)
        config = Config(connect_timeout=5, read_timeout=20, retries={"mode": "standard", "total_max_attempts": 3})
        return AWS(session, config)
    except ProfileNotFound as exc:
        raise InvalidConfiguration from exc
    except (BotoCoreError, ClientError) as exc:
        raise AuthenticationFailed from exc


def pages(client: Any, operation: str, key: str, **kwargs: Any) -> Iterator[Any]:
    seen = set()
    last_page = False
    for page in client.get_paginator(operation).paginate(**kwargs):
        token = page.get("NextToken") or page.get("nextToken") or page.get("ContinuationToken")
        token = token or page.get("NextMarker") or page.get("Marker") or page.get("PaginationToken")
        if page.get("IsTruncated", page.get("Truncated", False)) and not token:
            raise ValueError("Missing next page marker")
        if token:
            if identifier(token) in seen:
                raise ValueError("Repeated page token")
            seen.add(token)
        last_page = not token
        yield from rows(page[key])
    if not last_page:
        raise ValueError("Missing final page")


def public_block(client: Any, **kwargs: str) -> Row | None:
    try:
        return client.get_public_access_block(**kwargs)["PublicAccessBlockConfiguration"]
    except Exception as exc:
        if getattr(exc, "response", {}).get("Error", {}).get("Code") == "NoSuchPublicAccessBlockConfiguration":
            return None
        raise


def public_policy(client: Any, **kwargs: str) -> bool:
    try:
        return boolean(client.get_bucket_policy_status(**kwargs)["PolicyStatus"]["IsPublic"])
    except Exception as exc:
        if getattr(exc, "response", {}).get("Error", {}).get("Code") == "NoSuchBucketPolicy":
            return False
        raise


def user_mfa(client: Any, user: str) -> bool | Unavailable:
    try:
        profile = client.get_login_profile(UserName=user)["LoginProfile"]
    except Exception as exc:
        if getattr(exc, "response", {}).get("Error", {}).get("Code") == "NoSuchEntity":
            return Unavailable.NOT_APPLICABLE
        raise
    if profile["UserName"] != user:
        raise ValueError("Wrong login profile")
    return any(
        identifier(device["SerialNumber"]) for device in pages(client, "list_mfa_devices", "MFADevices", UserName=user)
    )


def logged_vpcs(client: Any) -> set[str]:
    return {
        identifier(log["ResourceId"])
        for log in pages(client, "describe_flow_logs", "FlowLogs")
        if log["FlowLogStatus"] == "ACTIVE"
    }


class AWS:
    def __init__(self, session: Any, config: Any) -> None:
        self.session = session
        self.config = config
        self.clients: dict[tuple[str, str], Any] = {}
        self.region = session.region_name or "us-east-1"
        self.account = identifier(self.client("sts").get_caller_identity()["Account"])
        if not re.fullmatch(r"[0-9]{12}", self.account):
            raise ValueError("Invalid AWS account")
        self.scope = f"aws://{self.account}"

    def client(self, service: str, region: str | None = None) -> Any:
        key = (service, region or self.region)
        if key not in self.clients:
            self.clients[key] = self.session.client(service, region_name=key[1], config=self.config)
        return self.clients[key]

    def accounts(self) -> Iterator[str]:
        yield self.account
        try:
            for account in pages(self.client("organizations"), "list_accounts", "Accounts"):
                if account["Id"] != self.account:
                    yield identifier(account["Id"])
        except Exception as exc:
            if getattr(exc, "response", {}).get("Error", {}).get("Code") != "AWSOrganizationsNotInUseException":
                raise

    def _account_summary(self) -> Iterator[tuple[str, Row]]:
        yield "root", self.client("iam").get_account_summary()["SummaryMap"]

    def _users(self) -> Iterator[tuple[str, Row]]:
        client = self.client("iam")
        for user in pages(client, "list_users", "Users"):
            policies = partial(
                pages, client, "list_attached_user_policies", "AttachedPolicies", UserName=user["UserName"]
            )
            yield user["UserId"], {"policies": policies, "mfa": partial(user_mfa, client, user["UserName"])}

    def _buckets(self) -> Iterator[tuple[str, Row]]:
        client = self.client("s3")
        for bucket in pages(client, "list_buckets", "Buckets", MaxBuckets=1000):
            params = {"Bucket": identifier(bucket["Name"]), "ExpectedBucketOwner": self.account}
            yield (
                bucket["Name"],
                {
                    "block": partial(public_block, client, **params),
                    "policy": partial(public_policy, client, **params),
                    "versioning": partial(client.get_bucket_versioning, **params),
                    "acl": partial(client.get_bucket_acl, **params),
                },
            )

    def _regional(self, region: str, kind: str) -> Iterator[tuple[str, Row]]:
        service = kind.split("/")[0]
        client = self.client(service, region)
        if kind == "ec2/instance":
            for reservation in pages(client, "describe_instances", "Reservations"):
                for instance in rows(reservation["Instances"]):
                    if instance.get("State", {}).get("Name") != "terminated":
                        yield instance["InstanceId"], instance
        elif kind == "ec2/vpc":
            # A denied log listing should not suppress the VPC inventory.
            logs = None
            for vpc in pages(client, "describe_vpcs", "Vpcs"):
                if logs is None:
                    try:
                        logs = logged_vpcs(client)
                    except Exception:
                        logs = Unavailable.ERROR
                key = vpc["VpcId"]
                yield key, {"logging": logs if logs is Unavailable.ERROR else key in logs}
        elif kind == "eks/cluster":
            for name in pages(client, "list_clusters", "clusters"):
                yield name, {"details": partial(client.describe_cluster, name=name)}
        elif kind == "kms/key":
            for key in pages(client, "list_keys", "Keys"):
                key_id = key["KeyId"]
                yield (
                    key_id,
                    {
                        "details": partial(client.describe_key, KeyId=key_id),
                        "rotation": partial(rotation_enabled, client, key_id),
                    },
                )
        elif kind == "cloudtrail/region":
            trails = rows(client.describe_trails(includeShadowTrails=True)["trailList"])
            active = any(self._logging(trail) for trail in trails)
            yield region, {"logging": active}
        else:
            operation, field, primary = REGIONAL_LISTS[kind]
            for item in pages(client, operation, field):
                yield item[primary], item

    def _logging(self, trail: Row) -> bool:
        home = self.client("cloudtrail", identifier(trail["HomeRegion"]))
        return boolean(home.get_trail_status(Name=trail["TrailARN"])["IsLogging"])

    def _tagged(self, inventory: Inventory, scope: str, region: str) -> None:
        try:
            client = self.client("resourcegroupstaggingapi", region)
            for item in pages(client, "get_resources", "ResourceTagMappingList"):
                prefix, _, service, _, account, resource = identifier(item["ResourceARN"]).split(":", 5)
                if prefix != "arn" or not service or not resource:
                    raise ValueError("Invalid AWS resource")
                if account and account != self.account:
                    continue
                # ARNs without a type separator can contain a resource name or identifier.
                category = re.match(r"([A-Za-z][A-Za-z0-9_-]{0,63})[:/]", resource)
                kind = service + "/" + (category[1] if category else "other")
                if kind in inventory.readers or kind in ("s3/other", "cloudtrail/trail"):
                    continue
                inventory.unsupported[kind] += 1
        except Exception:
            inventory.unavailable(scope, "tagging/resources")

    def inventory(self, regions: list[str] | None = None) -> Inventory:
        inventory = Inventory("aws", self.scope, READERS, LIMITS)
        inventory.collect(self.scope, "iam/account", self._account_summary())
        inventory.collect(self.scope, "iam/user", self._users())
        inventory.collect(self.scope, "s3/bucket", self._buckets())
        try:
            enabled = {identifier(r["RegionName"]) for r in rows(self.client("ec2").describe_regions()["Regions"])}
            if not enabled:
                raise ValueError("No enabled regions returned")
        except Exception:
            inventory.unavailable(self.scope, "ec2/regions")
            enabled = set()
        selected = set(regions) if regions else enabled
        for region in sorted(selected - enabled):
            inventory.unavailable(f"{self.scope}/{region}", "ec2/regions", "REGION_UNAVAILABLE")
        for region in sorted(selected & enabled):
            scope = f"{self.scope}/{region}"
            for kind in (*REGIONAL_LISTS, "ec2/instance", "ec2/vpc", "eks/cluster", "kms/key", "cloudtrail/region"):
                inventory.collect(scope, kind, self._regional(region, kind))
            self._tagged(inventory, scope, region)
        inventory.coverage["regions"] = sorted(selected & enabled)
        inventory.coverage["excluded_regions"] = sorted(enabled - selected)
        return inventory


REGIONAL_LISTS = {
    "ec2/security-group": ("describe_security_groups", "SecurityGroups", "GroupId"),
    "ec2/volume": ("describe_volumes", "Volumes", "VolumeId"),
    "rds/db": ("describe_db_instances", "DBInstances", "DBInstanceIdentifier"),
    "rds/cluster": ("describe_db_clusters", "DBClusters", "DBClusterIdentifier"),
    "secretsmanager/secret": ("list_secrets", "SecretList", "ARN"),
}


def rotation_enabled(client: Any, key_id: str) -> bool:
    return client.get_key_rotation_status(KeyId=key_id)["KeyRotationEnabled"]


def permission_grant(permission: Row) -> Ingress:
    protocol = identifier(permission["IpProtocol"]).lower()
    ports = [f"{permission['FromPort']}-{permission['ToPort']}"] if protocol in ("tcp", "6") else ["*"]
    v4 = [entry["CidrIp"] for entry in rows(permission.get("IpRanges", []))]
    v6 = [entry["CidrIpv6"] for entry in rows(permission.get("Ipv6Ranges", []))]
    if not (v4 or v6 or permission.get("UserIdGroupPairs") or permission.get("PrefixListIds")):
        raise ValueError("Missing source selector")
    return Ingress(protocol, v4 + v6, ports)


def ingress(group: Row) -> list[Ingress | Unavailable]:
    return parse_grants(group["IpPermissions"], permission_grant)


def metadata_tokens(instance: Row) -> bool:
    options = instance["MetadataOptions"]
    if options["State"] != "applied":
        raise ValueError("Pending metadata options")
    if options["HttpEndpoint"] == "disabled":
        return True
    if options["HttpEndpoint"] != "enabled":
        raise ValueError("Unknown endpoint state")
    return {"required": True, "optional": False}[options["HttpTokens"]]


def public_blocks(bucket: Row) -> bool:
    flags = bucket["block"]()
    if flags is None:
        return False
    return all(
        boolean(flags[key])
        for key in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    )


def backups(database: Row) -> bool | Unavailable:
    if database.get("DBClusterIdentifier") and "DBInstanceIdentifier" in database:
        return Unavailable.NOT_APPLICABLE
    days = database["BackupRetentionPeriod"]
    if type(days) is not int or days < 0:
        raise ValueError("Invalid retention")
    return days > 0


def api_unrestricted(item: Row) -> bool:
    config = item["details"]()["cluster"]["resourcesVpcConfig"]
    if not boolean(config["endpointPublicAccess"]):
        return False
    cidrs = rows(config["publicAccessCidrs"])
    if not cidrs:
        raise ValueError("No endpoint ranges")
    return unrestricted(cidrs)


def key_rotation(item: Row) -> bool | Unavailable:
    key = item["details"]()["KeyMetadata"]
    if (
        key["KeyManager"] != "CUSTOMER"
        or key["KeySpec"] != "SYMMETRIC_DEFAULT"
        or key["Origin"] != "AWS_KMS"
        or key["KeyState"] != "Enabled"
        or key.get("MultiRegionConfiguration", {}).get("MultiRegionKeyType") == "REPLICA"
    ):
        return Unavailable.NOT_APPLICABLE
    return boolean(item["rotation"]())


def root_mfa(summary: Row) -> bool:
    flag = summary["AccountMFAEnabled"]
    if type(flag) is not int or flag not in (0, 1):
        raise ValueError("Unknown MFA state")
    return bool(flag)


READERS: Readers = {
    "iam/account": {"mfa": root_mfa},
    "iam/user": {
        "mfa": lambda user: user["mfa"](),
        "direct_admin": lambda u: any(
            p["PolicyArn"].endswith(":iam::aws:policy/AdministratorAccess") for p in u["policies"]()
        ),
    },
    "s3/bucket": {
        "public_blocks": public_blocks,
        "public_binding": lambda bucket: bucket["policy"](),
        "versioning": bucket_versioning,
        "public_acl": public_acl,
    },
    "ec2/security-group": {"ingress": ingress},
    "ec2/vpc": {"flow_logs": lambda vpc: vpc["logging"]},
    "ec2/instance": {"metadata_tokens": metadata_tokens},
    "ec2/volume": {"encrypted": lambda volume: volume["Encrypted"]},
    "rds/db": {
        "database_public": lambda db: boolean(db["PubliclyAccessible"]),
        "encrypted": lambda db: db["StorageEncrypted"],
        "automatic_backups": backups,
    },
    "rds/cluster": {"automatic_backups": backups, "encrypted": lambda cluster: cluster["StorageEncrypted"]},
    "eks/cluster": {"api_unrestricted": api_unrestricted},
    "kms/key": {"key_rotation": key_rotation},
    "secretsmanager/secret": {"secret_schedule": lambda secret: secret.get("RotationEnabled", False)},
    "cloudtrail/region": {"audit_logging": lambda region: region["logging"]},
}
