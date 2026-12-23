"""Read AWS account-wide APIs once and regional APIs in each selected enabled region."""

import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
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
    Resource,
    Snapshots,
    Unavailable,
    boolean,
    identifier,
    rows,
    bucket_versioning,
    public_acl,
    public_grant,
    resource_id,
    snapshot_readers,
    timestamp,
    unrestricted,
)

PASSWORD_MIN_LENGTH = 14
KEY_MAX_DAYS = 90
PUBLIC_SNAPSHOTS = {"OwnerIds": ["self"], "RestorableByUserIds": ["all"]}

LIMITS = (
    "Current AWS account only. Use a profile for each additional account.",
    "Supplementary inventory depends on regional Resource Explorer views and previously or currently tagged resources.",
    "EC2 and EBS relationships describe configured attachments. Snapshot and backup metadata cannot prove recovery.",
    "Patch counts describe the last reported Systems Manager operation on managed EC2 nodes only.",
    "Trust policy checks cover explicit wildcard grants. Conditional grants need review.",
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
        token = page.get("NextToken") or page.get("nextToken") or page.get("ContinuationToken") or page.get("position")
        token = token or page.get("NextMarker") or page.get("PaginationToken") or page.get("LastEvaluatedTableName")
        token = token or page.get("NextPageMarker")
        # Some APIs echo the request Marker, even on the final page.
        if operation not in ("list_hosted_zones", "describe_file_systems"):
            token = token or page.get("Marker")
        if page.get("IsTruncated", page.get("Truncated", False)) and not token:
            raise ValueError("Missing next page marker")
        if token:
            if identifier(token) in seen:
                raise ValueError("Repeated page token")
            seen.add(token)
        last_page = not token
        # SQS can omit QueueUrls when no queues are present.
        yield from rows(page.get(key, []) if operation == "list_queues" else page[key])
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


def password_length(client: Any) -> int:
    """An absent policy is different from an unreadable or malformed one."""
    try:
        length = client.get_account_password_policy()["PasswordPolicy"]["MinimumPasswordLength"]
    except Exception as exc:
        if getattr(exc, "response", {}).get("Error", {}).get("Code") == "NoSuchEntity":
            return 0
        raise
    if type(length) is not int or not 1 <= length <= 128:
        raise ValueError("Invalid password length")
    return length


def oldest_active_key(keys: Iterable[Row], now: datetime) -> int | None:
    oldest = None
    for key in keys:
        if key["Status"] in ("Inactive", "Expired"):
            continue
        if key["Status"] != "Active":
            raise ValueError("Unknown access key state")
        age = (now - timestamp(key["CreateDate"])).days
        if age < 0:
            raise ValueError("Invalid access key timestamp")
        oldest = max(oldest or 0, age)
    return oldest


def key_current(user: Row) -> bool | Unavailable:
    days = oldest_active_key(user["keys"](), datetime.now(timezone.utc))
    return Unavailable.NOT_APPLICABLE if days is None else days <= KEY_MAX_DAYS


def public_snapshots(client: Any, account: str) -> set[str]:
    public = set()
    for entry in pages(client, "describe_snapshots", "Snapshots", **PUBLIC_SNAPSHOTS):
        if entry["OwnerId"] != account:
            raise ValueError("Unexpected snapshot owner")
        public.add(identifier(entry["SnapshotId"]))
    return public


def logged_vpcs(client: Any) -> set[str]:
    return {
        identifier(log["ResourceId"])
        for log in pages(client, "describe_flow_logs", "FlowLogs")
        if log["FlowLogStatus"] == "ACTIVE"
    }


def distributions(client: Any) -> Iterator[tuple[str, Row]]:
    """CloudFront nests pagination under DistributionList and can report the account-wide count."""
    seen = set()
    returned = 0
    expected = None
    truncated = True
    for page in client.get_paginator("list_distributions").paginate():
        listing = page["DistributionList"]
        items = rows(listing.get("Items", []))
        for distribution in items:
            yield distribution["Id"], distribution
        returned += len(items)
        quantity = listing["Quantity"]
        if type(quantity) is not int or quantity < len(items):
            raise ValueError("Invalid distribution count")
        if quantity > len(items):
            if expected is not None and expected != quantity:
                raise ValueError("Distribution count changed during collection")
            expected = quantity
        truncated = boolean(listing["IsTruncated"])
        if truncated:
            marker = identifier(listing["NextMarker"])
            if marker in seen:
                raise ValueError("Repeated distribution marker")
            seen.add(marker)
    if truncated or (expected is not None and expected != returned):
        raise ValueError("Incomplete distribution list")


class AWS:
    def __init__(self, session: Any, config: Any) -> None:
        self.session = session
        self.config = config
        self.clients: dict[tuple[str, str], Any] = {}
        self.known_arns: set[str] = set()
        self.region = session.region_name or "us-east-1"
        identity = self.client("sts").get_caller_identity()
        self.account = identifier(identity["Account"])
        self.partition = identity.get("Arn", "arn:aws:").split(":")[1]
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
            if user.get("Arn"):
                self.known_arns.add(identifier(user["Arn"]))
            yield (
                user["UserId"],
                {
                    "policies": policies,
                    "keys": partial(pages, client, "list_access_keys", "AccessKeyMetadata", UserName=user["UserName"]),
                    "mfa": partial(user_mfa, client, user["UserName"]),
                },
            )

    def _global(self, kind: str) -> Iterator[tuple[str, Row]]:
        if kind == "iam/role":
            for role in pages(self.client("iam"), "list_roles", "Roles"):
                if role.get("Arn"):
                    self.known_arns.add(identifier(role["Arn"]))
                yield role["RoleId"], role
        elif kind == "route53/hostedzone":
            for zone in pages(self.client("route53"), "list_hosted_zones", "HostedZones"):
                yield identifier(zone["Id"]).removeprefix("/hostedzone/"), zone
        elif kind == "route53domains/domain":
            if self.partition != "aws":
                raise ValueError("Route 53 Domains is unavailable in this partition")
            for domain in pages(self.client("route53domains", "us-east-1"), "list_domains", "Domains"):
                yield domain["DomainName"], domain
        elif kind == "cloudfront/distribution":
            yield from distributions(self.client("cloudfront"))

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
        if service == "elasticloadbalancing":
            service = "elbv2"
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
        elif kind == "ec2/elastic-ip":
            for address in rows(client.describe_addresses()["Addresses"]):
                yield address["AllocationId"], address
        elif kind == "ec2/snapshot":
            public = None
            for snap in pages(client, "describe_snapshots", "Snapshots", OwnerIds=["self"]):
                if snap.get("OwnerId", self.account) != self.account:
                    raise ValueError("Unexpected snapshot owner")
                if public is None:
                    try:
                        public = public_snapshots(client, self.account)
                    except Exception:
                        public = Unavailable.ERROR
                name = identifier(snap["SnapshotId"])
                yield name, {**snap, "public": public if public is Unavailable.ERROR else name in public}
        elif kind == "ec2/image":
            for image in pages(client, "describe_images", "Images", Owners=["self"]):
                yield image["ImageId"], image
        elif kind == "ecs/cluster":
            for arn in pages(client, "list_clusters", "clusterArns"):
                yield arn, {"clusterArn": arn}
        elif kind == "dynamodb/table":
            for name in pages(client, "list_tables", "TableNames"):
                yield name, {}
        elif kind == "sqs/queue":
            for url in pages(client, "list_queues", "QueueUrls", MaxResults=1000):
                _, account, name = identifier(url).rsplit("/", 2)
                if account != self.account:
                    raise ValueError("Unexpected queue account")
                yield name, {}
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
            self.known_arns.update(identifier(trail["TrailARN"]) for trail in trails)
            active = any(self._logging(trail) for trail in trails)
            yield region, {"logging": active}
        else:
            operation, field, primary = REGIONAL_LISTS[kind]
            for item in pages(client, operation, field):
                if kind == "cloudformation/stack" and item["StackStatus"] == "DELETE_COMPLETE":
                    continue
                if kind == "backup/protected" and not self._local_arn(item[primary], region):
                    continue
                if kind == "ec2/security-group" and item.get("OwnerId", self.account) != self.account:
                    continue
                yield item[primary], item

    def _logging(self, trail: Row) -> bool:
        home = self.client("cloudtrail", identifier(trail["HomeRegion"]))
        return boolean(home.get_trail_status(Name=trail["TrailARN"])["IsLogging"])

    def _managed_nodes(self, region: str) -> Iterator[tuple[str, Row]]:
        ssm = self.client("ssm", region)
        info = pages(
            ssm,
            "describe_instance_information",
            "InstanceInformationList",
            Filters=[{"Key": "ResourceType", "Values": ["EC2Instance"]}],
        )
        # DescribeInstancePatchStates accepts at most 50 instance IDs per call.
        batch = {}
        try:
            for node in info:
                batch[identifier(node["InstanceId"])] = node
                if len(batch) == 50:
                    yield from patch_evidence(ssm, batch)
                    batch.clear()
        except Exception:
            if batch:
                yield from patch_evidence(ssm, batch)
            raise
        if batch:
            yield from patch_evidence(ssm, batch)

    def _collect_region(self, inventory: Inventory, scope: str, region: str, max_age: int | None) -> None:
        data = RegionalEvidence(inventory, scope)
        for kind in (
            "ec2/instance",
            "ec2/snapshot",
            "ec2/image",
            "ec2/vpc",
            "ec2/elastic-ip",
            *REGIONAL_LISTS,
            "ecs/cluster",
            "dynamodb/table",
            "sqs/queue",
            "eks/cluster",
            "kms/key",
            "cloudtrail/region",
        ):
            inventory.collect(scope, kind, self._regional(region, kind), data.observe)
        inventory.collect(scope, "ssm/managed-instance", self._managed_nodes(region), data.observe)
        inventory.collect(scope, "ec2/volume", data.volumes(self, region, max_age), data.observe)
        # Match the hosted scanner's applicability without listing volumes twice.
        inventory.collect(scope, "ec2/ebs-default", data.ebs_defaults(self, region))
        for arn in data.clusters:
            inventory.collect(scope, "ecs/service", self._services(region, arn))
        for group, balancers in data.target_groups.items():
            try:
                targets = self.client("elbv2", region).describe_target_health(TargetGroupArn=group)
                for target in rows(targets["TargetHealthDescriptions"]):
                    server = resource_id(scope, "ec2/instance", target["Target"]["Id"])
                    inventory.associate(server, resource_id(scope, "elasticloadbalancing/targetgroup", group))
                    for arn in balancers:
                        inventory.associate(server, resource_id(scope, "elasticloadbalancing/loadbalancer", arn))
            except Exception:
                target_group = resource_id(scope, "elasticloadbalancing/targetgroup", group)
                inventory.unavailable(target_group, "elasticloadbalancing/targetgroup", "TARGETS_UNAVAILABLE")
        data.resolve()

    def _services(self, region: str, cluster: str) -> Iterator[tuple[str, Row]]:
        for arn in pages(self.client("ecs", region), "list_services", "serviceArns", cluster=cluster):
            yield arn, {}

    def _discover(self, inventory: Inventory, region: str) -> None:
        scope = f"{self.scope}/{region}"
        # ListResources uses the existing regional view. MaxResults=1000 can
        # suppress the continuation token, even if more resources are visible.
        try:
            explorer = self.client("resource-explorer-2", region)
            filters = {"FilterString": f"accountid:{self.account} region:{region},global"}
            for item in pages(explorer, "list_resources", "Resources", Filters=filters, MaxResults=100):
                if identifier(item["OwningAccountId"]) != self.account or item["Region"] not in (region, "global"):
                    continue
                self._discovered(inventory, region, item["Arn"], "resource-explorer-2", item["ResourceType"])
        except Exception:
            inventory.unavailable(scope, "resource-explorer-2/view", "RESOURCE_EXPLORER_UNAVAILABLE")
        try:
            client = self.client("resourcegroupstaggingapi", region)
            for item in pages(client, "get_resources", "ResourceTagMappingList"):
                self._discovered(inventory, region, item["ResourceARN"], "tagging")
        except Exception:
            inventory.unavailable(scope, "tagging/resources")

    def _local_arn(self, arn: str, region: str) -> bool:
        prefix, partition, service, location, account, suffix = identifier(arn).split(":", 5)
        if prefix != "arn" or not service or not suffix:
            raise ValueError("Malformed discovery result")
        return partition == self.partition and location in ("", region) and account in ("", self.account)

    def _discovered(self, inventory: Inventory, region: str, arn: str, source: str, asset_type: str = "") -> None:
        """Keep discovery-only resources visible without manufacturing evidence or repeating native rows."""
        if identifier(arn) in self.known_arns or not self._local_arn(arn, region):
            return
        _, _, service, location, _, suffix = arn.split(":", 5)
        scope = f"{self.scope}/{location}" if location else self.scope
        self.known_arns.add(arn)
        match = re.fullmatch(r"([A-Za-z0-9_-]+)[:/](.+)", suffix.lstrip("/"))
        kind = f"{service}/{match[1] if match else 'other'}"
        name = match[2] if match else suffix
        if service == "s3" and not match:
            kind = "s3/bucket"
        elif service in ("sns", "sqs") and not match:
            kind = "sns/topic" if service == "sns" else "sqs/queue"
        elif kind == "ec2/eip-allocation":
            kind = "ec2/elastic-ip"
        elif kind == "elasticloadbalancing/loadbalancer" and "/" not in name:
            kind = "elb/loadbalancer"
        elif kind == "elasticfilesystem/file-system":
            kind = "efs/file-system"
        elif kind == "autoscaling/autoScalingGroup":
            kind = "autoscaling/group"
        elif kind == "apigateway/apis":
            kind = "apigatewayv2/apis"
        if (
            resource_id(scope, kind, name) in inventory.resources
            or resource_id(scope, kind, arn) in inventory.resources
        ):
            return
        if asset_type:
            service_name, _, category = identifier(asset_type).partition(":")
            if service_name == service and category:
                kind = f"{service}/{category}"
        extra = inventory.record(scope, kind, arn, {}, inventory_only=True)
        extra.attributes["discovered_by"] = source

    def inventory(
        self, regions: list[str] | None = None, max_age: int | None = None, owner_tags: list[str] | None = None
    ) -> Inventory:
        self.known_arns.clear()
        readers = snapshot_readers(READERS, "ec2/volume", max_age)
        if owner_tags:
            instance = {**readers["ec2/instance"], "owner_tag": partial(has_owner, frozenset(owner_tags))}
            readers = {**readers, "ec2/instance": instance}
        inventory = Inventory("aws", self.scope, readers, LIMITS)
        if max_age:
            inventory.coverage["max_snapshot_age_days"] = max_age
        inventory.collect(self.scope, "iam/account", self._account_summary())
        inventory.record(
            self.scope, "iam/password-policy", "default", {"length": lambda: password_length(self.client("iam"))}
        )
        inventory.collect(self.scope, "iam/user", self._users())
        inventory.collect(self.scope, "s3/bucket", self._buckets())
        for kind in ("iam/role", "route53/hostedzone", "route53domains/domain", "cloudfront/distribution"):
            inventory.collect(self.scope, kind, self._global(kind))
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
            self._collect_region(inventory, scope, region, max_age)
            self._discover(inventory, region)
            # SDK clients retain connection pools. Limit their lifetime to the
            # region being scanned, keeping the default region for global calls.
            for key in list(self.clients):
                if key[1] != self.region:
                    client = self.clients.pop(key)
                    if hasattr(client, "close"):
                        client.close()
        inventory.coverage["regions"] = sorted(selected & enabled)
        inventory.coverage["excluded_regions"] = sorted(enabled - selected)
        inventory.coverage["servers"] = {
            "patch_evidence": dict(
                Counter(
                    inventory.resources[key].attributes.get("patch_evidence", "unknown")
                    for key in sorted(inventory.servers)
                )
            )
        }
        return inventory


def patch_evidence(client: Any, nodes: dict[str, Row]) -> Iterator[tuple[str, Row]]:
    states = {}
    missing = Unavailable.MISSING
    try:
        for state in pages(client, "describe_instance_patch_states", "InstancePatchStates", InstanceIds=list(nodes)):
            key = identifier(state["InstanceId"])
            if key not in nodes or key in states:
                raise ValueError("Unexpected patch state")
            states[key] = state
    except Exception:
        missing = Unavailable.ERROR
    for key, node in nodes.items():
        yield key, {**node, "patch_state": states.get(key, missing)}


class RegionalEvidence:
    """Join configuration evidence locally within a single authenticated account and region."""

    def __init__(self, inventory: Inventory, scope: str) -> None:
        self.inventory = inventory
        self.scope = scope
        self.snapshots: dict[str, Snapshots] = defaultdict(Snapshots)
        self.has_volumes = False
        self.disks: dict[str, set[str]] = defaultdict(set)
        self.disk_assets: dict[str, set[str]] = defaultdict(set)
        self.target_groups: dict[str, list[str]] = {}
        self.clusters: list[str] = []
        self.interfaces: dict[str, str] = {}
        self.addresses: dict[str, str] = {}
        self.subnets: dict[str, set[str]] = defaultdict(set)
        self.vpcs: dict[str, str] = {}
        self.acls: dict[str, str] = {}
        self.tables: dict[str, str] = {}
        self.main_tables: dict[str, str] = {}
        self.gateways: dict[str, set[str]] = defaultdict(set)

    def network(self, server: str, data: Row) -> None:
        for key, kind in (
            ("VpcId", "ec2/vpc"),
            ("SubnetId", "ec2/subnet"),
            ("NetworkInterfaceId", "ec2/network-interface"),
        ):
            if data.get(key):
                self.inventory.associate(server, resource_id(self.scope, kind, data[key]), required_kind=kind)
        for group in rows(data.get("Groups", data.get("SecurityGroups", []))):
            self.inventory.associate(
                server,
                resource_id(self.scope, "ec2/security-group", group["GroupId"]),
                required_kind="ec2/security-group",
            )
        if data.get("SubnetId"):
            self.subnets[identifier(data["SubnetId"])].add(server)
        if data.get("NetworkInterfaceId"):
            self.interfaces[identifier(data["NetworkInterfaceId"])] = server

    def observe(self, resource: Resource, item: Row) -> None:
        kind, key = resource.resource_type, resource.resource_id
        if kind == "ec2/instance":
            self.inventory.servers.add(key)
            resource.describe(item, "PlatformDetails", "InstanceType")
            resource.attributes["patch_evidence"] = "not_observed"
            resource.describe(
                {
                    "state": item.get("State", {}).get("Name"),
                    "availability_zone": item.get("Placement", {}).get("AvailabilityZone"),
                    "public_ipv4_assigned": bool(item.get("PublicIpAddress")),
                    "ipv6_assigned": bool(
                        item.get("Ipv6Address")
                        or any(nic.get("Ipv6Addresses") for nic in rows(item.get("NetworkInterfaces", [])))
                    ),
                },
                "state",
                "availability_zone",
                "public_ipv4_assigned",
                "ipv6_assigned",
            )
            self.network(key, item)
            for interface in rows(item.get("NetworkInterfaces", [])):
                self.network(key, interface)
            if item.get("ImageId"):
                self.inventory.associate(key, resource_id(self.scope, "ec2/image", item["ImageId"]))
            for mapping in rows(item.get("BlockDeviceMappings", [])):
                if mapping.get("Ebs"):
                    self.disks[identifier(mapping["Ebs"]["VolumeId"])].add(key)
        elif kind == "ec2/network-interface":
            server = item.get("Attachment", {}).get("InstanceId")
            if server:
                self.network(resource_id(self.scope, "ec2/instance", server), item)
        elif kind == "ec2/subnet" and item.get("VpcId"):
            self.vpcs[item["SubnetId"]] = identifier(item["VpcId"])
        elif kind == "ec2/network-acl":
            for link in rows(item["Associations"]):
                self.acls[identifier(link["SubnetId"])] = key
        elif kind == "ec2/route-table":
            for link in rows(item["Associations"]):
                if link.get("AssociationState", {}).get("State", "associated") != "associated":
                    continue
                if link.get("SubnetId"):
                    self.tables[identifier(link["SubnetId"])] = key
                elif link.get("Main") is True:
                    self.main_tables[identifier(item["VpcId"])] = key
            for route in rows(item["Routes"]):
                if route.get("State") == "active":
                    for field, gateway in (("GatewayId", "ec2/internet-gateway"), ("NatGatewayId", "ec2/natgateway")):
                        if route.get(field) and route[field] != "local":
                            self.gateways[key].add(resource_id(self.scope, gateway, route[field]))
        elif kind == "ec2/elastic-ip":
            if item.get("InstanceId"):
                self.inventory.associate(resource_id(self.scope, "ec2/instance", item["InstanceId"]), key)
            elif item.get("NetworkInterfaceId"):
                self.addresses[key] = identifier(item["NetworkInterfaceId"])
        elif kind == "ec2/volume":
            self.has_volumes = True
            resource.describe(item, "State", "snapshot_count", "latest_snapshot_at")
            for attachment in rows(item.get("Attachments", [])):
                if attachment.get("InstanceId") and attachment.get("State") == "attached":
                    self.disks[item["VolumeId"]].add(resource_id(self.scope, "ec2/instance", attachment["InstanceId"]))
        elif kind == "ec2/snapshot":
            resource.describe(item, "State")
            volume = item.get("VolumeId")
            if volume:
                self.disk_assets[identifier(volume)].add(key)
                if item["State"] == "completed":
                    self.snapshots[volume].observe(item.get("StartTime"), self.inventory.observed_at)
        elif kind == "backup/protected":
            arn = identifier(item["ResourceArn"]).split(":", 5)
            if arn[2] == "ec2" and arn[5].startswith("instance/"):
                self.inventory.associate(resource_id(self.scope, "ec2/instance", arn[5].split("/")[1]), key)
            if arn[2] == "ec2" and arn[5].startswith("volume/"):
                self.disk_assets[arn[5].split("/")[1]].add(key)
            resource.attributes["last_backup_at"] = timestamp(item["LastBackupTime"]).isoformat()
        elif kind == "ssm/managed-instance":
            server = resource_id(self.scope, "ec2/instance", item["InstanceId"])
            self.inventory.associate(server, key)
            resource.describe(item, "PlatformType", "PingStatus")
            if server in self.inventory.servers:
                reported = type(resource.facts.get("patch_compliant")) is bool
                self.inventory.resources[server].attributes["patch_evidence"] = "reported" if reported else "unknown"
            if isinstance(item["patch_state"], dict):
                state = item["patch_state"]
                resource.describe(state, "MissingCount", "FailedCount", "InstalledPendingRebootCount")
                resource.attributes["last_patch_operation"] = timestamp(state["OperationEndTime"]).isoformat()
        elif kind == "elasticloadbalancing/targetgroup" and item["TargetType"] == "instance":
            self.target_groups[item["TargetGroupArn"]] = rows(item["LoadBalancerArns"])
        elif kind in ("elb/loadbalancer", "autoscaling/group"):
            for member in rows(item["Instances"]):
                self.inventory.associate(resource_id(self.scope, "ec2/instance", member["InstanceId"]), key)
        elif kind == "ecs/cluster":
            self.clusters.append(identifier(item["clusterArn"]))

    def volumes(self, aws: AWS, region: str, max_age: int | None) -> Iterator[tuple[str, Row]]:
        unavailable = any(
            gap["resource_type"] == "ec2/snapshot"
            and (gap["scope"] == self.scope or gap["scope"].startswith(self.scope + "/"))
            for gap in self.inventory.gaps
        )
        for volume in pages(aws.client("ec2", region), "describe_volumes", "Volumes"):
            key = identifier(volume["VolumeId"])
            if unavailable:
                evidence = {"snapshots": Unavailable.ERROR, "snapshot_fresh": Unavailable.ERROR}
            else:
                evidence = self.snapshots[key].evidence(self.inventory.observed_at, max_age)
            yield key, {**volume, **evidence}

    def ebs_defaults(self, aws: AWS, region: str) -> Iterator[tuple[str, Row]]:
        if self.has_volumes:
            yield "default", aws.client("ec2", region).get_ebs_encryption_by_default()
        elif (self.scope, "ec2/volume") not in self.inventory.empty:
            raise ValueError("Volume applicability is unknown")

    def resolve(self) -> None:
        for subnet, servers in self.subnets.items():
            table = self.tables.get(subnet) or self.main_tables.get(self.vpcs.get(subnet, ""))
            for server in servers:
                if subnet in self.acls:
                    self.inventory.associate(server, self.acls[subnet])
                if table:
                    self.inventory.associate(server, table)
                    for gateway in self.gateways.get(table, ()):
                        self.inventory.associate(server, gateway)
        for volume, servers in self.disks.items():
            for server in servers:
                self.inventory.associate(
                    server, resource_id(self.scope, "ec2/volume", volume), required_kind="ec2/volume"
                )
                for asset in self.disk_assets.get(volume, ()):
                    self.inventory.associate(server, asset)
        for key, interface in self.addresses.items():
            if interface in self.interfaces:
                self.inventory.associate(self.interfaces[interface], key)


REGIONAL_LISTS = {
    "ec2/launch-template": ("describe_launch_templates", "LaunchTemplates", "LaunchTemplateId"),
    "autoscaling/group": ("describe_auto_scaling_groups", "AutoScalingGroups", "AutoScalingGroupARN"),
    "cloudformation/stack": ("list_stacks", "StackSummaries", "StackId"),
    "efs/file-system": ("describe_file_systems", "FileSystems", "FileSystemId"),
    "redshift/cluster": ("describe_clusters", "Clusters", "ClusterIdentifier"),
    "elb/loadbalancer": ("describe_load_balancers", "LoadBalancerDescriptions", "LoadBalancerName"),
    "ec2/security-group": ("describe_security_groups", "SecurityGroups", "GroupId"),
    "ec2/network-interface": ("describe_network_interfaces", "NetworkInterfaces", "NetworkInterfaceId"),
    "ec2/subnet": ("describe_subnets", "Subnets", "SubnetId"),
    "ec2/route-table": ("describe_route_tables", "RouteTables", "RouteTableId"),
    "ec2/internet-gateway": ("describe_internet_gateways", "InternetGateways", "InternetGatewayId"),
    "ec2/natgateway": ("describe_nat_gateways", "NatGateways", "NatGatewayId"),
    "ec2/network-acl": ("describe_network_acls", "NetworkAcls", "NetworkAclId"),
    "ec2/vpc-endpoint": ("describe_vpc_endpoints", "VpcEndpoints", "VpcEndpointId"),
    "ec2/vpc-peering-connection": (
        "describe_vpc_peering_connections",
        "VpcPeeringConnections",
        "VpcPeeringConnectionId",
    ),
    "rds/db": ("describe_db_instances", "DBInstances", "DBInstanceIdentifier"),
    "rds/cluster": ("describe_db_clusters", "DBClusters", "DBClusterIdentifier"),
    "elasticloadbalancing/loadbalancer": ("describe_load_balancers", "LoadBalancers", "LoadBalancerArn"),
    "elasticloadbalancing/targetgroup": ("describe_target_groups", "TargetGroups", "TargetGroupArn"),
    "elasticache/replicationgroup": ("describe_replication_groups", "ReplicationGroups", "ReplicationGroupId"),
    "elasticache/cluster": ("describe_cache_clusters", "CacheClusters", "CacheClusterId"),
    "ecr/repository": ("describe_repositories", "repositories", "repositoryName"),
    "backup/backup-vault": ("list_backup_vaults", "BackupVaultList", "BackupVaultName"),
    "backup/backup-plan": ("list_backup_plans", "BackupPlansList", "BackupPlanId"),
    "backup/protected": ("list_protected_resources", "Results", "ResourceArn"),
    "logs/log-group": ("describe_log_groups", "logGroups", "logGroupName"),
    "lambda/function": ("list_functions", "Functions", "FunctionName"),
    "sns/topic": ("list_topics", "Topics", "TopicArn"),
    "apigateway/restapis": ("get_rest_apis", "items", "id"),
    "apigatewayv2/apis": ("get_apis", "Items", "ApiId"),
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


def has_owner(approved: frozenset[str], instance: Row) -> bool:
    for tag in rows(instance.get("Tags", [])):
        if identifier(tag["Key"]) in approved and tag.get("Value", "").strip():
            identifier(tag["Value"])
            return True
    return False


def volume_idle(volume: Row) -> bool | Unavailable:
    state = volume["State"]
    if state in {"creating", "deleting", "deleted"}:
        return Unavailable.NOT_APPLICABLE
    if state not in {"available", "in-use"}:
        raise ValueError("Indeterminate volume state")
    if state == "available" and rows(volume.get("Attachments", [])):
        raise ValueError("Inconsistent volume attachment state")
    return state == "available"


def deletion_protected(database: Row) -> bool | Unavailable:
    if database.get("DBClusterIdentifier") and "DBInstanceIdentifier" in database:
        return Unavailable.NOT_APPLICABLE
    return boolean(database["DeletionProtection"])


def address_associated(address: Row) -> bool:
    return any(identifier(address[k]) for k in ("AssociationId", "NetworkInterfaceId", "InstanceId") if k in address)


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


def account_flag(summary: Row, field: str) -> bool:
    flag = summary[field]
    if type(flag) is not int or flag not in (0, 1):
        raise ValueError("Unknown account flag")
    return bool(flag)


def counted_items(collection: Row) -> list[Row]:
    items = rows(collection.get("Items", []))
    if type(collection["Quantity"]) is not int or len(items) != collection["Quantity"]:
        raise ValueError("Inconsistent collection size")
    return items


def https_only(distribution: Row) -> bool:
    behaviors = [distribution["DefaultCacheBehavior"], *counted_items(distribution["CacheBehaviors"])]
    return all(
        {"redirect-to-https": True, "https-only": True, "allow-all": False}[item["ViewerProtocolPolicy"]]
        for item in behaviors
    )


def cache_tls(group: Row) -> bool:
    if not boolean(group["TransitEncryptionEnabled"]):
        return False
    return {"required": True, "preferred": False}[group["TransitEncryptionMode"]]


def patch_compliant(node: Row) -> bool | Unavailable:
    state = node["patch_state"]
    if isinstance(state, Unavailable):
        return state
    timestamp(state["OperationEndTime"])
    counts = (state["MissingCount"], state["FailedCount"])
    if any(type(value) is not int or value < 0 for value in counts):
        raise ValueError("Invalid patch counts")
    return not any(counts)


READERS: Readers = {
    "iam/password-policy": {"password_length": lambda policy: policy["length"]() >= PASSWORD_MIN_LENGTH},
    "iam/account": {
        "mfa": lambda s: account_flag(s, "AccountMFAEnabled"),
        "root_access_key": lambda s: account_flag(s, "AccountAccessKeysPresent"),
    },
    "iam/role": {"public_binding": lambda r: public_grant(r["AssumeRolePolicyDocument"]["Statement"], trust=True)},
    "iam/user": {
        "key_current": key_current,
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
    "ec2/security-group": {"ingress": ingress, "service_ingress": ingress},
    "ec2/elastic-ip": {"address_associated": address_associated},
    "ec2/vpc": {"flow_logs": lambda vpc: vpc["logging"]},
    "ec2/subnet": {"public_ipv4_default": lambda subnet: subnet["MapPublicIpOnLaunch"]},
    "ec2/instance": {"metadata_tokens": metadata_tokens},
    "ec2/volume": {
        "encrypted": lambda volume: volume["Encrypted"],
        "snapshots": lambda volume: volume["snapshots"],
        "unattached_volume": volume_idle,
    },
    "backup/backup-vault": {"vault_lock": lambda vault: vault["Locked"]},
    "ec2/ebs-default": {"encryption_default": lambda region: region["EbsEncryptionByDefault"]},
    "ec2/snapshot": {
        "encrypted": lambda snapshot: snapshot["Encrypted"],
        "public_snapshot": lambda snapshot: snapshot["public"],
    },
    "ssm/managed-instance": {"patch_compliant": patch_compliant},
    "cloudfront/distribution": {"https_only": https_only},
    "route53domains/domain": {"domain_locked": lambda domain: domain["TransferLock"]},
    "efs/file-system": {"encrypted": lambda fs: fs["Encrypted"]},
    "redshift/cluster": {
        "database_public": lambda cluster: boolean(cluster["PubliclyAccessible"]),
        "encrypted": lambda cluster: cluster["Encrypted"],
    },
    "elasticache/replicationgroup": {
        "encrypted": lambda group: group["AtRestEncryptionEnabled"],
        "database_tls": cache_tls,
    },
    "ecr/repository": {
        "immutable_tags": lambda repo: {"MUTABLE": False, "IMMUTABLE": True}[repo["imageTagMutability"]]
    },
    "rds/db": {
        "database_public": lambda db: boolean(db["PubliclyAccessible"]),
        "encrypted": lambda db: db["StorageEncrypted"],
        "automatic_backups": backups,
        "deletion_protection": deletion_protected,
    },
    "rds/cluster": {
        "automatic_backups": backups,
        "encrypted": lambda cluster: cluster["StorageEncrypted"],
        "deletion_protection": deletion_protected,
    },
    "eks/cluster": {"api_unrestricted": api_unrestricted},
    "kms/key": {"key_rotation": key_rotation},
    "secretsmanager/secret": {"secret_schedule": lambda secret: secret.get("RotationEnabled", False)},
    "cloudtrail/region": {"audit_logging": lambda region: region["logging"]},
}
