"""Read Contabo inventory with a bearer token and explicitly scoped S3 credentials."""

import json
import os
import re
from collections.abc import Iterator
from datetime import datetime, timezone
from functools import partial
from typing import Any
from uuid import uuid4

import requests

from scanner.cloud import (
    AuthenticationFailed,
    InvalidConfiguration,
    Inventory,
    Row,
    Ingress,
    parse_grants,
    Readers,
    Resource,
    ScopeUnavailable,
    Snapshots,
    Unavailable,
    boolean,
    bucket_versioning,
    public_acl,
    public_grant,
    identifier,
    resource_id,
    rows,
    snapshot_readers,
)

TOKEN_URL = "https://auth.contabo.com/auth/realms/contabo/protocol/openid-connect/token"
API = "https://api.contabo.com/v1"
ENDPOINTS = {"eu2.contabostorage.com", "usc1.contabostorage.com", "sin1.contabostorage.com", "eu1-s3.contabo.com"}
COLLECTIONS = {
    "users": "userId",
    "firewalls": "firewallId",
    "compute/instances": "instanceId",
    "object-storages": "objectStorageId",
    "private-networks": "privateNetworkId",
    "vips": "vipId",
    "dns/zones": "zoneName",
    "domains": "domain",
    "roles": "roleId",
    "tags": "tagId",
    "compute/images": "imageId",
}
LIMITS = (
    "Only resources visible to this API identity. Firewall checks describe provider configuration.",
    "The admin check covers explicit flags on enabled users and their listed roles.",
    "Provider snapshots are distinct from off-server backups and restore testing.",
    "Guest settings, dedicated servers outside the instance API and effective reachability are not assessed.",
    "Bucket ACLs, versioning and unconditional public grants only. Conditional or ambiguous grants need review.",
)


def connect() -> "Contabo":
    try:
        keys = json.loads(os.environ.get("CONTABO_S3_CREDENTIALS", "").strip() or "{}")
        if not isinstance(keys, dict):
            raise InvalidConfiguration
    except ValueError as exc:
        raise InvalidConfiguration from exc
    session = requests.Session()
    token = os.environ.get("CONTABO_ACCESS_TOKEN")
    if not token:
        form = {
            "client_id": os.environ.get("CONTABO_CLIENT_ID"),
            "client_secret": os.environ.get("CONTABO_CLIENT_SECRET"),
            "username": os.environ.get("CONTABO_API_USER"),
            "password": os.environ.get("CONTABO_API_PASSWORD"),
            "grant_type": "password",
        }
        if not all(form.values()):
            raise AuthenticationFailed
        response = session.post(TOKEN_URL, data=form, timeout=(5, 30), allow_redirects=False)
        if response.status_code != 200:
            raise AuthenticationFailed
        token = response.json().get("access_token")
    if not isinstance(token, str) or not token.strip():
        raise AuthenticationFailed
    session.headers.update({"Authorization": f"Bearer {token}"})
    return Contabo(session, keys)


def storage_client(storage: Row, keys: Row) -> Any:
    host = identifier(storage["s3Url"]).removeprefix("https://").removesuffix("/")
    if host not in ENDPOINTS:
        raise ValueError("Unsupported storage endpoint")
    import boto3
    from botocore.config import Config

    # An explicit key pair prevents accidental reuse of the AWS credential chain.
    return boto3.client(
        "s3",
        endpoint_url=f"https://{host}",
        region_name="us-east-1",
        aws_access_key_id=identifier(keys["access_key_id"]),
        aws_secret_access_key=identifier(keys["secret_access_key"]),
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            connect_timeout=5,
            read_timeout=20,
            retries={"mode": "standard", "total_max_attempts": 3},
        ),
    )


def bucket_names(client: Any) -> Iterator[str]:
    seen = set()
    params = {}
    while True:
        page = client.list_buckets(**params)
        for bucket in rows(page["Buckets"]):
            yield identifier(bucket["Name"])
        token = page.get("ContinuationToken")
        if not token:
            return
        if identifier(token) in seen:
            raise ValueError("Repeated bucket page")
        seen.add(token)
        params = {"ContinuationToken": token}


def buckets(storage: Row, keys: Row) -> Iterator[tuple[str, Row]]:
    client = storage_client(storage, keys)
    for name in bucket_names(client):
        yield (
            name,
            {
                "acl": partial(client.get_bucket_acl, Bucket=name),
                "policy": partial(bucket_public_policy, client, name),
                "versioning": partial(client.get_bucket_versioning, Bucket=name),
            },
        )


def resource_key(value: Any) -> str:
    if type(value) is int and value > 0:
        return str(value)
    return identifier(value)


def bucket_public_policy(client: Any, name: str) -> bool | Unavailable:
    """Only report explicit, unconditional public grants. Never export a raw policy."""
    try:
        statements = json.loads(client.get_bucket_policy(Bucket=name)["Policy"])["Statement"]
    except Exception as exc:
        if getattr(exc, "response", {}).get("Error", {}).get("Code") == "NoSuchBucketPolicy":
            return False
        raise
    return public_grant(statements)


def server_capabilities(instance: Row) -> tuple[bool, bool]:
    """Identify known product exclusions for firewalls and snapshots."""
    product = " ".join(str(instance.get("productName", "")).split()).casefold()
    dedicated = product.startswith(("dedicated server", "bare metal"))
    excluded = re.match(r"^(?:storage vps|(?:cloud )?vds|max performance vps)\b", product)
    return not dedicated, not dedicated and not excluded


def attached_instances(firewalls: list[Row]) -> dict[str, set[str]]:
    attached: dict[str, set[str]] = {}
    for firewall in firewalls:
        if firewall["status"] != "active":
            continue
        statuses = {resource_key(item["instanceId"]): item["status"] for item in rows(firewall["instanceStatus"])}
        for instance in rows(firewall["instances"]):
            key = resource_key(instance["instanceId"])
            if statuses[key] == "ok":
                attached.setdefault(key, set()).add(resource_key(firewall["firewallId"]))
    return attached


class Contabo:
    def __init__(self, session: requests.Session, keys: Row) -> None:
        self.session = session
        self.keys = keys
        self.customer: str | None = None

    def customers(self) -> Iterator[str]:
        # Account discovery must never change the active account or token.
        found = False
        try:
            for item in self.records("me/accounts"):
                found = True
                yield resource_key(item["customerId"])
        except PermissionError:
            if not found:
                for item in self.records("users"):
                    yield resource_key(item["customerId"])
            raise
        if not found:
            for item in self.records("users"):
                yield resource_key(item["customerId"])

    def records(self, path: str) -> Iterator[Row]:
        page = 1
        count = 0
        expected = None
        while True:
            response = self.session.get(
                f"{API}/{path}",
                params={"page": page, "size": 100, **({"standardImage": "false"} if path == "compute/images" else {})},
                headers={"x-request-id": str(uuid4())},
                timeout=(5, 30),
                allow_redirects=False,
            )
            if response.status_code == 401:
                raise AuthenticationFailed
            if response.status_code == 403:
                raise PermissionError
            if response.status_code != 200:
                raise RuntimeError("Contabo API unavailable")
            body = response.json()
            meta = body["_pagination"]
            total, pages = meta["totalElements"], meta["totalPages"]
            if any(type(n) is not int or n < 0 for n in (total, pages, meta["page"])) or meta["page"] != page:
                raise ValueError("Invalid page")
            if expected is not None and expected != (total, pages):
                raise ValueError("Inventory changed during pagination")
            expected = (total, pages)
            items = rows(body["data"])
            if (not items and total) or (pages == 0 and total) or count + len(items) > total:
                raise ValueError("Inconsistent page")
            for item in items:
                customer = resource_key(item["customerId"])
                if path != "me/accounts":
                    if self.customer is None:
                        self.customer = customer
                    if self.customer != customer:
                        raise ValueError("Inconsistent customer")
                yield item
                count += 1
            if page >= pages:
                if count != total:
                    raise ValueError("Truncated inventory")
                return
            page += 1

    def _snapshots(self, instance_id: str) -> Iterator[Row]:
        if not instance_id.isdecimal():
            raise ValueError("Invalid instance id")
        for snapshot in self.records(f"compute/instances/{instance_id}/snapshots"):
            if resource_key(snapshot["instanceId"]) != instance_id:
                raise ValueError("Unexpected snapshot scope")
            identifier(snapshot["snapshotId"])
            yield snapshot

    def has_snapshot(self, instance_id: str) -> bool:
        snapshots = Snapshots()
        now = datetime.now(timezone.utc)
        for item in self._snapshots(instance_id):
            snapshots.observe(item.get("createdDate"), now, item.get("autoDeleteDate"))
        if snapshots.incomplete:
            raise ValueError("Cannot confirm snapshot eligibility")
        return bool(snapshots.count)

    def inventory(
        self,
        customer_id: str | None = None,
        max_age: int | None = None,
        owner_tags: list[str] | None = None,
        valid_days: int | None = None,
    ) -> Inventory:
        collections: dict[str, list[Row]] = {}
        failed = set()
        expired = False
        for kind in COLLECTIONS:
            collections[kind] = []
            if expired:
                failed.add(kind)
                continue
            try:
                for item in self.records(kind):
                    if customer_id and self.customer != customer_id:
                        raise ScopeUnavailable
                    collections[kind].append(item)
            except ScopeUnavailable:
                raise
            except AuthenticationFailed:
                if self.customer is None:
                    raise
                expired = True
                failed.add(kind)
            except Exception:
                failed.add(kind)

        if customer_id and self.customer is None:
            raise ScopeUnavailable
        scope = "contabo://" + (self.customer or "current")
        kind = "compute/instances"
        readers = snapshot_readers(READERS, kind, max_age)
        checks = dict(readers[kind])
        if owner_tags:
            checks["owner_tag"] = lambda item: item["owner_tag"]
        if valid_days:
            checks["snapshot_lifetime"] = lambda item: item["snapshot_lifetime"]
        inventory = Inventory("contabo", scope, {**readers, kind: checks}, LIMITS)
        inventory.coverage["servers"] = {}
        if max_age:
            inventory.coverage["max_snapshot_age_days"] = max_age
        if valid_days:
            inventory.coverage["min_snapshot_valid_days"] = valid_days
        owners = self._tagged_servers(inventory, collections["tags"], set(owner_tags or ()), "tags" in failed)
        attached = None
        if "firewalls" not in failed:
            try:
                attached = attached_instances(collections["firewalls"])
            except (ValueError, TypeError, KeyError):
                failed.add("firewalls")
        for kind, resources in collections.items():
            if kind in failed:
                inventory.unavailable(scope, kind)
                if kind == "object-storages":
                    inventory.unavailable(scope, "s3/bucket", "STORAGE_DISCOVERY_INCOMPLETE")
                if not resources:
                    continue
            if kind == "object-storages":
                self._storage(inventory, resources)
                continue
            if kind == "compute/instances":
                inventory.collect(
                    scope,
                    kind,
                    self._instances(inventory, resources, attached, owners),
                    partial(describe_server, inventory),
                )
            else:
                inventory.collect(scope, kind, ((resource_key(item[COLLECTIONS[kind]]), item) for item in resources))
        self._relationships(inventory, collections)
        return inventory

    def _tagged_servers(
        self, inventory: Inventory, tags: list[Row], approved: set[str], partial: bool
    ) -> tuple[set[str], bool]:
        """Only retain evidence of a match. Tag names can contain employee or customer data."""
        owners = set()
        for tag in tags:
            try:
                key = resource_key(tag["tagId"])
                if not re.fullmatch(r"[A-Za-z0-9-]+", key):
                    raise ValueError("Invalid tag")
                matches = bool(approved) and identifier(tag["name"]) in approved
                for assignment in self.records(f"tags/{key}/assignments"):
                    if resource_key(assignment["tagId"]) != key:
                        raise ValueError("Unexpected tag")
                    if assignment["resourceType"] in ("instance", "instances"):
                        server = resource_id(
                            inventory.scope, "compute/instances", resource_key(assignment["resourceId"])
                        )
                        inventory.associate(server, resource_id(inventory.scope, "tags", key))
                        if matches:
                            owners.add(server)
            except Exception:
                partial = True
                inventory.unavailable(inventory.scope, "tags", "RELATED_INVENTORY_UNAVAILABLE")
        return owners, partial

    def _instances(
        self,
        inventory: Inventory,
        resources: list[Row],
        attached: dict[str, set[str]] | None,
        owners: tuple[set[str], bool],
    ) -> Iterator[tuple[str, Row]]:
        tagged, partial_tags = owners
        for instance in resources:
            key = resource_key(instance["instanceId"])
            server = resource_id(inventory.scope, "compute/instances", key)
            firewalls_supported, snapshots_supported = server_capabilities(instance)
            data = {
                k: instance.get(k)
                for k in (
                    "region",
                    "osType",
                    "productName",
                    "status",
                    "imageId",
                    "cpuCores",
                    "ramMb",
                    "diskMb",
                    "ipConfig",
                )
            }
            data["attached"] = key in attached if attached is not None else Unavailable.ERROR
            data["owner_tag"] = server in tagged or (Unavailable.ERROR if partial_tags else False)
            if attached:
                for firewall in attached.get(key, ()):
                    inventory.associate(server, resource_id(inventory.scope, "firewalls", firewall))
            if not firewalls_supported:
                data["attached"] = Unavailable.NOT_APPLICABLE
            data["snapshots"] = data["snapshot_fresh"] = data["snapshot_lifetime"] = Unavailable.NOT_APPLICABLE
            if snapshots_supported:
                snapshots = Snapshots()
                try:
                    for item in self._snapshots(key):
                        snap = inventory.record(server, "snapshots", identifier(item["snapshotId"]), {})
                        snap.describe(item, "createdDate", "autoDeleteDate")
                        inventory.associate(server, snap.resource_id)
                        snapshots.observe(item.get("createdDate"), inventory.observed_at, item.get("autoDeleteDate"))
                    data.update(
                        snapshots.evidence(
                            inventory.observed_at,
                            inventory.coverage.get("max_snapshot_age_days"),
                            inventory.coverage.get("min_snapshot_valid_days"),
                        )
                    )
                except Exception:
                    data["snapshots"] = data["snapshot_fresh"] = data["snapshot_lifetime"] = Unavailable.ERROR
                    inventory.unavailable(server, "snapshots")
            yield key, data

    def _relationships(self, inventory: Inventory, collections: dict[str, list[Row]]) -> None:
        scope = inventory.scope
        for kind in ("private-networks", "vips", "dns/zones"):
            for item in collections[kind]:
                try:
                    key = resource_key(item[COLLECTIONS[kind]])
                    asset = resource_id(scope, kind, key)
                    if kind == "private-networks":
                        for vm in rows(item["instances"]):
                            inventory.associate(
                                resource_id(scope, "compute/instances", resource_key(vm["instanceId"])), asset
                            )
                    elif (
                        kind == "vips"
                        and item.get("resourceType") in ("instances", "instance")
                        and item.get("resourceId")
                    ):
                        inventory.associate(
                            resource_id(scope, "compute/instances", resource_key(item["resourceId"])), asset
                        )
                    elif kind == "dns/zones":
                        if not re.fullmatch(r"[A-Za-z0-9_-]+(?:[.][A-Za-z0-9_-]+)*[.]?", key):
                            raise ValueError("Invalid zone")
                        for record in self.records(f"dns/zones/{key}/records"):
                            # DNS values can contain verification tokens. Only retain the ID and type.
                            entry = inventory.record(asset, "dns/records", resource_key(record["recordId"]), {})
                            entry.describe(record, "type")
                except Exception:
                    inventory.unavailable(scope, kind, "RELATED_INVENTORY_UNAVAILABLE")

    def _storage(self, inventory: Inventory, resources: list[Row]) -> None:
        if not resources:
            inventory.collect(inventory.scope, "object-storages", ())
            inventory.collect(inventory.scope, "s3/bucket", ())
        seen = set()
        for storage in resources:
            try:
                key = identifier(storage["objectStorageId"])
                if key in seen:
                    raise ValueError("Repeated storage allocation")
                seen.add(key)
            except (KeyError, ValueError):
                inventory.unavailable(inventory.scope, "s3/bucket")
                continue
            scope = f"{inventory.scope}/object-storages/{key}"
            inventory.record(inventory.scope, "object-storages", key, {})
            if key not in self.keys:
                inventory.unavailable(scope, "s3/bucket", "S3_CREDENTIALS_REQUIRED")
            else:
                inventory.collect(scope, "s3/bucket", buckets(storage, self.keys[key]))


def inbound_grant(item: Row) -> Ingress | None:
    if item["status"] != "active" or item["action"] != "accept":
        return None
    if identifier(item["protocol"]).lower() != "tcp":
        return None
    sources = item["srcCidr"]
    ranges = rows(sources.get("ipv4", [])) + rows(sources.get("ipv6", []))
    if not ranges:
        raise ValueError("Unspecified firewall sources")
    ports = item["destPorts"]
    if isinstance(ports, str):
        ports = json.loads(ports) if ports.lstrip().startswith("[") else [ports]
    return Ingress("tcp", ranges, rows(ports))


def ingress(firewall: Row) -> list[Ingress | Unavailable] | Unavailable:
    if firewall["status"] != "active":
        return Unavailable.NOT_APPLICABLE
    return parse_grants(firewall["rules"]["inbound"], inbound_grant)


def describe_server(inventory: Inventory, server: Resource, data: Row) -> None:
    inventory.servers.add(server.resource_id)
    server.describe(
        data,
        "region",
        "osType",
        "productName",
        "status",
        "cpuCores",
        "ramMb",
        "diskMb",
        "snapshot_count",
        "latest_snapshot_at",
        "last_expiry_at",
    )
    if isinstance(data.get("ipConfig"), dict):
        for version in ("v4", "v6"):
            config = data["ipConfig"].get(version)
            if isinstance(config, dict) and config.get("ip"):
                server.attributes[f"ip{version}_assigned"] = True
    if data.get("imageId"):
        inventory.associate(
            server.resource_id, resource_id(inventory.scope, "compute/images", identifier(data["imageId"]))
        )


def admin_flag(value: Any) -> bool:
    if isinstance(value, str):
        return {"true": True, "false": False}[value]
    return boolean(value)


def direct_admin(user: Row) -> bool | Unavailable:
    if not boolean(user["enabled"]):
        return Unavailable.NOT_APPLICABLE
    return admin_flag(user.get("admin", False)) or any(admin_flag(role["admin"]) for role in rows(user["roles"]))


def all_resources(user: Row) -> bool | Unavailable:
    if direct_admin(user) is not False:
        return Unavailable.NOT_APPLICABLE
    return any(admin_flag(role["accessAllResources"]) for role in rows(user["roles"]))


def domain_keys(domain: Row) -> bool | Unavailable:
    if domain["status"] in ("processing", "transferring in", "transferring out", "transferred", "cancelled"):
        return Unavailable.NOT_APPLICABLE
    if domain["status"] != "ready":
        return Unavailable.MISSING
    keys = domain["dnssecKeys"]
    listed = rows(json.loads(keys) if isinstance(keys, str) else keys)
    return any(identifier(key) for key in listed)


READERS: Readers = {
    "users": {
        "mfa": lambda user: boolean(user["totp"]) if boolean(user["enabled"]) else Unavailable.NOT_APPLICABLE,
        "direct_admin": direct_admin,
        "email_verified": lambda u: (
            boolean(u["emailVerified"]) if boolean(u["enabled"]) else Unavailable.NOT_APPLICABLE
        ),
        "all_resources": all_resources,
    },
    "firewalls": {"ingress": ingress, "service_ingress": ingress},
    "domains": {"domain_locked": lambda domain: domain["locked"], "dnssec_keys": domain_keys},
    "compute/instances": {"firewall_attached": lambda vm: vm["attached"], "snapshots": lambda vm: vm["snapshots"]},
    "snapshots": {},
    "object-storages": {},  # Parent of the individual buckets.
    "s3/bucket": {"public_acl": public_acl, "versioning": bucket_versioning, "public_binding": lambda b: b["policy"]()},
}
