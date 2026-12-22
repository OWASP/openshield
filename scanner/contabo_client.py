"""Read Contabo inventory with a bearer token and explicitly scoped S3 credentials."""

import json
import os
from collections.abc import Iterator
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
    Unavailable,
    boolean,
    bucket_versioning,
    public_acl,
    identifier,
    rows,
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
}
LIMITS = (
    "Only resources visible to this API identity. Firewall checks describe provider configuration.",
    "Snapshot presence does not establish backup freshness or recoverability.",
    "Bucket ACLs and versioning only. No bucket policy, object, guest, encryption or logging assessment.",
)


def connect() -> "Contabo":
    try:
        keys = json.loads(os.environ.get("CONTABO_S3_CREDENTIALS", "{}"))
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
                "versioning": partial(client.get_bucket_versioning, Bucket=name),
            },
        )


def resource_key(value: Any) -> str:
    if type(value) is int and value > 0:
        return str(value)
    return identifier(value)


def attached_instances(firewalls: list[Row]) -> set[str]:
    attached = set()
    for firewall in firewalls:
        if firewall["status"] != "active":
            continue
        statuses = {resource_key(item["instanceId"]): item["status"] for item in rows(firewall["instanceStatus"])}
        for instance in rows(firewall["instances"]):
            key = resource_key(instance["instanceId"])
            if statuses[key] == "ok":
                attached.add(key)
    return attached


class Contabo:
    def __init__(self, session: requests.Session, keys: Row) -> None:
        self.session = session
        self.keys = keys
        self.customer: str | None = None

    def records(self, path: str) -> Iterator[Row]:
        page = 1
        count = 0
        expected = None
        while True:
            response = self.session.get(
                f"{API}/{path}",
                params={"page": page, "size": 100},
                headers={"x-request-id": str(uuid4())},
                timeout=(5, 30),
                allow_redirects=False,
            )
            if response.status_code == 401:
                raise AuthenticationFailed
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

    def has_snapshot(self, instance_id: str) -> bool:
        if not instance_id.isdecimal():
            raise ValueError("Invalid instance id")
        found = False
        for snapshot in self.records(f"compute/instances/{instance_id}/snapshots"):
            if resource_key(snapshot["instanceId"]) != instance_id:
                raise ValueError("Unexpected snapshot scope")
            identifier(snapshot["snapshotId"])
            found = True
        return found

    def inventory(self) -> Inventory:
        collections: dict[str, list[Row]] = {}
        failed = set()
        expired = False
        for kind in COLLECTIONS:
            collections[kind] = []
            if expired:
                failed.add(kind)
                continue
            try:
                collections[kind].extend(self.records(kind))
            except AuthenticationFailed:
                if self.customer is None:
                    raise
                expired = True
                failed.add(kind)
            except Exception:
                failed.add(kind)

        scope = "contabo://" + (self.customer or "current")
        inventory = Inventory("contabo", scope, READERS, LIMITS)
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
                inventory.collect(scope, kind, self._instances(resources, attached))
            else:
                inventory.collect(scope, kind, ((resource_key(item[COLLECTIONS[kind]]), item) for item in resources))
        return inventory

    def _instances(self, resources: list[Row], attached: set[str] | None) -> Iterator[tuple[str, Row]]:
        for instance in resources:
            key = resource_key(instance["instanceId"])
            yield (
                key,
                {
                    "attached": key in attached if attached is not None else None,
                    "snapshots": partial(self.has_snapshot, key),
                },
            )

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


READERS: Readers = {
    "users": {"mfa": lambda user: boolean(user["totp"]) if boolean(user["enabled"]) else Unavailable.NOT_APPLICABLE},
    "firewalls": {"ingress": ingress},
    "compute/instances": {"firewall_attached": lambda vm: vm["attached"], "snapshots": lambda vm: vm["snapshots"]()},
    "object-storages": {},  # Parent of the individual buckets.
    "s3/bucket": {"public_acl": public_acl, "versioning": bucket_versioning},
}
