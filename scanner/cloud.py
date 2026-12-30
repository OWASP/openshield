"""Configuration facts consumed by the shared rule library.

Clients map native types to field readers. Each reader extracts one fact so
that a denied API call doesn't discard other evidence for the same resource.
"""

import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum, auto
from ipaddress import ip_network
from typing import Any

from scanner.evaluation import INVENTORY_UNAVAILABLE

Row = dict[str, Any]
Readers = dict[str, dict[str, Callable[[Row], Any]]]
SUBSCRIPTION_ID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
AWS_ACCOUNT = re.compile(r"[0-9]{12}")
AWS_REGION = re.compile(r"[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+")
CONTABO_CUSTOMER = re.compile(r"[a-zA-Z0-9-]{1,64}")


class AuthenticationFailed(Exception):
    """Provider credentials are missing or could not authenticate."""


class InvalidConfiguration(Exception):
    """A provider requires a different target or credential configuration."""


class ScopeUnavailable(Exception):
    """The selected account or project could not be verified."""


def valid_owner_tags(tags: list[str] | None) -> bool:
    return all(tag.strip() == tag and tag and tag.isprintable() and len(tag) <= 128 for tag in tags or ())


def snapshot_days(value: str) -> int:
    if not re.fullmatch(r"[1-9][0-9]{0,5}", value):
        raise InvalidConfiguration
    return int(value)


class Unavailable(Enum):
    MISSING = auto()
    ERROR = auto()
    NOT_APPLICABLE = auto()


def identifier(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or not value.isprintable():
        raise ValueError("Missing or malformed identifier")
    return value


def rows(value: Any) -> list:
    if not isinstance(value, list):
        raise ValueError("Expected a list")
    return value


def boolean(value: Any) -> bool:
    if type(value) is not bool:
        raise ValueError("Expected a boolean")
    return value


def timestamp(value: Any) -> datetime:
    """Normalize provider timestamps. Never infer a time zone from the CLI host."""
    when = value if isinstance(value, datetime) else datetime.fromisoformat(identifier(value))
    if when.tzinfo is None:
        raise ValueError("Ambiguous timestamp")
    return when.astimezone(timezone.utc)


def resource_id(scope: str, kind: str, name: str) -> str:
    return f"{scope}/{identifier(kind)}/{identifier(name)}"


@dataclass
class Snapshots:
    """Current provider snapshots, separate from off-server backup evidence."""

    count: int = 0
    latest: datetime | None = None
    incomplete: bool = False
    last_expiry: datetime | None = None
    unknown_expiry: bool = False

    def observe(self, created: Any, now: datetime, expires: Any = None) -> None:
        try:
            when = timestamp(created)
            if when > now:
                raise ValueError("Snapshot creation is in the future")
            if expires is None:
                self.unknown_expiry = True
            else:
                expiry = timestamp(expires)
                if expiry <= now:
                    return
                if self.last_expiry is None or expiry > self.last_expiry:
                    self.last_expiry = expiry
            self.count += 1
            if self.latest is None or self.latest < when:
                self.latest = when
        except (ValueError, TypeError, OverflowError):
            self.incomplete = True

    def evidence(self, now: datetime, days: int | None, valid_days: int | None = None) -> Row:
        if self.incomplete:
            return dict.fromkeys(("snapshots", "snapshot_fresh", "snapshot_lifetime"), Unavailable.MISSING)
        result: Row = {
            "snapshots": bool(self.count),
            "snapshot_count": self.count,
            "snapshot_fresh": Unavailable.NOT_APPLICABLE,
            "snapshot_lifetime": Unavailable.NOT_APPLICABLE,
        }
        if self.latest:
            result["latest_snapshot_at"] = self.latest.isoformat()
            if days:
                result["snapshot_fresh"] = now - self.latest <= timedelta(days=days)
            if valid_days:
                if self.last_expiry:
                    result["last_expiry_at"] = self.last_expiry.isoformat()
                if self.last_expiry and self.last_expiry - now >= timedelta(days=valid_days):
                    result["snapshot_lifetime"] = True
                else:
                    result["snapshot_lifetime"] = Unavailable.MISSING if self.unknown_expiry else False
        return result


def snapshot_readers(readers: Readers, kind: str, days: int | None) -> Readers:
    if days is None:
        return readers
    return {**readers, kind: {**readers[kind], "snapshot_fresh": lambda item: item["snapshot_fresh"]}}


def bucket_versioning(item: Row) -> bool:
    return {"Disabled": False, "Suspended": False, "Enabled": True}[item["versioning"]().get("Status", "Disabled")]


def public_grant(statements: Any, *, trust: bool = False) -> bool | Unavailable:
    """Check explicit wildcard grants only. Complicated policy scopes require review."""
    entries = [statements] if isinstance(statements, dict) else rows(statements)
    uncertain = not entries
    for statement in entries:
        if statement["Effect"] == "Deny":
            continue
        if (
            statement["Effect"] != "Allow"
            or "NotPrincipal" in statement
            or not statement.get("Action")
            or not (trust or statement.get("Resource"))
        ):
            uncertain = True
            continue
        principal = statement.get("Principal")
        if isinstance(principal, dict):
            if not principal or set(principal) - {"AWS", "Service", "Federated", "CanonicalUser"}:
                uncertain = True
            if "AWS" not in principal:
                continue
            principal = principal["AWS"]
        principals = [principal] if isinstance(principal, str) else rows(principal)
        if not principals or any(not isinstance(p, str) or not p.strip() for p in principals):
            uncertain = True
        elif "*" in principals:
            if "Condition" not in statement:
                return True
            uncertain = True
    return Unavailable.MISSING if uncertain else False


def public_acl(item: Row) -> bool:
    grants = rows(item["acl"]()["Grants"])
    if not grants:
        raise ValueError("Missing ACL grants")
    for grant in grants:
        grantee = grant["Grantee"]
        if grantee["Type"] not in {"CanonicalUser", "AmazonCustomerByEmail", "Group"}:
            raise ValueError("Unknown ACL grantee")
        if grantee["Type"] == "Group" and identifier(grantee["URI"]).rsplit("/", 1)[-1] in (
            "AllUsers",
            "AuthenticatedUsers",
        ):
            return True
    return False


def unrestricted(sources: Iterable[str]) -> bool:
    for source in sources:
        if identifier(source).lower() in ("any", "anyipv4", "anyipv6", "*", "internet"):
            return True
        if ip_network(source, strict=False).prefixlen == 0:
            return True
    return False


@dataclass(frozen=True)
class Ingress:
    """One active inbound allow grant, retaining the pairing of sources and ports."""

    protocol: str
    sources: list[str]
    ports: list[str]

    def opens(self, port: int | None) -> bool:
        """A None port asks whether one range covers every TCP service port."""
        protocol = identifier(self.protocol).lower()
        if protocol not in ("*", "all", "-1", "tcp", "6"):
            if protocol not in ("ah", "esp", "icmp", "icmpv6", "ipip", "sctp", "udp", "ipv6-icmp") and not (
                protocol.isdecimal() and 0 <= int(protocol) <= 255
            ):
                raise ValueError("Unknown IP protocol")
            return False
        if not unrestricted(self.sources):
            return False
        if not self.ports:
            raise ValueError("Missing destination ports")
        for entry in self.ports:
            for token in identifier(entry).split(","):
                if token.strip().lower() in ("*", "any"):
                    return True
                low, separator, high = token.partition("-")
                start = int(low)
                end = int(high) if separator else start
                if not 0 <= start <= end <= 65535:
                    raise ValueError("Invalid port range")
                if port is None:
                    if start <= 1 and end == 65535:
                        return True
                elif start <= port <= end:
                    return True
        return False


def parse_grants(items: Any, parse: Callable[[Row], Ingress | None]) -> list[Ingress | Unavailable]:
    """A malformed permission cannot invalidate the grants that were read successfully."""
    grants: list[Ingress | Unavailable] = []
    for item in rows(items):
        try:
            grant = parse(item)
            if grant is not None:
                grants.append(grant)
        except (AttributeError, KeyError, TypeError, ValueError):
            grants.append(Unavailable.MISSING)
    return grants


@dataclass(frozen=True)
class Resource:
    resource_id: str
    resource_type: str
    facts: Row
    attributes: Row = field(default_factory=dict)

    def describe(self, data: Row, *keys: str) -> None:
        """Only explicitly selected scalar metadata may reach the report."""
        for key in keys:
            value = data.get(key)
            if type(value) in (int, bool) or (isinstance(value, str) and value.isprintable() and 0 < len(value) <= 256):
                self.attributes[key] = value


class Inventory:
    """A single authenticated scope. Retain normalized facts, never SDK responses."""

    def __init__(self, provider: str, scope: str, readers: Readers, limits: tuple[str, ...]) -> None:
        self.provider = provider
        self.scope = identifier(scope)
        self.observed_at = datetime.now(timezone.utc)
        self.started = self.observed_at.isoformat()
        self.readers = readers
        self.resources: dict[str, Resource] = {}
        self.gaps: list[Row] = []
        self.empty: list[tuple[str, str]] = []
        self.unsupported: Counter[str] = Counter()
        self.attempted: set[str] = set()
        self.servers: set[str] = set()
        self._associations: dict[str, set[str]] = defaultdict(set)
        self._required: dict[str, str] = {}
        self.coverage: Row = {"limitations": limits, "gaps": self.gaps, "unsupported": self.unsupported}

    def unavailable(self, scope: str, kind: str, reason: str = INVENTORY_UNAVAILABLE) -> None:
        self.gaps.append({"scope": scope, "resource_type": kind, "reason_code": reason})
        self.attempted.add(kind)

    def record(self, scope: str, kind: str, name: str, data: Row, *, inventory_only: bool = False) -> Resource:
        key = resource_id(scope, kind, name)
        if key in self.resources or not isinstance(data, dict):
            raise ValueError("Duplicate or malformed resource")
        self.attempted.add(kind)
        if inventory_only or kind not in self.readers:
            self.unsupported[kind] += 1
        facts = {}
        readers = {} if inventory_only else self.readers.get(kind, {})
        for fact, read in readers.items():
            try:
                value = read(data)
                facts[fact] = Unavailable.MISSING if value is None else value
            except (KeyError, ValueError, TypeError, AttributeError):
                facts[fact] = Unavailable.MISSING
            except Exception:
                # SDK exceptions can include authorization headers and response bodies.
                facts[fact] = Unavailable.ERROR
        resource = Resource(key, kind, facts)
        self.resources[key] = resource
        return resource

    def associate(self, server: str, asset: str, *, required_kind: str | None = None) -> None:
        """Use scoped resource IDs for both ends. Resolve only after collection."""
        if not server.startswith(self.scope + "/") or not asset.startswith(self.scope + "/"):
            raise ValueError("Cross-scope association")
        self._associations[asset].add(server)
        if required_kind:
            self._required[asset] = required_kind

    def related_servers(self, key: str) -> list[str]:
        if key in self.servers:
            return [key]
        return sorted(self.servers.intersection(self._associations.get(key, ())))

    def entries(self) -> list[Row]:
        by_server: dict[str, list[str]] = defaultdict(list)
        for asset in self._associations:
            if asset in self.resources:
                for server in self.related_servers(asset):
                    by_server[server].append(asset)
        entries = []
        for key, resource in self.resources.items():
            entry: Row = {"resource_type": resource.resource_type, "resource_id": key}
            if resource.attributes:
                entry["attributes"] = resource.attributes
            if key in self.servers:
                entry["related_resource_ids"] = sorted(by_server[key])
            entries.append(entry)
        return entries

    def collect(
        self,
        scope: str,
        kind: str,
        source: Iterable[tuple[str, Row]],
        describe: Callable[[Resource, Row], None] | None = None,
    ) -> None:
        self.attempted.add(kind)
        empty = True
        try:
            for name, data in source:
                resource = self.record(scope, kind, name, data)
                empty = False
                if describe:
                    try:
                        describe(resource, data)
                    except Exception:
                        self.unavailable(resource.resource_id, kind, "RESOURCE_DETAILS_UNAVAILABLE")
        except Exception:
            self.unavailable(scope, kind)
            return
        if empty:
            self.empty.append((scope, kind))

    def finish(self) -> None:
        if self.servers or "servers" in self.coverage:
            self.coverage.setdefault("servers", {})["discovered"] = len(self.servers)
            self.coverage["resource_counts"] = dict(Counter(item.resource_type for item in self.resources.values()))
        for asset, kind in self._required.items():
            if asset not in self.resources and self.related_servers(asset):
                self.unavailable(asset, kind, "ATTACHMENT_NOT_IN_INVENTORY")
        self._required.clear()
        for kind in sorted(self.readers.keys() - self.attempted):
            if self.readers[kind]:
                self.unavailable(self.scope, kind)
