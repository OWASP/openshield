"""Configuration facts consumed by the shared rule library.

Clients map native types to field readers. Each reader extracts one fact so
that a denied API call doesn't discard other evidence for the same resource.
"""

from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum, auto
from ipaddress import ip_network
from typing import Any

from scanner.evaluation import INVENTORY_UNAVAILABLE

Row = dict[str, Any]
Readers = dict[str, dict[str, Callable[[Row], Any]]]


class AuthenticationFailed(Exception):
    """Provider credentials are missing or could not authenticate."""


class InvalidConfiguration(Exception):
    """A provider requires a different target or credential configuration."""


class ScopeUnavailable(Exception):
    """The selected account or project could not be verified."""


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


def bucket_versioning(item: Row) -> bool:
    return {"Disabled": False, "Suspended": False, "Enabled": True}[item["versioning"]().get("Status", "Disabled")]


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

    def opens(self, port: int) -> bool:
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
                if start <= port <= end:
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


class Inventory:
    """A single authenticated scope. Retain normalized facts, never SDK responses."""

    def __init__(self, provider: str, scope: str, readers: Readers, limits: tuple[str, ...]) -> None:
        self.provider = provider
        self.scope = identifier(scope)
        self.started = datetime.now(timezone.utc).isoformat()
        self.readers = readers
        self.resources: dict[str, Resource] = {}
        self.gaps: list[Row] = []
        self.empty: list[tuple[str, str]] = []
        self.unsupported: Counter[str] = Counter()
        self.attempted: set[str] = set()
        self.coverage: Row = {"limitations": limits, "gaps": self.gaps, "unsupported": self.unsupported}

    def unavailable(self, scope: str, kind: str, reason: str = INVENTORY_UNAVAILABLE) -> None:
        self.gaps.append({"scope": scope, "resource_type": kind, "reason_code": reason})
        self.attempted.add(kind)

    def record(self, scope: str, kind: str, name: str, data: Row) -> None:
        resource_id = f"{scope}/{identifier(kind)}/{identifier(name)}"
        if resource_id in self.resources or not isinstance(data, dict):
            raise ValueError("Duplicate or malformed resource")
        self.attempted.add(kind)
        if kind not in self.readers:
            self.unsupported[kind] += 1
        facts = {}
        for field, read in self.readers.get(kind, {}).items():
            try:
                value = read(data)
                facts[field] = Unavailable.MISSING if value is None else value
            except (KeyError, ValueError, TypeError, AttributeError):
                facts[field] = Unavailable.MISSING
            except Exception:
                # SDK exceptions can include authorization headers and response bodies.
                facts[field] = Unavailable.ERROR
        self.resources[resource_id] = Resource(resource_id, kind, facts)

    def collect(self, scope: str, kind: str, source: Iterable[tuple[str, Row]]) -> None:
        self.attempted.add(kind)
        empty = True
        try:
            for name, data in source:
                self.record(scope, kind, name, data)
                empty = False
        except Exception:
            self.unavailable(scope, kind)
            return
        if empty:
            self.empty.append((scope, kind))

    def finish(self) -> None:
        for kind in sorted(self.readers.keys() - self.attempted):
            self.unavailable(self.scope, kind)
