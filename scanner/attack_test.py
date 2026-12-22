"""Test from outside whether a scan's exposed resources can really be reached.

An admin asks for this together with a scan of an account they are authorized
to test. The rules that keep it safe on a live system:

* Targets come only from the account's own inventory, read during this scan.
  No address is ever taken from a request.
* A port test opens one TCP connection and closes it. Nothing is sent.
* A storage test makes one anonymous request for a listing of one item.
* No login is tried, no file is read and nothing is changed.

A target that could not be tested is reported as such, never as safe.
"""

import ipaddress
import logging
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Tuple

from urllib.parse import urlsplit

import requests

from openshield.accounts import AWS, AZURE, GCP

logger = logging.getLogger(__name__)

OPEN, CLOSED, NOT_TESTED = "open", "closed", "not_tested"
USER_AGENT = "OpenShield-attack-test"
MAX_FINDINGS = 40
MAX_PROBES = 100
LOOKUP_SECONDS = 180
_PORT_SECONDS = 4
_WEIGHT = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
# Tried when a rule opens every port: administration and common databases.
_COMMON_PORTS = (22, 3389, 1433, 3306, 5432, 6379, 9200, 27017)
_ADMIN_POLICIES = ("AdministratorAccess", "PowerUserAccess", "IAMFullAccess")

# Findings that match ways an intruder keeps access after a break-in.
PERSISTENCE_RULES = frozenset(
    {
        *("AWS-IAM-002", "AWS-IAM-006", "AWS-IAM-007"),
        *("GCP-IAM-001", "GCP-IAM-002", "GCP-IAM-004"),
        *("AZ-IDN-001", "AZ-IDN-005", "AZ-IDN-006", "AZ-IDN-019"),
    }
)


class Unavailable(Exception):
    """The target could not be determined. The message is shown to users."""


@dataclass(frozen=True)
class Port:
    asset: str
    address: str
    port: int
    # What code on the asset can do in the account, when that is a lot.
    privilege: str = ""

    @property
    def target(self) -> str:
        return f"{self.address}:{self.port}"


@dataclass(frozen=True)
class Listing:
    asset: str
    url: str
    marker: bytes

    @property
    def target(self) -> str:
        return self.url.partition("?")[0]


# What an outsider can reach


def _try_port(probe: Port) -> Tuple[str, str]:
    try:
        found = socket.getaddrinfo(probe.address, probe.port, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return NOT_TESTED, "The name did not resolve."
    address = found[0][4]
    # A public name can point at an internal address, which would test the wrong network.
    if not ipaddress.ip_address(address[0]).is_global:
        return NOT_TESTED, "The address is not public."
    try:
        socket.create_connection(address, timeout=_PORT_SECONDS).close()
    except ConnectionRefusedError:
        return CLOSED, "The address answered, but nothing listens on this port."
    except TimeoutError:
        return CLOSED, "No connection from the OpenShield server. Another network may get a different result."
    except OSError:
        return NOT_TESTED, "The OpenShield server could not try the connection."
    return OPEN, "A connection from the internet was accepted. No login was tried."


def _try_listing(probe: Listing) -> Tuple[str, str]:
    try:
        found = socket.getaddrinfo(urlsplit(probe.url).hostname, 443, type=socket.SOCK_STREAM)
    except OSError:
        return NOT_TESTED, "The name did not resolve."
    # Inside a cloud network this name can lead to a private endpoint, which outsiders cannot reach.
    if not all(ipaddress.ip_address(row[4][0]).is_global for row in found):
        return NOT_TESTED, "The address is not public."
    session = requests.Session()
    # Without this, requests could add credentials from the server's own settings.
    session.trust_env = False
    try:
        with session.get(
            probe.url, headers={"User-Agent": USER_AGENT}, timeout=(4, 10), allow_redirects=False, stream=True
        ) as response:
            start = next(response.iter_content(4096), b"") if response.status_code == 200 else b""
    except requests.RequestException:
        return NOT_TESTED, "The storage service did not answer."
    finally:
        session.close()
    if probe.marker in start:
        return OPEN, "The file list was returned without signing in. No file was opened."
    # Azure answers 409 when public access is switched off for the whole account.
    if response.status_code not in (200, 401, 403, 404, 409):
        return (
            NOT_TESTED,
            f"The storage service answered {response.status_code}, which does not say whether it is open.",
        )
    return CLOSED, "Listing without signing in was refused. A file may still open for someone who knows its name."


# Where each finding can be tested


def _aws_privilege(aws: Any, instance: Dict[str, Any]) -> str:
    profile = instance.get("IamInstanceProfile", {}).get("Arn", "").rpartition("/")[2]
    if not profile:
        return ""
    iam = aws.client("iam")
    for role in iam.get_instance_profile(InstanceProfileName=profile)["InstanceProfile"]["Roles"]:
        for policy in aws.pages("iam", "list_attached_role_policies", "AttachedPolicies", RoleName=role["RoleName"]):
            if policy["PolicyName"] in _ADMIN_POLICIES:
                return f"role {role['RoleName']} with {policy['PolicyName']}"
    return ""


def _aws(engine: Any, finding: Dict[str, Any]) -> Iterator[Any]:
    aws, name = engine.client, finding["resource_name"]
    region = finding["metadata"].get("region") or "us-east-1"
    if finding["rule_id"] == "AWS-S3-001":
        suffix = "amazonaws.com.cn" if aws.partition == "aws-cn" else "amazonaws.com"
        url = f"https://s3.{region}.{suffix}/{name}?list-type=2&max-keys=1"
        yield Listing(name, url, b"<ListBucketResult")
    elif finding["rule_id"] == "AWS-RDS-001":
        rds = aws.client("rds", region)
        for database in rds.describe_db_instances(DBInstanceIdentifier=name)["DBInstances"]:
            if database.get("Endpoint"):
                yield Port(name, database["Endpoint"]["Address"], database["Endpoint"]["Port"])
    else:
        group = finding["resource_id"].rpartition("/")[2]
        ports = finding["metadata"]["ports"]
        cards = aws.pages(
            "ec2",
            "describe_network_interfaces",
            "NetworkInterfaces",
            region,
            Filters=[{"Name": "group-id", "Values": [group]}],
        )
        for card in cards:
            address = card.get("Association", {}).get("PublicIp")
            if not address:
                continue
            instance = card.get("Attachment", {}).get("InstanceId")
            privilege = ""
            if instance:
                answer = aws.client("ec2", region).describe_instances(InstanceIds=[instance])
                privilege = _aws_privilege(aws, answer["Reservations"][0]["Instances"][0])
            for port in _COMMON_PORTS if ports == "all" else ports:
                yield Port(instance or card["NetworkInterfaceId"], address, port, privilege)


def _gcp(engine: Any, finding: Dict[str, Any]) -> Iterator[Any]:
    from scanner.hosted_cloud.gcp import COMPUTE, SQL

    gcp, name = engine.client, finding["resource_name"]
    if finding["rule_id"] == "GCP-STO-001":
        url = f"https://storage.googleapis.com/storage/v1/b/{name}/o?maxResults=1"
        yield Listing(name, url, b"storage#objects")
    elif finding["rule_id"] == "GCP-SQL-001":
        database = gcp.call(f"{SQL}{gcp.account_id}/instances/{name}")
        kinds = {"MYSQL": 3306, "POSTGRES": 5432, "SQLSERVER": 1433}
        port = kinds.get(database.get("databaseVersion", "").partition("_")[0])
        for address in database.get("ipAddresses", []):
            if port and address.get("type") == "PRIMARY":
                yield Port(name, address["ipAddress"], port)
    else:
        rule = gcp.call(f"{COMPUTE}{gcp.account_id}/global/firewalls/{name}")
        tags, owners = set(rule.get("targetTags", [])), set(rule.get("targetServiceAccounts", []))
        ports = finding["metadata"]["ports"]
        for page in gcp.pages(f"{COMPUTE}{gcp.account_id}/aggregated/instances"):
            for scoped in page.get("items", {}).values():
                for instance in scoped.get("instances", []):
                    accounts = instance.get("serviceAccounts", [])
                    if tags and not tags & set(instance.get("tags", {}).get("items", [])):
                        continue
                    if owners and not owners & {row["email"] for row in accounts}:
                        continue
                    default = f"{gcp.number}-compute@developer.gserviceaccount.com"
                    full = any(
                        row["email"] == default and any(scope.endswith("/cloud-platform") for scope in row["scopes"])
                        for row in accounts
                    )
                    privilege = "the project's default service account with full API access" if full else ""
                    for card in instance.get("networkInterfaces", []):
                        if card.get("network") != rule["network"]:
                            continue
                        for access in card.get("accessConfigs", []):
                            for port in _COMMON_PORTS if ports == "all" else ports:
                                if access.get("natIP"):
                                    yield Port(instance["name"], access["natIP"], port, privilege)


def _azure(engine: Any, finding: Dict[str, Any]) -> Iterator[Any]:
    azure, target = engine.client, finding["resource_id"].lower()
    if finding["rule_id"] == "AZ-STOR-001":
        account = finding["resource_name"]
        group = re.search(r"/resourcegroups/([^/]+)/", target)
        containers = azure.get_blob_containers(group.group(1), account) if group else None
        if containers is None:
            raise Unavailable("The containers could not be read.")
        for container in containers:
            level = getattr(container.public_access, "value", container.public_access)
            if level in ("Container", "Blob"):
                url = (
                    f"https://{account}.blob.core.windows.net/{container.name}?restype=container&comp=list&maxresults=1"
                )
                yield Listing(f"{account}/{container.name}", url, b"<EnumerationResults")
        return
    port = {"AZ-NET-001": 22, "AZ-NET-002": 3389}[finding["rule_id"]]
    cards = azure.get_network_interfaces()
    if cards is None:
        raise Unavailable("The network interfaces could not be read.")
    groups = [group for group in azure.get_network_security_groups() if group.id.lower() == target]
    if not groups:
        raise Unavailable("The network security group could not be read.")
    subnets = {subnet.id.lower() for subnet in groups[0].subnets or []}
    addresses = {row.id.lower(): row.ip_address for row in azure.get_public_ip_addresses()}
    for card in cards:
        direct = card.network_security_group and card.network_security_group.id.lower() == target
        for config in card.ip_configurations or []:
            inside = config.subnet and config.subnet.id and config.subnet.id.lower() in subnets
            if not (direct or inside) or not config.public_ip_address:
                continue
            public = config.public_ip_address.id.lower()
            if public not in addresses:
                raise Unavailable("A public address could not be read.")
            if addresses[public]:
                yield Port(card.name, addresses[public], port)


_TESTED = {
    AWS: (_aws, {"AWS-S3-001", "AWS-EC2-001", "AWS-EC2-002", "AWS-RDS-001"}),
    GCP: (_gcp, {"GCP-STO-001", "GCP-NET-001", "GCP-NET-002", "GCP-SQL-001"}),
    AZURE: (_azure, {"AZ-STOR-001", "AZ-NET-001", "AZ-NET-002"}),
}


# The report


def _row(finding: Dict[str, Any], outcome: str, detail: str, **more: Any) -> Dict[str, Any]:
    keys = ("rule_id", "rule_name", "severity", "resource_id", "resource_name")
    return {key: finding[key] for key in keys} | {"outcome": outcome, "detail": detail} | more


def _route(finding: Dict[str, Any], probe: Any) -> Dict[str, Any]:
    """How an outsider gets in, why it is possible and what closes it."""
    if isinstance(probe, Listing):
        severity = "CRITICAL"
        steps = ["Anyone on the internet", f"Lists the files in {probe.asset}", "Opens files the listing names"]
        note = "The listing was confirmed. Opening files was not tried."
    else:
        severity = "CRITICAL" if probe.privilege else "HIGH"
        steps = ["Anyone on the internet", f"Connects to port {probe.port} on {probe.asset}"]
        steps.append("Needs a stolen or guessed login, or a flaw in the service")
        if probe.privilege:
            steps.append(f"Uses {probe.privilege} to control the account")
        note = "The connection was confirmed. Later steps were not tried."
    return {
        "severity": severity,
        "title": f"Internet to {probe.asset}",
        "steps": steps,
        "note": note,
        "cause": f"{finding['rule_name']}: {finding['resource_name']}",
        "fix": finding["remediation"],
        "rule_id": finding["rule_id"],
        "resource_id": finding["resource_id"],
    }


def run(provider: str, engine: Any, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Test the scan's exposure findings. A problem with one target never stops the others."""
    started = datetime.now(timezone.utc).isoformat()
    locate, rules = _TESTED[provider]
    exposed = sorted(
        (finding for finding in findings if finding["rule_id"] in rules),
        key=lambda finding: _WEIGHT.get(str(finding["severity"]).upper(), 3),
    )
    tests: List[Dict[str, Any]] = []
    planned: Dict[str, Tuple[Any, List[Dict[str, Any]]]] = {}
    stop = time.monotonic() + LOOKUP_SECONDS
    for index, finding in enumerate(exposed):
        if index >= MAX_FINDINGS or len(planned) >= MAX_PROBES or time.monotonic() > stop:
            tests.append(_row(finding, NOT_TESTED, "The limit for one attack test was reached."))
            continue
        try:
            probes = list(locate(engine, {**finding, "metadata": finding.get("metadata") or {}}))
        except Unavailable as exc:
            tests.append(_row(finding, NOT_TESTED, str(exc)))
            continue
        except Exception:
            logger.warning("Attack test could not locate %s", finding["resource_id"], exc_info=True)
            tests.append(_row(finding, NOT_TESTED, "The target's address could not be read."))
            continue
        if not probes:
            note = "No public IPv4 address was found directly on a resource using this setting. "
            tests.append(_row(finding, NOT_TESTED, note + "IPv6, load balancers and NAT rules are not looked at."))
        for probe in probes:
            if len(planned) < MAX_PROBES or probe.target in planned:
                planned.setdefault(probe.target, (probe, []))[1].append(finding)
            else:
                tests.append(_row(finding, NOT_TESTED, "The limit for one attack test was reached.", asset=probe.asset))

    def attempt(probe: Any) -> Tuple[str, str]:
        return _try_listing(probe) if isinstance(probe, Listing) else _try_port(probe)

    pairs = list(planned.values())
    routes = []
    with ThreadPoolExecutor(max_workers=10) as pool:
        for (probe, sources), (outcome, detail) in zip(pairs, pool.map(attempt, [probe for probe, _ in pairs])):
            method = "Anonymous listing" if isinstance(probe, Listing) else "TCP connection"
            for finding in sources:
                tests.append(_row(finding, outcome, detail, asset=probe.asset, target=probe.target, method=method))
            if outcome == OPEN:
                routes.append(_route(sources[0], probe))
    order = {OPEN: 0, NOT_TESTED: 1, CLOSED: 2}
    return {
        "started_at": started,
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "tests": sorted(tests, key=lambda row: order[row["outcome"]]),
        "routes": sorted(routes, key=lambda row: _WEIGHT[row["severity"]]),
        "persistence": [
            _row(finding, "review", finding["remediation"])
            for finding in findings
            if finding["rule_id"] in PERSISTENCE_RULES
        ],
    }
