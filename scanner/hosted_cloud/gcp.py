"""Google Cloud checks. Every call is a read, covered by the roles Security Reviewer and Browser."""

import json
import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List

import google.auth
from google.auth.exceptions import GoogleAuthError
from google.auth.transport.requests import AuthorizedSession
from google.oauth2 import service_account

from scanner.hosted_cloud.base import ANYWHERE, Check, Hit, Rule, ScanUnavailable, Unread, exposed_ports

CREDENTIALS_ENV = "OPENSHIELD_GCP_CREDENTIALS"
KEY_MAX_DAYS = 90
# Google has no read-only scope for every API used here. The roles limit access.
_SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]
_PROJECTS = "https://cloudresourcemanager.googleapis.com/v3/projects/"
BUCKETS = "https://storage.googleapis.com/storage/v1/b"
COMPUTE = "https://compute.googleapis.com/compute/v1/projects/"
_IAM = "https://iam.googleapis.com/v1/projects/"
SQL = "https://sqladmin.googleapis.com/v1/projects/"


class GcpError(Exception):
    status = 0


class ServiceDisabled(GcpError):
    """The project does not use this API, so it has none of its resources."""


def _error(response: Any) -> GcpError:
    try:
        error = response.json()["error"]
        reasons = {row.get("reason") for row in error.get("details", []) + error.get("errors", [])}
    except (ValueError, KeyError, TypeError, AttributeError):
        reasons = set()
    kind = ServiceDisabled if reasons & {"SERVICE_DISABLED", "accessNotConfigured"} else GcpError
    error = kind(f"HTTP {response.status_code}")
    error.status = response.status_code
    return error


def session_from_key(raw: str) -> AuthorizedSession:
    return AuthorizedSession(service_account.Credentials.from_service_account_info(json.loads(raw), scopes=_SCOPES))


class GcpClient:
    nothing_read = "Google Cloud refused every check. Grant the Security Reviewer role on the project."

    def __init__(self, account_id: str) -> None:
        self.account_id = account_id
        self.number = ""
        self._session = None

    def connect(self) -> None:
        try:
            raw = os.environ.get(CREDENTIALS_ENV, "").strip()
            self._session = session_from_key(raw) if raw else AuthorizedSession(google.auth.default(scopes=_SCOPES)[0])
            self.number = self.call(_PROJECTS + self.account_id)["name"].split("/")[1]
        except (GoogleAuthError, ValueError) as exc:
            raise ScanUnavailable("Google Cloud did not accept the server's credentials.") from exc
        except ServiceDisabled as exc:
            raise ScanUnavailable("Enable the Cloud Resource Manager API in the project.") from exc
        except GcpError as exc:
            raise ScanUnavailable("Google Cloud did not allow reading this project.") from exc

    @property
    def ready(self) -> bool:
        return bool(self.number)

    def inventory_client(self):
        from scanner.gcp_client import GoogleCloud

        self.connect()
        return GoogleCloud(self._session, self.account_id)

    def regions(self) -> List[str]:
        return []

    def call(self, url: str, params: Any = None, body: Any = None) -> Dict[str, Any]:
        for attempt in range(4):
            response = self._session.request(
                "GET" if body is None else "POST", url, params=params, json=body, timeout=30, allow_redirects=False
            )
            if response.status_code == 200:
                return response.json()
            if response.status_code != 429 and response.status_code < 500:
                break
            if attempt < 3:
                time.sleep(2**attempt)
        raise _error(response)

    def pages(self, url: str, **params: Any) -> Iterator[Dict[str, Any]]:
        while True:
            page = self.call(url, params)
            yield page
            if not page.get("nextPageToken"):
                return
            params["pageToken"] = page["nextPageToken"]

    def rows(self, url: str, key: str, **params: Any) -> Iterator[Dict[str, Any]]:
        """Yield every row, or nothing when the project does not use the API."""
        try:
            for page in self.pages(url, **params):
                yield from page.get(key, [])
        except ServiceDisabled:
            return


PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}

PUBLIC_PROJECT = Rule(
    "GCP-IAM-001",
    "Project grants a role to everyone",
    "CRITICAL",
    "Identity",
    "Anyone, or anyone with a Google account, holds a role on this project.",
    "Remove allUsers and allAuthenticatedUsers from the project's IAM policy.",
)
BASIC_ROLE = Rule(
    "GCP-IAM-002",
    "Service account has the Owner or Editor role",
    "HIGH",
    "Identity",
    "Anyone who controls this service account can change almost everything in the project.",
    "Replace the basic role with the predefined roles the workload needs.",
)
PERSONAL_OWNER = Rule(
    "GCP-IAM-004",
    "Personal Google account has the Owner or Editor role",
    "HIGH",
    "Identity",
    "Your organization does not control this account. Adding one is also a way to keep access after a break-in.",
    "Confirm who owns the account. Remove the role and use an account your organization manages.",
)
OLD_KEYS = Rule(
    "GCP-IAM-003",
    "Service account key is older than 90 days",
    "MEDIUM",
    "Identity",
    "A long-lived key stays useful to anyone who has copied it.",
    "Use workload identity or an attached service account. Otherwise rotate and delete the key.",
)


def _project_policy(gcp: GcpClient, _region: str) -> Iterator[Any]:
    body = {"options": {"requestedPolicyVersion": 3}}
    policy = gcp.call(_PROJECTS + gcp.account_id + ":getIamPolicy", body=body)
    public, basic, personal = set(), {}, {}
    for binding in policy.get("bindings", []):
        members = binding.get("members", [])
        if PUBLIC_MEMBERS & set(members):
            public.add(binding["role"])
        if binding["role"] in ("roles/owner", "roles/editor"):
            for member in members:
                # Google creates this account with Editor, and removing the role can break the project.
                if member == f"serviceAccount:{gcp.number}@cloudservices.gserviceaccount.com":
                    continue
                if member.startswith("serviceAccount:"):
                    basic.setdefault(member.partition(":")[2], set()).add(binding["role"])
                elif member.startswith("user:") and member.endswith(("@gmail.com", "@googlemail.com")):
                    personal.setdefault(member.partition(":")[2], set()).add(binding["role"])
    project = f"//cloudresourcemanager.googleapis.com/projects/{gcp.account_id}"
    if public:
        kind = "cloudresourcemanager.googleapis.com/Project"
        yield Hit(PUBLIC_PROJECT, project, gcp.account_id, kind, {"roles": sorted(public)})
    for email, roles in sorted(basic.items()):
        where = f"//iam.googleapis.com/projects/{gcp.account_id}/serviceAccounts/{email}"
        yield Hit(BASIC_ROLE, where, email, "iam.googleapis.com/ServiceAccount", {"roles": sorted(roles)})
    for email, roles in sorted(personal.items()):
        kind = "cloudresourcemanager.googleapis.com/ProjectMember"
        yield Hit(PERSONAL_OWNER, f"{project}/members/{email}", email, kind, {"roles": sorted(roles)})


def _keys(gcp: GcpClient, _region: str) -> Iterator[Any]:
    now = datetime.now(timezone.utc)
    for account in gcp.rows(_IAM + gcp.account_id + "/serviceAccounts", "accounts", pageSize=100):
        url = f"{_IAM}{gcp.account_id}/serviceAccounts/{account['uniqueId']}/keys"
        keys = gcp.call(url, {"keyTypes": "USER_MANAGED"}).get("keys", [])
        ages = [
            (now - datetime.fromisoformat(key["validAfterTime"].replace("Z", "+00:00"))).days
            for key in keys
            if not key.get("disabled")
        ]
        if ages and max(ages) > KEY_MAX_DAYS:
            where = "//iam.googleapis.com/" + account["name"]
            evidence = {"oldest_key_days": max(ages)}
            yield Hit(OLD_KEYS, where, account["email"], "iam.googleapis.com/ServiceAccount", evidence)


PUBLIC_BUCKET = Rule(
    "GCP-STO-001",
    "Storage bucket is public",
    "CRITICAL",
    "Storage",
    "Anyone, or anyone with a Google account, has access to this bucket.",
    "Turn on public access prevention, then remove allUsers and allAuthenticatedUsers.",
)
BUCKET_ACLS = Rule(
    "GCP-STO-002",
    "Storage bucket allows per-object access lists",
    "MEDIUM",
    "Storage",
    "Single objects can be made public without any change to the bucket's policy.",
    "Turn on uniform bucket-level access.",
)


def _buckets(gcp: GcpClient, _region: str) -> Iterator[Any]:
    for bucket in gcp.rows(BUCKETS, "items", project=gcp.account_id):
        name, settings = bucket["name"], bucket.get("iamConfiguration", {})
        where, kind = f"//storage.googleapis.com/{name}", "storage.googleapis.com/Bucket"
        if settings.get("publicAccessPrevention") != "enforced":
            try:
                policy = gcp.call(f"{BUCKETS}/{name}/iam", {"optionsRequestedPolicyVersion": 3})
            except GcpError:
                yield Unread((PUBLIC_BUCKET,))
                policy = {}
            roles = {row["role"] for row in policy.get("bindings", []) if PUBLIC_MEMBERS & set(row.get("members", []))}
            if roles:
                yield Hit(PUBLIC_BUCKET, where, name, kind, {"roles": sorted(roles)})
        if not settings.get("uniformBucketLevelAccess", {}).get("enabled"):
            yield Hit(BUCKET_ACLS, where, name, kind)


ADMIN_OPEN = Rule(
    "GCP-NET-001",
    "Firewall rule opens SSH or RDP to the internet",
    "HIGH",
    "Network",
    "Anyone can reach a remote administration port on instances this rule covers.",
    "Limit the source ranges, or use Identity-Aware Proxy for administration.",
)
ALL_OPEN = Rule(
    "GCP-NET-002",
    "Firewall rule opens every port to the internet",
    "CRITICAL",
    "Network",
    "Anyone can reach every port on instances this rule covers.",
    "Delete the rule and allow only the ports and sources the service needs.",
)


def _firewalls(gcp: GcpClient, _region: str) -> Iterator[Any]:
    for rule in gcp.rows(f"{COMPUTE}{gcp.account_id}/global/firewalls", "items"):
        if rule.get("disabled") or rule.get("direction") != "INGRESS":
            continue
        if not set(rule.get("sourceRanges", [])) & set(ANYWHERE):
            continue
        ports, everything = set(), False
        for allowed in rule.get("allowed", []):
            protocol = str(allowed["IPProtocol"]).lower()
            if protocol not in ("all", "tcp", "6"):
                continue
            for span in allowed.get("ports") or ["0-65535"]:
                low, _, high = span.partition("-")
                low, high = int(low), int(high or low)
                if low <= 1 and high == 65535:
                    everything = True
                ports.update(exposed_ports(low, high))
        if everything or ports:
            yield Hit(
                ALL_OPEN if everything else ADMIN_OPEN,
                f"//compute.googleapis.com/projects/{gcp.account_id}/global/firewalls/{rule['name']}",
                rule["name"],
                "compute.googleapis.com/Firewall",
                {"ports": "all" if everything else sorted(ports)},
            )


DEFAULT_IDENTITY = Rule(
    "GCP-VM-001",
    "Instance uses the default service account with full access",
    "MEDIUM",
    "Compute",
    "Code on this instance can use every role of the project's default service account.",
    "Attach a dedicated service account that has only the roles the workload needs.",
)


def _instances(gcp: GcpClient, _region: str) -> Iterator[Any]:
    default = f"{gcp.number}-compute@developer.gserviceaccount.com"
    try:
        for page in gcp.pages(f"{COMPUTE}{gcp.account_id}/aggregated/instances"):
            for zone, scoped in page.get("items", {}).items():
                for instance in scoped.get("instances", []):
                    if any(
                        row["email"] == default and _SCOPES[0] in row.get("scopes", [])
                        for row in instance.get("serviceAccounts", [])
                    ):
                        path = f"projects/{gcp.account_id}/{zone}/instances/{instance['name']}"
                        where = "//compute.googleapis.com/" + path
                        yield Hit(DEFAULT_IDENTITY, where, instance["name"], "compute.googleapis.com/Instance")
    except ServiceDisabled:
        return


PUBLIC_DATABASE = Rule(
    "GCP-SQL-001",
    "Cloud SQL accepts connections from any address",
    "CRITICAL",
    "Database",
    "The whole internet is an authorized network, so only the password protects the database.",
    "Remove 0.0.0.0/0 from the authorized networks and use the Cloud SQL Auth Proxy or a private address.",
)
PLAIN_DATABASE = Rule(
    "GCP-SQL-002",
    "Cloud SQL allows unencrypted connections",
    "MEDIUM",
    "Database",
    "This database has a public address, and clients may connect without TLS.",
    "Set the SSL mode to allow only encrypted connections.",
)


def _databases(gcp: GcpClient, _region: str) -> Iterator[Any]:
    for database in gcp.rows(f"{SQL}{gcp.account_id}/instances", "items"):
        address = database.get("settings", {}).get("ipConfiguration", {})
        if not address.get("ipv4Enabled"):
            continue
        name = database["name"]
        where = f"//cloudsql.googleapis.com/projects/{gcp.account_id}/instances/{name}"
        kind = "sqladmin.googleapis.com/Instance"
        if any(row.get("value") in ANYWHERE for row in address.get("authorizedNetworks", [])):
            yield Hit(PUBLIC_DATABASE, where, name, kind)
        encrypted = address.get("sslMode") in ("ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED")
        if not (encrypted or address.get("requireSsl")):
            yield Hit(PLAIN_DATABASE, where, name, kind)


CHECKS = (
    Check((PUBLIC_PROJECT, BASIC_ROLE, PERSONAL_OWNER), _project_policy),
    Check((OLD_KEYS,), _keys),
    Check((PUBLIC_BUCKET, BUCKET_ACLS), _buckets),
    Check((ADMIN_OPEN, ALL_OPEN), _firewalls),
    Check((DEFAULT_IDENTITY,), _instances),
    Check((PUBLIC_DATABASE, PLAIN_DATABASE), _databases),
)
