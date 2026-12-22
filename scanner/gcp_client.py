"""Stream Google Cloud Asset Inventory and direct project IAM policy metadata."""

import re
from collections.abc import Iterator
from typing import Any

from scanner.cloud import (
    AuthenticationFailed,
    InvalidConfiguration,
    Inventory,
    Row,
    ScopeUnavailable,
    Ingress,
    Readers,
    Unavailable,
    boolean,
    identifier,
    rows,
    unrestricted,
)

PROJECT_IAM = "cloudresourcemanager.googleapis.com/ProjectIamPolicy"
PROJECT_ID = re.compile(r"(?:[a-z][a-z0-9-]{4,28}[a-z0-9]|[0-9]+)")

MANAGER = "https://cloudresourcemanager.googleapis.com/v3/projects"
ASSETS = "https://cloudasset.googleapis.com/v1/projects"
LIMITS = (
    "One project. Asset Inventory covers supported types at its recorded snapshot time and may lag live changes.",
    "IAM evaluates direct project bindings. Bucket checks describe local settings, not inherited access.",
    "Secret rotation checks notification configuration only.",
)


def connect() -> "GoogleCloud":
    import google.auth
    from google.auth.exceptions import GoogleAuthError
    from google.auth.transport.requests import AuthorizedSession, Request

    try:
        credentials, default = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
        credentials.refresh(Request())
    except GoogleAuthError as exc:
        raise AuthenticationFailed from exc
    return GoogleCloud(AuthorizedSession(credentials), default)


class GoogleCloud:
    def __init__(self, session: Any, default: str | None) -> None:
        self.session = session
        self.default = default

    def _request(self, method: str, url: str, **kwargs: Any) -> Row:
        response = self.session.request(method, url, timeout=(5, 30), allow_redirects=False, **kwargs)
        if response.status_code == 401:
            raise AuthenticationFailed
        if response.status_code != 200:
            raise RuntimeError("Google API unavailable")
        body = response.json()
        if not isinstance(body, dict) or "error" in body:
            raise ValueError("Invalid response")
        return body

    def _pages(self, url: str, **params: Any) -> Iterator[Row]:
        seen = set()
        while True:
            page = self._request("GET", url, params=params.copy())
            yield page
            token = page.get("nextPageToken", "")
            if token == "":
                return
            if identifier(token) in seen:
                raise ValueError("Repeated page token")
            seen.add(token)
            params["pageToken"] = token

    def projects(self) -> Iterator[str]:
        for page in self._pages(MANAGER + ":search", query="state:ACTIVE"):
            for project in rows(page.get("projects", [])):
                if project["state"] == "ACTIVE":
                    yield identifier(project["projectId"])

    def _policy(self, project: str) -> Iterator[tuple[str, Row]]:
        # Resource Manager's read-only getIamPolicy operation uses HTTP POST.
        policy = self._request(
            "POST", f"{MANAGER}/{project}:getIamPolicy", json={"options": {"requestedPolicyVersion": 3}}
        )
        yield project, policy

    def project_name(self, project: str) -> str:
        if not project or not PROJECT_ID.fullmatch(project):
            raise InvalidConfiguration
        try:
            details = self._request("GET", f"{MANAGER}/{project}")
            project_name = identifier(details["name"])
            if (
                details["state"] != "ACTIVE"
                or not re.fullmatch(r"projects/[0-9]+", project_name)
                or project not in (details["projectId"], project_name.split("/")[1])
            ):
                raise ScopeUnavailable
        except AuthenticationFailed:
            raise
        except Exception as exc:
            raise ScopeUnavailable from exc
        return project_name

    def inventory(self, project_id: str | None) -> Inventory:
        project = project_id if project_id is not None else self.default
        if not project:
            raise InvalidConfiguration
        project_name = self.project_name(project)
        scope = f"gcp://projects/{project}"
        inventory = Inventory("gcp", scope, READERS, LIMITS)
        timestamp = None
        kinds = inventory.readers.keys() - {PROJECT_IAM}
        try:
            for page in self._pages(f"{ASSETS}/{project}/assets", contentType="RESOURCE", pageSize=500):
                stamp = identifier(page["readTime"])
                if timestamp is None:
                    timestamp = stamp
                if stamp != timestamp:
                    raise ValueError("Snapshot changed during pagination")
                for asset in rows(page.get("assets", [])):
                    kind = identifier(asset["assetType"])
                    name = identifier(asset["name"])
                    if not name.startswith("//") or project_name not in rows(asset["ancestors"]):
                        raise ValueError("Invalid asset name")
                    data = asset.get("resource", {}).get("data") if kind in kinds else {}
                    if not isinstance(data, dict) or (kind in kinds and not data):
                        inventory.unavailable(name, kind, "EVIDENCE_UNAVAILABLE")
                        continue
                    inventory.record(scope, kind, name.removeprefix("//"), data)
        except AuthenticationFailed:
            if timestamp is None:
                raise
            inventory.unavailable(scope, "cloudasset/assets", "AUTHENTICATION_FAILED")
            for kind in sorted(kinds):
                inventory.unavailable(scope, kind)
        except Exception:
            inventory.unavailable(scope, "cloudasset/assets")
            for kind in sorted(kinds):
                inventory.unavailable(scope, kind)
        else:
            for kind in sorted(kinds - inventory.attempted):
                inventory.collect(scope, kind, ())
        inventory.collect(scope, PROJECT_IAM, self._policy(project))
        inventory.coverage["read_time"] = timestamp
        return inventory


def ingress(firewall: Row) -> list[Ingress] | Unavailable:
    if boolean(firewall.get("disabled", False)) or firewall["direction"] == "EGRESS" or firewall.get("denied"):
        return Unavailable.NOT_APPLICABLE
    if firewall["direction"] != "INGRESS":
        raise ValueError("Unknown direction")
    sources = rows(firewall.get("sourceRanges", []))
    if not sources and not (firewall.get("sourceTags") or firewall.get("sourceServiceAccounts")):
        # VPC ingress defaults to all IPv4 addresses only if no source selector was supplied.
        sources = ["0.0.0.0/0"]
    return [
        Ingress(identifier(item["IPProtocol"]), sources, rows(item.get("ports", ["*"])))
        for item in rows(firewall["allowed"])
    ]


def database_tls(instance: Row) -> bool:
    ip = instance["settings"]["ipConfiguration"]
    mode = ip.get("sslMode")
    if mode is None:
        return boolean(ip["requireSsl"])
    return {
        "ENCRYPTED_ONLY": True,
        "TRUSTED_CLIENT_CERTIFICATE_REQUIRED": True,
        "ALLOW_UNENCRYPTED_AND_ENCRYPTED": False,
    }[mode]


def flow_logs(subnet: Row) -> bool | Unavailable:
    if subnet.get("purpose", "PRIVATE") != "PRIVATE":
        return Unavailable.NOT_APPLICABLE
    if "logConfig" in subnet:
        return boolean(subnet["logConfig"]["enable"])
    return boolean(subnet["enableFlowLogs"])


def key_rotation(key: Row) -> bool | Unavailable:
    if key["purpose"] != "ENCRYPT_DECRYPT" or key.get("importOnly"):
        return Unavailable.NOT_APPLICABLE
    return bool(key.get("rotationPeriod") and key.get("nextRotationTime"))


def public_binding(policy: Row) -> bool:
    return any({"allUsers", "allAuthenticatedUsers"}.intersection(rows(b["members"])) for b in rows(policy["bindings"]))


def api_unrestricted(cluster: Row) -> bool:
    endpoints = cluster.get("controlPlaneEndpointsConfig", {}).get("ipEndpointsConfig")
    if endpoints is not None:
        if not boolean(endpoints["enabled"]) or not boolean(endpoints["enablePublicEndpoint"]):
            return False
        networks = endpoints["authorizedNetworksConfig"]
    else:
        if boolean(cluster["privateClusterConfig"]["enablePrivateEndpoint"]):
            return False
        networks = cluster["masterAuthorizedNetworksConfig"]
    if not boolean(networks.get("enabled", False)):
        return True
    return unrestricted(block["cidrBlock"] for block in rows(networks.get("cidrBlocks", [])))


READERS: Readers = {
    PROJECT_IAM: {"public_binding": public_binding},
    "iam.googleapis.com/ServiceAccountKey": {
        "user_key": lambda key: (
            Unavailable.NOT_APPLICABLE
            if boolean(key.get("disabled", False))
            else {"USER_MANAGED": True, "SYSTEM_MANAGED": False}[key["keyType"]]
        )
    },
    "compute.googleapis.com/Firewall": {"ingress": ingress},
    "compute.googleapis.com/Instance": {"forwarding": lambda vm: boolean(vm["canIpForward"])},
    "compute.googleapis.com/Subnetwork": {"flow_logs": flow_logs},
    "storage.googleapis.com/Bucket": {
        "uniform_access": lambda bucket: bucket["iamConfiguration"]["uniformBucketLevelAccess"]["enabled"],
        "prevention_enforced": lambda bucket: {"enforced": True, "inherited": False}[
            bucket["iamConfiguration"]["publicAccessPrevention"]
        ],
        "versioning": lambda bucket: bucket.get("versioning", {}).get("enabled", False),
    },
    "sqladmin.googleapis.com/Instance": {
        "automatic_backups": lambda db: (
            Unavailable.NOT_APPLICABLE
            if db.get("instanceType") == "READ_REPLICA_INSTANCE"
            else db["settings"]["backupConfiguration"]["enabled"]
        ),
        "database_public": lambda db: boolean(db["settings"]["ipConfiguration"]["ipv4Enabled"]),
        "database_tls": database_tls,
    },
    "container.googleapis.com/Cluster": {
        "legacy_abac": lambda cluster: cluster["legacyAbac"].get("enabled", False),
        "api_unrestricted": api_unrestricted,
    },
    "cloudkms.googleapis.com/CryptoKey": {"key_rotation": key_rotation},
    "secretmanager.googleapis.com/Secret": {
        "secret_schedule": lambda secret: bool(secret.get("rotation", {}).get("rotationPeriod"))
    },
}
