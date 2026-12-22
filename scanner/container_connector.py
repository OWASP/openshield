"""Read, judge and change the anonymous access setting of one Azure blob container.

Reading and writing are separate classes with separate credentials. Neither
retries on its own: the caller records every attempt, so a retry hidden inside
the SDK would make that record wrong.
"""

import os
import re
import shlex
from typing import Any, Dict, NamedTuple, Optional

from azure.core.exceptions import ClientAuthenticationError, HttpResponseError, ResourceNotFoundError
from azure.identity import ClientSecretCredential, DefaultAzureCredential, ManagedIdentityCredential
from azure.mgmt.monitor import MonitorManagementClient
from azure.mgmt.storage import StorageManagementClient

from scanner.azure_client import enum_str
from scanner.evaluation import MISSING_PROPERTIES, EvaluationStatus

SET_PRIVATE = "azure.blob_container.set_private"
BLOCK_S3 = "aws.s3_bucket.block_public_access"
PREVENT_GCS = "gcp.storage_bucket.prevent_public_access"
# The identity each provider's changes use. Without it, that provider stays read-only.
AWS_REMEDIATION_ROLE_ENV = "OPENSHIELD_AWS_REMEDIATION_ROLE_NAME"
GCP_REMEDIATION_ENV = "OPENSHIELD_GCP_REMEDIATION_CREDENTIALS"
_IDENTITY_ENV = {
    "azure": "OPENSHIELD_REMEDIATION_CLIENT_ID",
    "aws": AWS_REMEDIATION_ROLE_ENV,
    "gcp": GCP_REMEDIATION_ENV,
}
# The only operations the worker may apply. Adding one is a reviewed code
# change with its own connector and tests, never configuration.
APPLY_ALLOWLIST = frozenset({SET_PRIVATE, BLOCK_S3, PREVENT_GCS})
RESOURCE_TYPE = "Microsoft.Storage/storageAccounts/blobServices/containers"
ANONYMOUS_LEVELS = ("Blob", "Container")

# A step makes one or two calls, so these keep it well inside the worker lease.
_TIMEOUTS = {"connection_timeout": 10, "read_timeout": 30, "retry_total": 0}

_CONTAINER_ID = re.compile(
    r"/subscriptions/(?P<subscription>[0-9a-f-]{36})"
    r"/resourceGroups/(?P<group>[-\w.()]{0,89}[-\w()])"
    r"/providers/Microsoft\.Storage/storageAccounts/(?P<account>[a-z0-9]{3,24})"
    r"/blobServices/default/containers/(?P<container>\$root|\$web|[a-z0-9](?:-?[a-z0-9]){2,62})",
    re.IGNORECASE | re.ASCII,
)


class ContainerRef(NamedTuple):
    subscription: str
    group: str
    account: str
    container: str

    @property
    def account_resource_id(self) -> str:
        return (
            f"/subscriptions/{self.subscription}/resourceGroups/{self.group}"
            f"/providers/Microsoft.Storage/storageAccounts/{self.account}"
        )

    @property
    def resource_id(self) -> str:
        return f"{self.account_resource_id}/blobServices/default/containers/{self.container}"


def parse_container_id(resource_id: str) -> ContainerRef:
    """Return the parts of one container's ARM ID, or raise ``ValueError``."""
    match = _CONTAINER_ID.fullmatch((resource_id or "").strip())
    if match is None or len(match["container"]) > 63:
        raise ValueError("not a blob container resource ID")
    return ContainerRef(
        match["subscription"].lower(), match["group"], match["account"].lower(), match["container"].lower()
    )


class ReadFailed(Exception):
    """A read that returned no evidence. ``code`` is stored and shown to operators."""

    def __init__(self, code: str, *, transient: bool = False, retry_after: Optional[int] = None) -> None:
        super().__init__(code)
        self.code = code
        self.transient = transient
        self.retry_after = retry_after


class WriteRejected(Exception):
    """The provider answered and did not make the change."""

    def __init__(self, code: str, *, retry_after: Optional[int] = None) -> None:
        super().__init__(code)
        self.code = code
        self.retry_after = retry_after


class WriteUncertain(Exception):
    """No usable answer arrived, so the change may or may not have been made."""


def _retry_after(exc: HttpResponseError) -> Optional[int]:
    value = (getattr(exc.response, "headers", None) or {}).get("Retry-After", "")
    return int(value) if value.isdigit() else None


def _read(call: Any) -> Any:
    try:
        return call()
    except ResourceNotFoundError as exc:
        raise ReadFailed("not_found") from exc
    except ClientAuthenticationError as exc:
        raise ReadFailed("permission_denied") from exc
    except HttpResponseError as exc:
        if exc.status_code in (401, 403):
            raise ReadFailed("permission_denied") from exc
        if exc.status_code == 429:
            raise ReadFailed("rate_limited", transient=True, retry_after=_retry_after(exc)) from exc
        if exc.status_code == 408 or (exc.status_code or 500) >= 500:
            raise ReadFailed("provider_unavailable", transient=True) from exc
        raise ReadFailed("unsupported") from exc
    except Exception as exc:
        raise ReadFailed("provider_unavailable", transient=True) from exc


class AzureContainerReader:
    """The permitted read operations for one container and its storage account."""

    def __init__(self, ref: ContainerRef, credential: Any = None) -> None:
        self._ref = ref
        self._credential = credential or DefaultAzureCredential()
        self._storage = StorageManagementClient(self._credential, ref.subscription, **_TIMEOUTS)

    def read_container(self) -> Dict[str, Any]:
        ref = self._ref
        item = _read(lambda: self._storage.blob_containers.get(ref.group, ref.account, ref.container))
        modified = item.last_modified_time
        return {
            "public_access": enum_str(item.public_access) or None,
            "etag": item.etag,
            "last_modified": modified.isoformat() if modified else None,
            "has_legal_hold": item.has_legal_hold,
            "has_immutability_policy": item.has_immutability_policy,
        }

    def read_storage_account(self) -> Dict[str, Any]:
        ref = self._ref
        item = _read(lambda: self._storage.storage_accounts.get_properties(ref.group, ref.account))
        rules = item.network_rule_set
        tags = {key.lower(): value for key, value in (item.tags or {}).items()}
        return {
            "allow_blob_public_access": item.allow_blob_public_access,
            "public_network_access": enum_str(item.public_network_access) or None,
            "network_default_action": enum_str(rules.default_action) if rules else None,
            "owner_tag": tags.get("owner"),
        }

    def read_blob_access_logging(self) -> Dict[str, Any]:
        client = MonitorManagementClient(self._credential, self._ref.subscription, **_TIMEOUTS)
        uri = f"{self._ref.account_resource_id}/blobServices/default"
        settings = _read(lambda: list(client.diagnostic_settings.list(uri)))
        enabled = any(
            log.enabled
            and (log.category == "StorageRead" or getattr(log, "category_group", None) in ("allLogs", "audit"))
            for setting in settings
            for log in (setting.logs or [])
        )
        return {"read_logging_enabled": enabled}


def remediation_credential() -> Any:
    """The identity used for changes. It never falls back to the scanner's identity."""
    client_id = os.environ.get("OPENSHIELD_REMEDIATION_CLIENT_ID", "").strip()
    if not client_id:
        raise WriteRejected("apply_disabled")
    secret = os.environ.get("OPENSHIELD_REMEDIATION_CLIENT_SECRET", "")
    if secret:
        return ClientSecretCredential(os.environ.get("AZURE_TENANT_ID", ""), client_id, secret)
    return ManagedIdentityCredential(client_id=client_id)


def apply_enabled(provider: str = "azure") -> bool:
    """Whether this deployment may change settings of ``provider``. Off unless configured."""
    return os.environ.get("OPENSHIELD_APPLY_CHANGES", "").strip().lower() == "true" and bool(
        os.environ.get(_IDENTITY_ENV.get(provider, ""), "").strip()
    )


class AzureContainerWriter:
    """One operation: turn anonymous access off on one container."""

    def __init__(self, ref: ContainerRef, credential: Any = None) -> None:
        self._ref = ref
        self._storage = StorageManagementClient(credential or remediation_credential(), ref.subscription, **_TIMEOUTS)

    def set_private(self) -> None:
        ref = self._ref
        # A PATCH with only this property leaves every other setting alone.
        change = self._storage.blob_containers.models.BlobContainer(public_access="None")
        try:
            self._storage.blob_containers.update(ref.group, ref.account, ref.container, change)
        except ClientAuthenticationError as exc:
            raise WriteRejected("permission_denied") from exc
        except HttpResponseError as exc:
            if exc.status_code in (401, 403):
                raise WriteRejected("permission_denied") from exc
            if exc.status_code == 429:
                raise WriteRejected("rate_limited", retry_after=_retry_after(exc)) from exc
            if exc.status_code and 400 <= exc.status_code < 500 and exc.status_code != 408:
                raise WriteRejected("provider_rejected") from exc
            raise WriteUncertain from exc
        except Exception as exc:
            # The request may have left before the connection failed.
            raise WriteUncertain from exc


# What an investigation can do for each provider. ``bucket_connectors`` adds AWS
# and Google Cloud. Anything missing is refused, not attempted.
CONNECTORS = {"azure": {"parse": parse_container_id, "reader": AzureContainerReader, "writer": AzureContainerWriter}}

EVIDENCE_LIMITS = {
    "read_container": "Configuration only. No anonymous request was made.",
    "read_storage_account": "Configuration only. Firewall rules and private endpoints were not tested from outside.",
    "read_blob_access_logging": "Shows whether read logging is on. The logs themselves were not read.",
}


def judge_container(container: Dict[str, Any]) -> Dict[str, Any]:
    """The original check. Verification runs this same function on fresh evidence."""
    level = container.get("public_access")
    if level == "None":
        return {"status": EvaluationStatus.PASS, "message": "Anonymous access is off on this container."}
    if level in ANONYMOUS_LEVELS:
        allowed = "read blobs and list them" if level == "Container" else "read blobs by name"
        return {
            "status": EvaluationStatus.FAIL,
            "message": f"The container is configured to let anonymous callers {allowed}.",
        }
    return {
        "status": EvaluationStatus.UNKNOWN,
        "reason_code": MISSING_PROPERTIES,
        "message": "Azure did not report a recognised access level for this container.",
    }


def describe_exposure(account: Optional[Dict[str, Any]]) -> str:
    """What the account settings add. Never a claim that the container is reachable."""
    if account is None:
        return "The storage account settings could not be read, so they may allow or block anonymous access."
    if account.get("allow_blob_public_access") is False:
        return "The storage account currently blocks anonymous access, so the container setting has no effect today."
    if account.get("public_network_access") == "Disabled" or account.get("network_default_action") == "Deny":
        return "The storage account limits network access. Whether an anonymous caller can connect was not tested."
    return "No setting that was read blocks anonymous access. An actual anonymous request was not tested."


def build_proposal(
    ref: ContainerRef,
    container: Dict[str, Any],
    account: Optional[Dict[str, Any]],
    logging: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    level = container["public_access"]
    unknowns = ["OpenShield does not know which applications or people read this container anonymously."]
    if logging is None:
        unknowns.append("Whether read logging is on could not be determined.")
    elif logging["read_logging_enabled"]:
        unknowns.append("Read logging is on. Check the StorageRead logs for anonymous requests before approving.")
    else:
        unknowns.append("Read logging is off, so past anonymous readers cannot be identified from logs.")
    owner = (account or {}).get("owner_tag")
    unknowns.append(
        f"The storage account's owner tag is {owner!r}. It was not confirmed." if owner else "No owner is recorded."
    )
    return {
        "operation": SET_PRIVATE,
        "target": {"provider": "azure", "resource_id": ref.resource_id, **ref._asdict()},
        "observed": {"public_access": level},
        "intended": {"public_access": "None"},
        "precondition": {"public_access": level, "etag": container["etag"]},
        "impact": [
            "Anonymous requests to blobs in this container will fail."
            + (" Anonymous listing will fail too." if level == "Container" else ""),
            "Requests that use Microsoft Entra ID, an account key or a SAS token are not affected.",
            describe_exposure(account),
        ],
        "unknowns": unknowns,
        "recovery": [
            "Blobs and their data are not changed.",
            "If a reader breaks, prefer giving it Microsoft Entra ID or SAS access.",
            f"Restoring the {level} level would make the data anonymous again. OpenShield does not do this. "
            "It needs its own review and approval.",
        ],
        "manual_command": " ".join(
            shlex.quote(part)
            for part in (
                *("az", "storage", "container-rm", "update", "--subscription", ref.subscription),
                *("--resource-group", ref.group, "--storage-account", ref.account),
                *("--name", ref.container, "--public-access", "off"),
            )
        ),
    }
