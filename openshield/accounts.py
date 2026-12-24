"""Provider-neutral cloud account references.

A native account ID is only unique inside its provider, so every account
comparison uses ``<provider>:<account id>``. A bare ID means Azure, which keeps
existing subscription IDs valid wherever a reference is accepted.

Any provider name is valid, because results can come from an outside collector.
Native Contabo scanning additionally requires a pinned, authorized customer.
"""

import os
import re
import uuid

AZURE = "azure"
AWS = "aws"
GCP = "gcp"
CONTABO = "contabo"
SCANNED = (AZURE, AWS, GCP)
AUTHORIZED_SUBSCRIPTIONS_ENV = "OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS"
AUTHORIZED_ACCOUNTS_ENV = "OPENSHIELD_AUTHORIZED_ACCOUNTS"
PROVIDER_PATTERN = r"[a-z][a-z0-9-]{1,31}"

_ACCOUNT_IDS = {
    AWS: re.compile(r"[0-9]{12}"),
    GCP: re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]"),
}
_ACCOUNT_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


def provider_label(provider: str) -> str:
    return {AZURE: "Azure", AWS: "AWS", GCP: "Google Cloud", CONTABO: "Contabo"}.get(provider, provider)


def configured_accounts(*settings: str) -> frozenset[str]:
    """Normalize deployment account lists without importing any web framework."""
    refs = set()
    for name in settings:
        for item in os.environ.get(name, "").split(","):
            ref = item.strip().lower()
            if ref:
                refs.add(ref if ":" in ref else account_ref(AZURE, ref))
    return frozenset(refs)


def deployment_accounts() -> frozenset[str] | None:
    """Return the allowlist shared by the API, worker and stdio tools, if configured."""
    return configured_accounts(AUTHORIZED_SUBSCRIPTIONS_ENV, AUTHORIZED_ACCOUNTS_ENV) or None


def contabo_customer() -> str | None:
    """Pin one native customer to the worker's identity. Other accounts remain import-only."""
    customer = os.environ.get("OPENSHIELD_CONTABO_CUSTOMER_ID", "").strip()
    approved = configured_accounts(AUTHORIZED_ACCOUNTS_ENV)
    if (
        re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,63}", customer)
        and customer.lower() != "current"
        and account_ref(CONTABO, customer) in approved
    ):
        return customer
    return None


def can_scan(provider: str, account_id: str) -> bool:
    if provider == CONTABO:
        customer = contabo_customer()
        return bool(customer and customer.lower() == account_id.lower())
    return provider in SCANNED


def inventory_mode(provider: str) -> bool:
    """Use the standalone read-only controls without changing existing installations."""
    selected = os.environ.get("OPENSHIELD_INVENTORY_PROVIDERS", "").lower().split(",")
    return provider == CONTABO or (provider in (AWS, GCP) and provider in {name.strip() for name in selected})


def account_ref(provider: str, account_id: str) -> str:
    return f"{provider}:{account_id}".lower()


def parse_account_ref(value: str) -> tuple[str, str]:
    """Return ``(provider, account_id)`` or raise ``ValueError``."""
    provider, separator, account_id = str(value).strip().lower().partition(":")
    if not separator:
        provider, account_id = AZURE, provider
    if not re.fullmatch(PROVIDER_PATTERN, provider):
        raise ValueError("Invalid provider")
    if provider == AZURE:
        if str(uuid.UUID(account_id)) != account_id:
            raise ValueError("Azure subscription IDs must use canonical UUID format")
    elif not _ACCOUNT_IDS.get(provider, _ACCOUNT_ID_RE).fullmatch(account_id):
        raise ValueError("Invalid account ID")
    return provider, account_id
