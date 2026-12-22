"""Provider-neutral cloud account references.

A native account ID is only unique inside its provider, so every account
comparison uses ``<provider>:<account id>``. A bare ID means Azure, which keeps
existing subscription IDs valid wherever a reference is accepted.

Any provider name is valid, because results can come from an outside collector.
OpenShield itself scans only the providers in ``SCANNED``.
"""

import re
import uuid

AZURE = "azure"
AWS = "aws"
GCP = "gcp"
SCANNED = (AZURE, AWS, GCP)
PROVIDER_PATTERN = r"[a-z][a-z0-9-]{1,31}"

_ACCOUNT_IDS = {
    AWS: re.compile(r"[0-9]{12}"),
    GCP: re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]"),
}
_ACCOUNT_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


def provider_label(provider: str) -> str:
    return {AZURE: "Azure", AWS: "AWS", GCP: "Google Cloud"}.get(provider, provider)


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
