"""Provider-neutral cloud account references.

A native account ID is only unique inside its provider, so every account
comparison uses ``<provider>:<account id>``. A bare ID means Azure, which keeps
existing subscription IDs valid wherever a reference is accepted.
"""

import re
import uuid

AZURE = "azure"
CONTABO = "contabo"
PROVIDERS = (AZURE, CONTABO)

_ACCOUNT_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


def account_ref(provider: str, account_id: str) -> str:
    return f"{provider}:{account_id}".lower()


def parse_account_ref(value: str) -> tuple[str, str]:
    """Return ``(provider, account_id)`` or raise ``ValueError``."""
    provider, separator, account_id = str(value).strip().lower().partition(":")
    if not separator:
        provider, account_id = AZURE, provider
    if provider not in PROVIDERS:
        raise ValueError("Unsupported provider")
    if provider == AZURE:
        if str(uuid.UUID(account_id)) != account_id:
            raise ValueError("Azure subscription IDs must use canonical UUID format")
    elif not _ACCOUNT_ID_RE.fullmatch(account_id):
        raise ValueError("Invalid account ID")
    return provider, account_id
