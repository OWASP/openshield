"""Which cloud accounts the current request may read or change.

This is the only place that decides account authorization. The answer comes from
the verified token and the deployment configuration, never from a query string
or body, and routes pass it into SQL so lists, details, counts, exports and
writes all apply the same boundary.

* A token carrying a ``subscription_id`` or ``accounts`` claim may use only
  those accounts, further limited by the deployment allowlist.
* A token without an account claim gets the deployment allowlist, provided its
  tenant is the deployment's own. OIDC tokens fail closed when that cannot be
  established.
* With no claim, allowlist or tenant configured, a shared-secret deployment
  stays unrestricted. ``create_app`` warns about that configuration.
"""

import logging
import os
from functools import wraps
from typing import Iterable, List, Optional

from flask import g, jsonify, request

from api.auth import AUTH_MODE_OIDC
from api.validation import ValidationError
from openshield.accounts import AZURE, account_ref, parse_account_ref

logger = logging.getLogger(__name__)

AUTHORIZED_SUBSCRIPTIONS_ENV = "OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS"
AUTHORIZED_ACCOUNTS_ENV = "OPENSHIELD_AUTHORIZED_ACCOUNTS"
PUBLIC_DEMO_ACCOUNTS_ENV = "OPENSHIELD_PUBLIC_DEMO_ACCOUNTS"


class AccountForbidden(Exception):
    """The caller named an account outside its verified scope."""


def _csv(name: str) -> List[str]:
    return [value.strip().lower() for value in os.environ.get(name, "").split(",") if value.strip()]


def _refs(values: Iterable[str]) -> frozenset:
    return frozenset(value if ":" in value else account_ref(AZURE, value) for value in values)


def deployment_accounts() -> Optional[frozenset]:
    """Return the configured allowlist, or None when the deployment sets none."""
    values = _csv(AUTHORIZED_SUBSCRIPTIONS_ENV) + _csv(AUTHORIZED_ACCOUNTS_ENV)
    return _refs(values) if values else None


def _tenant_is_trusted(principal: dict) -> bool:
    tenant = (principal.get("tenant") or "").lower()
    configured = (os.environ.get("OPENSHIELD_TENANT_ID") or os.environ.get("AZURE_TENANT_ID") or "").strip().lower()
    if configured:
        # Shared-secret service tokens predate the tenant claim, so only a
        # tenant that contradicts the deployment is refused for them.
        return tenant == configured or (not tenant and principal.get("auth_mode") != AUTH_MODE_OIDC)
    if principal.get("auth_mode") != AUTH_MODE_OIDC:
        return True
    return bool(tenant) and _csv("OIDC_ALLOWED_TENANTS") == [tenant]


def covers_deployment() -> bool:
    """Whether the caller may see every account, and so may change what applies to all of them."""
    scope = allowed_accounts()
    if scope is None:
        return True
    allowlist = deployment_accounts()
    return allowlist is not None and allowlist <= set(scope)


def allowed_accounts() -> Optional[List[str]]:
    """Return sorted account references for this request, or None if unrestricted."""
    allowlist = deployment_accounts()
    principal = getattr(g, "user", None)
    if principal is None:
        # Only reachable for anonymous reads in public demo mode.
        demo = _csv(PUBLIC_DEMO_ACCOUNTS_ENV)
        if demo:
            demo = _refs(demo)
            return sorted(demo if allowlist is None else demo & allowlist)
        return None if allowlist is None else sorted(allowlist)

    claimed = principal.get("accounts")
    if claimed is not None:
        return sorted(claimed if allowlist is None else claimed & allowlist)
    if not _tenant_is_trusted(principal):
        return []
    return None if allowlist is None else sorted(allowlist)


def is_allowed(provider: str, account_id: str) -> bool:
    accounts = allowed_accounts()
    return accounts is None or account_ref(provider, account_id) in accounts


def requested_accounts(*, use_default: bool = False) -> Optional[List[str]]:
    """Narrow the caller's scope to ``?account=`` or ``?subscription_id=``.

    ``use_default`` keeps the documented AZURE_SUBSCRIPTION_ID fallback of the
    score and compliance endpoints. A caller who cannot read that default gets
    their own accounts rather than an error about one they never named.
    """
    if "account" in request.args and "subscription_id" in request.args:
        raise ValidationError("send either account or subscription_id")
    value = request.args.get("account") or request.args.get("subscription_id")
    if value:
        try:
            if "subscription_id" in request.args and ":" in value:
                raise ValueError("subscription_id takes an Azure subscription ID")
            provider, account_id = parse_account_ref(value)
        except ValueError as exc:
            raise ValidationError("account is invalid") from exc
        if not is_allowed(provider, account_id):
            raise AccountForbidden
        return [account_ref(provider, account_id)]

    default = os.environ.get("AZURE_SUBSCRIPTION_ID", "").strip() if use_default else ""
    if default and is_allowed(AZURE, default):
        return [account_ref(AZURE, default)]
    return allowed_accounts()


def assessment(scan: dict) -> dict:
    """Name the account and scan a posture value was computed from."""
    return {
        "provider": scan["provider"],
        "subscription_id": scan["subscription_id"],
        "scan_id": str(scan["scan_id"]),
        "started_at": scan["started_at"].isoformat(),
        "completed_at": scan["completed_at"].isoformat() if scan["completed_at"] else None,
    }


def forbidden_account():
    return jsonify({"error": "This session is not authorized for that account"}), 403


def require_principal(*roles: str):
    """Require a verified identity even when public demo reads are enabled."""

    def decorate(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            principal = getattr(g, "user", None)
            if principal is None:
                return jsonify({"error": "Sign in to use this endpoint"}), 401
            if roles and principal["role"] not in roles:
                logger.warning("%s refused for role %s", request.path, principal["role"])
                return jsonify({"error": "This role cannot perform this action"}), 403
            return view(*args, **kwargs)

        return wrapped

    return decorate
