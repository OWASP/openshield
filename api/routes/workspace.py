"""Workspace routes: the accounts a session may use and scan worker availability."""

import logging
import os

from flask import Blueprint, g, jsonify

from api.access import allowed_accounts, require_principal
from api.models.finding import DatabaseManager
from openshield.accounts import AWS, AZURE, GCP, account_ref

workspace_bp = Blueprint("workspace", __name__)
logger = logging.getLogger(__name__)

# The worker records a heartbeat on every poll (5 seconds by default).
WORKER_STALE_SECONDS = 60

_CAPABILITIES = {
    AZURE: ["scan", "findings", "compliance", "attack_paths", "investigate"],
    AWS: ["scan", "findings"],
    GCP: ["scan", "findings"],
}
# Results of every other provider are pushed by a collector; this API cannot start one.
_COLLECTED = ["findings"]


def _get_db() -> DatabaseManager:
    if "db" not in g:
        g.db = DatabaseManager()
        g.db.connect()
    return g.db


@workspace_bp.get("/api/accounts")
@require_principal()
def list_accounts():
    """List authorized accounts, including ones that have never been scanned."""
    try:
        scope = allowed_accounts()
        seen = {
            account_ref(row["provider"], row["subscription_id"]): row for row in _get_db().get_account_status(scope)
        }
        refs = set(seen) | set(scope or [])
        default = os.environ.get("AZURE_SUBSCRIPTION_ID", "").strip()
        if scope is None and default:
            refs.add(account_ref(AZURE, default))

        accounts = []
        for ref in sorted(refs):
            provider, _, account_id = ref.partition(":")
            row = seen.get(ref, {})
            accounts.append(
                {
                    "ref": ref,
                    "provider": provider,
                    "account_id": account_id,
                    "capabilities": _CAPABILITIES.get(provider, _COLLECTED),
                    "latest_scan_id": row.get("scan_id"),
                    "latest_status": row.get("status"),
                    "latest_error": row.get("error_message"),
                    "latest_started_at": row.get("started_at"),
                    "last_completed_at": row.get("last_completed_at"),
                }
            )
        return jsonify(
            {
                "accounts": accounts,
                "restricted": scope is not None,
                "role": g.user["role"],
                "subject": g.user["sub"],
            }
        )
    except Exception as exc:
        logger.error("Failed to list accounts: %s", exc)
        return jsonify({"error": "Failed to retrieve accounts"}), 500


@workspace_bp.get("/api/worker")
@require_principal()
def worker_status():
    """Report whether a scan worker can pick up a queued scan."""
    try:
        return jsonify(_get_db().get_scan_worker_status(WORKER_STALE_SECONDS))
    except Exception as exc:
        logger.error("Failed to read worker status: %s", exc)
        return jsonify({"error": "Failed to retrieve worker status"}), 500
