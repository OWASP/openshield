"""Drift route: compare the two most recent scans to surface configuration changes."""

import logging
import os
from flask import Blueprint, g, jsonify

from api.access import AccountForbidden, assessment, forbidden_account, requested_accounts
from api.models.finding import DatabaseManager
from api.validation import VALIDATION_ERROR_MESSAGE, ValidationError
from openshield.accounts import AZURE

drift_bp = Blueprint("drift", __name__)
logger = logging.getLogger(__name__)


def _get_db() -> DatabaseManager:
    if "db" not in g:
        g.db = DatabaseManager(os.environ["DATABASE_URL"])
        g.db.connect()
    return g.db


def _event(row: dict, change: str, changed_at: str) -> dict:
    parts = (row["resource_id"] or "").split("/")
    return {
        "type": change,
        "severity": row["severity"],
        "provider": row["provider"],
        "subscription_id": row["subscription_id"],
        "scan_id": str(row["scan_id"]),
        "finding_id": row["id"],
        "resource_name": row["resource_name"],
        "resource_type": row["resource_type"],
        "resource_group": parts[4] if len(parts) > 4 else "",
        "field": "security_policy",
        "old_value": row["severity"] if change == "REMOVED" else None,
        "new_value": row["severity"] if change == "ADDED" else None,
        "changed_by": "azure-policy-scan" if row["provider"] == AZURE else f"{row['provider']}-scan",
        "changed_at": changed_at,
        "rule_violated": row["rule_id"],
    }


@drift_bp.get("/api/drift")
def get_drift():
    """Compare the two most recent completed scans of each account.

    ADDED   = (rule_id, resource_id) in the latest scan but not the previous one.
    REMOVED = (rule_id, resource_id) in the previous scan but not the latest one.

    Scans are only ever compared within one account. An account with fewer than
    two completed scans contributes no events.
    """
    try:
        import psycopg2.extras

        accounts = requested_accounts()
        db = _get_db()
        scans = db.get_latest_completed_scans(accounts, per_account=2)
        by_account: dict = {}
        for scan in scans:
            by_account.setdefault((scan["provider"], scan["subscription_id"].lower()), []).append(scan)
        pairs = [pair for pair in by_account.values() if len(pair) == 2]

        findings: dict = {}
        if pairs:
            with db._get_conn().cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    """
                    SELECT f.id, f.rule_id, f.resource_id, f.resource_name, f.resource_type,
                           f.category, f.severity, f.scan_id, s.provider, s.subscription_id
                    FROM findings f JOIN scans s ON s.scan_id = f.scan_id
                    WHERE f.scan_id = ANY(%s::uuid[])
                    ORDER BY f.rule_id, f.resource_id
                    """,
                    ([str(scan["scan_id"]) for pair in pairs for scan in pair],),
                )
                for row in cur.fetchall():
                    findings.setdefault(str(row["scan_id"]), {})[(row["rule_id"], row["resource_id"])] = row

        added, removed = [], []
        for latest, previous in pairs:
            now = findings.get(str(latest["scan_id"]), {})
            before = findings.get(str(previous["scan_id"]), {})
            changed_at = latest["started_at"].isoformat()
            added += [_event(row, "ADDED", changed_at) for key, row in now.items() if key not in before]
            removed += [_event(row, "REMOVED", changed_at) for key, row in before.items() if key not in now]

        events = sorted(added + removed, key=lambda event: event["changed_at"], reverse=True)
        for number, event in enumerate(events, start=1):
            event["id"] = number

        return jsonify(
            {
                "summary": {
                    "total": len(events),
                    "added": len(added),
                    "removed": len(removed),
                    "modified": 0,
                    "last_checked": scans[0]["started_at"].isoformat() if scans else None,
                    "accounts_compared": len(pairs),
                },
                "events": events,
                "assessments": [assessment(pair[0]) for pair in by_account.values()],
            }
        )

    except AccountForbidden:
        return forbidden_account()
    except ValidationError:
        return jsonify({"error": VALIDATION_ERROR_MESSAGE}), 400
    except Exception as exc:
        logger.error("Failed to compute drift: %s", exc)
        return jsonify({"error": "Failed to retrieve drift"}), 500
