"""Resources route: derive unique Azure resources from the latest scan's findings."""

import logging
import os
from flask import Blueprint, g, jsonify

from api.access import AccountForbidden, assessment, forbidden_account, requested_accounts
from api.models.finding import DatabaseManager
from api.validation import VALIDATION_ERROR_MESSAGE, ValidationError
from openshield.severity import LEVELS, severity_from_rank, severity_rank_sql

resources_bp = Blueprint("resources", __name__)
logger = logging.getLogger(__name__)


def _get_db() -> DatabaseManager:
    if "db" not in g:
        g.db = DatabaseManager(os.environ["DATABASE_URL"])
        g.db.connect()
    return g.db


def _resource_group(resource_id: str) -> str:
    """Extract the resource group from an ARM path; other providers have none."""
    parts = (resource_id or "").split("/")
    return parts[4] if len(parts) > 4 else ""


@resources_bp.get("/api/resources")
def get_resources():
    """Return unique resources from each account's latest completed scan.

    Groups findings by account and resource_id, and surfaces the highest-severity
    finding per resource as its risk level. A clean scan is the current inventory,
    so a remediated resource stops being reported.
    """
    try:
        import psycopg2.extras

        accounts = requested_accounts()
        db = _get_db()
        scans = db.get_latest_completed_scans(accounts)
        if not scans:
            return jsonify(
                {
                    "summary": {"total": 0, "by_category": {}, "by_risk_level": {}, "last_scan_at": None},
                    "resources": [],
                    "assessments": [],
                }
            )

        with db._get_conn().cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            rank_expression = severity_rank_sql("severity")
            cur.execute(
                f"""
                SELECT
                    s.provider,
                    s.subscription_id,
                    resource_id,
                    resource_name,
                    resource_type,
                    category,
                    COUNT(*) AS finding_count,
                    MIN(detected_at) AS discovered_at,
                    MAX({rank_expression}) AS risk_rank
                FROM findings f JOIN scans s ON s.scan_id = f.scan_id
                WHERE f.scan_id = ANY(%s::uuid[])
                GROUP BY s.provider, s.subscription_id, resource_id, resource_name, resource_type, category
                ORDER BY risk_rank DESC, resource_name
                """,  # nosec B608 - expression is generated from the repository-owned contract
                ([str(scan["scan_id"]) for scan in scans],),
            )
            rows = cur.fetchall()

        by_category: dict = {}
        by_risk_level: dict = {level.id: 0 for level in LEVELS}
        by_risk_level["NONE"] = 0
        resources = []

        for row in rows:
            risk = severity_from_rank(row["risk_rank"])
            detected = row["discovered_at"]
            discovered_at = detected.isoformat() if hasattr(detected, "isoformat") else str(detected)

            resources.append(
                {
                    "id": row["resource_id"],
                    "name": row["resource_name"],
                    "type": row["resource_type"],
                    "category": row["category"],
                    "resource_group": _resource_group(row["resource_id"]),
                    "provider": row["provider"],
                    "subscription_id": row["subscription_id"],
                    "finding_count": row["finding_count"],
                    "location": "",
                    "risk": risk,
                    "discovered_at": discovered_at,
                    "config": {},
                }
            )

            by_category[row["category"]] = by_category.get(row["category"], 0) + 1
            by_risk_level[risk] = by_risk_level.get(risk, 0) + 1

        return jsonify(
            {
                "summary": {
                    "total": len(resources),
                    "by_category": by_category,
                    "by_risk_level": by_risk_level,
                    "last_scan_at": scans[0]["started_at"].isoformat(),
                },
                "resources": resources,
                "assessments": [assessment(scan) for scan in scans],
            }
        )

    except AccountForbidden:
        return forbidden_account()
    except ValidationError:
        return jsonify({"error": VALIDATION_ERROR_MESSAGE}), 400
    except Exception as exc:
        logger.error("Failed to build resources: %s", exc)
        return jsonify({"error": "Failed to retrieve resources"}), 500
