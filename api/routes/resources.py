"""Resources route: derive unique Azure resources from the latest scan's findings."""

import logging
import os
from flask import Blueprint, g, jsonify, request

from api.models.finding import DatabaseManager
from api.validation import VALIDATION_ERROR_MESSAGE, ValidationError, uuid_string
from openshield.severity import LEVELS, severity_from_rank, severity_rank_sql

resources_bp = Blueprint("resources", __name__)
logger = logging.getLogger(__name__)


def _get_db() -> DatabaseManager:
    if "db" not in g:
        g.db = DatabaseManager(os.environ["DATABASE_URL"])
        g.db.connect()
    return g.db


def _parse_resource_id(resource_id: str):
    """Extract subscription_id and resource_group from an ARM resource path."""
    parts = (resource_id or "").split("/")
    subscription_id = parts[2] if len(parts) > 2 else ""
    resource_group = parts[4] if len(parts) > 4 else ""
    return subscription_id, resource_group


@resources_bp.get("/api/resources")
def get_resources():
    """Return unique Azure resources derived from the most recent scan's findings.

    Groups findings by resource_id and surfaces the highest-severity finding per
    resource as the resource's risk level. The scan is the latest completed one,
    including a scan that found nothing, so a remediated resource stops being
    reported rather than persisting from an older scan.

    Accepts the same optional ``?subscription_id=`` as GET /api/score. A shared
    database holds scans for more than one subscription, so without it this
    inventory can describe whichever subscription scanned most recently rather
    than the one being asked about.
    """
    try:
        import psycopg2.extras

        # Same scoping contract as GET /api/score and GET /api/compliance/<framework>:
        # explicit query parameter first, then this deployment's configured default.
        subscription_id = request.args.get("subscription_id") or os.environ.get("AZURE_SUBSCRIPTION_ID")
        if subscription_id:
            subscription_id = uuid_string(subscription_id, "subscription_id")

        db = _get_db()
        conn = db._get_conn()

        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            # Get the most recent scan metadata
            if subscription_id:
                cur.execute(
                    "SELECT scan_id, started_at FROM scans "
                    "WHERE status = 'completed' AND subscription_id = %s "
                    "ORDER BY started_at DESC LIMIT 1",
                    (subscription_id,),
                )
            else:
                cur.execute(
                    "SELECT scan_id, started_at FROM scans WHERE status = 'completed' ORDER BY started_at DESC LIMIT 1"
                )
            latest_scan = cur.fetchone()
            if not latest_scan:
                return jsonify(
                    {
                        "summary": {"total": 0, "by_category": {}, "by_risk_level": {}, "last_scan_at": None},
                        "resources": [],
                    }
                )

            rank_expression = severity_rank_sql("severity")
            cur.execute(
                f"""
                SELECT
                    resource_id,
                    resource_name,
                    resource_type,
                    category,
                    MIN(detected_at) AS discovered_at,
                    MAX({rank_expression}) AS risk_rank
                FROM findings
                WHERE scan_id = %s
                GROUP BY resource_id, resource_name, resource_type, category
                ORDER BY risk_rank DESC, resource_name
                """,  # nosec B608 - expression is generated from the repository-owned contract
                (str(latest_scan["scan_id"]),),
            )
            rows = cur.fetchall()

        by_category: dict = {}
        by_risk_level: dict = {level.id: 0 for level in LEVELS}
        by_risk_level["NONE"] = 0
        resources = []

        for row in rows:
            sub_id, rg = _parse_resource_id(row["resource_id"])
            risk = severity_from_rank(row["risk_rank"])
            detected = row["discovered_at"]
            discovered_at = detected.isoformat() if hasattr(detected, "isoformat") else str(detected)

            resources.append(
                {
                    "id": row["resource_id"],
                    "name": row["resource_name"],
                    "type": row["resource_type"],
                    "category": row["category"],
                    "resource_group": rg,
                    "subscription_id": sub_id,
                    "location": "",
                    "risk": risk,
                    "discovered_at": discovered_at,
                    "config": {},
                }
            )

            by_category[row["category"]] = by_category.get(row["category"], 0) + 1
            by_risk_level[risk] = by_risk_level.get(risk, 0) + 1

        last_scan_at = latest_scan["started_at"]
        if hasattr(last_scan_at, "isoformat"):
            last_scan_at = last_scan_at.isoformat()

        return jsonify(
            {
                "summary": {
                    "total": len(resources),
                    "by_category": by_category,
                    "by_risk_level": by_risk_level,
                    "last_scan_at": last_scan_at,
                },
                "resources": resources,
            }
        )

    except ValidationError:
        return jsonify({"error": VALIDATION_ERROR_MESSAGE}), 400
    except Exception as exc:
        logger.error("Failed to build resources: %s", exc)
        return jsonify({"error": "Failed to retrieve resources"}), 500
