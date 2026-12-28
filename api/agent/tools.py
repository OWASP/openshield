"""CSPM agent tool functions.

Each function takes a psycopg2 connection as its first argument so callers
can inject a real or fake connection. Tenant isolation is enforced through
explicit tenant_id parameters -- never trust user input for this.

No Flask imports: this module must be importable outside a Flask request
context.
"""

import logging
import os
import uuid

from openshield.accounts import AZURE, SCANNED

logger = logging.getLogger(__name__)


def _get_valid_frameworks() -> frozenset:
    """Derive valid framework keys from the canonical FRAMEWORK_FILE_MAP.

    Falls back to a conservative set (without mcsb, which has no mapping file)
    if the import fails.
    """
    try:
        from api.models.finding import FRAMEWORK_FILE_MAP  # noqa: PLC0415

        return frozenset(FRAMEWORK_FILE_MAP.keys())
    except (ImportError, AttributeError) as exc:
        logger.warning(
            "Failed to load FRAMEWORK_FILE_MAP (%s); falling back to minimal framework set",
            exc,
        )
        return frozenset({"cis", "iso27001"})


_VALID_FRAMEWORKS = _get_valid_frameworks()

# Same env knob the REST scan route honours (api/routes/scans.py). Read here
# directly so this module stays importable without Flask.
_MAX_SCANS_PER_HOUR_ENV = "OPENSHIELD_MAX_SCANS_PER_SUBSCRIPTION_PER_HOUR"


def _configured_hourly_quota() -> int:
    """Return the policy quota; zero preserves the no-limit default."""
    raw_value = os.environ.get(_MAX_SCANS_PER_HOUR_ENV, "0")
    try:
        quota = int(raw_value)
    except ValueError:
        logger.warning("Invalid %s=%r; disabling hourly quota", _MAX_SCANS_PER_HOUR_ENV, raw_value)
        return 0
    return max(0, quota)


def scan_subscription(db_manager, subscription_id: str, tenant_id: str, cloud: str = AZURE) -> dict:
    """Queue a scan through the shared admission path.

    Unlike the other tools, the first argument is a ``DatabaseManager`` (not a
    raw connection) so the scan goes through ``admit_scan``: an advisory lock,
    idempotency, and the one-active-scan rule, exactly like the REST scan route.
    This prevents a prompt-injected or buggy loop from stampeding scans.

    Returns ``{"scan_id": str, "status": str, "created": bool}`` where
    ``created`` is False when an existing pending/running scan was reused.
    """
    from api.models.finding import ScanQuotaExceeded

    if cloud not in SCANNED:
        return {"error": "an outside collector scans this account"}
    scan_id = str(uuid.uuid4())
    try:
        row, created = db_manager.admit_scan(
            scan_id, subscription_id, provider=cloud, max_scans_per_hour=_configured_hourly_quota()
        )
    except ScanQuotaExceeded:
        # Keep the specific quota message so the agent/MCP caller can surface it.
        raise
    except Exception:
        logger.exception(
            "scan_subscription failed for subscription_id=%s tenant_id=%s",
            subscription_id,
            tenant_id,
        )
        raise RuntimeError("Failed to queue scan")

    row = row or {}
    return {
        "scan_id": str(row.get("scan_id", scan_id)),
        "status": str(row.get("status", "pending")),
        "created": bool(created),
    }


_FINDINGS_LIMIT = 200


def get_findings(
    db_conn,
    subscription_id: str,
    tenant_id: str,
    severity: str = None,
    state: str = None,
    cloud: str = AZURE,
    *,
    include_metadata: bool = False,
) -> list | dict:
    """Read a bounded snapshot of the latest completed scan and latest attempt.

    The agent opts into provenance metadata. Existing direct/MCP consumers keep
    their list contract unless they explicitly opt into the evidence envelope.
    State filtering is unchanged and addressed separately.
    """
    # A single statement captures scan selection, total and sample from the same
    # database snapshot. This prevents a concurrent scan from changing the scope
    # between the count and list. The stable ID order makes the cap repeatable.
    sql = """
        WITH latest_attempt AS (
            SELECT scan_id, status, started_at
            FROM scans
            WHERE subscription_id = %s AND provider = %s
            ORDER BY started_at DESC NULLS LAST, scan_id DESC LIMIT 1
        ), completed_scan AS (
            SELECT scan_id, started_at, completed_at
            FROM scans
            WHERE subscription_id = %s AND provider = %s AND status = 'completed'
            ORDER BY started_at DESC NULLS LAST, scan_id DESC LIMIT 1
        ), matched AS (
            SELECT f.id AS finding_id, f.rule_id, f.resource_id, f.severity,
                   'open' AS state
            FROM findings f JOIN completed_scan c ON f.scan_id = c.scan_id
            WHERE (%s::text IS NULL OR UPPER(f.severity) = UPPER(%s::text))
        ), sampled AS (
            SELECT * FROM matched ORDER BY finding_id LIMIT %s
        )
        SELECT c.scan_id::text, c.started_at::text, c.completed_at::text,
               a.scan_id::text, a.status, a.started_at::text,
               (SELECT count(*) FROM matched),
               COALESCE((SELECT json_agg(sampled ORDER BY finding_id) FROM sampled), '[]'::json)
        FROM (SELECT 1) AS anchor
        LEFT JOIN completed_scan c ON TRUE
        LEFT JOIN latest_attempt a ON TRUE
    """
    try:
        with db_conn.cursor() as cur:
            cur.execute(
                sql,
                (subscription_id, cloud, subscription_id, cloud, severity, severity, _FINDINGS_LIMIT),
            )
            row = cur.fetchone()
        if row is None or row[0] is None:
            result = {
                "status": "no_completed_scan",
                "message": "No completed scan found for this subscription. Run a scan first.",
            }
            if include_metadata:
                result.update(
                    latest_attempt_id=row[3] if row else None,
                    latest_attempt_status=row[4] if row else None,
                    latest_attempt_started_at=row[5] if row else None,
                    severity_filter=severity,
                )
            return result
        scan_id, started, completed, attempt_id, attempt_status, attempt_started, total, findings = row
        if not include_metadata:
            return findings
        return {
            "status": "ok",
            "scan_id": scan_id,
            "scan_started_at": started,
            "scan_completed_at": completed,
            "latest_attempt_id": attempt_id,
            "latest_attempt_status": attempt_status,
            "latest_attempt_started_at": attempt_started,
            "historical": attempt_id != scan_id,
            "severity_filter": severity,
            "matched_count": total,
            "returned_count": len(findings),
            "limit": _FINDINGS_LIMIT,
            "truncated": total > len(findings),
            "findings": findings,
        }
    except Exception:
        try:
            db_conn.rollback()
        except Exception:
            pass
        logger.exception("get_findings failed for subscription_id=%s", subscription_id)
        return {"error": "db_error"} if include_metadata else [{"error": "db_error"}]


def get_compliance_posture(
    db_manager, framework: str, subscription_id: str, tenant_id: str, cloud: str = AZURE
) -> dict:
    """Return compliance posture using DatabaseManager.get_compliance_score.

    The first argument must be a DatabaseManager so that the richer
    ``get_compliance_score`` method (which reads from ``scans`` and the
    framework mapping packs on disk) is used instead of the ``compliance_scores``
    aggregate table that is not yet present in the baseline schema.

    Valid frameworks are derived from FRAMEWORK_FILE_MAP in api.models.finding
    (e.g. "cis", "nist", "iso27001", "soc2"). "mcsb" has no mapping file and
    is NOT valid; passing it raises ValueError.
    Raises ValueError for unknown framework.

    A read FAILURE returns {"framework": ..., "error": "db_error"} instead of a
    zeroed score so callers can distinguish "db down" from "posture is clean".
    """
    if cloud != AZURE:
        return {"framework": framework, "error": "compliance frameworks cover Azure accounts only"}
    if framework.lower() not in _VALID_FRAMEWORKS:
        raise ValueError(f"Unknown compliance framework: {framework!r}. Valid options: {sorted(_VALID_FRAMEWORKS)}")

    get_score = getattr(db_manager, "get_compliance_score", None)
    if get_score is None:
        logger.error(
            "get_compliance_posture requires a DatabaseManager, got %r",
            type(db_manager).__name__,
        )
        return {"framework": framework, "error": "db_error"}
    try:
        return get_score(framework, subscription_id)
    except Exception:
        logger.exception(
            "get_compliance_posture failed for framework=%s subscription_id=%s",
            framework,
            subscription_id,
        )
        return {"framework": framework, "error": "db_error"}


def get_attack_paths(db_conn, scan_id: str, subscription_id: str, tenant_id: str, cloud: str = AZURE) -> dict:
    """Return the routes an attack test confirmed and the paths the evidence graph derives.

    ``scan_id`` may be empty for the latest completed scan. The account filter
    keeps a guessed scan ID from reading another account. The answer says when
    something was not examined, so that an empty list is not read as "safe".
    """
    if scan_id:
        try:
            scan_id = str(uuid.UUID(scan_id))
        except ValueError:
            return {"error": "scan_id must be a scan's UUID"}
    with db_conn.cursor() as cur:
        cur.execute(
            """
            SELECT scan_id::text, attack_report FROM scans
            WHERE provider = %s AND lower(subscription_id) = lower(%s) AND status = 'completed'
              AND (%s = '' OR scan_id::text = %s)
            ORDER BY completed_at DESC LIMIT 1
            """,
            (cloud, subscription_id, scan_id, scan_id),
        )
        row = cur.fetchone()
        if row is None:
            return {"status": "no_completed_scan"}
        scan_id, report = row
        cur.execute(
            """
            SELECT src.name, tgt.name, tgt.resource_type, ap.relationship_types, ap.min_confidence
            FROM attack_paths ap
            JOIN graph_nodes src ON src.node_id = ap.source_node_id
            JOIN graph_nodes tgt ON tgt.node_id = ap.target_node_id
            WHERE ap.scan_id = %s::uuid AND lower(src.subscription_id) = lower(%s)
              AND lower(tgt.subscription_id) = lower(%s)
            ORDER BY ap.path_length, ap.min_confidence DESC LIMIT 20
            """,
            (scan_id, subscription_id, subscription_id),
        )
        paths = cur.fetchall()
    return {
        "status": "ok",
        "scan_id": scan_id,
        "attack_test": "done" if report else "not run for this scan",
        "confirmed_routes": (report or {}).get("routes", [])[:20],
        "possible_backdoors": (report or {}).get("persistence", [])[:20],
        "derived_paths": [
            {"from": a, "to": b, "type": kind, "via": list(via), "confidence": float(sure)}
            for a, b, kind, via, sure in paths
        ],
        "note": "Derived paths come from configuration and were not tested."
        if cloud == AZURE
        else "Derived paths exist for Azure only.",
    }


def explain_finding(db_conn, finding_id: int, subscription_id: str, tenant_id: str, cloud: str = AZURE) -> dict | None:
    """Return full detail for a finding from the baseline ``findings`` table.

    Joins ``scans`` and filters by ``subscription_id`` so a caller authorised
    for subscription A cannot read subscription B's findings by guessing
    sequential integer IDs. Returns None if the finding does not exist or
    belongs to a different subscription.

    ``tenant_id`` is accepted for audit-logging purposes; subscription-level
    isolation is enforced in SQL via ``subscription_id``.
    """
    sql = (
        "SELECT f.id, f.rule_id, f.resource_id, f.severity,"  # nosec B608
        "       f.description, f.remediation, 'open' AS state"
        " FROM findings f"
        " JOIN scans s ON s.scan_id = f.scan_id"
        " WHERE f.id = %s"
        "   AND s.subscription_id = %s AND s.provider = %s"
        " LIMIT 1"
    )
    try:
        with db_conn.cursor() as cur:
            cur.execute(sql, (finding_id, subscription_id, cloud))
            row = cur.fetchone()
            if row is None:
                return None
            return {
                "finding_id": row[0],
                "rule_id": row[1],
                "resource_id": row[2],
                "severity": row[3],
                "description": row[4],
                "remediation": row[5],
                "state": row[6],
            }
    except Exception:
        try:
            db_conn.rollback()
        except Exception:
            pass
        logger.exception("explain_finding failed for finding_id=%s", finding_id)
        return {"error": "db_error"}


def suggest_remediation(
    db_conn, finding_id: int, subscription_id: str, tenant_id: str, cloud: str = AZURE
) -> dict | None:
    """Return step-by-step remediation for a finding.

    Reuses explain_finding internally. Returns None if finding not found or
    belongs to a different subscription.
    """
    detail = explain_finding(db_conn, finding_id, subscription_id, tenant_id, cloud)
    if detail is None or "error" in detail:
        return None
    return {
        "finding_id": detail["finding_id"],
        "rule_id": detail["rule_id"],
        "steps": detail["remediation"],
        "resource_id": detail["resource_id"],
    }
