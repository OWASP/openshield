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

logger = logging.getLogger(__name__)


def _get_valid_frameworks() -> frozenset:
    """Derive valid framework keys from the canonical FRAMEWORK_FILE_MAP.

    Falls back to a conservative set (without mcsb, which has no mapping file)
    if the import fails.
    """
    try:
        from api.models.finding import FRAMEWORK_FILE_MAP  # noqa: PLC0415

        return frozenset(FRAMEWORK_FILE_MAP.keys())
    except (ImportError, AttributeError):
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


def scan_subscription(db_manager, subscription_id: str, tenant_id: str) -> dict:
    """Queue a scan through the shared admission path.

    Unlike the other tools, the first argument is a ``DatabaseManager`` (not a
    raw connection) so the scan goes through ``admit_scan``: an advisory lock,
    idempotency, and the one-active-scan rule, exactly like the REST scan route.
    This prevents a prompt-injected or buggy loop from stampeding scans.

    Returns ``{"scan_id": str, "status": str, "created": bool}`` where
    ``created`` is False when an existing pending/running scan was reused.
    """
    from api.models.finding import ScanQuotaExceeded

    scan_id = str(uuid.uuid4())
    try:
        row, created = db_manager.admit_scan(scan_id, subscription_id, max_scans_per_hour=_configured_hourly_quota())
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


def get_findings(
    db_conn,
    subscription_id: str,
    tenant_id: str,
    severity: str = None,
    state: str = None,
) -> list | dict:
    """Return findings from the most recent completed scan for the subscription.

    Queries the baseline ``findings`` and ``scans`` tables. ``state`` is not
    supported without lifecycle tables and is silently ignored; all results are
    returned as 'open'. The parameter is kept for API compatibility with callers
    that will pass it once the lifecycle tables from PR #326 are deployed.

    Returns a list of dicts with keys:
        finding_id, rule_id, resource_id, severity, state

    Returns a dict ``{"status": "no_completed_scan", "message": ...}`` when no
    completed scan exists for the subscription, to prevent a false all-clear.
    Callers must handle both return types.
    """
    check_sql = (
        "SELECT scan_id FROM scans"  # nosec B608
        " WHERE subscription_id = %s AND status = 'completed'"
        " ORDER BY started_at DESC LIMIT 1"
    )
    try:
        with db_conn.cursor() as cur:
            cur.execute(check_sql, (subscription_id,))
            scan_row = cur.fetchone()
    except Exception:
        try:
            db_conn.rollback()
        except Exception:
            pass
        logger.exception(
            "get_findings scan lookup failed for subscription_id=%s",
            subscription_id,
        )
        return [{"error": "db_error"}]

    if scan_row is None:
        return {
            "status": "no_completed_scan",
            "message": "No completed scan found for this subscription. Run a scan first.",
        }

    latest_scan_id = scan_row[0]
    params: list = [subscription_id, latest_scan_id]
    extra = ""
    if severity is not None:
        extra += " AND UPPER(f.severity) = UPPER(%s)"
        params.append(severity)

    sql = (
        "SELECT f.id AS finding_id, f.rule_id, f.resource_id, f.severity, 'open' AS state"  # nosec B608
        " FROM findings f"
        " JOIN scans s ON s.scan_id = f.scan_id"
        " WHERE s.subscription_id = %s"
        "   AND s.status = 'completed'"
        "   AND s.scan_id = %s" + extra + " LIMIT 200"
    )
    try:
        with db_conn.cursor() as cur:
            cur.execute(sql, params)
            rows = cur.fetchall()
            return [
                {
                    "finding_id": row[0],
                    "rule_id": row[1],
                    "resource_id": row[2],
                    "severity": row[3],
                    "state": row[4],
                }
                for row in rows
            ]
    except Exception:
        try:
            db_conn.rollback()
        except Exception:
            pass
        logger.exception(
            "get_findings failed for subscription_id=%s",
            subscription_id,
        )
        return [{"error": "db_error"}]


def get_compliance_posture(db_manager, framework: str, subscription_id: str, tenant_id: str) -> dict:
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


def get_attack_paths(db_conn, scan_id: str, tenant_id: str) -> dict:
    """Return BFS attack paths for a scan.

    Returns a not_available response until the graph traversal PRs (#352-354)
    are deployed. Returning a clear status prevents the agent from interpreting
    an empty list as "no attack paths found".
    """
    logger.warning(
        "get_attack_paths called for scan_id=%s but attack path traversal is not yet deployed",
        scan_id,
    )
    return {
        "status": "not_available",
        "reason": (
            "Attack path traversal is not yet available in this deployment. "
            "The graph traversal feature is pending deployment. "
            "Use get_findings to review individual security findings instead."
        ),
    }


def explain_finding(db_conn, finding_id: int, subscription_id: str, tenant_id: str) -> dict | None:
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
        "   AND s.subscription_id = %s"
        " LIMIT 1"
    )
    try:
        with db_conn.cursor() as cur:
            cur.execute(sql, (finding_id, subscription_id))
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


def suggest_remediation(db_conn, finding_id: int, subscription_id: str, tenant_id: str) -> dict | None:
    """Return step-by-step remediation for a finding.

    Reuses explain_finding internally. Returns None if finding not found or
    belongs to a different subscription.
    """
    detail = explain_finding(db_conn, finding_id, subscription_id, tenant_id)
    if detail is None or "error" in detail:
        return None
    return {
        "finding_id": detail["finding_id"],
        "rule_id": detail["rule_id"],
        "steps": detail["remediation"],
        "resource_id": detail["resource_id"],
    }


_MAX_PATHS = 25
_MAX_SCANS = 25


def find_attack_paths(db_conn, subscription_id: str, tenant_id: str, scan_id: str = "", limit: int = 10) -> dict:
    """Return pre-computed attack paths for a scan (defaults to the latest completed scan).

    Reads the ``attack_paths`` table with the same tenant and subscription
    isolation as ``GET /api/v1/attack-paths``: a path is dropped if any hop
    belongs to another tenant or subscription. Unlike the legacy
    ``get_attack_paths`` stub, a missing scan or an empty result is reported
    explicitly so it is never mistaken for an all-clear.
    """
    try:
        limit = max(1, min(int(limit), _MAX_PATHS))
    except (TypeError, ValueError):
        limit = 10
    try:
        with db_conn.cursor() as cur:
            if scan_id:
                try:
                    scan_id = str(uuid.UUID(str(scan_id)))
                except ValueError:
                    return {"error": "scan_id must be a UUID"}
                cur.execute(
                    "SELECT scan_id::text FROM scans WHERE scan_id = %s AND subscription_id = %s"
                    " AND status = 'completed'",
                    (scan_id, subscription_id),
                )
            else:
                cur.execute(
                    "SELECT scan_id::text FROM scans WHERE subscription_id = %s AND status = 'completed'"
                    " ORDER BY started_at DESC LIMIT 1",
                    (subscription_id,),
                )
            row = cur.fetchone()
            if row is None:
                return {"status": "no_completed_scan", "message": "No completed scan found. Run a scan first."}
            resolved_scan = row[0]
            cur.execute(
                """
                SELECT ap.path_id::text, ap.path_length, ap.min_confidence, ap.relationship_types,
                       src.resource_type, src.name, tgt.resource_type, tgt.name
                FROM attack_paths ap
                JOIN graph_nodes src ON src.node_id = ap.source_node_id
                JOIN graph_nodes tgt ON tgt.node_id = ap.target_node_id
                WHERE ap.scan_id = %s::uuid
                  AND ap.tenant_id = %s
                  AND NOT EXISTS (
                      SELECT 1 FROM graph_nodes hop
                      WHERE hop.node_id = ANY(ap.path_node_ids)
                        AND (hop.tenant_id <> %s OR hop.subscription_id <> %s)
                  )
                ORDER BY ap.path_length ASC, ap.min_confidence DESC
                LIMIT %s
                """,
                (resolved_scan, tenant_id, tenant_id, subscription_id, limit),
            )
            rows = cur.fetchall()
    except Exception:
        try:
            db_conn.rollback()
        except Exception:  # noqa: BLE001
            logger.debug("rollback after failed query also failed", exc_info=True)
        logger.exception("find_attack_paths failed for subscription_id=%s", subscription_id)
        return {"error": "db_error"}

    paths = [
        {
            "path_id": r[0],
            "length": r[1],
            "min_confidence": r[2],
            "relationships": list(r[3] or []),
            "source": {"type": r[4], "name": r[5]},
            "target": {"type": r[6], "name": r[7]},
        }
        for r in rows
    ]
    return {"scan_id": resolved_scan, "count": len(paths), "paths": paths}


def list_scans(db_conn, subscription_id: str, limit: int = 10) -> list | dict:
    """Return recent scans for the subscription, newest first."""
    try:
        limit = max(1, min(int(limit), _MAX_SCANS))
    except (TypeError, ValueError):
        limit = 10
    try:
        with db_conn.cursor() as cur:
            cur.execute(
                "SELECT scan_id::text, status, started_at, completed_at, total_findings, score"
                " FROM scans WHERE subscription_id = %s ORDER BY started_at DESC LIMIT %s",
                (subscription_id, limit),
            )
            rows = cur.fetchall()
    except Exception:
        try:
            db_conn.rollback()
        except Exception:  # noqa: BLE001
            logger.debug("rollback after failed query also failed", exc_info=True)
        logger.exception("list_scans failed for subscription_id=%s", subscription_id)
        return {"error": "db_error"}
    return [
        {
            "scan_id": r[0],
            "status": r[1],
            "started_at": r[2].isoformat() if hasattr(r[2], "isoformat") else r[2],
            "completed_at": r[3].isoformat() if hasattr(r[3], "isoformat") else r[3],
            "total_findings": r[4],
            "score": r[5],
        }
        for r in rows
    ]


def get_score(db_manager, subscription_id: str) -> dict:
    """Return the 0-100 posture score for the subscription's latest completed scan."""
    try:
        return db_manager.get_score(subscription_id=subscription_id)
    except Exception:
        logger.exception("get_score failed for subscription_id=%s", subscription_id)
        try:
            db_manager.conn.rollback()
        except Exception:  # noqa: BLE001
            logger.warning("rollback after get_score failure also failed", exc_info=True)
        return {"error": "db_error"}


def get_cves(db_manager, subscription_id: str) -> dict:
    """Return the CVE summary (counts, exploitability) for the latest completed scan."""
    try:
        return db_manager.get_cve_summary(subscription_id=subscription_id)
    except Exception:
        logger.exception("get_cves failed for subscription_id=%s", subscription_id)
        try:
            db_manager.conn.rollback()
        except Exception:  # noqa: BLE001
            logger.warning("rollback after get_cves failure also failed", exc_info=True)
        return {"error": "db_error"}


_KNOWLEDGE_RESULTS = 5
_KNOWLEDGE_CHARS = 700


def search_knowledge(query: str, limit: int = _KNOWLEDGE_RESULTS) -> list | dict:
    """Search OpenShield's security knowledge base (rules, compliance controls, guidance).

    Use for conceptual questions ("what is lateral movement in Azure", "what
    does CIS say about storage") and for rule and control lookups. Returns
    short passages with their source. Read-only; the knowledge base is built at
    image build time (``python -m ai.embed``).
    """
    from ai.retriever import VectorStoreNotBuilt, retrieve  # noqa: PLC0415

    query = (query or "").strip()
    if not query:
        return {"error": "query is required"}
    try:
        limit = max(1, min(int(limit), _KNOWLEDGE_RESULTS))
    except (TypeError, ValueError):
        limit = _KNOWLEDGE_RESULTS
    try:
        chunks = retrieve(query[:500], n_results=limit)
    except VectorStoreNotBuilt:
        return {"error": "knowledge_base_not_built"}
    except Exception:
        logger.exception("search_knowledge failed")
        return {"error": "knowledge_search_failed"}
    return [
        {"source": c["source"], "type": c["source_meta"].get("type", ""), "text": c["text"][:_KNOWLEDGE_CHARS]}
        for c in chunks[:limit]
    ]
