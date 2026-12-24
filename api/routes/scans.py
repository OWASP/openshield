"""Scan routes: list historical scans and trigger new ones."""

import logging
import os
import uuid
from flask import Blueprint, g, jsonify, request

from api.access import (
    AccountForbidden,
    allowed_accounts,
    deployment_accounts,
    forbidden_account,
    is_allowed,
    requested_accounts,
    require_principal,
)
from api.models.finding import DatabaseManager, ScanQuotaExceeded
from api.validation import (
    VALIDATION_ERROR_MESSAGE,
    ValidationError,
    reject_unknown_fields,
    require_json_object,
    uuid_string,
)
from openshield.accounts import AZURE, account_ref, can_scan, inventory_mode, parse_account_ref
from openshield.report import ReportError, hosted_report, render_text

scans_bp = Blueprint("scans", __name__)
logger = logging.getLogger(__name__)

_MAX_SCANS_PER_HOUR_ENV = "OPENSHIELD_MAX_SCANS_PER_SUBSCRIPTION_PER_HOUR"


def _subscription_is_authorized(subscription_id: str) -> bool:
    """Return True unless an allowlist is configured and this ID isn't on it.

    OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS is a comma-separated allowlist an
    operator can set to bound which subscription_id values this deployment
    will accept for scanning - the single-tenant containment boundary issue
    #294 asks for until a real multi-tenant/OIDC boundary exists. Any
    authenticated operator/admin token can otherwise trigger a scan against
    an arbitrary subscription_id, since role alone doesn't say which
    subscription a caller is entitled to.

    Left unset (the default), every subscription_id is accepted - identical
    to today's behavior, so existing single-operator deployments aren't
    broken by this change. api.app's startup check warns loudly when it's
    left unset. A token that names its own accounts is limited to those too.
    """
    return is_allowed(AZURE, subscription_id)


class MissingSubscription(ValidationError):
    """No account was supplied and the deployment has no default."""


def requested_account(body: dict) -> tuple[str, str]:
    """Return ``(provider, account_id)`` named by ``account`` or ``subscription_id``."""
    if body.get("account"):
        if body.get("subscription_id"):
            raise ValidationError("send either account or subscription_id")
        try:
            return parse_account_ref(body["account"])
        except ValueError as exc:
            raise ValidationError("account is invalid") from exc
    subscription_id = body.get("subscription_id") or os.environ.get("AZURE_SUBSCRIPTION_ID")
    if not subscription_id:
        raise MissingSubscription("subscription_id is required")
    return AZURE, subscription_id


def _get_db() -> DatabaseManager:
    if "db" not in g:
        db_url = os.environ.get("DATABASE_URL")
        if not db_url:
            raise RuntimeError("DATABASE_URL environment variable is not set")
        g.db = DatabaseManager(db_url)
        g.db.connect()
    return g.db


def _public(scan: dict) -> dict:
    """Public demo visitors can read scans, so say that a test was authorized but not by whom."""
    shown = {key: value for key, value in scan.items() if key != "attack_authorized_by"}
    return shown | {"attack_test": bool(scan.get("attack_authorized_by"))}


def _configured_hourly_quota() -> int:
    """Return an optional policy quota; zero preserves existing no-limit policy."""
    raw_value = os.environ.get(_MAX_SCANS_PER_HOUR_ENV, "0")
    try:
        quota = int(raw_value)
    except ValueError:
        logger.warning("Invalid %s=%r; disabling hourly quota", _MAX_SCANS_PER_HOUR_ENV, raw_value)
        return 0
    return max(0, quota)


@scans_bp.get("/api/scans")
def list_scans():
    """Return the caller's most recent scans, newest first."""
    try:
        accounts = requested_accounts()
        db = _get_db()
        result = db.get_scans(accounts=accounts)
        return jsonify([_public(scan) for scan in result])
    except ValidationError:
        return jsonify({"error": VALIDATION_ERROR_MESSAGE}), 400
    except AccountForbidden:
        return forbidden_account()
    except Exception as exc:
        logger.error("Failed to list scans: %s", exc)
        return jsonify({"error": "Failed to retrieve scans"}), 500


@scans_bp.get("/api/scans/<scan_id>")
def get_scan_status(scan_id):
    """Return the details and status of a specific scan."""
    try:
        scan_id = uuid_string(scan_id, "scan_id")
        db = _get_db()
        scan = db.get_scan(scan_id, accounts=allowed_accounts())
        if not scan:
            return jsonify({"error": "Scan not found"}), 404
        return jsonify(_public(scan))
    except ValidationError:
        return jsonify({"error": VALIDATION_ERROR_MESSAGE}), 400
    except Exception as exc:
        logger.error("Failed to get scan status: %s", exc)
        return jsonify({"error": "Database error"}), 500


@scans_bp.post("/api/scans/report")
@require_principal()
def client_report():
    """Read only the accounts in the approved plan. Never open paths supplied by a request."""
    try:
        plan = require_json_object(request.get_json(silent=True))

        def load(accounts):
            allowed = allowed_accounts()
            if allowed is not None and not set(accounts).issubset(allowed):
                raise AccountForbidden
            return _get_db().get_report_evidence(accounts)

        report = hosted_report(plan, load)
        return jsonify({**report, "text": render_text(report)})
    except AccountForbidden:
        return forbidden_account()
    except (ValidationError, ReportError):
        return jsonify({"error": "Check the approved plan, account references and scan regions."}), 400
    except Exception:
        logger.exception("Could not produce the client report")
        return jsonify({"error": "Failed to produce the report"}), 500


@scans_bp.post("/api/scans/trigger")
def trigger_scan():
    """Trigger an asynchronous scan of one authorized native account.

    Accepts an optional JSON body with ``subscription_id``, or ``account`` as
    ``<provider>:<account id>``. Falls back to the
    ``AZURE_SUBSCRIPTION_ID`` environment variable if not provided.

    Returns 202 Accepted with the scan_id immediately.
    """
    try:
        raw_body = request.get_json(silent=True)
        body = {} if raw_body is None and not request.data else require_json_object(raw_body)
        reject_unknown_fields(body, {"subscription_id", "account", "attack_test"})
        if not body.get("account") and not (body.get("subscription_id") or os.environ.get("AZURE_SUBSCRIPTION_ID")):
            return jsonify({"error": "subscription_id is required"}), 400
        provider, subscription_id = requested_account(body)
        if provider == AZURE:
            subscription_id = uuid_string(subscription_id, "subscription_id")

        if not is_allowed(provider, subscription_id):
            logger.warning("Scan trigger rejected: subscription %s is not on the authorized allowlist", subscription_id)
            return jsonify({"error": "Subscription is not authorized for this deployment"}), 403

        if not can_scan(provider, subscription_id):
            return jsonify({"error": "An outside collector scans this provider"}), 400

        attack = body.get("attack_test", False)
        if type(attack) is not bool:
            raise ValidationError("attack_test must be true or false")
        if attack and inventory_mode(provider):
            return jsonify({"error": "Inventory scans are read-only."}), 400
        if attack and (g.user.get("role") != "admin" or not g.user.get("sub")):
            return jsonify({"error": "Only an admin can request an attack test"}), 403
        # Without an explicit list, any account ID would count as authorized.
        if attack and account_ref(provider, subscription_id) not in (deployment_accounts() or ()):
            return jsonify(
                {"error": "List this account in OPENSHIELD_AUTHORIZED_ACCOUNTS first", "code": "account_not_listed"}
            ), 409

        # An Idempotency-Key belongs to one provider-qualified account.
        idempotency_key = request.headers.get("Idempotency-Key")
        if idempotency_key is not None:
            idempotency_key = idempotency_key.strip()
            if not idempotency_key or len(idempotency_key) > 200:
                return jsonify({"error": "Idempotency-Key must be between 1 and 200 characters"}), 400
        scan_id = str(uuid.uuid4())

        try:
            db = _get_db()
            admitted, created = db.admit_scan(
                scan_id,
                subscription_id,
                provider=provider,
                idempotency_key=idempotency_key,
                max_scans_per_hour=_configured_hourly_quota(),
                **({"attack_authorized_by": g.user["sub"]} if attack else {}),
            )
        except ScanQuotaExceeded:
            return jsonify({"error": "Scan quota exceeded for this subscription."}), 429
        except Exception as exc:
            logger.error("Failed to create pending scan: %s", exc, exc_info=True)
            return jsonify({"error": "Database error"}), 500

        response_scan_id = str(admitted["scan_id"])
        if attack and not admitted.get("attack_authorized_by"):
            return jsonify(
                {"error": "A scan without an attack test is already running", "code": "scan_in_progress"}
            ), 409
        if not created:
            return jsonify(
                {
                    "scan_id": response_scan_id,
                    "status": admitted["status"],
                    "message": "Existing logical scan returned.",
                }
            ), 200
        logger.info("Async scan admitted for subscription %s (id: %s)", subscription_id, response_scan_id)
        return jsonify(
            {
                "scan_id": response_scan_id,
                "status": "pending",
                "message": "Scan has been queued and will start shortly.",
            }
        ), 202

    except ValidationError:
        return jsonify({"error": VALIDATION_ERROR_MESSAGE}), 400
    except Exception as exc:
        logger.error("Critical error in trigger_scan route: %s", exc, exc_info=True)
        return jsonify({"error": "Critical route failure"}), 500


_ENRICH_MESSAGES = {
    "created": "CVE enrichment queued; poll GET /api/scans/<scan_id> for completion.",
    "requeued": "Previously failed enrichment job requeued; poll GET /api/scans/<scan_id> for completion.",
    "active": "Existing enrichment job returned.",
    "completed": "Scan already enriched",
}


@scans_bp.post("/api/scans/<scan_id>/enrich")
def enrich_scan(scan_id):
    """Enqueue durable CVE enrichment; no request-owned thread is created."""
    try:
        scan_id = uuid_string(scan_id, "scan_id")
        db = _get_db()

        current_scan = db.get_scan(scan_id, accounts=allowed_accounts())

        if not current_scan:
            return jsonify({"error": "Scan not found"}), 404

        # Every outcome is reported in one shape by enqueue_enrichment_job,
        # including the already-enriched case, so there is no second response
        # contract for a completed scan. The findings guard is skipped for an
        # enriched scan: a clean scan legitimately finishes enrichment with
        # nothing to enrich, and must still report completion rather than 404.
        if current_scan.get("cve_enrichment_status") != "COMPLETED":
            if not db.get_findings({"scan_id": scan_id}):
                return jsonify({"error": "No findings found for this scan"}), 404

        job, outcome = db.enqueue_enrichment_job(scan_id)
        body = {
            "scan_id": scan_id,
            "job_id": str(job["job_id"]),
            "status": job["status"],
            "outcome": outcome,
            "message": _ENRICH_MESSAGES[outcome],
        }
        # A job that already finished is reported as-is rather than restarted;
        # every other outcome leaves exactly one queued or running job.
        return jsonify(body), 200 if outcome == "completed" else 202

    except ValidationError:
        return jsonify({"error": VALIDATION_ERROR_MESSAGE}), 400
    except Exception as exc:
        logger.error("Failed to start enrichment for scan %s: %s", scan_id, exc)
        return jsonify({"error": "Internal server error"}), 500
