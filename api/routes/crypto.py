"""Tenant-scoped cryptographic inventory, CBOM export and registry routes."""

from __future__ import annotations

import logging
import os
import re
from typing import Any, Dict, Optional, Tuple

from flask import Blueprint, Response, g, jsonify, request

from api.models.finding import DatabaseManager
from api.services.crypto_assessment import (
    active_tls_request,
    assess_request,
    certificate_request,
    dependency_request,
    source_request,
)
from api.services.crypto_inventory import (
    build_submitted_snapshot,
    legacy_inventory_from_db,
    resolve_account_id,
    resolve_tenant_id,
)
from api.validation import (
    VALIDATION_ERROR_MESSAGE,
    ValidationError,
    bounded_string,
    choice,
    reject_unknown_fields,
    require_json_object,
)
from scanner.crypto.active import ActiveScanConnectionError, ActiveScanRateLimitError
from scanner.crypto.assessment import assess_snapshot, assessment_catalogue
from scanner.crypto.inventory import (
    InventorySnapshot,
    compare_snapshots,
    coverage_report,
    export_snapshot,
)
from scanner.crypto.models import PROVIDERS, CryptoValidationError
from scanner.crypto.providers import PROVIDER_CAPABILITIES
from scanner.crypto.registry import (
    REGISTRY_VERSION,
    algorithm_catalog,
    protocol_catalog,
    standards_catalog,
)

crypto_bp = Blueprint("crypto", __name__)
logger = logging.getLogger(__name__)

_SNAPSHOT_ID_RE = re.compile(r"^crypto-snapshot:[a-f0-9]{64}$")
_SNAPSHOT_ID_QUERY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._-]{0,191}$")
_EXPORT_FORMATS = ("json", "csv", "cyclonedx")


def _get_db() -> DatabaseManager:
    if "db" not in g:
        db_url = os.environ.get("DATABASE_URL")
        if not db_url:
            raise RuntimeError("DATABASE_URL environment variable is not set")
        g.db = DatabaseManager(db_url)
        g.db.connect()
    return g.db


def _error(message: str, status: int):
    return jsonify({"error": message}), status


def _tenant_or_403() -> Tuple[Optional[str], Any]:
    try:
        return resolve_tenant_id(), None
    except PermissionError:
        return None, _error("A valid tenant context is required", 403)


def _validate_query(allowed: set[str]) -> Dict[str, str]:
    unknown = set(request.args) - allowed
    if unknown:
        raise ValidationError(f"Unsupported query parameter: {sorted(unknown)[0]}")
    result: Dict[str, str] = {}
    for key in request.args:
        values = request.args.getlist(key)
        if len(values) != 1:
            raise ValidationError(f"Query parameter {key} must be provided once")
        result[key] = values[0]
    return result


def _serialise_meta(meta: Dict[str, Any]) -> Dict[str, Any]:
    return {key: value.isoformat() if hasattr(value, "isoformat") else value for key, value in meta.items()}


def _load_stored_snapshot(db: DatabaseManager, tenant_id: str, snapshot_id: str) -> Optional[InventorySnapshot]:
    payload = db.get_crypto_snapshot(tenant_id, snapshot_id)
    if payload is None:
        return None
    snapshot = InventorySnapshot.from_dict(payload)
    if snapshot.tenant_id != tenant_id:
        return None
    return snapshot


def _legacy_snapshot_or_error(db: DatabaseManager, tenant_id: str, account_id: Optional[str]):
    snapshot = legacy_inventory_from_db(db, tenant_id=tenant_id, requested_account_id=account_id)
    if snapshot is None:
        return None, _error("No completed scan found", 404)
    return snapshot, None


@crypto_bp.get("/api/crypto/registry")
def get_crypto_registry():
    """Return the versioned algorithm, protocol and standards registry."""
    return jsonify(
        {
            "registry_version": REGISTRY_VERSION,
            "algorithms": algorithm_catalog(),
            "protocols": protocol_catalog(),
            "standards": standards_catalog(),
        }
    )


@crypto_bp.get("/api/crypto/providers")
def get_crypto_providers():
    """Describe provider-neutral adapter coverage and explicit limitations."""
    return jsonify(
        {
            "providers": [
                {"provider": provider, **capability} for provider, capability in sorted(PROVIDER_CAPABILITIES.items())
            ],
            "note": (
                "Fixture and caller-supplied adapters do not indicate live cloud collection. "
                "Only the Azure path integrates with existing OpenShield findings."
            ),
        }
    )


@crypto_bp.get("/api/crypto/inventory")
def get_crypto_inventory():
    """Return a tenant/account-scoped cryptographic inventory snapshot."""
    try:
        tenant_id, error = _tenant_or_403()
        if error:
            return error
        query = _validate_query({"snapshot_id", "account_id", "subscription_id"})
        snapshot_id = query.get("snapshot_id")
        if snapshot_id is not None:
            if not _SNAPSHOT_ID_QUERY_RE.fullmatch(snapshot_id):
                raise ValidationError("snapshot_id has an invalid format")
        account_id = resolve_account_id(query)
        db = _get_db()
        if snapshot_id:
            snapshot = _load_stored_snapshot(db, tenant_id, snapshot_id)
            if snapshot is None:
                return _error("Snapshot not found", 404)
            if account_id and snapshot.account_id.lower() != account_id.lower():
                return _error("Snapshot not found", 404)
            return jsonify(snapshot.to_dict())
        snapshot, error = _legacy_snapshot_or_error(db, tenant_id, account_id)
        if error:
            return error
        return jsonify(snapshot.to_dict())
    except ValidationError:
        return _error(VALIDATION_ERROR_MESSAGE, 400)
    except CryptoValidationError:
        return _error("Stored snapshot failed validation", 500)
    except Exception as exc:
        logger.error("Failed to retrieve cryptographic inventory: %s", exc)
        return _error("Failed to retrieve cryptographic inventory", 500)


@crypto_bp.get("/api/crypto/inventory/coverage")
def get_crypto_inventory_coverage():
    """Return coverage and missing-evidence reporting for an inventory."""
    try:
        tenant_id, error = _tenant_or_403()
        if error:
            return error
        query = _validate_query({"snapshot_id", "account_id", "subscription_id"})
        snapshot_id = query.get("snapshot_id")
        account_id = resolve_account_id(query)
        db = _get_db()
        if snapshot_id:
            if not _SNAPSHOT_ID_QUERY_RE.fullmatch(snapshot_id):
                raise ValidationError("snapshot_id has an invalid format")
            snapshot = _load_stored_snapshot(db, tenant_id, snapshot_id)
            if snapshot is None or (account_id and snapshot.account_id.lower() != account_id.lower()):
                return _error("Snapshot not found", 404)
        else:
            snapshot, error = _legacy_snapshot_or_error(db, tenant_id, account_id)
            if error:
                return error
        return jsonify(coverage_report(snapshot))
    except ValidationError:
        return _error(VALIDATION_ERROR_MESSAGE, 400)
    except CryptoValidationError:
        return _error("Stored snapshot failed validation", 500)
    except Exception as exc:
        logger.error("Failed to calculate cryptographic coverage: %s", exc)
        return _error("Failed to calculate cryptographic coverage", 500)


def _export_response(snapshot: InventorySnapshot, fmt: str) -> Response:
    content, media_type = export_snapshot(snapshot, fmt)
    return Response(content, status=200, mimetype=media_type)


@crypto_bp.get("/api/crypto/inventory/export")
def get_crypto_inventory_export():
    """Export an inventory as JSON, CSV or CycloneDX 1.6 CBOM."""
    return _handle_export()


@crypto_bp.get("/api/cbom/export")
def get_cbom_export():
    """Backward-compatible CBOM export path backed by the same inventory engine."""
    return _handle_export()


def _handle_export():
    try:
        tenant_id, error = _tenant_or_403()
        if error:
            return error
        query = _validate_query({"format", "snapshot_id", "account_id", "subscription_id"})
        fmt = choice(query.get("format", "json"), "format", _EXPORT_FORMATS, case="lower")
        snapshot_id = query.get("snapshot_id")
        account_id = resolve_account_id(query)
        db = _get_db()
        if snapshot_id:
            if not _SNAPSHOT_ID_QUERY_RE.fullmatch(snapshot_id):
                raise ValidationError("snapshot_id has an invalid format")
            snapshot = _load_stored_snapshot(db, tenant_id, snapshot_id)
            if snapshot is None or (account_id and snapshot.account_id.lower() != account_id.lower()):
                return _error("Snapshot not found", 404)
        else:
            snapshot, error = _legacy_snapshot_or_error(db, tenant_id, account_id)
            if error:
                return error
        return _export_response(snapshot, fmt)
    except ValidationError:
        return _error(VALIDATION_ERROR_MESSAGE, 400)
    except CryptoValidationError:
        return _error("Requested format or snapshot is invalid", 400)
    except Exception as exc:
        logger.error("Failed to export cryptographic inventory: %s", exc)
        return _error("Failed to export cryptographic inventory", 500)


@crypto_bp.post("/api/crypto/inventory/snapshots")
def create_crypto_snapshot():
    """Validate supplied cryptographic evidence, build and store a snapshot."""
    try:
        tenant_id, error = _tenant_or_403()
        if error:
            return error
        body = require_json_object(request.get_json(silent=True))
        reject_unknown_fields(
            body,
            {
                "account_id",
                "subscription_id",
                "tenant_id",
                "evidence",
                "records",
                "provider",
                "observed_at",
                "limitations",
            },
        )
        if body.get("tenant_id") is not None and body.get("tenant_id") != tenant_id:
            return _error("tenant_id does not match authenticated tenant", 403)
        account_id = resolve_account_id(body, required=True)
        provider = body.get("provider")
        if provider is not None:
            provider = choice(provider, "provider", sorted(PROVIDERS), case="lower")
        if provider is None and body.get("records") is not None:
            raise ValidationError("provider is required when records are supplied")
        limitations = body.get("limitations")
        if limitations is not None:
            if not isinstance(limitations, list) or len(limitations) > 20:
                raise ValidationError("limitations must be a list of at most 20 strings")
            for item in limitations:
                bounded_string(item, "limitations item", maximum=512)
        if body.get("observed_at") is not None:
            bounded_string(body["observed_at"], "observed_at", maximum=64)
        snapshot = build_submitted_snapshot(
            tenant_id=tenant_id,
            account_id=account_id,
            evidence=body.get("evidence"),
            records=body.get("records"),
            provider=provider,
            observed_at=body.get("observed_at"),
            limitations=limitations,
        )
        db = _get_db()
        inserted = db.save_crypto_snapshot(snapshot.to_dict())
        return jsonify({"created": bool(inserted), "snapshot": snapshot.to_dict()}), (201 if inserted else 200)
    except PermissionError:
        return _error("The requested tenant or account scope is not permitted", 403)
    except CryptoValidationError:
        return _error("The snapshot payload is invalid", 400)
    except ValidationError:
        return _error(VALIDATION_ERROR_MESSAGE, 400)
    except Exception as exc:
        logger.error("Failed to store cryptographic snapshot: %s", exc)
        return _error("Failed to store cryptographic snapshot", 500)


@crypto_bp.get("/api/crypto/inventory/snapshots")
def list_crypto_snapshots():
    """List stored snapshot metadata for the caller's tenant."""
    try:
        tenant_id, error = _tenant_or_403()
        if error:
            return error
        query = _validate_query({"account_id", "subscription_id", "limit"})
        account_id = resolve_account_id(query)
        limit_raw = query.get("limit", "50")
        try:
            limit = int(limit_raw)
        except ValueError as exc:
            raise ValidationError("limit must be an integer") from exc
        if not 1 <= limit <= 200:
            raise ValidationError("limit must be between 1 and 200")
        db = _get_db()
        rows = db.list_crypto_snapshots(tenant_id, account_id=account_id, limit=limit)
        return jsonify({"snapshots": [_serialise_meta(row) for row in rows]})
    except ValidationError:
        return _error(VALIDATION_ERROR_MESSAGE, 400)
    except Exception as exc:
        logger.error("Failed to list cryptographic snapshots: %s", exc)
        return _error("Failed to list cryptographic snapshots", 500)


@crypto_bp.get("/api/crypto/inventory/snapshots/<snapshot_id>")
def get_crypto_snapshot(snapshot_id: str):
    """Return one stored snapshot scoped to the caller's tenant."""
    try:
        tenant_id, error = _tenant_or_403()
        if error:
            return error
        bounded_string(snapshot_id, "snapshot_id", maximum=192)
        if not _SNAPSHOT_ID_QUERY_RE.fullmatch(snapshot_id):
            raise ValidationError("snapshot_id has an invalid format")
        snapshot = _load_stored_snapshot(_get_db(), tenant_id, snapshot_id)
        if snapshot is None:
            return _error("Snapshot not found", 404)
        return jsonify(snapshot.to_dict())
    except ValidationError:
        return _error(VALIDATION_ERROR_MESSAGE, 400)
    except CryptoValidationError:
        return _error("Stored snapshot failed validation", 500)
    except Exception as exc:
        logger.error("Failed to retrieve cryptographic snapshot: %s", exc)
        return _error("Failed to retrieve cryptographic snapshot", 500)


@crypto_bp.get("/api/crypto/inventory/snapshots/<snapshot_id>/export")
def export_crypto_snapshot(snapshot_id: str):
    """Export one stored snapshot."""
    try:
        tenant_id, error = _tenant_or_403()
        if error:
            return error
        bounded_string(snapshot_id, "snapshot_id", maximum=192)
        if not _SNAPSHOT_ID_QUERY_RE.fullmatch(snapshot_id):
            raise ValidationError("snapshot_id has an invalid format")
        query = _validate_query({"format"})
        fmt = choice(query.get("format", "json"), "format", _EXPORT_FORMATS, case="lower")
        snapshot = _load_stored_snapshot(_get_db(), tenant_id, snapshot_id)
        if snapshot is None:
            return _error("Snapshot not found", 404)
        return _export_response(snapshot, fmt)
    except ValidationError:
        return _error(VALIDATION_ERROR_MESSAGE, 400)
    except CryptoValidationError:
        return _error("Requested format or snapshot is invalid", 400)
    except Exception as exc:
        logger.error("Failed to export cryptographic snapshot: %s", exc)
        return _error("Failed to export cryptographic snapshot", 500)


@crypto_bp.get("/api/crypto/inventory/compare")
def compare_crypto_snapshots():
    """Compare two stored snapshots in the caller's tenant scope."""
    try:
        tenant_id, error = _tenant_or_403()
        if error:
            return error
        query = _validate_query({"from", "to"})
        if "from" not in query or "to" not in query:
            raise ValidationError("from and to snapshot IDs are required")
        for key in ("from", "to"):
            bounded_string(query[key], key, maximum=192)
            if not _SNAPSHOT_ID_QUERY_RE.fullmatch(query[key]):
                raise ValidationError(f"{key} has an invalid format")
        db = _get_db()
        before = _load_stored_snapshot(db, tenant_id, query["from"])
        after = _load_stored_snapshot(db, tenant_id, query["to"])
        if before is None or after is None:
            return _error("Snapshot not found", 404)
        try:
            result = compare_snapshots(before, after)
        except CryptoValidationError:
            return _error("Snapshots are from different tenant/account scopes", 400)
        return jsonify(result)
    except ValidationError:
        return _error(VALIDATION_ERROR_MESSAGE, 400)
    except CryptoValidationError:
        return _error("Stored snapshot failed validation", 500)
    except Exception as exc:
        logger.error("Failed to compare cryptographic snapshots: %s", exc)
        return _error("Failed to compare cryptographic snapshots", 500)


# ---------------------------------------------------------------------------
# PR 2: deterministic cryptographic assessment routes
# ---------------------------------------------------------------------------


def _auth_assessment_request(handler) -> Any:
    try:
        tenant_id, error = _tenant_or_403()
        if error:
            return error
        body = require_json_object(request.get_json(silent=True))
        return jsonify(handler(body, tenant_id))
    except PermissionError:
        return _error("The requested tenant or account scope is not permitted", 403)
    except ActiveScanRateLimitError as exc:
        response = jsonify(
            {"error": "Active TLS assessment rate limit exceeded", "retry_after_seconds": exc.retry_after}
        )
        response.status_code = 429
        response.headers["Retry-After"] = str(exc.retry_after)
        return response
    except ActiveScanConnectionError:
        return _error("The TLS endpoint could not be reached", 502)
    except ValidationError:
        return _error(VALIDATION_ERROR_MESSAGE, 400)
    except CryptoValidationError:
        return _error(VALIDATION_ERROR_MESSAGE, 400)
    except Exception as exc:
        logger.error("Cryptographic assessment failed: %s", exc)
        return _error("Cryptographic assessment failed", 500)


@crypto_bp.get("/api/crypto/rules")
def get_crypto_rules():
    """Return the deterministic cryptographic rule catalogue."""
    _tenant_id, error = _tenant_or_403()
    if error:
        return error
    return jsonify(assessment_catalogue())


@crypto_bp.get("/api/crypto/rules/<rule_id>")
def get_crypto_rule(rule_id: str):
    """Return one deterministic cryptographic rule definition."""
    _tenant_id, error = _tenant_or_403()
    if error:
        return error
    try:
        bounded_string(rule_id, "rule_id", maximum=64)
        from scanner.crypto.rules import RULES as rule_definitions

        if rule_id not in rule_definitions:
            return _error("Rule not found", 404)
        return jsonify({"rule_id": rule_id, "version": "1.0", **rule_definitions[rule_id]})
    except ValidationError:
        return _error(VALIDATION_ERROR_MESSAGE, 400)


@crypto_bp.post("/api/crypto/assess")
def post_crypto_assess():
    """Assess caller-supplied cryptographic assets in the caller's tenant scope."""
    return _auth_assessment_request(assess_request)


@crypto_bp.post("/api/crypto/assess/certificate")
def post_crypto_assess_certificate():
    """Parse and assess a public certificate without private key access."""
    return _auth_assessment_request(certificate_request)


@crypto_bp.post("/api/crypto/assess/source")
def post_crypto_assess_source():
    """Statically scan caller-supplied source files for deprecated crypto APIs."""
    return _auth_assessment_request(source_request)


@crypto_bp.post("/api/crypto/assess/dependencies")
def post_crypto_assess_dependencies():
    """Assess caller-supplied software crypto dependencies or manifests."""
    return _auth_assessment_request(dependency_request)


@crypto_bp.post("/api/crypto/active/tls")
def post_crypto_active_tls():
    """Run an explicitly authorized active TLS handshake assessment."""
    return _auth_assessment_request(active_tls_request)


@crypto_bp.get("/api/crypto/inventory/snapshots/<snapshot_id>/assessment")
def assess_crypto_snapshot(snapshot_id: str):
    """Assess a stored cryptographic inventory snapshot."""
    try:
        tenant_id, error = _tenant_or_403()
        if error:
            return error
        bounded_string(snapshot_id, "snapshot_id", maximum=192)
        if not _SNAPSHOT_ID_QUERY_RE.fullmatch(snapshot_id):
            raise ValidationError("snapshot_id has an invalid format")
        snapshot = _load_stored_snapshot(_get_db(), tenant_id, snapshot_id)
        if snapshot is None:
            return _error("Snapshot not found", 404)
        return jsonify(assess_snapshot(snapshot))
    except ValidationError:
        return _error(VALIDATION_ERROR_MESSAGE, 400)
    except CryptoValidationError:
        return _error("Stored snapshot failed validation", 500)
    except Exception as exc:
        logger.error("Failed to assess cryptographic snapshot: %s", exc)
        return _error("Failed to assess cryptographic snapshot", 500)


@crypto_bp.get("/api/crypto/inventory/assessment")
def assess_crypto_inventory():
    """Assess the latest derived or a stored inventory snapshot."""
    try:
        tenant_id, error = _tenant_or_403()
        if error:
            return error
        query = _validate_query({"snapshot_id", "account_id", "subscription_id", "reference_time"})
        snapshot_id = query.get("snapshot_id")
        if snapshot_id is not None:
            if not _SNAPSHOT_ID_QUERY_RE.fullmatch(snapshot_id):
                raise ValidationError("snapshot_id has an invalid format")
        account_id = resolve_account_id(query)
        db = _get_db()
        if snapshot_id:
            snapshot = _load_stored_snapshot(db, tenant_id, snapshot_id)
            if snapshot is None or (account_id and snapshot.account_id.lower() != account_id.lower()):
                return _error("Snapshot not found", 404)
        else:
            snapshot, error = _legacy_snapshot_or_error(db, tenant_id, account_id)
            if error:
                return error
        reference_time = query.get("reference_time")
        if reference_time is not None:
            bounded_string(reference_time, "reference_time", maximum=64)
        result = assess_snapshot(snapshot, reference_time=reference_time)
        return jsonify(result)
    except ValidationError:
        return _error(VALIDATION_ERROR_MESSAGE, 400)
    except CryptoValidationError:
        return _error(VALIDATION_ERROR_MESSAGE, 400)
    except Exception as exc:
        logger.error("Failed to assess cryptographic inventory: %s", exc)
        return _error("Failed to assess cryptographic inventory", 500)
