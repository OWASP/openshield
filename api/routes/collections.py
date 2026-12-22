"""Accept finished collections from provider collectors outside this process."""

import logging

from flask import Blueprint, g, jsonify, request

from api.access import forbidden_account, is_allowed, require_principal
from api.models.finding import DatabaseManager
from openshield.collection import CollectionError, parse_collection

collections_bp = Blueprint("collections", __name__)
logger = logging.getLogger(__name__)


def _get_db() -> DatabaseManager:
    if "db" not in g:
        g.db = DatabaseManager()
        g.db.connect()
    return g.db


@collections_bp.post("/api/collections")
@require_principal("operator", "admin")
def record_collection():
    """Store one finished collection. Sending the same scan again changes nothing."""
    try:
        collection = parse_collection(request.get_json(silent=True))
        if not is_allowed(collection["provider"], collection["account_id"]):
            return forbidden_account()
        outcome = _get_db().record_collection(collection)
        if outcome == "conflict":
            return jsonify({"error": "scan_id is already in use"}), 409
        return jsonify({"scan_id": collection["scan_id"], "outcome": outcome}), 201 if outcome == "created" else 200
    except CollectionError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        logger.error("Failed to store collection: %s", exc)
        return jsonify({"error": "Failed to store the collection"}), 500
