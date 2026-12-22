"""Finding review routes: submit, decide and read durable approval records.

Recording an approval never runs a playbook. Execution has no HTTP route, and
``RemediationGate.begin_execution`` still refuses every playbook that is not on
its reviewed allowlist.
"""

import logging
import os

from flask import Blueprint, g, jsonify, request

from api.access import AccountForbidden, allowed_accounts, forbidden_account, requested_accounts, require_principal
from api.models.finding import DatabaseManager
from api.models.remediation import (
    InvalidTransition,
    PlaybookChanged,
    PlaybookUnavailable,
    RemediationGate,
    SelfApproval,
    StaleFinding,
)
from api.models.workspace import WorkspaceStore
from api.rate_limit import _check_and_record
from api.services import interception
from api.validation import (
    VALIDATION_ERROR_MESSAGE,
    ValidationError,
    bounded_string,
    choice,
    positive_integer,
    reject_unknown_fields,
    require_json_object,
    uuid_string,
)
from openshield.accounts import account_ref

reviews_bp = Blueprint("reviews", __name__)
logger = logging.getLogger(__name__)

ALLOW_SELF_APPROVAL_ENV = "OPENSHIELD_ALLOW_SELF_APPROVAL"
_MAX_NOTE = 2000
_REVIEW_EVIDENCE = ("rule_name", "severity", "resource_id", "playbook", "request_note")
_STATUSES = (
    "PROPOSED",
    "APPROVED",
    "REJECTED",
    "EXECUTING",
    "EXECUTION_FAILED",
    "PENDING_VERIFICATION",
    "VERIFICATION_FAILED",
    "VERIFIED",
)


def _get_db() -> DatabaseManager:
    if "db" not in g:
        g.db = DatabaseManager()
        g.db.connect()
    return g.db


def _allow_self_approval() -> bool:
    return os.environ.get(ALLOW_SELF_APPROVAL_ENV, "false").strip().lower() == "true"


def _conflict(code: str, message: str, status: str | None = None):
    return jsonify({"error": message, "code": code, "status": status}), 409


def _review(gate: RemediationGate, action_id: str) -> dict | None:
    rows = gate.list_reviews(allowed_accounts(), action_id=action_id)
    return rows[0] if rows else None


def _target(row: dict) -> dict:
    return interception.resource(row["resource_id"], row["provider"], row["subscription_id"])


@reviews_bp.post("/api/findings/<int:finding_id>/reviews")
@require_principal("operator", "admin")
def submit_review(finding_id):
    """Submit a finding's playbook for review. Repeating it returns the open review."""
    try:
        finding_id = positive_integer(finding_id, "finding_id")
        raw_body = request.get_json(silent=True)
        body = {} if raw_body is None and not request.data else require_json_object(raw_body)
        reject_unknown_fields(body, {"note"})
        note = bounded_string(body["note"], "note", maximum=_MAX_NOTE) if body.get("note") else ""

        db = _get_db()
        finding = db.get_finding_by_id(finding_id, accounts=allowed_accounts())
        if not finding:
            return jsonify({"error": "Finding not found"}), 404
        gate = RemediationGate(db)
        if not (finding.get("playbook") or "").strip():
            return _conflict("no_playbook", "This finding has no remediation playbook to review")
        if not gate.is_reported(finding_id):
            return _conflict("stale_finding", "The latest completed scan no longer reports this finding")
        interception.check_change(WorkspaceStore(db), _target(finding))
        action, outcome = gate.propose(finding_id, g.user["sub"], note)
        review = _review(gate, str(action["action_id"]))
        return jsonify({"review": review, "outcome": outcome}), 201 if outcome == "created" else 200
    except ValidationError:
        return jsonify({"error": VALIDATION_ERROR_MESSAGE}), 400
    except PlaybookUnavailable:
        return _conflict("no_playbook", "The remediation playbook file is not available")
    except interception.Blocked as blocked:
        return _conflict(blocked.code, str(blocked))
    except Exception as exc:
        logger.error("Failed to submit review for finding %s: %s", finding_id, exc)
        return jsonify({"error": "Failed to submit the review"}), 500


@reviews_bp.get("/api/reviews")
@require_principal()
def list_reviews():
    """List review records, optionally for one finding, status or account."""
    try:
        if set(request.args) - {"finding_id", "status", "account", "subscription_id"}:
            raise ValidationError("unexpected query parameter")
        finding_id = request.args.get("finding_id", type=int)
        if "finding_id" in request.args and finding_id is None:
            raise ValidationError("finding_id must be a positive integer")
        status = request.args.get("status")
        reviews = RemediationGate(_get_db()).list_reviews(
            requested_accounts(),
            finding_id=None if finding_id is None else positive_integer(finding_id, "finding_id"),
            status=choice(status, "status", _STATUSES, case="upper") if status else None,
        )
        return jsonify({"count": len(reviews), "reviews": reviews, "self_approval_allowed": _allow_self_approval()})
    except ValidationError:
        return jsonify({"error": VALIDATION_ERROR_MESSAGE}), 400
    except AccountForbidden:
        return forbidden_account()
    except Exception as exc:
        logger.error("Failed to list reviews: %s", exc)
        return jsonify({"error": "Failed to retrieve reviews"}), 500


@reviews_bp.get("/api/reviews/<action_id>")
@require_principal()
def get_review(action_id):
    """Return one review with its complete audit trail."""
    try:
        action_id = uuid_string(action_id, "action_id")
        gate = RemediationGate(_get_db())
        review = _review(gate, action_id)
        if not review:
            return jsonify({"error": "Review not found"}), 404
        return jsonify({**review, "history": gate.get_audit_trail(action_id)})
    except ValidationError:
        return jsonify({"error": VALIDATION_ERROR_MESSAGE}), 400
    except Exception as exc:
        logger.error("Failed to get review %s: %s", action_id, exc)
        return jsonify({"error": "Failed to retrieve the review"}), 500


@reviews_bp.post("/api/reviews/<action_id>/decision")
@require_principal("admin")
def decide_review(action_id):
    """Approve or reject an open review with a note."""
    try:
        action_id = uuid_string(action_id, "action_id")
        body = require_json_object(request.get_json(silent=True))
        reject_unknown_fields(body, {"decision", "note"})
        decision = choice(body.get("decision"), "decision", ("approved", "rejected"), case="lower")
        note = bounded_string(body.get("note"), "note", maximum=_MAX_NOTE)

        db = _get_db()
        gate = RemediationGate(db)
        review = _review(gate, action_id)
        if not review:
            return jsonify({"error": "Review not found"}), 404
        if decision == "approved" and review["status"] == "PROPOSED":
            interception.approve_change(
                WorkspaceStore(db),
                _target(review),
                {name: review.get(name) for name in _REVIEW_EVIDENCE},
                actor=g.user["sub"],
                account=account_ref(review["provider"], review["subscription_id"]),
                admit=lambda profile, limit: _check_and_record(f"model:{profile}", limit, 60),
            )
        _, outcome = gate.decide(action_id, g.user["sub"], decision, note, allow_self_approval=_allow_self_approval())
        return jsonify({"review": _review(gate, action_id), "outcome": outcome})
    except ValidationError:
        return jsonify({"error": VALIDATION_ERROR_MESSAGE}), 400
    except SelfApproval:
        return _conflict("self_approval", "The submitter cannot approve their own request", "PROPOSED")
    except StaleFinding:
        return _conflict("stale_finding", "The latest completed scan no longer reports this finding", "PROPOSED")
    except (PlaybookChanged, PlaybookUnavailable):
        return _conflict("playbook_changed", "The playbook changed after this review was submitted", "PROPOSED")
    except interception.Blocked as blocked:
        return _conflict(blocked.code, str(blocked), "PROPOSED")
    except InvalidTransition as exc:
        return _conflict("already_decided", "This review was already decided", exc.current)
    except Exception as exc:
        logger.error("Failed to decide review %s: %s", action_id, exc)
        return jsonify({"error": "Failed to record the decision"}), 500


@reviews_bp.get("/api/activity")
@require_principal()
def list_activity():
    """Return stored scan and review events for the caller's accounts."""
    try:
        events = RemediationGate(_get_db()).list_activity(requested_accounts())
        return jsonify({"count": len(events), "events": events})
    except ValidationError:
        return jsonify({"error": VALIDATION_ERROR_MESSAGE}), 400
    except AccountForbidden:
        return forbidden_account()
    except Exception as exc:
        logger.error("Failed to list activity: %s", exc)
        return jsonify({"error": "Failed to retrieve activity"}), 500
