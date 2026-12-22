"""Investigation routes: assign a read-only check, follow it, decide its proposal.

No route changes a cloud resource. Approving a proposal queues one operation for
the worker, which checks the target again before it acts.
"""

import logging
import os
import re
from functools import wraps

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
from api.models.finding import DatabaseManager
from api.models.investigation import InvestigationStore, Refused
from api.models.workspace import WorkspaceStore
from api.rate_limit import _check_and_record
from api.routes.reviews import ALLOW_SELF_APPROVAL_ENV
from api.services import interception, model_profiles
from api.services.model_pool import stored_profiles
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
from openshield.accounts import AZURE, account_ref, parse_account_ref
from scanner.bucket_connectors import parse_target
from scanner.container_connector import CONNECTORS, apply_enabled

investigations_bp = Blueprint("investigations", __name__)
logger = logging.getLogger(__name__)

# Default and largest value a caller may choose for each limit.
LIMITS = {"minutes": (30, 1440), "attempts": (3, 10), "model_calls": (4, 20)}
_MAX_DISPLAYED = 20
_REQUEST_KEY = re.compile(r"[\x21-\x7e]{1,200}")
# Exact phrases only, so an ordinary sentence can never approve a change.
_FIX_PHRASES = frozenset({"fix it", "fix this", "apply it", "apply this", "apply the fix", "apply this fix"})
_POLITE_WORDS = frozenset({"yes", "ok", "okay", "please"})

_REFUSALS = {
    "account_not_listed": "OpenShield only changes accounts on the deployment's own list",
    "already_decided": "This proposal was already decided",
    "ambiguous": "More than one proposal could be meant. Choose one",
    "apply_disabled": "This deployment is not configured to change cloud settings",
    "change_in_progress": "An approved change is still in progress",
    "none_displayed": "No displayed proposal can be approved",
    "not_available_in_this_state": "This action is not available in the current state",
    "not_understood": "That message does not approve a change",
    "proposal_expired": "This proposal expired. Collect the evidence again to get a new one",
    "proposal_mismatch": "The proposal differs from the one that was displayed",
    "proposal_replaced": "This proposal was replaced or its investigation is not complete",
    "request_key_reused": "This Idempotency-Key was used for a different investigation",
    "self_approval": "The person who requested the investigation, or asked for it again, cannot approve its change",
}


def _store() -> InvestigationStore:
    if "db" not in g:
        g.db = DatabaseManager()
        g.db.connect()
    return InvestigationStore(g.db)


def _handled(view):
    """Turn the errors these routes share into responses."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        try:
            return view(*args, **kwargs)
        except ValidationError:
            return jsonify({"error": VALIDATION_ERROR_MESSAGE}), 400
        except AccountForbidden:
            return forbidden_account()
        except Refused as refusal:
            return jsonify({"error": _REFUSALS[refusal.code], "code": refusal.code}), 409
        except interception.Blocked as blocked:
            return jsonify({"error": "Operation blocked by policy", "code": blocked.code}), 409
        except Exception:
            logger.error("Investigation request failed")
            return jsonify({"error": "The investigation service could not complete this request"}), 500

    return wrapped


def _not_found():
    return jsonify({"error": "Investigation or proposal not found"}), 404


def _json_body(fields: set) -> dict:
    body = require_json_object(request.get_json(silent=True))
    reject_unknown_fields(body, fields)
    return body


def _limits(value) -> dict:
    value = {} if value is None else require_json_object(value)
    reject_unknown_fields(value, LIMITS)
    chosen = {name: value.get(name, default) for name, (default, _) in LIMITS.items()}
    for name, number in chosen.items():
        if type(number) is not int or not 1 <= number <= LIMITS[name][1]:
            raise ValidationError(f"{name} is out of range")
    return chosen


def _check_state(run: dict) -> str:
    """The state of the issue this run looked at. Only a verified change closes it."""
    if run["action_status"] == "verified":
        return "closed"
    return {"FAIL": "open", "PASS": "none"}.get((run["check_result"] or {}).get("status"), "unknown")


def _summary(run: dict) -> dict:
    hidden = {"request_key", "lease_owner", "lease_expires_at", "fencing_token", "next_attempt_at"}
    return {key: value for key, value in run.items() if key not in hidden} | {"issue": _check_state(run)}


def _detail(store: InvestigationStore, run_id: str):
    run = store.get_run(run_id, allowed_accounts())
    if run is None:
        return None
    return _summary(run) | {
        "apply_available": apply_enabled(run["provider"])
        and account_ref(run["provider"], run["subscription_id"]) in (deployment_accounts() or ()),
        "self_approval_allowed": _allow_self_approval(),
    }


def _means_fix(message: str) -> bool:
    """Whether the message is one of the fix phrases, allowing up to two polite words before and one "please" after."""
    words = "".join(char if char.isalnum() or char == "_" else " " for char in message.lower()).split()
    for _ in range(2):
        if words and words[0] in _POLITE_WORDS:
            words = words[1:]
    if words and words[-1] == "please":
        words = words[:-1]
    return " ".join(words) in _FIX_PHRASES


def _allow_self_approval() -> bool:
    return os.environ.get(ALLOW_SELF_APPROVAL_ENV, "false").strip().lower() == "true"


def _model_profiles() -> list:
    items = WorkspaceStore(_store()._db).items(collections=["profiles"])
    return model_profiles.list_profiles(stored_profiles(items))


@investigations_bp.get("/api/model-profiles")
@require_principal()
@_handled
def list_model_profiles():
    """List the server's model profiles without endpoints or credentials."""
    return jsonify({"profiles": _model_profiles()})


@investigations_bp.post("/api/investigations")
@require_principal("operator", "admin")
@_handled
def create_investigation():
    """Queue a read-only investigation of one Azure blob container, S3 bucket or Google bucket."""
    body = _json_body({"account", "resource_id", "goal", "finding_id", "model_profile", "limits"})
    resource_id = bounded_string(body.get("resource_id"), "resource_id", maximum=512)
    try:
        # An Azure ID contains its subscription. A bucket ID does not name its account.
        provider, account = parse_account_ref(body["account"]) if body.get("account") else (AZURE, "")
        if provider not in CONNECTORS:
            raise ValueError("no connector")
        target = parse_target(provider, resource_id, account)
    except ValueError as exc:
        raise ValidationError("resource_id must name one container or bucket") from exc
    covered = {target.resource_id.lower()}
    if provider == AZURE:
        if account and account != target.subscription:
            raise ValidationError("account does not match resource_id")
        account = target.subscription
        covered.add(target.account_resource_id.lower())
    goal = bounded_string(body.get("goal"), "goal", maximum=1000)
    limits = _limits(body.get("limits"))
    profile = body.get("model_profile") or None
    if profile is not None:
        profile = choice(profile, "model_profile", [row["id"] for row in _model_profiles()])
    request_key = request.headers.get("Idempotency-Key")
    if request_key is not None and not _REQUEST_KEY.fullmatch(request_key):
        raise ValidationError("Idempotency-Key is invalid")
    if not is_allowed(provider, account):
        return forbidden_account()

    store = _store()
    finding_id = body.get("finding_id")
    if finding_id is not None:
        if type(finding_id) is not int:
            raise ValidationError("finding_id must be an integer")
        finding = g.db.get_finding_by_id(positive_integer(finding_id, "finding_id"), accounts=allowed_accounts())
        resource = ((finding or {}).get("resource_id") or "").lower()
        if resource not in covered:
            raise ValidationError("finding_id does not concern this container")
    run_id, created = store.create(
        provider=provider,
        subscription_id=account,
        resource_id=target.resource_id,
        goal=goal,
        limits=limits,
        requested_by=g.user["sub"],
        finding_id=finding_id,
        model_profile=profile,
        request_key=request_key,
    )
    return jsonify(_detail(store, run_id)), 202 if created else 200


@investigations_bp.get("/api/investigations")
@require_principal()
@_handled
def list_investigations():
    """List the caller's 100 most recent investigations."""
    if set(request.args) - {"account", "subscription_id"}:
        raise ValidationError("unexpected query parameter")
    runs = [_summary(run) for run in _store().list_runs(requested_accounts())]
    return jsonify({"count": len(runs), "investigations": runs})


@investigations_bp.get("/api/investigations/<run_id>")
@require_principal()
@_handled
def get_investigation(run_id):
    """Return a run with its steps, evidence, proposals and events."""
    detail = _detail(_store(), uuid_string(run_id, "run_id"))
    return jsonify(detail) if detail else _not_found()


@investigations_bp.post("/api/investigations/<run_id>/<command>")
@require_principal("operator", "admin")
@_handled
def control_investigation(run_id, command):
    """Pause, resume or cancel a run, or refresh a finished one."""
    run_id = uuid_string(run_id, "run_id")
    command = choice(command, "command", ("pause", "resume", "cancel", "refresh"))
    store = _store()
    if not store.list_runs(allowed_accounts(), run_id):
        return _not_found()
    store.control(run_id, g.user["sub"], command)
    return jsonify(_detail(store, run_id))


def _decide(store: InvestigationStore, proposal: dict, decision: str, note: str, sha256: str):
    if decision == "approved" and not proposal["decision"] and not apply_enabled(proposal["provider"]):
        raise Refused("apply_disabled")
    if decision == "approved" and not proposal["decision"]:
        account = account_ref(proposal["provider"], proposal["subscription_id"])
        if account not in (deployment_accounts() or ()):
            raise Refused("account_not_listed")
        # Refuse these before a rule spends a model call. ``decide`` checks them again under a lock.
        if sha256 != proposal["content_sha256"]:
            raise Refused("proposal_mismatch")
        if g.user["sub"] in (proposal["requested_by"], proposal["refreshed_by"]) and not _allow_self_approval():
            raise Refused("self_approval")
        interception.approve_change(
            WorkspaceStore(g.db),
            interception.resource(proposal["resource_id"], proposal["provider"], proposal["subscription_id"]),
            proposal["content"],
            actor=g.user["sub"],
            account=account,
            admit=lambda profile, limit: _check_and_record(f"model:{profile}", limit, 60),
            writes=True,
        )
    outcome = store.decide(
        str(proposal["proposal_id"]),
        g.user["sub"],
        decision,
        note,
        sha256,
        allow_self_approval=_allow_self_approval(),
    )
    return jsonify({"outcome": outcome, "proposal": store.get_proposal(str(proposal["proposal_id"]), None)})


@investigations_bp.get("/api/proposals")
@require_principal()
@_handled
def list_open_proposals():
    """List proposals in the caller's accounts that can be approved now."""
    return jsonify({"proposals": _store().open_proposals(requested_accounts())})


@investigations_bp.post("/api/proposals/<proposal_id>/decision")
@require_principal("admin")
@_handled
def decide_proposal(proposal_id):
    """Approve or reject one exact proposal version. Approval queues the change."""
    proposal_id = uuid_string(proposal_id, "proposal_id")
    body = _json_body({"decision", "note", "content_sha256"})
    decision = choice(body.get("decision"), "decision", ("approved", "rejected"), case="lower")
    note = bounded_string(body.get("note"), "note", maximum=2000)
    sha256 = bounded_string(body.get("content_sha256"), "content_sha256", maximum=64)
    store = _store()
    proposal = store.get_proposal(proposal_id, allowed_accounts())
    return _decide(store, proposal, decision, note, sha256) if proposal else _not_found()


@investigations_bp.post("/api/proposals/fix")
@require_principal("admin")
@_handled
def fix_it():
    """Approve the one displayed proposal that a phrase like "fix it" refers to."""
    body = _json_body({"message", "displayed"})
    message = bounded_string(body.get("message"), "message", maximum=200)
    if not _means_fix(message):
        raise Refused("not_understood")
    displayed = body.get("displayed")
    if not isinstance(displayed, list) or len(displayed) > _MAX_DISPLAYED:
        raise ValidationError("displayed must be a short list")
    hashes = {}
    for item in displayed:
        reject_unknown_fields(require_json_object(item), {"proposal_id", "content_sha256"})
        proposal_id = uuid_string(item.get("proposal_id"), "proposal_id")
        hashes[proposal_id] = bounded_string(item.get("content_sha256"), "content_sha256", maximum=64)

    store, scope = _store(), allowed_accounts()
    shown = [row for row in (store.get_proposal(proposal_id, scope) for proposal_id in hashes) if row]
    if len(shown) == 1:
        # One proposal on screen: decide() gives the exact reason if it is no longer valid.
        return _decide(store, shown[0], "approved", message, hashes[str(shown[0]["proposal_id"])])
    usable = [row for row in shown if row["current"] and not row["expired"] and not row["decision"]]
    if len(usable) != 1:
        raise Refused("ambiguous" if usable else "none_displayed")
    return _decide(store, usable[0], "approved", message, hashes[str(usable[0]["proposal_id"])])


@investigations_bp.post("/api/proposals/<proposal_id>/check")
@require_principal("operator", "admin")
@_handled
def check_again(proposal_id):
    """Read the resource and run the original check again. This cannot change it."""
    proposal_id = uuid_string(proposal_id, "proposal_id")
    store = _store()
    if not store.get_proposal(proposal_id, allowed_accounts()):
        return _not_found()
    store.request_check(proposal_id, g.user["sub"])
    return jsonify({"proposal": store.get_proposal(proposal_id, None)})
