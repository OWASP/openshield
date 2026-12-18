"""Agent route: POST /api/agent/query — natural-language CSPM Q&A."""

import logging
import os

from flask import Blueprint, g, jsonify, request

from api.agent.runtime import AgentUnavailable, ask
from api.models.finding import FRAMEWORK_FILE_MAP, DatabaseManager
from api.models.workspace import WorkspaceStore
from api.rate_limit import _check_and_record, rate_limit
from api.routes.scans import MissingSubscription, requested_account
from api.access import is_allowed
from api.services.model_pool import NoModel, server_model
from api.services.workspace_schema import ITEM_ID
from api.validation import ValidationError
from openshield.accounts import account_ref

agent_bp = Blueprint("agent", __name__)
logger = logging.getLogger(__name__)
_VALID_FRAMEWORKS = frozenset(FRAMEWORK_FILE_MAP.keys())


# Below the browser's 90 second wait and the web server's 120 second limit.
MAX_ANSWER_SECONDS = 80


def _get_db() -> DatabaseManager:
    if "db" not in g:
        g.db = DatabaseManager(os.environ["DATABASE_URL"])
        g.db.connect()
    return g.db


@agent_bp.post("/api/agent/query")
@rate_limit(max_requests=20, window_seconds=60)
def agent_query():
    """Answer a natural-language CSPM question using the ReAct agent loop.

    Request body:
        question         (str, required) -- the user's question
        subscription_id  (str, optional) -- falls back to AZURE_SUBSCRIPTION_ID env var
        account          (str, optional) -- "<provider>:<account id>", instead of subscription_id
        framework        (str, optional) -- compliance framework context
        agent            (str, optional) -- a saved agent, "main" by default; its model, tools and limits apply
        session          (str, optional) -- conversation the recorded activity belongs to

    Returns 200 with answer, tools_used, iterations, confidence on success.
    """
    body = request.get_json(silent=True) or {}

    question = body.get("question", "")
    if not isinstance(question, str) or not question.strip():
        return jsonify({"error": "question is required"}), 400

    agent_id = body.get("agent") or "main"
    if not (isinstance(agent_id, str) and ITEM_ID.fullmatch(agent_id)):
        return jsonify({"error": "agent is invalid"}), 400
    session = body.get("session", "")
    if not isinstance(session, str) or len(session) > 64:
        return jsonify({"error": "session is invalid"}), 400

    fallback, problem = server_model()

    tenant_id = g.user.get("tenant") or ""
    if not tenant_id:
        return jsonify({"error": "tenant context not available; configure OIDC authentication"}), 403

    user_role = g.user.get("role", "viewer")

    try:
        cloud, subscription_id = requested_account(body)
    except MissingSubscription:
        return jsonify({"error": "subscription_id is required"}), 400
    except ValidationError:
        return jsonify({"error": "Invalid account selection"}), 400

    if not is_allowed(cloud, subscription_id):
        return jsonify({"error": "subscription_id is not authorized for this deployment"}), 403

    # Optional compliance-framework hint inserted into the agent prompt.
    # Validated against canonical FRAMEWORK_FILE_MAP allowlist to prevent prompt injection via this field.
    framework = body.get("framework")
    agent_question = question
    if isinstance(framework, str) and framework.strip().lower() in _VALID_FRAMEWORKS:
        agent_question = f"{question}\n\n(Focus on the {framework.strip().lower()} compliance framework.)"
    elif framework is not None and framework != "":
        return jsonify({"error": f"framework must be one of: {', '.join(sorted(_VALID_FRAMEWORKS))}"}), 400

    try:
        db = _get_db()
        result = ask(
            WorkspaceStore(db),
            db,
            agent_question,
            agent_id=agent_id,
            account=account_ref(cloud, subscription_id),
            tenant_id=tenant_id,
            role=user_role,
            actor=g.user["sub"],
            session=session,
            fallback=fallback,
            admit=lambda profile, limit: _check_and_record(f"model:{profile}", limit, 60),
            max_seconds=MAX_ANSWER_SECONDS,
        )
    except NoModel:
        return jsonify({"error": problem, "code": "model_not_configured"}), 503
    except AgentUnavailable as refusal:
        return jsonify({"error": "This agent is not available", "code": refusal.code}), 409
    except Exception:
        logger.error("Unexpected error in agent_query")
        return jsonify({"error": "internal server error"}), 500

    return jsonify(
        {
            "answer": result["answer"],
            "tools_used": result["tools_used"],
            "iterations": result["iterations"],
            "confidence": result["confidence"],
        }
    ), 200
