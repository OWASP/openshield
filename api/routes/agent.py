"""Agent route: POST /api/agent/query — natural-language CSPM Q&A."""

import logging
import os

from flask import Blueprint, g, jsonify, request

from api.agent.agent import run_agent
from api.agent.runtime import AgentUnavailable, ask
from api.models.finding import DatabaseManager
from api.models.workspace import WorkspaceStore
from api.rate_limit import _check_and_record, rate_limit
from api.routes.scans import _subscription_is_authorized
from api.services.model_pool import NoModel
from api.services.workspace_schema import ITEM_ID

agent_bp = Blueprint("agent", __name__)
logger = logging.getLogger(__name__)


# Below the browser's 90 second wait and the web server's 120 second limit.
MAX_ANSWER_SECONDS = 80


def server_model() -> tuple:
    """Return ``(provider arguments, problem)`` for the model set in the environment."""
    # Azure OpenAI (in-tenant) is the default backend; an operator can bring
    # their own key for openai or anthropic by setting AI_PROVIDER + AI_API_KEY.
    provider = os.environ.get("AI_PROVIDER", "azure_openai")
    api_key = os.environ.get("AI_API_KEY", "")
    endpoint = os.environ.get("AZURE_OPENAI_ENDPOINT")
    deployment = os.environ.get("AZURE_OPENAI_DEPLOYMENT")
    # azure_openai can authenticate via Managed Identity (empty api_key is valid);
    # all other providers require an explicit key.
    if not api_key and provider != "azure_openai":
        return None, "AI provider not configured"
    if provider == "azure_openai" and not (endpoint and deployment):
        return None, "AZURE_OPENAI_ENDPOINT and AZURE_OPENAI_DEPLOYMENT are required for azure_openai"
    return {
        "provider": provider,
        "api_key": api_key,
        "model": os.environ.get("AI_MODEL"),  # None means the provider uses its default
        "azure_endpoint": endpoint,
        "azure_deployment": deployment,
    }, None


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
        framework        (str, optional) -- compliance framework context
        agent            (str, optional) -- a saved agent; its model, tools and limits apply
        session          (str, optional) -- conversation the recorded activity belongs to

    Returns 200 with answer, tools_used, iterations, confidence on success.
    """
    body = request.get_json(silent=True) or {}

    question = body.get("question", "")
    if not isinstance(question, str) or not question.strip():
        return jsonify({"error": "question is required"}), 400

    agent_id = body.get("agent")
    if agent_id is not None and not (isinstance(agent_id, str) and ITEM_ID.fullmatch(agent_id)):
        return jsonify({"error": "agent is invalid"}), 400
    session = body.get("session", "")
    if not isinstance(session, str) or len(session) > 64:
        return jsonify({"error": "session is invalid"}), 400

    fallback, problem = server_model()
    # A saved agent may have its own model profile, so only fail without one below.
    if problem and agent_id is None:
        return jsonify({"error": problem}), 503

    tenant_id = g.user.get("tenant") or ""
    if not tenant_id:
        return jsonify({"error": "tenant context not available; configure OIDC authentication"}), 403

    user_role = g.user.get("role", "viewer")

    subscription_id = body.get("subscription_id") or os.environ.get("AZURE_SUBSCRIPTION_ID", "")
    if not subscription_id:
        return jsonify({"error": "subscription_id is required"}), 400

    if not _subscription_is_authorized(subscription_id):
        return jsonify({"error": "subscription_id is not authorized for this deployment"}), 403

    # Optional compliance-framework hint inserted into the agent prompt.
    # Validated against an allowlist to prevent prompt injection via this field.
    _VALID_FRAMEWORKS = {"mcsb", "cis", "iso27001"}
    framework = body.get("framework")
    agent_question = question
    if isinstance(framework, str) and framework.strip().lower() in _VALID_FRAMEWORKS:
        agent_question = f"{question}\n\n(Focus on the {framework.strip().lower()} compliance framework.)"
    elif framework is not None and framework != "":
        return jsonify({"error": f"framework must be one of: {', '.join(sorted(_VALID_FRAMEWORKS))}"}), 400

    try:
        db = _get_db()
        if agent_id is None:
            result = run_agent(
                question=agent_question,
                subscription_id=subscription_id,
                tenant_id=tenant_id,
                db_conn=db,  # DatabaseManager: read tools use db.conn, scans use admit_scan
                user_role=user_role,
                **fallback,
            )
        else:
            result = ask(
                WorkspaceStore(db),
                db,
                agent_question,
                agent_id=agent_id,
                subscription_id=subscription_id,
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
        logger.exception("Unexpected error in agent_query")
        return jsonify({"error": "internal server error"}), 500

    return jsonify(
        {
            "answer": result["answer"],
            "tools_used": result["tools_used"],
            "iterations": result["iterations"],
            "confidence": result["confidence"],
        }
    ), 200
