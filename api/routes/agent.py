"""Agent route: POST /api/agent/query — natural-language CSPM Q&A."""

import logging
import os

from flask import Blueprint, g, jsonify, request

from api.agent.agent import run_agent
from api.models.finding import FRAMEWORK_FILE_MAP, DatabaseManager
from api.rate_limit import rate_limit
from api.routes.scans import _subscription_is_authorized

agent_bp = Blueprint("agent", __name__)
logger = logging.getLogger(__name__)
_VALID_FRAMEWORKS = frozenset(FRAMEWORK_FILE_MAP.keys())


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

    Returns 200 with answer, tools_used, iterations, confidence on success.
    """
    body = request.get_json(silent=True) or {}

    question = body.get("question", "")
    if not isinstance(question, str) or not question.strip():
        return jsonify({"error": "question is required"}), 400

    # Azure OpenAI (in-tenant) is the default backend; an operator can bring
    # their own key for openai or anthropic by setting AI_PROVIDER + AI_API_KEY.
    provider = os.environ.get("AI_PROVIDER", "azure_openai")
    api_key = os.environ.get("AI_API_KEY", "")
    model = os.environ.get("AI_MODEL")  # None means provider uses its default
    azure_endpoint = os.environ.get("AZURE_OPENAI_ENDPOINT")
    azure_deployment = os.environ.get("AZURE_OPENAI_DEPLOYMENT")

    # azure_openai can authenticate via Managed Identity (empty api_key is valid);
    # all other providers require an explicit key.
    if not api_key and provider != "azure_openai":
        return jsonify({"error": "AI provider not configured"}), 503
    # azure_openai still needs endpoint+deployment even with Managed Identity.
    if provider == "azure_openai" and not (azure_endpoint and azure_deployment):
        return jsonify(
            {"error": "AZURE_OPENAI_ENDPOINT and AZURE_OPENAI_DEPLOYMENT are required for azure_openai"}
        ), 503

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
    # Validated against canonical FRAMEWORK_FILE_MAP allowlist to prevent prompt injection via this field.
    framework = body.get("framework")
    agent_question = question
    if isinstance(framework, str) and framework.strip().lower() in _VALID_FRAMEWORKS:
        agent_question = f"{question}\n\n(Focus on the {framework.strip().lower()} compliance framework.)"
    elif framework is not None and framework != "":
        return jsonify({"error": f"framework must be one of: {', '.join(sorted(_VALID_FRAMEWORKS))}"}), 400

    try:
        db = _get_db()
        result = run_agent(
            question=agent_question,
            subscription_id=subscription_id,
            tenant_id=tenant_id,
            db_conn=db,  # DatabaseManager: read tools use db.conn, scans use admit_scan
            provider=provider,
            api_key=api_key,
            model=model,
            azure_endpoint=azure_endpoint,
            azure_deployment=azure_deployment,
            user_role=user_role,
        )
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
