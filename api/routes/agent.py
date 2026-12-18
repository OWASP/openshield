"""Agent route: POST /api/agent/query — natural-language CSPM Q&A."""

import json
import logging
import os
import threading
import uuid
from contextlib import closing

from flask import Blueprint, Response, g, jsonify, request

from api.agent import conversations as convo
from api.agent import guardrails
from api.agent.agent import _dispatch_tool, run_agent
from api.agent.chat import AnthropicBackend, ChatRun, CompatBackend, FakeBackend, fake_dispatch
from api.models.finding import DatabaseManager
from api.rate_limit import rate_limit
from api.routes.scans import _subscription_is_authorized
from api.services import ai_provider
from api.services.ai_guard import clean_question, clean_text

agent_bp = Blueprint("agent", __name__)
logger = logging.getLogger(__name__)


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


# ---------------------------------------------------------------------------
# Streaming chat: POST /api/agent/chat and conversation management.
# Contract: docs/superpowers/specs/2026-12-17-agent-chat-api-contract.md
# ---------------------------------------------------------------------------

_MESSAGE_MAX = 4000
audit_logger = logging.getLogger("openshield.audit")


def _fake_mode() -> bool:
    """Scripted chat for client development. Never honoured in production."""
    if os.environ.get("OPENSHIELD_CHAT_FAKE") != "1":
        return False
    if os.environ.get("OPENSHIELD_ENV", "").strip().lower() != "development":
        logger.error("OPENSHIELD_CHAT_FAKE requires OPENSHIELD_ENV=development")
        return False
    return True


def _chat_ai_config() -> dict:
    provider = os.environ.get("AI_PROVIDER", "azure_openai").strip().lower()
    api_key = os.environ.get("AI_API_KEY", "")
    if not api_key and provider == "anthropic":
        api_key = os.environ.get("ANTHROPIC_API_KEY", "")
    model = os.environ.get("AI_MODEL") or (
        ai_provider.ANTHROPIC_CHAT_DEFAULT_MODEL if provider == "anthropic" else None
    )
    endpoint = os.environ.get("AZURE_OPENAI_ENDPOINT")
    deployment = os.environ.get("AZURE_OPENAI_DEPLOYMENT")
    if provider == "azure_openai":
        configured = bool(endpoint and deployment)
    else:
        configured = provider in ai_provider.TOOL_PROVIDERS and bool(api_key)
    return {
        "provider": provider,
        "api_key": api_key,
        "model": model,
        "azure_endpoint": endpoint,
        "azure_deployment": deployment,
        "configured": configured,
    }


def _build_backend(cfg: dict):
    if cfg["provider"] == "anthropic":
        return AnthropicBackend(cfg["api_key"], cfg["model"])
    if cfg["provider"] == "azure_openai":
        return CompatBackend(
            "azure_openai",
            cfg["api_key"],
            cfg["model"],
            azure_endpoint=cfg["azure_endpoint"],
            azure_deployment=cfg["azure_deployment"],
        )
    return CompatBackend(cfg["provider"], cfg["api_key"], cfg["model"])


def _sse(event: str, data) -> str:
    return f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'), default=str)}\n\n"


def _valid_uuid(value) -> str | None:
    try:
        return str(uuid.UUID(str(value)))
    except (ValueError, AttributeError, TypeError):
        return None


def _stream_chat(run: ChatRun, conn, conversation_id: str, title, principal: dict, tenant_id: str):
    saved = False
    try:
        yield _sse("conversation", {"conversation_id": conversation_id, "title": title})
        with closing(run.events()) as events:
            for ev in events:
                name = ev["event"]
                if name == "keepalive":
                    yield ": keepalive\n\n"
                    continue
                if name == "done":
                    try:
                        message_id = convo.add_message(
                            conn, conversation_id, "assistant", run.text, run.tool_steps, run.usage
                        )
                        saved = True
                    except Exception:  # noqa: BLE001
                        logger.exception("Failed to save assistant message for %s", conversation_id)
                        yield _sse("error", {"code": "internal", "message": "The reply could not be saved."})
                        return
                    audit_logger.info(
                        "agent_chat user=%s tenant=%s conversation=%s tools=%s tokens_in=%s tokens_out=%s",
                        principal.get("sub"),
                        tenant_id,
                        conversation_id,
                        ",".join(run.tools_used),
                        run.usage["input_tokens"],
                        run.usage["output_tokens"],
                    )
                    yield _sse("done", {"message_id": message_id, **ev["data"]})
                    continue
                yield _sse(name, ev["data"])
    except Exception:  # noqa: BLE001
        # A crash mid-stream must still end with a terminal event, not a dead socket.
        # GeneratorExit (client stop) is a BaseException and is not caught here.
        logger.exception("Chat stream crashed for conversation %s", conversation_id)
        yield _sse("error", {"code": "internal", "message": "Something went wrong. Please try again."})
    finally:
        # Keep useful partial text when the provider stops or the client disconnects.
        if not saved and not run.finished and run.text.strip():
            try:
                convo.add_message(conn, conversation_id, "assistant", run.text, run.tool_steps, run.usage)
            except Exception:  # noqa: BLE001
                logger.exception("Failed to save partial assistant message for %s", conversation_id)


def _release_chat(db, conn, locked_id):
    try:
        if locked_id is not None:
            try:
                convo.release_turn(conn, locked_id)
            except Exception:
                logger.exception("Could not release the conversation lock")
                # Discard the session so PostgreSQL releases any remaining lock.
                db._return_connection(close=True, conn=conn)
    finally:
        try:
            if db is not None:
                db.close()
        finally:
            _STREAM_SLOTS.release()


def _chat_response_body(events, db, conn, locked_id):
    try:
        # Prime the iterable before returning it. Even a close before the first
        # SSE event now runs cleanup, without relying on the Flask context.
        yield None
        yield from events
    finally:
        _release_chat(db, conn, locked_id)


# Each live chat stream pins a request thread and a pooled DB connection for the whole
# reply. Cap them per process so a few streams can never starve health checks and the
# rest of the API (gunicorn runs 4 threads per worker).
_MAX_STREAMS = max(1, int(os.environ.get("OPENSHIELD_CHAT_MAX_STREAMS", "2") or 2))
_STREAM_SLOTS = threading.BoundedSemaphore(_MAX_STREAMS)


def _end_read_transaction(conn) -> None:
    """Close the snapshot a read tool opened so it is not held open during LLM calls."""
    try:
        conn.rollback()
    except Exception:  # noqa: BLE001
        logger.warning("Could not end read transaction", exc_info=True)


@agent_bp.post("/api/agent/chat")
@rate_limit(max_requests=20, window_seconds=60)
def agent_chat():
    """Stream an assistant reply (SSE). See the API contract for the event schema."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "JSON body is required"}), 400

    message = body.get("message")
    if not isinstance(message, str) or not message.strip():
        return jsonify({"error": "message is required"}), 400
    if len(message) > _MESSAGE_MAX:
        return jsonify({"error": f"message must be at most {_MESSAGE_MAX} characters"}), 400
    message = clean_question(message)
    if not message:
        return jsonify({"error": "message is required"}), 400

    conversation_id = body.get("conversation_id")
    if conversation_id is not None:
        conversation_id = _valid_uuid(conversation_id)
        if conversation_id is None:
            return jsonify({"error": "conversation_id must be a UUID"}), 400

    account = body.get("account")
    account_id = ""
    if account is not None:
        if not isinstance(account, dict):
            return jsonify({"error": "account must be an object"}), 400
        cloud = str(account.get("cloud", "azure")).strip().lower()
        if cloud != "azure":
            return jsonify({"error": f"cloud '{cloud}' is not supported yet; supported: azure"}), 400
        account_id = str(account.get("id") or "").strip()

    fake = _fake_mode()
    cfg = _chat_ai_config()
    if not fake and not cfg["configured"]:
        return jsonify({"error": "AI provider not configured"}), 503

    tenant_id = g.user.get("tenant") or ""
    if not tenant_id:
        return jsonify({"error": "tenant context not available; configure OIDC authentication"}), 403
    user_id = str(g.user.get("sub") or "")
    if not user_id:
        return jsonify({"error": "user identity not available"}), 403

    subscription_id = account_id or os.environ.get("AZURE_SUBSCRIPTION_ID", "")
    if not subscription_id and fake:
        subscription_id = "fake-subscription"
    if not subscription_id:
        return jsonify({"error": "account.id or AZURE_SUBSCRIPTION_ID is required"}), 400
    if not _subscription_is_authorized(subscription_id):
        return jsonify({"error": "account is not authorized for this deployment"}), 403

    user_role = g.user.get("role", "viewer")

    if not _STREAM_SLOTS.acquire(blocking=False):
        resp = jsonify({"error": "too many active chats on this server, try again shortly"})
        resp.headers["Retry-After"] = "5"
        return resp, 429
    db = conn = locked_id = None
    handed_off = False
    try:
        backend = FakeBackend() if fake else _build_backend(cfg)
        db = _get_db()
        # The response iterable owns this database manager through completion.
        g.pop("db", None)
        conn = db._get_conn()
        history: list = []
        title = None
        if conversation_id is not None:
            if not convo.conversation_exists(conn, tenant_id, user_id, conversation_id):
                return jsonify({"error": "conversation not found"}), 404
        else:
            title = clean_text(message, convo.TITLE_MAX)
            conversation_id = convo.create_conversation(conn, tenant_id, user_id, title)

        try:
            acquired = convo.try_acquire_turn(conn, conversation_id)
        except Exception:
            # A failed lock query can leave its acquisition status uncertain.
            db._return_connection(close=True, conn=conn)
            raise
        if not acquired:
            return jsonify({"error": "this conversation already has an active reply"}), 409
        locked_id = conversation_id
        if title is None:
            history = convo.load_history(conn, conversation_id)
        convo.add_message(conn, conversation_id, "user", message)

        def dispatch(name: str, args: dict):
            if fake:
                return fake_dispatch(name, args)
            try:
                return _dispatch_tool(name, args, db, subscription_id, tenant_id, user_role)
            finally:
                if name not in guardrails.WRITE_TOOLS:
                    _end_read_transaction(conn)

        run = ChatRun(backend, dispatch, history, message)
        events = _stream_chat(run, conn, conversation_id, title, g.user, tenant_id)
        body = _chat_response_body(events, db, conn, locked_id)
        response = Response(
            body,
            mimetype="text/event-stream",
            headers={"Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no"},
        )
        next(body)
        handed_off = True
        return response
    except Exception:
        logger.exception("Failed to prepare chat conversation")
        return jsonify({"error": "internal server error"}), 500
    finally:
        if not handed_off:
            _release_chat(db, conn, locked_id)


@agent_bp.get("/api/agent/conversations")
def list_agent_conversations():
    principal = getattr(g, "user", None) or {}
    tenant_id = principal.get("tenant") or ""
    user_id = str(principal.get("sub") or "")
    if not tenant_id or not user_id:
        return jsonify({"error": "tenant context not available; configure OIDC authentication"}), 403
    try:
        conn = _get_db()._get_conn()
        return jsonify(convo.list_conversations(conn, tenant_id, user_id)), 200
    except Exception:
        logger.exception("Failed to list conversations")
        return jsonify({"error": "internal server error"}), 500


@agent_bp.get("/api/agent/conversations/<conversation_id>")
def get_agent_conversation(conversation_id: str):
    principal = getattr(g, "user", None) or {}
    tenant_id = principal.get("tenant") or ""
    user_id = str(principal.get("sub") or "")
    if not tenant_id or not user_id:
        return jsonify({"error": "tenant context not available; configure OIDC authentication"}), 403
    cid = _valid_uuid(conversation_id)
    if cid is None:
        return jsonify({"error": "conversation not found"}), 404
    try:
        conn = _get_db()._get_conn()
        found = convo.get_conversation(conn, tenant_id, user_id, cid)
    except Exception:
        logger.exception("Failed to load conversation")
        return jsonify({"error": "internal server error"}), 500
    if found is None:
        return jsonify({"error": "conversation not found"}), 404
    return jsonify(found), 200


@agent_bp.delete("/api/agent/conversations/<conversation_id>")
def delete_agent_conversation(conversation_id: str):
    principal = getattr(g, "user", None) or {}
    tenant_id = principal.get("tenant") or ""
    user_id = str(principal.get("sub") or "")
    if not tenant_id or not user_id:
        return jsonify({"error": "tenant context not available; configure OIDC authentication"}), 403
    cid = _valid_uuid(conversation_id)
    if cid is None:
        return jsonify({"error": "conversation not found"}), 404
    try:
        conn = _get_db()._get_conn()
        deleted = convo.delete_conversation(conn, tenant_id, user_id, cid)
    except Exception:
        logger.exception("Failed to delete conversation")
        return jsonify({"error": "internal server error"}), 500
    if not deleted:
        return jsonify({"error": "conversation not found"}), 404
    return "", 204


@agent_bp.get("/api/agent/config")
def agent_chat_config():
    """Tell clients whether chat is usable and which model answers. Never returns keys."""
    cfg = _chat_ai_config()
    fake = _fake_mode()
    return jsonify(
        {
            "configured": bool(cfg["configured"] or fake),
            "provider": "fake" if fake else cfg["provider"],
            "model": "fake" if fake else (cfg["model"] or cfg["azure_deployment"]),
            "clouds": ["azure"],
        }
    ), 200
