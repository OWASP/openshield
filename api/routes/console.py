"""Console workspace routes: saved configuration, private chats and records."""

import logging
import os
from functools import wraps

from flask import Blueprint, g, jsonify, request

from api.access import allowed_accounts, covers_deployment, forbidden_account, require_principal
from api.models.finding import DatabaseManager
from api.models.workspace import Conflict, WorkspaceStore
from api.services import connections, external_tools, notifications
from api.services.model_pool import provider_ready
from api.services.workspace_schema import (
    BUILT_IN,
    FIXED_SETTINGS,
    ITEM_ID,
    PERSONAL_SETTINGS,
    SCHEMAS,
    SHARED_SETTINGS,
    WRITE_ROLES,
    clean_item,
)
from api.validation import VALIDATION_ERROR_MESSAGE, ValidationError, reject_unknown_fields, require_json_object

console_bp = Blueprint("console", __name__)
logger = logging.getLogger(__name__)

_ADMIN = ("admin",)
_CONFLICTS = {
    "changed": "Someone else changed this entry. Reload to see the current version",
    "storage_full": "The workspace storage limit was reached",
    "notifications_off": "Turn on this channel and the push master switch first",
    "not_provided": "This deployment does not provide that option",
}


def _store() -> WorkspaceStore:
    if "db" not in g:
        g.db = DatabaseManager()
        g.db.connect()
    return WorkspaceStore(g.db)


def _handled(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        try:
            return view(*args, **kwargs)
        except ValidationError:
            return jsonify({"error": VALIDATION_ERROR_MESSAGE}), 400
        except Conflict as conflict:
            return jsonify({"error": _CONFLICTS[conflict.code], "code": conflict.code}), 409
        except Exception:
            logger.error("Workspace request failed")
            return jsonify({"error": "The workspace service could not complete this request"}), 500

    return wrapped


def _refusal(collection: str = "settings"):
    """Return the response that refuses this change, or None."""
    if g.user["role"] not in WRITE_ROLES.get(collection, _ADMIN):
        return jsonify({"error": "This role cannot perform this action"}), 403
    # Shared configuration acts on every account, for example by choosing where findings are sent.
    if collection not in WRITE_ROLES and not covers_deployment():
        return forbidden_account()
    return None


def _version(value) -> int:
    if type(value) is not int or value < 0:
        raise ValidationError("version is invalid")
    return value


def _target(collection: str, item_id: str) -> None:
    if collection not in SCHEMAS or not ITEM_ID.fullmatch(item_id):
        raise ValidationError("entry is invalid")


def _status(items: dict) -> dict:
    """Which saved entries the server can actually connect. Names and states only."""
    channels = connections.configured(connections.CHANNELS_ENV)
    custom = connections.configured(connections.TOOLS_ENV)
    servers = connections.configured(connections.MCP_ENV)
    return {
        "channels": [row["id"] for row in items.get("channels", []) if row["name"] in channels],
        "tools": [row["id"] for row in items["tools"] if row["kind"] == "System" or row["name"] in custom],
        "servers": [row["id"] for row in items.get("servers", []) if row["name"] in servers],
        "profiles": [row["id"] for row in items.get("profiles", []) if provider_ready(row["provider"])],
        "browser": connections.browser_url() if g.user["role"] != "viewer" else "",
        "telegram": bool(os.environ.get(connections.TELEGRAM_TOKEN_ENV, "").strip()),
    }


@console_bp.get("/api/console")
@require_principal()
@_handled
def read_console():
    """Everything the console pages show. Send ``revision`` to skip unchanged items."""
    store, owner = _store(), g.user["sub"]
    scope = allowed_accounts()
    revision = store.revision(owner, scope)
    body = {
        "revision": revision,
        "records": {
            "calls": store.records("call", scope),
            "recordings": store.records("model", scope),
            "deliveries": store.records("delivery", scope),
            "traffic": store.records("traffic", scope) if g.user["role"] == "admin" else [],
            "changes": store.records("change", None) if g.user["role"] == "admin" else [],
        },
    }
    if request.args.get("revision") != revision:
        items = store.items(owner, accounts=scope)
        items.pop("settings", None)
        body |= {
            "status": _status(items),
            "items": {name: items.get(name, []) for name in SCHEMAS},
            "settings": store.settings(owner),
        }
    return jsonify(body)


@console_bp.get("/api/console/files/<item_id>")
@require_principal()
@_handled
def read_file(item_id: str):
    """The text of one file. The list has names and sizes only."""
    _target("files", item_id)
    text = _store().file_text(item_id, allowed_accounts())
    return jsonify({"text": text}) if text is not None else (jsonify({"error": "File not found"}), 404)


@console_bp.put("/api/console/<collection>/<item_id>")
@require_principal()
@_handled
def save_item(collection: str, item_id: str):
    _target(collection, item_id)
    if refused := _refusal(collection):
        return refused
    body = require_json_object(request.get_json(silent=True))
    reject_unknown_fields(body, {"item", "version"})
    item = clean_item(collection, item_id, body.get("item"))
    version = _version(body.get("version"))
    version = _store().save(collection, item_id, item, version, g.user["sub"], accounts=allowed_accounts())
    return jsonify({"version": version})


@console_bp.delete("/api/console/<collection>/<item_id>")
@require_principal()
@_handled
def delete_item(collection: str, item_id: str):
    _target(collection, item_id)
    if refused := _refusal(collection):
        return refused
    if item_id in BUILT_IN.get(collection, {}):
        raise Conflict("not_provided")
    try:
        version = _version(int(request.args.get("version", "")))
    except ValueError as exc:
        raise ValidationError("version is invalid") from exc
    _store().delete(collection, item_id, version, g.user["sub"], allowed_accounts())
    return jsonify({"removed": True})


def _patch(checks: dict) -> dict:
    patch = require_json_object(request.get_json(silent=True))
    reject_unknown_fields(patch, checks)
    if not patch:
        raise ValidationError("no settings were sent")
    return {name: checks[name](value) for name, value in patch.items()}


@console_bp.patch("/api/console-preferences")
@require_principal()
@_handled
def change_preferences():
    """Change the caller's own display preferences."""
    _store().change_settings(_patch(PERSONAL_SETTINGS), g.user["sub"], personal=True)
    return jsonify({"saved": True})


@console_bp.patch("/api/console-settings")
@require_principal(*_ADMIN)
@_handled
def change_settings():
    """Change settings that apply to everyone."""
    if refused := _refusal():
        return refused
    patch = _patch(SHARED_SETTINGS)
    if any(patch.get(name, fixed) != fixed for name, fixed in FIXED_SETTINGS.items()):
        raise Conflict("not_provided")
    _store().change_settings(patch, g.user["sub"], personal=False)
    return jsonify({"saved": True})


@console_bp.get("/api/console-servers")
@require_principal()
@_handled
def server_states():
    """Connect to the enabled MCP servers and list their tools."""
    fresh = request.args.get("fresh") == "1" and g.user["role"] in _ADMIN
    states = {}
    for row in _store().items(collections=["servers"]).get("servers", []):
        if row["enabled"]:
            if row["transport"] == "HTTP":
                state = external_tools.server_status(row["name"], fresh=fresh)
            else:
                state = {"state": "Not supported", "tools": [], "error": "OpenShield connects to MCP servers over HTTP"}
            tools = [{key: tool[key] for key in ("name", "description", "allowed")} for tool in state["tools"]]
            states[row["id"]] = {**state, "tools": tools}
    return jsonify({"servers": states})


@console_bp.post("/api/console-channels/<item_id>/test")
@require_principal(*_ADMIN)
@_handled
def test_channel(item_id: str):
    """Queue one test message. The worker sends it like any other."""
    if refused := _refusal():
        return refused
    store = _store()
    channels = store.items(collections=["channels"]).get("channels", [])
    channel = next((row for row in channels if row["id"] == item_id), None)
    if channel is None:
        return jsonify({"error": "Channel not found"}), 404
    if not channel["enabled"] or not store.settings()["notifications"]:
        raise Conflict("notifications_off")
    message = {"title": "Channel test", "text": "OpenShield can reach this channel.", "severity": "INFO"}
    return jsonify({"id": notifications.queue(store, channel, message, g.user["sub"])}), 202


@console_bp.post("/api/console-bot/test")
@require_principal(*_ADMIN)
@_handled
def test_bot():
    """Ask Telegram who the configured bot is."""
    try:
        return jsonify({"name": str(connections.telegram("getMe").get("username", ""))})
    except connections.ConnectionFailed:
        return jsonify({"error": "Bot connection unavailable", "code": "bot_unavailable"}), 502
