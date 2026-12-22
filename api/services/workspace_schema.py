"""What each console page may store, and the built-in entries it starts from.

Nothing here accepts a credential or a connection address. Those are read from
the server's environment, so console access can never redirect a stored key.
"""

import json
import re
from typing import Any, Callable, Dict, List

from api.agent.agent import TOOL_SCHEMAS
from api.validation import ValidationError

ITEM_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
MAX_FILE_BYTES = 1024 * 1024
_MAX_CONVERSATION_BYTES = 512 * 1024
_MESSAGE_FIELDS = {"role", "text", "names", "confidence", "proposals", "link"}

Check = Callable[[Any], Any]


def _fail(message: str) -> None:
    raise ValidationError(message)


def _text(maximum: int, required: bool = False) -> Check:
    def check(value: Any) -> str:
        value = "" if value is None else value
        if not isinstance(value, str) or len(value) > maximum or "\x00" in value or (required and not value.strip()):
            _fail("text is invalid")
        return value

    return check


def _number(low: float, high: float, kind: type = int) -> Check:
    def check(value: Any) -> Any:
        # Browser forms send numbers as text.
        try:
            number = kind(value) if isinstance(value, (int, float, str)) and not isinstance(value, bool) else None
        except ValueError:
            number = None
        if number is None or not low <= number <= high:
            _fail("number is out of range")
        return number

    return check


def _one(*options: Any) -> Check:
    def check(value: Any) -> Any:
        if value not in options or isinstance(value, bool) != isinstance(options[0], bool):
            _fail("choice is invalid")
        return value

    return check


def _flag(value: Any) -> bool:
    if not isinstance(value, bool):
        _fail("flag is invalid")
    return value


def _ids(value: Any) -> List[str]:
    if not isinstance(value, list) or len(value) > 200:
        _fail("list is invalid")
    if not all(isinstance(item, str) and ITEM_ID.fullmatch(item) for item in value):
        _fail("list is invalid")
    return list(dict.fromkeys(value))


def _messages(value: Any) -> List[dict]:
    if not isinstance(value, list) or len(value) > 500:
        _fail("messages are invalid")
    for message in value:
        if (
            not isinstance(message, dict)
            or not set(message) <= _MESSAGE_FIELDS
            or message.get("role") not in ("user", "assistant")
            or not isinstance(message.get("text"), str)
            or not str(message.get("link") or "/").startswith("/function/tasks/detail?")
            and message.get("link")
        ):
            _fail("messages are invalid")
    if len(json.dumps(value)) > _MAX_CONVERSATION_BYTES:
        _fail("conversation is too large")
    return value


def _file_text(value: Any) -> str:
    if not isinstance(value, str) or "\x00" in value or len(value.encode()) > MAX_FILE_BYTES:
        _fail("file is invalid")
    return value


def _file_name(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 200 or re.search(r"[\\/\x00-\x1f]", value):
        _fail("name is invalid")
    if value in (".", ".."):
        _fail("name is invalid")
    return value


_NAME = _text(120, required=True)
_REGISTRY = {"name": _NAME, "description": _text(2000), "bindings": _ids, "enabled": _flag}

SCHEMAS: Dict[str, Dict[str, Check]] = {
    "agents": {
        "name": _text(64, required=True),
        "description": _text(500),
        "prompt": _text(32000),
        "wrap": _text(16000),
        "kind": _one("Built-in", "Custom"),
        "profile": _text(64),
        "turns": _number(1, 100),
        "timeout": _number(1, 900),
        "trigger": _one("Manual", "On message", "Task completed", "Finding submitted", "Review completed", "Scheduled"),
        "schedule": _text(5),
        "instructions": _text(4000),
        "disabled": _flag,
    },
    "profiles": {
        "name": _text(64, required=True),
        "provider": _one("Azure OpenAI", "OpenAI", "Anthropic", "Ollama", "OpenAI compatible"),
        "model": _text(100, required=True),
        "limit": _number(1, 100000),
        "context": _number(1000, 2000000),
        "output": _number(1, 2000000),
        "temperature": _number(0, 2, float),
        "active": _flag,
        "excluded": _flag,
    },
    "servers": {**_REGISTRY, "transport": _one("HTTP", "SSE", "stdio")},
    "skills": {**_REGISTRY, "servers": _ids, "body": _text(64000)},
    "tools": {**_REGISTRY, "kind": _one("System", "Custom"), "parameters": _text(2000)},
    "policies": {
        "name": _NAME,
        "target": _one("Remediation", "Inventory", "Compliance", "Reporting", "All actions"),
        "match": _text(512, required=True),
        "priority": _number(0, 9999),
        "policy": _one("Require approval", "Block", "Allow", "Model review"),
        "enabled": _flag,
    },
    "exclusions": {
        "name": _NAME,
        "target": _one("Resource group", "Resource ID", "Resource name", "Subscription", "Region"),
        "match": _text(512, required=True),
        "policy": _one("Block"),
        "enabled": _flag,
    },
    "channels": {
        "name": _text(80, required=True),
        "type": _one("DingTalk", "Slack", "Teams", "Telegram", "Webhook"),
        "mode": _one("Realtime", "Digest"),
        "severity": _one("All", "Info", "Low", "Medium", "High", "Critical"),
        "rate": _number(1, 1000),
        "include": _text(500),
        "exclude": _text(500),
        "tasks": _text(500),
        "assets": _text(500),
        "changes": _flag,
        "enabled": _flag,
    },
    "files": {
        "name": _file_name,
        "text": _file_text,
        "directory": _flag,
        "folder": _text(1000),
        "time": _text(40),
    },
    "conversations": {
        "agent": _text(64, required=True),
        "account": _text(200),
        "title": _text(200),
        "messages": _messages,
    },
}
_REQUIRED = {
    "agents": {"name"},
    "profiles": {"name", "provider", "model"},
    "servers": {"name", "transport"},
    "skills": {"name"},
    "tools": {"name"},
    "policies": {"name", "target", "match", "priority", "policy", "enabled"},
    "exclusions": {"name", "target", "match", "enabled"},
    "channels": {"name", "type", "mode", "severity", "enabled"},
    "files": {"name", "text", "directory", "folder"},
    "conversations": {"agent", "messages"},
}

# Who may write. Conversations are private to their owner.
WRITE_ROLES = {"conversations": ("viewer", "operator", "admin"), "files": ("operator", "admin")}
PRIVATE = ("conversations",)

PERSONAL_SETTINGS: Dict[str, Check] = {
    "interval": _one(0, 30, 60, 300, 900),
    "pageSize": _one(10, 20, 50, 100),
    "sendKey": _one("Enter", "Ctrl + Enter"),
}


def _bot(value: Any) -> dict:
    fields = {"enabled": _flag, "chats": _text(500), "users": _text(500), "endpoint": _text(200)}
    if not isinstance(value, dict) or not set(value) <= set(fields):
        _fail("bot is invalid")
    bot = {name: fields[name](item) for name, item in value.items()}
    if bot.get("enabled") and not bot.get("chats", "").strip():
        _fail("bot needs an allowed chat")
    return bot


SHARED_SETTINGS: Dict[str, Check] = {
    "capture": _flag,
    "recording": _flag,
    "concurrency": _number(1, 12),
    "context": _number(10, 100),
    "reserve": _number(0, 100000),
    "timeout": _number(1, 900),
    "retries": _number(0, 10),
    "backoff": _number(1, 120),
    "pool": _flag,
    "fallback": _flag,
    "strategy": _one("Primary first", "Round robin"),
    "poolOrder": _ids,
    "notifications": _flag,
    "baseUrl": _text(300),
    "digest": _number(1, 1440),
    "summaryLength": _number(20, 4000),
    "assetLimit": _number(1, 100),
    "bot": _bot,
    "scopeTools": _ids,
    "reviewModel": _text(64),
    "reviewEnabled": _flag,
    "reviewPrompt": _text(8000),
    "binding": _flag,
    "pacing": _one("Conservative", "Standard", "Custom"),
    "readOnly": _flag,
    "knowledge": _one("Local knowledge base", "Server default", "Off"),
    "requireReview": _one(True, False),
    "withinScope": _one(True, False),
    "interpreter": _one("Disabled", "Managed runtime"),
    "proxy": _one("Server default", "Direct", "Managed proxy"),
}
# Protections the server always applies, and options it does not provide.
FIXED_SETTINGS = {"requireReview": True, "withinScope": True, "interpreter": "Disabled", "proxy": "Server default"}

DEFAULT_SETTINGS = {
    "interval": 60,
    "pageSize": 20,
    "sendKey": "Enter",
    "capture": False,
    "recording": False,
    "concurrency": 3,
    "context": 80,
    "reserve": 4096,
    "timeout": 30,
    "retries": 2,
    "backoff": 5,
    "pool": False,
    "fallback": False,
    "strategy": "Primary first",
    "notifications": False,
    "digest": 30,
    "summaryLength": 120,
    "assetLimit": 3,
    "binding": True,
    "pacing": "Standard",
    "readOnly": False,
    "knowledge": "Local knowledge base",
    **FIXED_SETTINGS,
}

_AGENTS = (
    ("main", "Main", "Answer questions about findings and cloud resources in the active scope."),
    ("goals", "Goal Decomposer", "Break an assessment into individually verifiable goals."),
    ("planner", "Planner", "Identify coverage gaps and prioritise cloud posture checks."),
    ("remediator", "Remediator", "Prepare a change proposal using the finding and its remediation playbook."),
    ("verifier", "Verifier", "Compare the evidence after a change with the original finding."),
    ("reporter", "Report writer", "Summarise scan results, business impact and remediation evidence."),
)
_TOOL_AGENTS = {
    "scan_subscription": ["main", "planner", "verifier"],
    "get_findings": ["main", "planner", "remediator", "reporter", "verifier"],
    "get_compliance_posture": ["main", "goals", "planner", "reporter"],
    "get_attack_paths": ["main", "goals", "planner"],
    "explain_finding": ["main", "reporter", "remediator"],
    "suggest_remediation": ["main", "remediator"],
}

BUILT_IN: Dict[str, Dict[str, dict]] = {
    "agents": {
        key: {
            "name": name,
            "description": description,
            "prompt": description,
            "kind": "Built-in",
            "profile": "default",
            "turns": 8,
            "timeout": 60,
            "trigger": "On message" if key == "main" else "Manual",
        }
        for key, name, description in _AGENTS
    },
    "tools": {
        schema["function"]["name"]: {
            "name": schema["function"]["name"],
            "description": schema["function"]["description"],
            "kind": "System",
            "bindings": _TOOL_AGENTS[schema["function"]["name"]],
            "enabled": True,
        }
        for schema in TOOL_SCHEMAS
    },
}


# The names an agent already uses for its own tools.
RESERVED_TOOLS = {
    *BUILT_IN["tools"],
    *(row["name"] for row in BUILT_IN["tools"].values()),
    "use_skill",
    "search_knowledge",
}


def clean_item(collection: str, item_id: str, value: Any) -> dict:
    """Return a storable copy of ``value`` or raise ValidationError."""
    if not isinstance(value, dict):
        _fail("item must be an object")
    fields = {name: item for name, item in value.items() if name != "id"}
    if not set(fields) <= set(SCHEMAS[collection]):
        _fail("item has unknown fields")
    if not _REQUIRED[collection] <= set(fields):
        _fail("item is incomplete")
    clean = {name: SCHEMAS[collection][name](item) for name, item in fields.items()}
    for name in ("bindings", "servers"):
        if name in SCHEMAS[collection]:
            clean.setdefault(name, [])
    if collection in ("servers", "skills", "tools"):
        clean.setdefault("enabled", True)

    built_in = BUILT_IN.get(collection, {}).get(item_id)
    if collection in BUILT_IN:
        clean["kind"] = built_in["kind"] if built_in else "Custom"
        if built_in and clean["name"] != built_in["name"]:
            _fail("built-in entries keep their name")
    if collection == "tools" and not built_in and not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]{0,63}", clean["name"]):
        _fail("tool name is invalid")
    if (
        collection == "tools"
        and not built_in
        and clean["name"] in {*BUILT_IN["tools"], "use_skill", "search_knowledge"}
    ):
        _fail("tool name is reserved")
    if collection == "agents":
        if clean.get("trigger") == "Scheduled" and not re.fullmatch(
            r"([01]\d|2[0-3]):[0-5]\d", clean.get("schedule", "")
        ):
            _fail("schedule is invalid")
        clean = {**BUILT_IN["agents"]["main"], "trigger": "Manual", "prompt": "", **clean}
    return clean
