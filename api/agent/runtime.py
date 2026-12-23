"""Run a saved agent: its prompt, model, tools, skills and limits.

Every caller comes through here, so a tool that is switched off or not assigned
to an agent cannot be called from Chat, a schedule or the chat bot.
"""

import logging
import time
from typing import Any, Callable, Dict, List

from ai.retriever import VectorStoreNotBuilt, retrieve
from api.agent.agent import TOOL_SCHEMAS, run_agent
from api.agent.guardrails import wrap_untrusted
from api.models.workspace import WorkspaceStore
from api.services import external_tools, interception
from api.services.model_pool import ModelPool, NoModel
from openshield.accounts import AZURE, parse_account_ref

logger = logging.getLogger(__name__)

MAX_TURNS = 20
# Which kind of action each tool is, for interception rules.
_ACTIONS = {
    "scan_subscription": "Inventory",
    "get_findings": "Inventory",
    "get_attack_paths": "Inventory",
    "get_compliance_posture": "Compliance",
    "explain_finding": "Reporting",
    "suggest_remediation": "Remediation",
}
# These read text already on the server, so rules about cloud resources do not apply.
_LOCAL_TOOLS = ("use_skill", "search_knowledge")
_INPUT_LIMIT = 500


class AgentUnavailable(Exception):
    """``code`` is part of the API: ``unknown_agent`` or ``agent_disabled``."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _bound(rows: List[dict], agent_id: str) -> List[dict]:
    return [row for row in rows if row.get("enabled", True) and agent_id in row.get("bindings", [])]


def _instructions(agent: dict, skills: List[dict]) -> str:
    parts = [f"Your role is {agent['name']}.", agent.get("prompt", ""), agent.get("instructions", "")]
    if skills:
        listed = "\n".join(f"- {row['name']}: {row.get('description', '')}" for row in skills)
        parts.append(f"Call use_skill to read one of these skills when it fits the question:\n{listed}")
    if agent.get("wrap"):
        parts.append(f"For your final answer: {agent['wrap']}")
    return "\n\n".join(part for part in parts if part.strip())


def _skill_tool(skills: List[dict], used: List[str]) -> Dict[str, tuple]:
    if not skills:
        return {}
    by_name = {row["name"]: row for row in skills}

    def read(args: dict) -> Any:
        skill = by_name.get(args.get("name"))
        if skill is None:
            return {"error": "unknown_skill"}
        used.append(skill["id"])
        # An administrator wrote this text, so it may guide the agent.
        return f"Skill instructions for {skill['name']}:\n{skill.get('body') or skill.get('description', '')}"

    schema = {
        "type": "function",
        "function": {
            "name": "use_skill",
            "description": "Read the instructions of one skill.",
            "parameters": {
                "type": "object",
                "properties": {"name": {"type": "string", "enum": sorted(by_name)}},
                "required": ["name"],
            },
        },
    }
    return {"use_skill": (schema, read)}


def _knowledge(args: dict) -> Any:
    query = args.get("query")
    if not isinstance(query, str) or not query.strip():
        return {"error": "query is required"}
    try:
        return wrap_untrusted("search_knowledge", retrieve(query[:500], n_results=4))
    except VectorStoreNotBuilt:
        return {"error": "knowledge_base_not_built"}
    except Exception:
        logger.exception("Knowledge search failed")
        return {"error": "knowledge_search_failed"}


_KNOWLEDGE_TOOL = (
    {
        "type": "function",
        "function": {
            "name": "search_knowledge",
            "description": "Search OpenShield's own library of cloud security guidance and controls.",
            "parameters": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]},
        },
    },
    _knowledge,
)


def ask(
    store: WorkspaceStore,
    db: Any,
    question: str,
    *,
    agent_id: str,
    account: str,
    tenant_id: str,
    role: str,
    actor: str,
    session: str,
    fallback: dict,
    admit: Callable[[str, int], bool],
    max_seconds: int,
) -> dict:
    """Answer ``question`` about ``account`` as the saved agent ``agent_id``.

    ``fallback`` holds the provider arguments of the server's own model, used
    when no saved profile is active and usable.
    """
    items = store.items(collections=["agents", "tools", "skills", "profiles", "policies", "exclusions", "servers"])
    settings = store.settings()
    agent = next((row for row in items["agents"] if row["id"] == agent_id), None)
    if agent is None:
        raise AgentUnavailable("unknown_agent")
    if agent.get("disabled"):
        raise AgentUnavailable("agent_disabled")

    cloud, subscription_id = parse_account_ref(account)
    entry = {"session": session, "agent": agent["name"]}
    if settings["binding"]:
        # The findings an agent reads come from this scan, so its activity is listed with it.
        latest = db.get_latest_completed_scan([account])
        if latest:
            entry["task"] = str(latest["scan_id"])
    enabled = {row["name"] for row in _bound(items["tools"], agent_id) if row["kind"] == "System"}
    skills = _bound(items.get("skills", []), agent_id)
    used: List[str] = []
    linked = {key for skill in skills for key in skill.get("servers", [])}
    servers = [
        row
        for row in items.get("servers", [])
        if row.get("enabled") and (agent_id in row.get("bindings", []) or row["id"] in linked)
    ]
    custom = [row for row in _bound(items["tools"], agent_id) if row["kind"] == "Custom"]
    extra = {**external_tools.for_agent(servers, custom, role), **_skill_tool(skills, used)}
    if settings["knowledge"] != "Off":
        extra["search_knowledge"] = _KNOWLEDGE_TOOL
    tool_ids = {row["name"]: row["id"] for row in custom}

    def on_call(name: str, args: dict, duration: int, worked: bool) -> None:
        call = {"tool": name, "input": str(args)[:_INPUT_LIMIT], "duration": duration}
        if name == "use_skill" and worked:
            call["skill"] = used[-1]
        store.record("call", actor, {**entry, **call, "status": "Success" if worked else "Failed"}, account)

    def refuse(name: str, args: dict) -> str:
        if name in _LOCAL_TOOLS:
            return ""
        # A tool from outside has no known action, so only rules for all actions apply to it.
        action = _ACTIONS.get(name, "All actions")
        scope = settings.get("scopeTools")
        known = name in _ACTIONS or name in tool_ids
        if scope is not None and known and tool_ids.get(name, name) not in scope:
            return ""
        finding = args.get("finding_id")
        row = db.get_finding_by_id(finding, accounts=[account]) if type(finding) is int else None
        whole = f"/subscriptions/{subscription_id}" if cloud == AZURE else account
        resource_id = (row or {}).get("resource_id") or whole
        try:
            interception.check(items, action, interception.resource(resource_id, cloud, subscription_id))
        except interception.Blocked as blocked:
            return blocked.code
        return ""

    def on_model(result: dict) -> None:
        if settings["recording"]:
            store.record("model", actor, {**entry, **result}, account)

    deadline = time.monotonic() + min(agent["timeout"], max_seconds)
    try:
        pool = ModelPool(
            items.get("profiles", []),
            settings,
            pinned=agent.get("profile", "default"),
            deadline=deadline,
            admit=admit,
            record=on_model,
            turn=int(time.time()),
        )
    except NoModel:
        pool = None
        if not fallback:
            raise

    return run_agent(
        question=question,
        subscription_id=subscription_id,
        cloud=cloud,
        tenant_id=tenant_id,
        db_conn=db,
        **(fallback or {"provider": "", "api_key": ""}),
        max_iterations=min(agent["turns"], MAX_TURNS),
        user_role=role,
        complete=pool.complete if pool else None,
        tools=[schema for schema in TOOL_SCHEMAS if schema["function"]["name"] in enabled],
        instructions=_instructions(agent, skills),
        extra_tools=extra,
        refuse=refuse,
        on_call=on_call,
        deadline=deadline,
        max_transcript=pool.context_characters if pool else None,
    )
