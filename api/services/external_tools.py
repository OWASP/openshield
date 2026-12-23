"""Tools from MCP servers and custom HTTP tools, for the agents they are assigned to.

An MCP server describes its own tools, so its word is not enough: an agent can
call only the tools the operator listed for that server. Results are untrusted.
"""

import json
import logging
import re
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from api.agent.guardrails import wrap_untrusted
from api.services.connections import MCP_ENV, TOOLS_ENV, ConnectionFailed, configured, post
from api.services.workspace_schema import RESERVED_TOOLS

logger = logging.getLogger(__name__)

_PROTOCOL = "2025-06-18"
_CACHE_SECONDS = 300
_MAX_RESULT = 20000
_cache: Dict[str, Tuple[float, dict]] = {}
_cache_lock = threading.Lock()


class McpClient:
    """The part of MCP over streamable HTTP that OpenShield uses: list and call tools."""

    def __init__(self, entry: dict, timeout: float = 15) -> None:
        self._url = entry["url"]
        self._timeout = timeout
        self._headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
        if entry.get("token"):
            self._headers["Authorization"] = f"Bearer {entry['token']}"
        self._id = 0
        result = self._request(
            "initialize",
            {
                "protocolVersion": _PROTOCOL,
                "capabilities": {},
                "clientInfo": {"name": "openshield", "version": "1.0"},
            },
        )
        self._headers["MCP-Protocol-Version"] = str(result.get("protocolVersion", _PROTOCOL))
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _send(self, message: dict) -> Any:
        response = post(self._url, headers=self._headers, json=message, timeout=self._timeout)
        session = response.headers.get("Mcp-Session-Id")
        if session:
            self._headers["Mcp-Session-Id"] = session
        return response

    def _request(self, method: str, params: dict) -> dict:
        self._id += 1
        response = self._send({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params})
        text = response.content.decode("utf-8", "replace")
        if "text/event-stream" in response.headers.get("Content-Type", ""):
            events = [
                "\n".join(line[5:].strip() for line in event.splitlines() if line.startswith("data:"))
                for event in text.replace("\r\n", "\n").split("\n\n")
            ]
        else:
            events = [text]
        for event in events:
            try:
                message = json.loads(event)
            except ValueError:
                continue
            if isinstance(message, dict) and message.get("id") == self._id:
                if isinstance(message.get("result"), dict):
                    return message["result"]
                raise ConnectionFailed("The MCP server returned an error")
        raise ConnectionFailed("The MCP server sent no usable answer")

    def tools(self) -> List[dict]:
        found, cursor = [], None
        for _ in range(10):
            page = self._request("tools/list", {"cursor": cursor} if cursor else {})
            rows = page.get("tools") or []
            found += [row for row in rows if isinstance(row, dict) and isinstance(row.get("name"), str)]
            cursor = page.get("nextCursor")
            if not cursor:
                break
        return found

    def call(self, name: str, arguments: dict) -> dict:
        result = self._request("tools/call", {"name": name, "arguments": arguments})
        parts = [part.get("text", "") for part in result.get("content") or [] if isinstance(part, dict)]
        text = "\n".join(part for part in parts if isinstance(part, str))[:_MAX_RESULT]
        return {"error": text or "tool_failed"} if result.get("isError") else {"result": text}


def server_status(name: str, *, fresh: bool = False) -> dict:
    """``{"state", "tools", "error"}`` for one server. The result is kept for a few minutes."""
    entry = configured(MCP_ENV).get(name)
    if entry is None:
        return {"state": "Not configured", "tools": [], "error": "No connection with this name is set on the server"}
    with _cache_lock:
        kept = _cache.get(name)
    if kept and not fresh and time.monotonic() - kept[0] < _CACHE_SECONDS:
        return kept[1]
    listed = entry.get("tools") if isinstance(entry.get("tools"), list) else []
    try:
        tools = McpClient(entry).tools()
        status = {
            "state": "Connected",
            "tools": [
                {
                    "name": tool["name"],
                    "description": str(tool.get("description") or "")[:1000],
                    "allowed": tool["name"] in listed,
                    "schema": tool.get("inputSchema"),
                }
                for tool in tools
            ],
            "error": "",
        }
    except ConnectionFailed as exc:
        status = {"state": "Disconnected", "tools": [], "error": str(exc)}
    with _cache_lock:
        _cache[name] = (time.monotonic(), status)
    return status


def _schema(name: str, description: str, parameters: Any) -> dict:
    if not isinstance(parameters, dict) or parameters.get("type") != "object":
        parameters = {"type": "object", "properties": {"input": {"type": "string"}}}
    return {"type": "function", "function": {"name": name, "description": description, "parameters": parameters}}


def _parameters(text: Optional[str]) -> Any:
    try:
        return json.loads(text or "")
    except ValueError:
        return None


def for_agent(servers: List[dict], tools: List[dict], role: str) -> Dict[str, tuple]:
    """Return ``{model tool name: (schema, function)}`` for the assigned entries."""
    offered: Dict[str, tuple] = {}
    for server in servers:
        entry = configured(MCP_ENV).get(server["name"])
        if entry is None or server["transport"] != "HTTP":
            continue
        prefix = re.sub(r"[^a-zA-Z0-9]+", "_", server["name"]).strip("_")[:24]
        for tool in server_status(server["name"])["tools"]:
            if not tool["allowed"]:
                continue
            name = f"{prefix}_{re.sub(r'[^a-zA-Z0-9_]+', '_', tool['name'])}"[:64]

            if name in RESERVED_TOOLS:
                name = f"mcp_{name}"

            def call(args: dict, entry: dict = entry, tool: str = tool["name"], name: str = name) -> Any:
                try:
                    result = McpClient(entry).call(tool, args)
                except ConnectionFailed as exc:
                    result = {"error": str(exc)}
                return result if "error" in result else wrap_untrusted(name, result)

            offered[name] = (_schema(name, tool["description"], tool["schema"]), call)

    connected = configured(TOOLS_ENV)
    for tool in tools:
        entry = connected.get(tool["name"])
        # A tool that may change something follows the same rule as other writes.
        if entry is None or (role == "viewer" and entry.get("read_only") is not True):
            continue

        def run(args: dict, entry: dict = entry, name: str = tool["name"]) -> Any:
            headers = {"Authorization": f"Bearer {entry['token']}"} if entry.get("token") else {}
            try:
                reply = post(entry["url"], headers=headers, json={"tool": name, "arguments": args}, timeout=20)
            except ConnectionFailed as exc:
                return {"error": str(exc)}
            return wrap_untrusted(name, reply.content.decode("utf-8", "replace")[:_MAX_RESULT])

        note = tool.get("parameters") if _parameters(tool.get("parameters")) is None else ""
        description = f"{tool.get('description', '')}\n{note or ''}".strip()
        offered[tool["name"]] = (_schema(tool["name"], description, _parameters(tool.get("parameters"))), run)
    return offered
