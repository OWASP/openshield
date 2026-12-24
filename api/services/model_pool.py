"""Call the model profiles saved on the LLM page, with retries and failover.

A saved profile names a provider and a model. The key and address for that
provider come from the server's environment, never from the profile.
"""

import logging
import os
import time
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import quote

from api.services import ai_provider

logger = logging.getLogger(__name__)

# Provider label: (client, key variable, address variable, address suffix)
_CONNECTIONS = {
    "Azure OpenAI": ("azure_openai", "AZURE_OPENAI_API_KEY", "AZURE_OPENAI_ENDPOINT", ""),
    "OpenAI": ("openai", "OPENAI_API_KEY", None, ""),
    "Anthropic": ("anthropic", "ANTHROPIC_API_KEY", None, ""),
    "Ollama": ("openai_compatible", None, "OLLAMA_BASE_URL", "/v1"),
    "OpenAI compatible": ("openai_compatible", "OPENSHIELD_MODEL_API_KEY", "OPENSHIELD_MODEL_BASE_URL", ""),
}
MAX_OUTPUT_TOKENS = 8192


class NoModel(Exception):
    """No saved profile can be used."""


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


def provider_ready(provider: str) -> bool:
    """Whether the server has what this provider needs."""
    return connection({"id": "", "name": "", "provider": provider, "model": "-"}) is not None


def connection(profile: Dict[str, Any]) -> Optional[Dict[str, str]]:
    """Return the profile in the form ``model_profiles.complete`` takes, or None if the server lacks its settings."""
    client, key_env, url_env, suffix = _CONNECTIONS[profile["provider"]]
    if key_env and not os.environ.get(key_env) and os.environ.get("AI_PROVIDER", "azure_openai") == client:
        key_env = "AI_API_KEY"
    url = os.environ.get(url_env, "").strip().rstrip("/") if url_env else ""
    if url_env and not url:
        return None
    # Azure may use a managed identity and a self-hosted server may have no key.
    if client in ("openai", "anthropic") and not os.environ.get(key_env or "", "").strip():
        return None
    return {
        "id": profile["id"],
        "name": profile["name"],
        "provider": client,
        "model": profile["model"],
        "deployment": quote(profile["model"], safe=""),
        "api_key_env": key_env or "",
        "base_url": url + suffix if url else "",
    }


def stored_profiles(items: Dict[str, List[dict]]) -> List[Dict[str, str]]:
    """The profiles saved on the LLM page that this server can call."""
    return [target for target in map(connection, items.get("profiles", [])) if target]


def candidates(profiles: List[dict], settings: dict, pinned: str = "default", turn: int = 0) -> List[dict]:
    """Profiles to try, in order. Without the pool there is only one."""
    order = {key: place for place, key in enumerate(settings.get("poolOrder", []))}
    ranked = sorted(profiles, key=lambda row: order.get(row["id"], len(order)))
    chosen = next((row for row in ranked if row["id"] == pinned), None)
    if not settings.get("pool"):
        return [row for row in [chosen or next((row for row in ranked if row.get("active")), None)] if row]
    members = [row for row in ranked if not row.get("excluded")]
    if chosen:
        others = [row for row in members if row is not chosen] if settings.get("fallback") else []
        return [chosen, *others]
    if settings.get("strategy") == "Round robin" and members:
        start = turn % len(members)
        members = members[start:] + members[:start]
    return members


class ModelPool:
    """One conversation's view of the saved profiles.

    ``admit(profile_id, limit)`` returns False when a profile used up its
    requests for this minute. ``record`` receives the outcome of every call.
    """

    def __init__(
        self,
        profiles: List[dict],
        settings: dict,
        *,
        pinned: str = "default",
        deadline: float,
        admit: Callable[[str, int], bool],
        record: Callable[[dict], None],
        turn: int = 0,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._settings = settings
        self._deadline = deadline
        self._admit = admit
        self._record = record
        self._sleep = sleep
        ready = [(row, connection(row)) for row in candidates(profiles, settings, pinned, turn)]
        self._ready = [(row, target) for row, target in ready if target]
        if not self._ready:
            raise NoModel

    @property
    def context_characters(self) -> int:
        """About four characters per token, less the reserve, up to the configured share of the window."""
        window = min(row.get("context", 128000) for row, _ in self._ready)
        tokens = window * self._settings["context"] / 100 - self._settings["reserve"]
        return max(4000, int(tokens * 4))

    def complete(self, system: str, messages: list, tools: list) -> dict:
        failure: Exception = NoModel()
        for profile, target in self._ready:
            for attempt in range(self._settings["retries"] + 1):
                left = self._deadline - time.monotonic()
                if left <= 1:
                    raise failure if not isinstance(failure, NoModel) else TimeoutError("time limit reached")
                limit = profile.get("limit", 60)
                if self._settings.get("pacing") == "Conservative":
                    limit = max(1, limit // 2)
                if not self._admit(profile["id"], limit):
                    failure = RuntimeError(f"{profile['name']} reached its request limit")
                    break
                started = time.monotonic()
                try:
                    step = ai_provider.get_tool_completion(
                        target["provider"],
                        os.environ.get(target["api_key_env"], ""),
                        system,
                        messages,
                        tools,
                        target["model"],
                        azure_endpoint=target["base_url"],
                        azure_deployment=target["deployment"],
                        base_url=target["base_url"],
                        max_tokens=min(profile.get("output", 1024), MAX_OUTPUT_TOKENS),
                        temperature=profile.get("temperature"),
                        timeout=min(self._settings["timeout"], left),
                    )
                except Exception as exc:  # noqa: BLE001
                    self._note(profile, started, "Failed")
                    logger.warning("Model profile %s failed: %s", profile["id"], type(exc).__name__)
                    failure = exc
                    if isinstance(exc, ValueError):
                        break  # A rejected key or bad setting will not improve with a retry.
                    delay = self._settings["backoff"] * 2**attempt
                    if attempt == self._settings["retries"] or delay >= self._deadline - time.monotonic():
                        break
                    self._sleep(delay)
                    continue
                self._note(profile, started, "Success")
                return step
        raise failure

    def _note(self, profile: dict, started: float, status: str) -> None:
        self._record(
            {
                "model": profile["model"],
                "profile": profile["name"],
                "duration": round((time.monotonic() - started) * 1000),
                "status": status,
            }
        )
