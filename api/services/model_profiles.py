"""Model profiles an investigation can use, configured on the server.

``OPENSHIELD_MODEL_PROFILES`` is a JSON list. Each entry names the environment
variable that holds its key, so no credential is stored in the database, sent
to a browser, or written into the profile itself.
"""

import json
import logging
import os
from typing import Any, Dict, Iterable, List, Optional

from api.services.ai_provider import TOOL_PROVIDERS, get_tool_completion

logger = logging.getLogger(__name__)

PROFILES_ENV = "OPENSHIELD_MODEL_PROFILES"
_FIELDS = {"id", "name", "provider", "model", "api_key_env", "base_url", "deployment"}


def _valid(entry: Any) -> bool:
    return (
        isinstance(entry, dict)
        and set(entry) <= _FIELDS
        and all(isinstance(value, str) for value in entry.values())
        and bool(entry.get("id"))
        and entry.get("provider") in TOOL_PROVIDERS
        and (entry["provider"] != "openai_compatible" or bool(entry.get("base_url") and entry.get("model")))
        and (entry["provider"] != "azure_openai" or bool(entry.get("base_url") and entry.get("deployment")))
    )


def _profiles() -> Dict[str, Dict[str, str]]:
    raw = os.environ.get(PROFILES_ENV, "").strip()
    if not raw:
        return {}
    try:
        entries = json.loads(raw)
    except ValueError:
        entries = None
    if not isinstance(entries, list):
        logger.error("%s is not a JSON list; no model profiles are available", PROFILES_ENV)
        return {}
    for index, entry in enumerate(entries):
        if not _valid(entry):
            logger.error("%s entry %d is invalid and was skipped", PROFILES_ENV, index)
    return {entry["id"]: entry for entry in entries if _valid(entry)}


def list_profiles(stored: Iterable[Dict[str, str]] = ()) -> List[Dict[str, str]]:
    """What the console may show: no endpoint, no variable name, no key.

    ``stored`` holds profiles saved in the console. One set on the server wins if both use an ID.
    """
    return [
        {
            "id": entry["id"],
            "name": entry.get("name") or entry["id"],
            "provider": entry["provider"],
            "model": entry.get("model") or entry.get("deployment") or "Provider default",
        }
        for entry in {**{row["id"]: row for row in stored}, **_profiles()}.values()
    ]


def get_profile(profile_id: str, stored: Iterable[Dict[str, str]] = ()) -> Optional[Dict[str, str]]:
    return _profiles().get(profile_id) or next((row for row in stored if row["id"] == profile_id), None)


def complete(profile: Dict[str, str], system: str, messages: list, tools: list) -> dict:
    return get_tool_completion(
        profile["provider"],
        os.environ.get(profile.get("api_key_env") or "", ""),
        system,
        messages,
        tools,
        profile.get("model"),
        azure_endpoint=profile.get("base_url"),
        azure_deployment=profile.get("deployment"),
        base_url=profile.get("base_url"),
    )
