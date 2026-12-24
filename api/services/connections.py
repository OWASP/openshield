"""Outside services an operator connected in the server's environment.

The console refers to a connection by name only. Its address and credential are
never stored in the database, returned by the API, or accepted from a browser.
Every variable below is a JSON object keyed by that name.
"""

import json
import logging
import os
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

import requests

logger = logging.getLogger(__name__)

CHANNELS_ENV = "OPENSHIELD_NOTIFY_CHANNELS"  # {"name": {"url", "secret"}} or {"name": {"chat_id"}} for Telegram
MCP_ENV = "OPENSHIELD_MCP_SERVERS"  # {"name": {"url", "token", "tools": ["allowed tool"]}}
TOOLS_ENV = "OPENSHIELD_CUSTOM_TOOLS"  # {"tool_name": {"url", "token", "read_only": true}}
TELEGRAM_TOKEN_ENV = "OPENSHIELD_TELEGRAM_TOKEN"  # nosec B105 - the name of a variable
TELEGRAM_URL_ENV = "OPENSHIELD_TELEGRAM_API_URL"
BROWSER_ENV = "OPENSHIELD_BROWSER_URL"
_TELEGRAM_URL = "https://api.telegram.org"
_MAX_RESPONSE = 1024 * 1024


class ConnectionFailed(Exception):
    """A short reason that is safe to show: it never contains an address or key."""


def browser_url() -> str:
    """The operator's own shared browser, if the server has one."""
    url = os.environ.get(BROWSER_ENV, "").strip()
    parts = urlsplit(url)
    return url if parts.scheme == "https" and parts.hostname and not parts.username else ""


def configured(variable: str) -> Dict[str, dict]:
    raw = os.environ.get(variable, "").strip()
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except ValueError:
        value = None
    if not isinstance(value, dict):
        logger.error("%s is not a JSON object and was ignored", variable)
        return {}
    usable = {}
    for name, entry in value.items():
        if isinstance(entry, dict) and (_allowed_url(entry.get("url")) or "url" not in entry and entry.get("chat_id")):
            usable[name] = entry
        else:
            logger.error("%s entry %r is invalid and was ignored", variable, name)
    return usable


def _allowed_url(url: Any) -> bool:
    if not isinstance(url, str):
        return False
    parts = urlsplit(url)
    return bool(parts.hostname) and parts.scheme in ("https", "http")


def post(url: str, *, headers: Optional[dict] = None, timeout: float = 10, **body: Any) -> requests.Response:
    """POST without following redirects, so a credential only goes where the operator sent it."""
    try:
        response = requests.post(url, headers=headers, timeout=timeout, allow_redirects=False, stream=True, **body)
        response._content = response.raw.read(_MAX_RESPONSE + 1, decode_content=True)
    except requests.exceptions.Timeout as exc:
        raise ConnectionFailed("The service did not answer in time") from exc
    except (requests.exceptions.RequestException, OSError) as exc:
        raise ConnectionFailed("The service could not be reached") from exc
    except Exception as exc:  # urllib3 errors while reading the body
        raise ConnectionFailed("The service sent an unreadable answer") from exc
    if len(response.content) > _MAX_RESPONSE:
        raise ConnectionFailed("The service sent too much data")
    if not 200 <= response.status_code < 300:
        raise ConnectionFailed(f"The service answered HTTP {response.status_code}")
    return response


def telegram(method: str, timeout: float = 10, **params: Any) -> Any:
    token = os.environ.get(TELEGRAM_TOKEN_ENV, "").strip()
    if not token:
        raise ConnectionFailed("No Telegram token is configured on the server")
    base = os.environ.get(TELEGRAM_URL_ENV, "").strip().rstrip("/") or _TELEGRAM_URL
    reply = post(f"{base}/bot{token}/{method}", json=params, timeout=timeout)
    try:
        body = reply.json()
    except ValueError as exc:
        raise ConnectionFailed("Telegram sent an unreadable answer") from exc
    if not isinstance(body, dict) or not body.get("ok"):
        raise ConnectionFailed("Telegram refused the request")
    return body.get("result")
