"""Turn posture events into messages and deliver them to the saved channels.

A message is stored as a ``delivery`` record before it is sent, so the log shows
what happened to it and a restart does not lose it.
"""

import base64
import hashlib
import hmac
import json
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode

from api.models.workspace import WorkspaceStore
from api.services.connections import CHANNELS_ENV, ConnectionFailed, configured, post, telegram

MAX_ATTEMPTS = 5
_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _words(value: Optional[str]) -> List[str]:
    return [word.strip().lower() for word in (value or "").split(",") if word.strip()]


def wants(channel: dict, event: Dict[str, Any]) -> bool:
    """Whether a channel's filters accept an event. An exclusion wins over an inclusion."""
    if event.get("change") and not channel.get("changes"):
        return False
    if channel["severity"] != "All" and _RANK.get(event["severity"], 0) < _RANK[channel["severity"].upper()]:
        return False
    kind = (event.get("category") or "").lower()
    include, tasks, assets = (_words(channel.get(name)) for name in ("include", "tasks", "assets"))
    if kind in _words(channel.get("exclude")) or (include and kind not in include):
        return False
    if tasks and str(event.get("task", "")).lower() not in tasks:
        return False
    return not assets or any(str(asset).lower() in assets for asset in event.get("asset_ids", []))


def message(event: Dict[str, Any], settings: dict) -> Dict[str, Any]:
    names, limit = event.get("assets", []), settings["assetLimit"]
    lines = [str(event.get("summary") or "")[: settings["summaryLength"]]]
    if names:
        extra = f" and {len(names) - limit} more" if len(names) > limit else ""
        lines.append("Assets: " + ", ".join(names[:limit]) + extra)
    base = (settings.get("baseUrl") or "").rstrip("/")
    if base.startswith(("https://", "http://")) and event.get("path"):
        lines.append(base + event["path"])
    return {"title": event["title"], "text": "\n".join(filter(None, lines)), "severity": event["severity"]}


def queue(store: WorkspaceStore, channel: dict, content: dict, actor: str, account: str = "", digest: int = 0) -> str:
    due = datetime.now(timezone.utc) + timedelta(minutes=digest)
    body = {"channel": channel["name"], "channel_id": channel["id"], "status": "Pending", "attempts": 0, "error": ""}
    return store.record("delivery", actor, {**body, **content, "due": due.isoformat(), "digest": bool(digest)}, account)


def queue_events(store: WorkspaceStore, events: List[Dict[str, Any]]) -> int:
    settings = store.settings()
    if not settings["notifications"] or not events:
        return 0
    count = 0
    for channel in store.items(collections=["channels"]).get("channels", []):
        for event in events:
            if channel["enabled"] and wants(channel, event):
                digest = settings["digest"] if channel["mode"] == "Digest" else 0
                queue(store, channel, message(event, settings), "worker", event.get("account", ""), digest)
                count += 1
    return count


def _escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def send(channel: dict, title: str, text: str, severity: str) -> None:
    """Deliver one message or raise ConnectionFailed with a reason that is safe to store."""
    entry = configured(CHANNELS_ENV).get(channel["name"])
    if entry is None:
        raise ConnectionFailed("No connection with this name is set on the server")
    kind, secret = channel["type"], str(entry.get("secret") or "")
    whole = f"{title}\n{text}".strip()
    if kind == "Telegram":
        if not entry.get("chat_id"):
            raise ConnectionFailed("This connection has no chat_id")
        telegram("sendMessage", chat_id=entry["chat_id"], text=whole[:4000])
        return
    if "url" not in entry:
        raise ConnectionFailed("This connection has no address")
    url = entry["url"]
    if kind == "Slack":
        post(url, json={"text": _escape(whole)[:30000]})
    elif kind == "Teams":
        card = {
            "type": "AdaptiveCard",
            "version": "1.4",
            "body": [
                {"type": "TextBlock", "text": title, "weight": "Bolder", "wrap": True},
                {"type": "TextBlock", "text": text.replace("\n", "\n\n")[:20000], "wrap": True},
            ],
        }
        attachment = {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}
        post(url, json={"type": "message", "attachments": [attachment]})
    elif kind == "DingTalk":
        if secret:
            stamp = str(round(time.time() * 1000))
            digest = hmac.new(secret.encode(), f"{stamp}\n{secret}".encode(), hashlib.sha256).digest()
            signature = urlencode({"timestamp": stamp, "sign": base64.b64encode(digest).decode()})
            url += ("&" if "?" in url else "?") + signature
        reply = post(url, json={"msgtype": "text", "text": {"content": whole[:15000]}})
        try:
            refused = reply.json().get("errcode") != 0
        except (ValueError, AttributeError):
            refused = True
        if refused:
            raise ConnectionFailed("DingTalk refused the message")
    else:
        now = datetime.now(timezone.utc).isoformat()
        payload = {"title": title, "text": text, "severity": severity, "sent_at": now}
        body = json.dumps(payload).encode()
        headers = {"Content-Type": "application/json"}
        if secret:
            headers["X-OpenShield-Signature"] = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        post(url, headers=headers, data=body)


def deliver(store: WorkspaceStore) -> int:
    """Send what is due. Returns how many messages were tried."""
    settings = store.settings()
    channels = {row["id"]: row for row in store.items(collections=["channels"]).get("channels", [])}
    tried = 0
    for group in store.due_deliveries():
        first = group[0]
        channel = channels.get(first["channel_id"])
        if channel is None or not channel["enabled"] or not settings["notifications"]:
            store.finish_deliveries(group, "Failed", "The channel was turned off or removed", None)
            continue
        if store.sent_last_minute(channel["id"]) >= channel.get("rate", 20):
            continue
        tried += 1
        if len(group) > 1:
            worst = max((row["severity"] for row in group), key=lambda level: _RANK.get(level, 0))
            text = "\n\n".join(f"[{row['severity']}] {row['title']}\n{row['text']}" for row in group)
            title = f"OpenShield digest: {len(group)} updates"
        else:
            worst, title, text = first["severity"], first["title"], first["text"]
        try:
            send(channel, title, text, worst)
        except ConnectionFailed as exc:
            attempts = first["attempts"] + 1
            retry = None if attempts >= MAX_ATTEMPTS else 30 * 2**attempts
            store.finish_deliveries(group, "Failed" if retry is None else "Pending", str(exc), retry)
        else:
            store.finish_deliveries(group, "Sent", "", None)
    return tried
