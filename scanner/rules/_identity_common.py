"""Shared helpers for App Registration and managed-identity rules."""

from typing import Any, Dict, Mapping
from urllib.parse import urlsplit

import requests


def graph_collection(
    url: str, headers: Mapping[str, str], *, required_fields: tuple[str, ...] = ()
) -> list[Dict[str, Any]]:
    """Read a complete Graph collection, raising instead of returning partial data.

    Continuations must remain on Microsoft Graph before receiving the bearer
    token. Repeated links and malformed pages are collection failures.
    Callers declare the nonblank string fields needed for detection or finding
    identity; optional metadata is not validated or rewritten.
    """
    items: list[Dict[str, Any]] = []
    seen: set[str] = set()
    while url:
        if not isinstance(url, str):
            raise ValueError("Invalid Graph continuation")
        parsed = urlsplit(url)
        if parsed.scheme != "https" or parsed.netloc != "graph.microsoft.com":
            raise ValueError("Graph continuation must remain on Microsoft Graph")
        if url in seen:
            raise ValueError("Repeated Graph continuation")
        seen.add(url)
        response = requests.get(url, headers=headers, timeout=30, allow_redirects=False)
        response.raise_for_status()
        if 300 <= response.status_code < 400:
            raise ValueError("Unexpected Graph redirect")
        page = response.json()
        if not isinstance(page, dict) or not isinstance(page.get("value"), list):
            raise ValueError("Invalid Graph collection page")
        if any(not isinstance(item, dict) for item in page["value"]):
            raise ValueError("Invalid Graph collection item")
        for item in page["value"]:
            for field in required_fields:
                value = item.get(field)
                if not isinstance(value, str) or not value.strip():
                    raise ValueError(f"Graph collection item requires a nonblank string field: {field}")
        items.extend(page["value"])
        url = page.get("@odata.nextLink")
        if url is not None and (not isinstance(url, str) or not url):
            raise ValueError("Invalid Graph continuation")
    return items


def application_identity(application: Mapping[str, Any]) -> tuple[str, str]:
    """Return the Graph application object ID and a safe display name."""
    object_id = str(application.get("id", "") or "")
    display_name = str(application.get("displayName") or application.get("appId") or object_id)
    return object_id, display_name


def application_finding(
    application: Mapping[str, Any],
    *,
    rule_id: str,
    rule_name: str,
    severity: str,
    description: str,
    remediation: str,
    playbook: str,
    frameworks: Mapping[str, str],
    metadata: Mapping[str, Any],
) -> Dict[str, Any]:
    """Build the repository-standard finding for a Microsoft Graph application."""
    object_id, display_name = application_identity(application)
    return {
        "rule_id": rule_id,
        "rule_name": rule_name,
        "severity": severity,
        "category": "Identity",
        "resource_id": f"/applications/{object_id}",
        "resource_name": display_name,
        "resource_type": "Microsoft.Graph/applications",
        "description": description,
        "remediation": remediation,
        "playbook": playbook,
        "frameworks": dict(frameworks),
        "metadata": dict(metadata),
    }
