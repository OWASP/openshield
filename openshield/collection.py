"""Validate the provider collection contract (``contracts/collection.v1.json``).

A collector sends one document per finished attempt. ``failed`` means the
account's posture is unknown, so it must say why and cannot carry findings: a
partial list would make every missing finding look resolved.
"""

import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from openshield.accounts import AZURE, PROVIDER_PATTERN, parse_account_ref
from openshield.severity import SeverityContractError, normalize_severity

CONTRACT = json.loads(
    (Path(__file__).resolve().parent.parent / "contracts" / "collection.v1.json").read_text(encoding="utf-8")
)
MAX_FINDINGS = 5000
MAX_ERRORS = 20
_MAX_TEXT = 4000


class CollectionError(ValueError):
    """The document does not satisfy the contract. The message names the field."""


def _fields(value: Any, shape: str, where: str) -> dict:
    if not isinstance(value, dict):
        raise CollectionError(f"{where} must be an object")
    required, optional = set(CONTRACT[shape]["required"]), set(CONTRACT[shape]["optional"])
    if missing := required - set(value):
        raise CollectionError(f"{where}.{min(missing)} is required")
    if unknown := set(value) - required - optional:
        raise CollectionError(f"{where} has an unsupported field: {min(unknown)}")
    return value


def _text(value: Any, where: str, maximum: int = 512) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum or "\x00" in value:
        raise CollectionError(f"{where} must be text of 1 to {maximum} characters")
    return value.strip()


def _timestamp(value: Any, where: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError) as exc:
        raise CollectionError(f"{where} must be an ISO 8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise CollectionError(f"{where} must include a time zone")
    return parsed


def _list(value: Any, where: str, maximum: int) -> list:
    if not isinstance(value, list) or len(value) > maximum:
        raise CollectionError(f"{where} must be a list of at most {maximum} items")
    return value


def _capability(value: Any, where: str) -> str:
    if value not in CONTRACT["capabilities"]:
        raise CollectionError(f"{where} is not a supported capability")
    return value


def _finding(value: Any, where: str) -> dict:
    raw = _fields(value, "finding", where)
    text = ("rule_id", "rule_name", "category", "resource_id", "resource_name", "resource_type")
    finding = {name: _text(raw[name], f"{where}.{name}") for name in text}
    try:
        finding["severity"] = normalize_severity(raw["severity"])
    except SeverityContractError as exc:
        raise CollectionError(f"{where}.severity is not supported") from exc
    if not isinstance(raw["evidence"], dict) or "\\u0000" in json.dumps(raw["evidence"]):
        raise CollectionError(f"{where}.evidence must be an object without null characters")
    finding["evidence"] = raw["evidence"]
    finding["detected_at"] = _timestamp(raw["detected_at"], f"{where}.detected_at")
    for name in ("description", "remediation", "finding_discriminator"):
        finding[name] = _text(raw[name], f"{where}.{name}", _MAX_TEXT) if raw.get(name) else None
    return finding


def parse_collection(document: Any) -> dict:
    """Return the normalized collection, or raise :class:`CollectionError`."""
    raw = _fields(document, "collection", "collection")
    if raw["contract_version"] != CONTRACT["version"]:
        raise CollectionError(f"contract_version must be {CONTRACT['version']}")
    provider = raw["provider"]
    if not isinstance(provider, str) or not re.fullmatch(PROVIDER_PATTERN, provider):
        raise CollectionError("provider must be 2 to 32 lowercase letters, digits or hyphens")
    if provider == AZURE:
        # Compliance and lifecycle read Azure results as a full run of OpenShield's own rules.
        raise CollectionError("OpenShield scans Azure accounts itself")
    if raw["status"] not in CONTRACT["statuses"]:
        raise CollectionError("status is not supported")
    try:
        account = _text(raw["account_id"], "account_id", 128)
        provider, account_id = parse_account_ref(f"{raw['provider']}:{account}")
        scan_id = str(uuid.UUID(raw["scan_id"]))
    except CollectionError:
        raise
    except (ValueError, AttributeError, TypeError) as exc:
        raise CollectionError("account_id or scan_id is invalid") from exc

    started_at = _timestamp(raw["started_at"], "started_at")
    completed_at = _timestamp(raw["completed_at"], "completed_at")
    # Results are ordered by time, so a future one would hide every later result.
    if completed_at > datetime.now(timezone.utc) + timedelta(minutes=5):
        raise CollectionError("completed_at must not be in the future")
    if completed_at < started_at:
        raise CollectionError("completed_at must not be before started_at")

    errors = []
    for index, item in enumerate(_list(raw["errors"], "errors", MAX_ERRORS)):
        where = f"errors[{index}]"
        error = _fields(item, "error", where)
        errors.append(
            {
                "code": _text(error["code"], f"{where}.code", 64),
                "message": _text(error["message"], f"{where}.message", 300),
                "capability": _capability(error["capability"], f"{where}.capability")
                if error.get("capability")
                else None,
            }
        )
    findings = [
        _finding(item, f"findings[{index}]")
        for index, item in enumerate(_list(raw["findings"], "findings", MAX_FINDINGS))
    ]
    keys = {(item["rule_id"], item["resource_id"], item["finding_discriminator"]) for item in findings}
    if len(keys) != len(findings):
        raise CollectionError("findings repeat a rule and resource without a finding_discriminator")
    if raw["status"] == "failed" and (not errors or findings):
        raise CollectionError("a failed collection needs at least one error and no findings")
    if raw["status"] == "completed" and errors:
        raise CollectionError("a completed collection cannot carry errors")

    capabilities = _list(raw["capabilities"], "capabilities", len(CONTRACT["capabilities"]))
    return {
        "provider": provider,
        "account_id": account_id,
        "scan_id": scan_id,
        "started_at": started_at,
        "completed_at": completed_at,
        "status": raw["status"],
        "capabilities": sorted({_capability(item, "capabilities") for item in capabilities}),
        "errors": errors,
        "findings": findings,
    }
