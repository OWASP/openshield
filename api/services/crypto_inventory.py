"""Helpers for tenant-scoped cryptographic inventory API routes."""

from __future__ import annotations

import os
import re
from typing import Any, Optional

from flask import g

from api.models.finding import DatabaseManager
from api.validation import ValidationError, bounded_string, uuid_string
from scanner.crypto.inventory import InventorySnapshot, build_inventory
from scanner.crypto.models import CryptoValidationError
from scanner.crypto.providers import AzureFindingAdapter

PQC_RULE_IDS = frozenset({"AZ-PQC-001", "AZ-PQC-002", "AZ-PQC-003"})
_TENANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")


def resolve_tenant_id() -> str:
    """Return the verified tenant from the authenticated principal."""
    user = getattr(g, "user", None) or {}
    tenant = user.get("tenant")
    if not isinstance(tenant, str) or not tenant.strip():
        raise PermissionError("tenant context not available; configure OIDC authentication")
    tenant = tenant.strip()
    if not _TENANT_RE.fullmatch(tenant):
        raise PermissionError("tenant context is invalid")
    return tenant


def resolve_account_id(source: Any, *, required: bool = False, use_env_default: bool = True) -> Optional[str]:
    """Validate account_id/subscription_id from request args or body."""
    account_id = source.get("account_id") if hasattr(source, "get") else None
    subscription_id = source.get("subscription_id") if hasattr(source, "get") else None
    if account_id is not None:
        account_id = bounded_string(account_id, "account_id", maximum=128)
        if _ACCOUNT_RE.fullmatch(account_id) is None:
            raise ValidationError("account_id has an invalid format")
    if subscription_id is not None:
        subscription_id = uuid_string(subscription_id, "subscription_id")
    if account_id and subscription_id and account_id.lower() != subscription_id.lower():
        raise ValidationError("account_id and subscription_id must refer to the same account")
    resolved = account_id or subscription_id
    if use_env_default and resolved is None and source is not None and hasattr(source, "get"):
        env_sub = os.environ.get("AZURE_SUBSCRIPTION_ID")
        if env_sub:
            try:
                resolved = uuid_string(env_sub, "subscription_id")
            except ValidationError:
                resolved = None
    if required and not resolved:
        raise ValidationError("account_id or subscription_id is required")
    return resolved


def legacy_inventory_from_db(
    db: DatabaseManager,
    *,
    tenant_id: str,
    requested_account_id: Optional[str] = None,
) -> Optional[InventorySnapshot]:
    """Build a snapshot from the latest completed scan in verified scope."""
    scan = db.get_latest_completed_scan_for_scope(tenant_id, subscription_id=requested_account_id)
    if not scan or not isinstance(scan, dict):
        return None
    if scan.get("tenant_id") != tenant_id:
        return None
    scan_account = str(scan.get("subscription_id") or "")
    if not scan_account:
        return None
    if requested_account_id and requested_account_id.lower() != scan_account.lower():
        return None
    account_id = requested_account_id or scan_account
    scan_id = str(scan.get("scan_id") or "")
    if not scan_id:
        return None
    findings = db.get_findings({"scan_id": scan_id})
    if not isinstance(findings, list):
        findings = []
    relevant = [finding for finding in findings if isinstance(finding, dict) and finding.get("rule_id") in PQC_RULE_IDS]
    adapter = AzureFindingAdapter()
    records = adapter.to_evidence_many(relevant, tenant_id=tenant_id, account_id=account_id)
    generated_at = scan.get("completed_at")
    if hasattr(generated_at, "isoformat"):
        generated_at = generated_at.isoformat()
    return build_inventory(
        records,
        tenant_id=tenant_id,
        account_id=account_id,
        generated_at=generated_at if isinstance(generated_at, str) and generated_at else None,
        limitations=[
            "Legacy Azure findings only include assets associated with AZ-PQC-001/002/003 findings; "
            "compliant assets require the snapshot ingestion API or a full collector.",
            "No live provider scan is performed by this endpoint.",
        ],
    )


def build_submitted_snapshot(
    *,
    tenant_id: str,
    account_id: str,
    evidence: Any = None,
    records: Any = None,
    provider: Optional[str] = None,
    observed_at: Optional[str] = None,
    limitations: Optional[Any] = None,
) -> InventorySnapshot:
    """Build a snapshot from caller-supplied canonical evidence or provider records."""
    from scanner.crypto.models import EvidenceRecord, PROVIDERS
    from scanner.crypto.providers import get_adapter

    items: list[Any] = []
    if evidence is not None:
        if not isinstance(evidence, list):
            raise CryptoValidationError("evidence must be a list")
        for index, raw in enumerate(evidence):
            if not isinstance(raw, dict):
                raise CryptoValidationError(f"evidence[{index}] must be an object")
            candidate = dict(raw)
            if "tenant_id" in candidate and candidate["tenant_id"] != tenant_id:
                raise PermissionError("evidence tenant_id does not match authenticated tenant")
            if "account_id" in candidate and candidate["account_id"] != account_id:
                raise PermissionError("evidence account_id does not match requested account")
            candidate["tenant_id"] = tenant_id
            candidate["account_id"] = account_id
            if "provider" not in candidate and provider:
                candidate["provider"] = provider
            items.append(EvidenceRecord.from_dict(candidate))
    if records is not None:
        if not isinstance(records, list):
            raise CryptoValidationError("records must be a list")
        if not provider or provider not in PROVIDERS:
            raise CryptoValidationError(f"provider must be one of {sorted(PROVIDERS)} when records are supplied")
        adapter = get_adapter(provider)
        if provider == "azure":
            for index, raw in enumerate(records):
                if not isinstance(raw, dict):
                    raise CryptoValidationError(f"records[{index}] must be an object")
                if "tenant_id" in raw and raw["tenant_id"] != tenant_id:
                    raise PermissionError("record tenant_id does not match authenticated tenant")
                if "account_id" in raw and raw["account_id"] != account_id:
                    raise PermissionError("record account_id does not match requested account")
                items.append(adapter.to_evidence(raw, tenant_id=tenant_id, account_id=account_id))
        else:
            items.extend(
                adapter.to_evidence_many(records, tenant_id=tenant_id, account_id=account_id, observed_at=observed_at)
            )
    if not items:
        raise CryptoValidationError("evidence or records must contain at least one item")
    if len(items) > 2000:
        raise CryptoValidationError("snapshot request exceeds 2000 evidence items")
    if limitations is None:
        limitations_list: list[str] = []
    elif isinstance(limitations, list) and all(isinstance(item, str) and len(item) <= 512 for item in limitations):
        limitations_list = list(limitations)
    else:
        raise CryptoValidationError("limitations must be a list of strings up to 512 characters")
    return build_inventory(
        items,
        tenant_id=tenant_id,
        account_id=account_id,
        limitations=limitations_list,
    )
