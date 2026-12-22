"""Unified deterministic cryptographic assessment pipeline."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from scanner.crypto.certificates import assess_certificate, assess_certificate_metadata
from scanner.crypto.inventory import InventorySnapshot
from scanner.crypto.keys import assess_key
from scanner.crypto.models import (
    EvidenceRecord,
    CryptoValidationError,
    parse_timestamp,
    parse_timestamp_dt,
    validate_metadata,
)
from scanner.crypto.rules import RULES, rule_catalogue
from scanner.crypto.software import assess_software_dependency
from scanner.crypto.tls import assess_ssh, assess_tls, assess_vpn
from scanner.evaluation import STATUSES

ASSESSMENT_SCHEMA_VERSION = "1.0"
MAX_BATCH_ASSETS = 1000

_KEY_ASSET_TYPES = {"asymmetric_key", "symmetric_key", "firmware_signing"}
_SOFTWARE_ASSET_TYPES = {"software_dependency", "cryptographic_library"}
_CERTIFICATE_FIELDS = {
    "not_before",
    "not_after",
    "signature_algorithm",
    "signature_hash",
    "public_key_algorithm",
    "public_key_size",
    "key_usage",
    "extended_key_usage",
    "has_key_usage",
    "has_extended_key_usage",
    "is_ca",
    "certificate",
    "certificate_pem",
    "validity_days",
    "days_until_expiry",
}
_TLS_FIELDS = {
    "protocol",
    "protocol_version",
    "tls_versions",
    "cipher_suites",
    "key_exchange",
    "hostname_verification",
    "trust_validation",
}
_SSH_FIELDS = {"kex_algorithms", "ciphers", "macs", "host_key_algorithms"}
_VPN_FIELDS = {
    "protocol",
    "encryption",
    "encryption_algorithms",
    "dh_group",
    "dh_groups",
    "pfs",
    "perfect_forward_secrecy",
}
_KEY_FIELDS = {
    "algorithm",
    "parameter_set",
    "key_size",
    "asset_type",
    "rotation_enabled",
    "rotated_at",
    "rotation_period_days",
    "enabled",
    "expires_at",
    "exportable",
    "protection_level",
    "pending_deletion",
    "deletion_scheduled",
}
_SOFTWARE_FIELDS = {"name", "version", "ecosystem", "algorithm", "algorithms"}

_ASSET_TOP_LEVEL_FIELDS = {
    "resource_id",
    "resource_type",
    "asset_type",
    "asset_id",
    "name",
    "tenant_id",
    "account_id",
    "provider",
    "component",
    "location",
    "algorithm",
    "parameter_set",
    "protocol",
    "protocol_version",
    "key_size",
    "key_usage",
    "metadata",
    "crypto",
    "evidence",
    "dependencies",
    "first_observed",
    "last_observed",
    "confidence",
    "quantum_classification",
    "projection",
    "observations",
    "fingerprint_sha256",
}


def _reference_time(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, str):
        parsed = parse_timestamp(value, "reference_time")
        return parse_timestamp_dt(parsed)
    raise CryptoValidationError("reference_time must be an ISO-8601 timestamp")


def _normalize_input(asset: Any) -> Tuple[Dict[str, Any], str, str, Optional[str]]:
    if not isinstance(asset, dict):
        raise CryptoValidationError("asset must be an object")
    data = dict(asset)
    crypto = data.get("crypto")
    if isinstance(crypto, dict):
        for field in ("algorithm", "parameter_set", "protocol", "protocol_version", "key_size", "key_usage"):
            if field not in data and field in crypto:
                data[field] = crypto[field]
    asset_type = data.get("asset_type")
    if not isinstance(asset_type, str) or not asset_type.strip() or len(asset_type) > 64:
        raise CryptoValidationError("asset_type must be a non-empty string up to 64 characters")
    asset_type = asset_type.strip().lower()
    asset_id = data.get("asset_id")
    if asset_id is not None:
        if not isinstance(asset_id, str) or not asset_id.strip() or len(asset_id) > 192:
            raise CryptoValidationError("asset_id must be a non-empty string up to 192 characters")
        asset_id = asset_id.strip()
    resource_id = data.get("resource_id") or data.get("id")
    if resource_id is None:
        resource_id = f"crypto:asset:{asset_id}" if asset_id else "crypto:asset:unknown"
    if not isinstance(resource_id, str) or not resource_id.strip() or len(resource_id) > 1024:
        raise CryptoValidationError("resource_id must be a non-empty string up to 1024 characters")
    data["metadata"] = validate_metadata(data.get("metadata") if "metadata" in data else {})
    return data, asset_type, resource_id.strip(), asset_id


def _merge_config(data: Dict[str, Any], metadata: Dict[str, Any], fields: set[str]) -> Dict[str, Any]:
    merged: Dict[str, Any] = {}
    for field in fields:
        if field in metadata:
            merged[field] = metadata[field]
    for field in fields:
        if field in data and data[field] is not None:
            merged[field] = data[field]
    return merged


def _finding_from_evaluation(
    rule_id: str, evaluation: Dict[str, Any], *, asset_id: Optional[str], resource_id: str
) -> Dict[str, Any]:
    existing = evaluation.get("finding")
    if isinstance(existing, dict):
        finding = dict(existing)
    else:
        definition = RULES[rule_id]
        finding = {
            "rule_id": rule_id,
            "rule_name": definition["name"],
            "severity": definition["severity"],
            "category": definition["category"],
            "resource_id": resource_id,
            "resource_type": "crypto:asset",
            "description": definition["description"],
            "reason_code": evaluation.get("reason_code"),
            "reason": evaluation.get("reason"),
            "evidence": evaluation.get("evidence", {}),
        }
    if asset_id and "asset_id" not in finding:
        finding["asset_id"] = asset_id
    finding["rule_id"] = rule_id
    finding["resource_id"] = finding.get("resource_id") or resource_id
    return finding


def summarize_evaluations(evaluations: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    counts = {status: 0 for status in sorted(STATUSES)}
    by_rule: Dict[str, Dict[str, int]] = {}
    for evaluation in evaluations:
        status = evaluation.get("status")
        rule_id = evaluation.get("rule_id")
        if status in counts:
            counts[status] += 1
        if isinstance(rule_id, str):
            bucket = by_rule.setdefault(rule_id, {item: 0 for item in sorted(STATUSES)})
            if status in bucket:
                bucket[status] += 1
    return {
        "total_evaluations": len(evaluations),
        "status_counts": counts,
        "by_rule": dict(sorted(by_rule.items())),
    }


def _public_evaluation(evaluation: Dict[str, Any], *, asset_id: Optional[str]) -> Dict[str, Any]:
    item = dict(evaluation)
    if asset_id and "asset_id" not in item:
        item["asset_id"] = asset_id
    return item


def assess_asset(asset: Any, *, reference_time: Any = None) -> Dict[str, Any]:
    """Assess one normalized asset/evidence description deterministically."""
    ref = _reference_time(reference_time)
    data, asset_type, resource_id, asset_id = _normalize_input(asset)
    metadata = data.get("metadata") or {}
    resource_type = data.get("resource_type")
    if resource_type is not None and (not isinstance(resource_type, str) or len(resource_type) > 256):
        raise CryptoValidationError("resource_type must be a string up to 256 characters")

    evaluations: List[Dict[str, Any]] = []
    certificate_metadata: Optional[Dict[str, Any]] = None
    if asset_type == "tls_configuration":
        config = _merge_config(data, metadata, _TLS_FIELDS)
        config["resource_id"] = resource_id
        if asset_id:
            config["asset_id"] = asset_id
        config.setdefault("protocol", data.get("protocol") or metadata.get("protocol") or "TLS")
        config["protocol_version"] = data.get("protocol_version") or metadata.get("protocol_version")
        result = assess_tls(config)
        evaluations = result["evaluations"]
    elif asset_type == "ssh_configuration":
        config = _merge_config(data, metadata, _SSH_FIELDS)
        config["resource_id"] = resource_id
        if asset_id:
            config["asset_id"] = asset_id
        evaluations = assess_ssh(config)["evaluations"]
    elif asset_type == "vpn_configuration":
        config = _merge_config(data, metadata, _VPN_FIELDS)
        config["resource_id"] = resource_id
        if asset_id:
            config["asset_id"] = asset_id
        evaluations = assess_vpn(config)["evaluations"]
    elif asset_type in _KEY_ASSET_TYPES:
        config = _merge_config(data, metadata, _KEY_FIELDS)
        config["resource_id"] = resource_id
        config["asset_type"] = asset_type
        if asset_id:
            config["asset_id"] = asset_id
        evaluations = assess_key(config, reference_time=ref)["evaluations"]
    elif asset_type in _SOFTWARE_ASSET_TYPES:
        config = _merge_config(data, metadata, _SOFTWARE_FIELDS)
        config["resource_id"] = resource_id
        if asset_id:
            config["asset_id"] = asset_id
        # Asset resource names are useful for library/dependency finders when
        # the explicit dependency name is absent.
        if not config.get("name") and isinstance(data.get("name"), str) and data["name"].strip():
            config["name"] = data["name"].strip()
        if not config.get("name") and isinstance(data.get("resource_id"), str):
            parts = [part for part in data["resource_id"].split("/") if part]
            if parts:
                config["name"] = parts[-1]
        evaluations = assess_software_dependency(config)["evaluations"]
    elif asset_type == "certificate":
        config = _merge_config(data, metadata, _CERTIFICATE_FIELDS)
        raw = config.pop("certificate_pem", None) or config.pop("certificate", None)
        if raw is not None:
            result = assess_certificate(raw, resource_id=resource_id, reference_time=ref)
            evaluations = result["evaluations"]
            certificate_metadata = result["certificate"]
        else:
            certificate_metadata = None
            evaluations = assess_certificate_metadata(config, resource_id=resource_id, reference_time=ref)[
                "evaluations"
            ]
    else:
        from scanner.crypto.rules import not_applicable
        from scanner.crypto.rules import evaluation_to_dict

        evaluation = not_applicable(
            "CRYPTO-EVID-001",
            resource_id=resource_id,
            resource_type=resource_type or f"crypto:{asset_type}",
            reason_code="ASSET_TYPE_NOT_ASSESSED",
            reason="No deterministic cryptographic assessment rules apply to this asset type.",
            evidence={"asset_type": asset_type},
        )
        evaluations = [evaluation_to_dict(evaluation)]

    normalized = []
    for item in evaluations:
        if not isinstance(item, dict):
            continue
        normalized.append(_public_evaluation(item, asset_id=asset_id))
    normalized.sort(key=lambda item: (str(item.get("rule_id", "")), str(item.get("resource_id", ""))))
    summary = summarize_evaluations(normalized)
    result = {
        "resource_id": resource_id,
        "asset_id": asset_id,
        "asset_type": asset_type,
        "evaluations": normalized,
        "summary": summary,
    }
    if certificate_metadata is not None:
        result["certificate"] = certificate_metadata
    return result


def assess_evidence_record(record: Any, *, reference_time: Any = None) -> Dict[str, Any]:
    """Assess a canonical evidence record without storing sensitive values."""
    if isinstance(record, dict):
        parsed = EvidenceRecord.from_dict(record)
    elif isinstance(record, EvidenceRecord):
        parsed = record
    else:
        raise CryptoValidationError("evidence record must be an EvidenceRecord or object")
    payload = {
        "resource_id": parsed.resource_id,
        "resource_type": parsed.resource_type,
        "asset_type": parsed.asset_type,
        "asset_id": parsed.asset_id(),
        "name": parsed.name,
        "algorithm": parsed.algorithm,
        "parameter_set": parsed.parameter_set,
        "protocol": parsed.protocol,
        "protocol_version": parsed.protocol_version,
        "key_size": parsed.key_size,
        "key_usage": parsed.key_usage,
        "metadata": parsed.metadata,
    }
    result = assess_asset(payload, reference_time=reference_time)
    result["tenant_id"] = parsed.tenant_id
    result["account_id"] = parsed.account_id
    result["provider"] = parsed.provider
    return result


def finalize_evaluations(evaluations: Sequence[Dict[str, Any]], *, sort: bool = True) -> Dict[str, Any]:
    """Normalize evaluations into deterministic evaluations/findings/summary."""
    normalized = [dict(item) for item in evaluations if isinstance(item, dict)]
    if sort:
        normalized.sort(
            key=lambda item: (
                str(item.get("resource_id", "")),
                str(item.get("asset_id") or ""),
                str(item.get("rule_id", "")),
                str(item.get("reason_code") or ""),
            )
        )
    findings: List[Dict[str, Any]] = []
    for evaluation in normalized:
        if evaluation.get("status") != "FAIL":
            continue
        rule_id = str(evaluation.get("rule_id", ""))
        if rule_id not in RULES:
            continue
        findings.append(
            _finding_from_evaluation(
                rule_id,
                evaluation,
                asset_id=evaluation.get("asset_id"),
                resource_id=str(evaluation.get("resource_id", "crypto:asset:unknown")),
            )
        )
    findings.sort(
        key=lambda item: (
            str(item.get("resource_id", "")),
            str(item.get("asset_id") or ""),
            str(item.get("rule_id", "")),
            str(item.get("reason_code") or ""),
        )
    )
    return {
        "evaluations": normalized,
        "findings": findings,
        "summary": summarize_evaluations(normalized),
    }


def assess_batch(assets: Any, *, reference_time: Any = None) -> Dict[str, Any]:
    """Assess a bounded batch of assets and return deterministic findings."""
    if not isinstance(assets, list):
        raise CryptoValidationError("assets must be a list")
    if len(assets) > MAX_BATCH_ASSETS:
        raise CryptoValidationError(f"assets exceeds {MAX_BATCH_ASSETS} entries")
    ref = _reference_time(reference_time)
    results = [assess_asset(asset, reference_time=ref) for asset in assets]
    results.sort(key=lambda item: (item.get("resource_id", ""), item.get("asset_id") or "", item.get("asset_type", "")))
    evaluations: List[Dict[str, Any]] = []
    for result in results:
        for evaluation in result.get("evaluations", []):
            evaluations.append(evaluation)
    finalized = finalize_evaluations(evaluations)
    summary = finalized["summary"]
    summary["assets_assessed"] = len(results)
    summary["assets_with_findings"] = len(
        {
            item.get("asset_id") or item.get("resource_id")
            for item in finalized["evaluations"]
            if item.get("status") == "FAIL"
        }
    )
    summary["findings"] = len(finalized["findings"])
    return {
        "schema_version": ASSESSMENT_SCHEMA_VERSION,
        "results": results,
        "evaluations": finalized["evaluations"],
        "findings": finalized["findings"],
        "summary": summary,
    }


def assess_snapshot(snapshot: Any, *, reference_time: Any = None) -> Dict[str, Any]:
    """Run deterministic assessment across all assets in an inventory snapshot."""
    if isinstance(snapshot, InventorySnapshot):
        parsed = snapshot
    elif isinstance(snapshot, dict):
        parsed = InventorySnapshot.from_dict(snapshot)
    else:
        raise CryptoValidationError("snapshot must be an InventorySnapshot or object")
    batch = assess_batch(parsed.assets, reference_time=reference_time)
    return {
        "schema_version": ASSESSMENT_SCHEMA_VERSION,
        "snapshot_id": parsed.snapshot_id,
        "tenant_id": parsed.tenant_id,
        "account_id": parsed.account_id,
        "generated_at": parsed.generated_at,
        "results": batch["results"],
        "evaluations": batch["evaluations"],
        "findings": batch["findings"],
        "summary": batch["summary"],
    }


def assessment_catalogue() -> Dict[str, Any]:
    return {
        "schema_version": ASSESSMENT_SCHEMA_VERSION,
        "rules": rule_catalogue(),
        "rule_count": len(RULES),
        "statuses": sorted(STATUSES),
    }
