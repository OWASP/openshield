"""Validation and orchestration for tenant-scoped cryptographic assessments."""

from __future__ import annotations

import hashlib
import math
import re
from datetime import datetime
from typing import Any, Dict, List, Optional

from api.services.crypto_inventory import resolve_account_id
from api.validation import ValidationError, bounded_string
from scanner.crypto.active import (
    DEFAULT_ACTIVE_TIMEOUT_SECONDS,
    ActiveScanRateLimiter,
    scan_tls_endpoint,
)
from scanner.crypto.assessment import (
    ASSESSMENT_SCHEMA_VERSION,
    MAX_BATCH_ASSETS,
    assess_batch,
    finalize_evaluations,
    summarize_evaluations,
)
from scanner.crypto.certificates import assess_certificate
from scanner.crypto.models import CryptoValidationError, parse_timestamp, parse_timestamp_dt
from scanner.crypto.software import (
    MAX_MANIFEST_BYTES,
    assess_software_dependency,
    parse_dependency_manifest,
    scan_source_files,
)

_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", re.IGNORECASE)
_ASSESS_ASSET_FIELDS = frozenset(
    {
        "asset_type",
        "asset_id",
        "resource_id",
        "resource_type",
        "name",
        "metadata",
        "algorithm",
        "parameter_set",
        "protocol",
        "protocol_version",
        "key_size",
        "key_usage",
        "tenant_id",
        "account_id",
    }
)
_ASSESS_BODY_FIELDS = frozenset({"account_id", "subscription_id", "tenant_id", "assets", "reference_time"})
_CERT_BODY_FIELDS = frozenset(
    {
        "account_id",
        "subscription_id",
        "tenant_id",
        "certificate_pem",
        "reference_time",
        "rotation_days",
        "max_validity_days",
    }
)
_SOURCE_BODY_FIELDS = frozenset({"account_id", "subscription_id", "tenant_id", "files"})
_DEPENDENCY_BODY_FIELDS = frozenset(
    {
        "account_id",
        "subscription_id",
        "tenant_id",
        "ecosystem",
        "manifest",
        "dependencies",
    }
)
_DEPENDENCY_FIELDS = frozenset({"name", "version", "ecosystem", "algorithms", "algorithm", "resource_id"})
_MANIFEST_ECOSYSTEMS = ("pypi", "npm", "package.json", "go", "go.mod", "generic")
_ACTIVE_TLS_BODY_FIELDS = frozenset(
    {
        "account_id",
        "subscription_id",
        "tenant_id",
        "host",
        "port",
        "timeout",
        "authorization_confirmed",
        "authorization_reference",
        "reference_time",
        "rotation_days",
        "max_validity_days",
    }
)
ACTIVE_SCAN_LIMITER = ActiveScanRateLimiter()


def _reject_unknown(body: Dict[str, Any], allowed: frozenset[str]) -> None:
    unknown = set(body) - allowed
    if unknown:
        raise ValidationError(f"Unsupported field: {sorted(unknown)[0]}")


def _check_scope(body: Dict[str, Any], tenant_id: str, account_id: str) -> None:
    if body.get("tenant_id") is not None and body.get("tenant_id") != tenant_id:
        raise PermissionError("tenant_id does not match authenticated tenant")
    if body.get("account_id") is not None and str(body.get("account_id")).lower() != account_id.lower():
        raise PermissionError("account_id does not match requested account")


def _optional_reference_time(body: Dict[str, Any]) -> Optional[str]:
    value = body.get("reference_time")
    if value is None:
        return None
    return bounded_string(value, "reference_time", maximum=64)


def _bounded_int(value: Any, field: str, minimum: int, maximum: int, default: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValidationError(f"{field} must be an integer between {minimum} and {maximum}")
    return value


def _validate_asset(item: Any, tenant_id: str, account_id: str) -> Dict[str, Any]:
    if not isinstance(item, dict):
        raise ValidationError("assets entries must be objects")
    unknown = set(item) - _ASSESS_ASSET_FIELDS
    if unknown:
        raise ValidationError(f"Unsupported asset field: {sorted(unknown)[0]}")
    if item.get("tenant_id") is not None and item.get("tenant_id") != tenant_id:
        raise PermissionError("asset tenant_id does not match authenticated tenant")
    if item.get("account_id") is not None and str(item.get("account_id")).lower() != account_id.lower():
        raise PermissionError("asset account_id does not match requested account")
    clean = {key: value for key, value in item.items() if key not in {"tenant_id", "account_id"}}
    asset_type = clean.get("asset_type")
    if not isinstance(asset_type, str) or not asset_type.strip() or len(asset_type) > 64:
        raise ValidationError("asset_type is required and must be at most 64 characters")
    if "metadata" in clean and not isinstance(clean["metadata"], dict):
        raise ValidationError("metadata must be an object")
    return clean


def assess_request(body: Any, tenant_id: str) -> Dict[str, Any]:
    if not isinstance(body, dict):
        raise ValidationError("Request body must be a JSON object")
    _reject_unknown(body, _ASSESS_BODY_FIELDS)
    account_id = resolve_account_id(body, required=True)
    _check_scope(body, tenant_id, account_id)
    assets = body.get("assets")
    if not isinstance(assets, list) or not assets:
        raise ValidationError("assets must be a non-empty list")
    if len(assets) > MAX_BATCH_ASSETS:
        raise ValidationError(f"assets must contain at most {MAX_BATCH_ASSETS} entries")
    reference_time = _optional_reference_time(body)
    cleaned = [_validate_asset(asset, tenant_id, account_id) for asset in assets]
    batch = assess_batch(cleaned, reference_time=reference_time)
    return {
        "schema_version": ASSESSMENT_SCHEMA_VERSION,
        "tenant_id": tenant_id,
        "account_id": account_id,
        **batch,
    }


def certificate_request(body: Any, tenant_id: str) -> Dict[str, Any]:
    if not isinstance(body, dict):
        raise ValidationError("Request body must be a JSON object")
    _reject_unknown(body, _CERT_BODY_FIELDS)
    account_id = resolve_account_id(body, required=True)
    _check_scope(body, tenant_id, account_id)
    pem = bounded_string(body.get("certificate_pem"), "certificate_pem", maximum=131072)
    if _PRIVATE_KEY_RE.search(pem):
        raise CryptoValidationError("private key material cannot be submitted for certificate assessment")
    reference_time = _optional_reference_time(body)
    rotation_days = _bounded_int(body.get("rotation_days"), "rotation_days", 1, 365, 30)
    max_validity_days = _bounded_int(body.get("max_validity_days"), "max_validity_days", 1, 36500, 398)
    fingerprint = hashlib.sha256(pem.encode("utf-8")).hexdigest()[:32]
    resource_id = f"crypto:certificate:{fingerprint}"
    reference_dt = parse_timestamp_dt(parse_timestamp(reference_time, "reference_time")) if reference_time else None
    result = assess_certificate(
        pem,
        resource_id=resource_id,
        reference_time=reference_dt,
        rotation_days=rotation_days,
        max_validity_days=max_validity_days,
    )
    finalized = finalize_evaluations(result["evaluations"])
    return {
        "schema_version": ASSESSMENT_SCHEMA_VERSION,
        "tenant_id": tenant_id,
        "account_id": account_id,
        "resource_id": resource_id,
        "certificate": result["certificate"],
        "evaluations": finalized["evaluations"],
        "findings": finalized["findings"],
        "summary": finalized["summary"],
    }


def source_request(body: Any, tenant_id: str) -> Dict[str, Any]:
    if not isinstance(body, dict):
        raise ValidationError("Request body must be a JSON object")
    _reject_unknown(body, _SOURCE_BODY_FIELDS)
    account_id = resolve_account_id(body, required=True)
    _check_scope(body, tenant_id, account_id)
    files = body.get("files")
    if not isinstance(files, list) or not files:
        raise ValidationError("files must be a non-empty list")
    scan = scan_source_files(files)
    evaluations = scan["evaluations"]
    summary = dict(scan["summary"])
    summary.update(summarize_evaluations(evaluations))
    summary["findings"] = len(scan["findings"])
    return {
        "schema_version": ASSESSMENT_SCHEMA_VERSION,
        "tenant_id": tenant_id,
        "account_id": account_id,
        "files_scanned": scan["files_scanned"],
        "evaluations": evaluations,
        "findings": scan["findings"],
        "summary": summary,
    }


def dependency_request(body: Any, tenant_id: str) -> Dict[str, Any]:
    if not isinstance(body, dict):
        raise ValidationError("Request body must be a JSON object")
    _reject_unknown(body, _DEPENDENCY_BODY_FIELDS)
    account_id = resolve_account_id(body, required=True)
    _check_scope(body, tenant_id, account_id)
    manifest = body.get("manifest")
    dependencies = body.get("dependencies")
    if (manifest is None) == (dependencies is None):
        raise ValidationError("Provide exactly one of manifest or dependencies")
    records: List[Dict[str, Any]] = []
    if manifest is not None:
        if not isinstance(manifest, str) or len(manifest.encode("utf-8")) > MAX_MANIFEST_BYTES:
            raise ValidationError("manifest must be a string of at most 512 KiB")
        ecosystem = body.get("ecosystem") or "pypi"
        if not isinstance(ecosystem, str) or ecosystem.strip().lower() not in _MANIFEST_ECOSYSTEMS:
            raise ValidationError(f"ecosystem must be one of {sorted(_MANIFEST_ECOSYSTEMS)}")
        parsed = parse_dependency_manifest(manifest, ecosystem)
        if not parsed:
            raise ValidationError("manifest contains no parseable dependencies")
        for index, item in enumerate(parsed):
            records.append(
                {
                    "resource_id": f"crypto-dependency:{item['ecosystem']}:{item['name']}@{item['version']}:{index}",
                    **item,
                }
            )
    else:
        if body.get("ecosystem") is not None:
            raise ValidationError("ecosystem is only supported with manifest input")
        if not isinstance(dependencies, list) or not dependencies:
            raise ValidationError("dependencies must be a non-empty list")
        if len(dependencies) > 500:
            raise ValidationError("dependencies must contain at most 500 entries")
        for index, item in enumerate(dependencies):
            if not isinstance(item, dict):
                raise ValidationError("dependencies entries must be objects")
            unknown = set(item) - _DEPENDENCY_FIELDS
            if unknown:
                raise ValidationError(f"Unsupported dependency field: {sorted(unknown)[0]}")
            name = item.get("name")
            version = item.get("version")
            if not isinstance(name, str) or not name.strip() or len(name) > 256:
                raise ValidationError("dependency name is required and must be a string up to 256 characters")
            if not isinstance(version, str) or not version.strip() or len(version) > 256:
                raise ValidationError("dependency version is required and must be a string up to 256 characters")
            records.append(dict(item))
    raw_evaluations: List[Dict[str, Any]] = []
    results: List[Dict[str, Any]] = []
    for record in records:
        result = assess_software_dependency(record)
        results.append(result)
        raw_evaluations.extend(result["evaluations"])
    results.sort(key=lambda item: item.get("resource_id", ""))
    finalized = finalize_evaluations(raw_evaluations)
    summary = dict(finalized["summary"])
    summary["dependencies_assessed"] = len(records)
    summary["findings"] = len(finalized["findings"])
    return {
        "schema_version": ASSESSMENT_SCHEMA_VERSION,
        "tenant_id": tenant_id,
        "account_id": account_id,
        "results": results,
        "evaluations": finalized["evaluations"],
        "findings": finalized["findings"],
        "summary": summary,
    }


def _bounded_timeout(value: Any) -> float:
    if value is None:
        return DEFAULT_ACTIVE_TIMEOUT_SECONDS
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        or not 1.0 <= float(value) <= 10.0
    ):
        raise ValidationError("timeout must be a number between 1 and 10 seconds")
    return float(value)


def active_tls_request(body: Any, tenant_id: str) -> Dict[str, Any]:
    if not isinstance(body, dict):
        raise ValidationError("Request body must be a JSON object")
    _reject_unknown(body, _ACTIVE_TLS_BODY_FIELDS)
    account_id = resolve_account_id(body, required=True)
    _check_scope(body, tenant_id, account_id)
    if body.get("authorization_confirmed") is not True:
        raise PermissionError("explicit target authorization confirmation is required for active assessment")
    host = bounded_string(body.get("host"), "host", maximum=253)
    port = _bounded_int(body.get("port"), "port", 1, 65535, 443)
    timeout = _bounded_timeout(body.get("timeout"))
    authorization_reference = body.get("authorization_reference")
    if authorization_reference is not None:
        authorization_reference = bounded_string(authorization_reference, "authorization_reference", maximum=256)
    rotation_days = _bounded_int(body.get("rotation_days"), "rotation_days", 1, 365, 30)
    max_validity_days = _bounded_int(body.get("max_validity_days"), "max_validity_days", 1, 36500, 398)
    reference_time = _optional_reference_time(body)
    reference_dt: Optional[datetime] = (
        parse_timestamp_dt(parse_timestamp(reference_time, "reference_time")) if reference_time else None
    )
    result = scan_tls_endpoint(
        host,
        port,
        tenant_id=tenant_id,
        authorization_confirmed=True,
        authorization_reference=authorization_reference,
        timeout=timeout,
        reference_time=reference_dt,
        rotation_days=rotation_days,
        max_validity_days=max_validity_days,
        rate_limiter=ACTIVE_SCAN_LIMITER,
    )
    result["account_id"] = account_id
    return result
