"""Deterministic cryptographic key and key-management assessment."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from scanner.crypto.models import CryptoValidationError, parse_timestamp_dt
from scanner.crypto.registry import classify_algorithm, lookup_algorithm, validate_parameters
from scanner.crypto.rules import error_evaluation, evaluation_to_dict, fail, not_applicable, passed, unknown

KEY_RULE_IDS = ("CRYPTO-KEY-001", "CRYPTO-KEY-002", "CRYPTO-KEY-003", "CRYPTO-KEY-004")

_WEAK_ALGORITHM_NAMES = {"DES", "3DES", "RC4", "RC2", "MD5", "SHA-1", "SHA1"}
_WEAK_CURVES = {"P-192", "SECP192R1", "P-224", "SECP224R1", "SECT163K1", "SECT163R2"}
_STRONG_CURVES = {"P-256", "SECP256R1", "P-384", "SECP384R1", "P-521", "SECP521R1", "SECP256K1"}
_STRONG_PROTECTION = {"hsm", "hardware", "external", "managed", "protected", "dedicated-hsm", "fips-hsm"}
_WEAK_PROTECTION = {"software", "none", "low", "unprotected", "plaintext", "file", "export"}


def _mapping(value: Any) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise CryptoValidationError("key assessment input must be an object")
    return value


def _resource_ref(data: Dict[str, Any], default: str) -> Tuple[str, Optional[str]]:
    raw = data.get("resource_id") or data.get("id") or default
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 1024:
        raise CryptoValidationError("resource_id must be a non-empty string up to 1024 characters")
    asset_id = data.get("asset_id")
    if asset_id is not None and (not isinstance(asset_id, str) or len(asset_id) > 192):
        raise CryptoValidationError("asset_id must be a string up to 192 characters")
    return raw.strip(), asset_id


def _optional_text(value: Any, field: str, *, maximum: int = 128) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise CryptoValidationError(f"{field} must be a non-empty string up to {maximum} characters")
    return value.strip()


def _optional_int(value: Any, field: str, *, minimum: int = 0, maximum: int = 65536) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise CryptoValidationError(f"{field} must be an integer between {minimum} and {maximum}")
    return value


def _optional_bool(value: Any, field: str) -> Optional[bool]:
    if value is None:
        return None
    if not isinstance(value, bool):
        raise CryptoValidationError(f"{field} must be a boolean")
    return value


def _reference_time(value: Optional[datetime]) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if not isinstance(value, datetime):
        raise CryptoValidationError("reference_time must be a datetime")
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _result(rule_id: str, resource_id: str, asset_id: Optional[str], status: str, **kwargs):
    resource_type = "crypto:key"
    if status == "PASS":
        return passed(rule_id, resource_id=resource_id, resource_type=resource_type, evidence=kwargs.get("evidence"))
    if status == "FAIL":
        return fail(
            rule_id,
            resource_id=resource_id,
            resource_type=resource_type,
            reason_code=kwargs.get("reason_code") or "POLICY_VIOLATION",
            reason=kwargs.get("reason") or "Key configuration violates cryptographic policy.",
            evidence=kwargs.get("evidence"),
            asset_id=asset_id,
        )
    if status == "UNKNOWN":
        return unknown(
            rule_id,
            resource_id=resource_id,
            resource_type=resource_type,
            reason_code=kwargs.get("reason_code") or "MISSING_KEY_EVIDENCE",
            reason=kwargs.get("reason") or "Required key evidence is unavailable.",
            evidence=kwargs.get("evidence"),
        )
    if status == "NOT_APPLICABLE":
        return not_applicable(
            rule_id,
            resource_id=resource_id,
            resource_type=resource_type,
            reason_code=kwargs.get("reason_code") or "KEY_RULE_NOT_APPLICABLE",
            reason=kwargs.get("reason") or "Key rule does not apply to this asset.",
            evidence=kwargs.get("evidence"),
        )
    return error_evaluation(
        rule_id,
        resource_id=resource_id,
        resource_type=resource_type,
        reason_code=kwargs.get("reason_code") or "EVALUATION_ERROR",
        reason=kwargs.get("reason") or "Key assessment could not be completed.",
    )


def _evaluate_key_strength(
    rule_id: str,
    resource_id: str,
    asset_id: Optional[str],
    algorithm: Optional[str],
    parameter_set: Optional[str],
    key_size: Optional[int],
) -> Any:
    if algorithm is None:
        return _result(
            rule_id,
            resource_id,
            asset_id,
            "UNKNOWN",
            reason_code="MISSING_KEY_ALGORITHM",
            reason="Key algorithm evidence is missing.",
            evidence={"key_size": key_size, "parameter_set": parameter_set},
        )
    record = lookup_algorithm(algorithm)
    if record is None:
        return _result(
            rule_id,
            resource_id,
            asset_id,
            "UNKNOWN",
            reason_code="UNRECOGNIZED_KEY_ALGORITHM",
            reason="The key algorithm is not present in the cryptographic registry.",
            evidence={"algorithm": algorithm},
        )
    canonical = record.name
    param_info = validate_parameters(algorithm, parameter_set, key_size)
    weak: List[str] = []
    unknown_reasons: List[str] = []
    if canonical in _WEAK_ALGORITHM_NAMES:
        weak.append("WEAK_ALGORITHM")
    if record.status in {"broken", "deprecated"} and canonical != "DSA":
        weak.append(f"ALGORITHM_{record.status.upper()}")
    if canonical == "RSA":
        if key_size is None and not parameter_set:
            unknown_reasons.append("MISSING_KEY_SIZE")
        elif key_size is not None and key_size < 2048:
            weak.append("RSA_KEY_SIZE_BELOW_2048")
        elif (
            parameter_set
            and str(parameter_set).lower().startswith("rsa-")
            and str(parameter_set) in {"rsa-1024", "rsa-512"}
        ):
            weak.append("RSA_KEY_SIZE_BELOW_2048")
    elif canonical in {"ECDSA", "ECDH"}:
        normalized_curve = (parameter_set or "").upper()
        if normalized_curve in _WEAK_CURVES:
            weak.append("WEAK_ELLIPTIC_CURVE")
        elif key_size is not None and key_size < 256:
            weak.append("ECC_KEY_SIZE_BELOW_256")
        elif key_size is None and not normalized_curve:
            unknown_reasons.append("MISSING_CURVE_OR_KEY_SIZE")
        elif (
            normalized_curve
            and normalized_curve not in _STRONG_CURVES
            and "UNRECOGNIZED_PARAMETER_SET" in param_info["issues"]
        ):
            unknown_reasons.append("UNRECOGNIZED_ELLIPTIC_CURVE")
    elif canonical == "DH":
        if key_size is None and not parameter_set:
            unknown_reasons.append("MISSING_DH_KEY_SIZE")
        elif key_size is not None and key_size < 2048:
            weak.append("DH_KEY_SIZE_BELOW_2048")
    elif canonical == "DSA":
        weak.append("DSA_DEPRECATED")
    elif canonical == "AES":
        effective_size = key_size
        if effective_size is None and param_info.get("parameter_set"):
            digits = "".join(char for char in str(param_info["parameter_set"]) if char.isdigit())
            effective_size = int(digits) if digits else None
        if effective_size is not None and effective_size < 128:
            weak.append("AES_KEY_SIZE_BELOW_128")
        if effective_size not in {128, 192, 256}:
            if effective_size is None:
                unknown_reasons.append("MISSING_SYMMETRIC_KEY_SIZE")
            else:
                unknown_reasons.append("UNSUPPORTED_SYMMETRIC_KEY_SIZE")
    elif canonical == "ChaCha20" and key_size is not None and key_size < 256:
        weak.append("CHACHA20_KEY_SIZE_BELOW_256")
    if "UNRECOGNIZED_PARAMETER_SET" in param_info["issues"] and canonical not in {"ECDSA", "ECDH"}:
        unknown_reasons.append("UNRECOGNIZED_PARAMETER_SET")
    if weak:
        return _result(
            rule_id,
            resource_id,
            asset_id,
            "FAIL",
            reason_code=weak[0],
            reason="The key uses weak or deprecated cryptographic parameters.",
            evidence={
                "algorithm": canonical,
                "parameter_set": param_info.get("parameter_set"),
                "key_size": key_size,
                "reasons": sorted(set(weak)),
                "quantum_classification": classify_algorithm(algorithm, param_info.get("parameter_set")),
            },
        )
    if unknown_reasons:
        return _result(
            rule_id,
            resource_id,
            asset_id,
            "UNKNOWN",
            reason_code=unknown_reasons[0],
            reason="Key strength evidence is incomplete or unrecognized.",
            evidence={
                "algorithm": canonical,
                "parameter_set": parameter_set,
                "key_size": key_size,
                "reasons": unknown_reasons,
            },
        )
    return _result(
        rule_id,
        resource_id,
        asset_id,
        "PASS",
        evidence={
            "algorithm": canonical,
            "parameter_set": param_info.get("parameter_set"),
            "key_size": key_size,
            "quantum_classification": param_info.get("quantum_classification"),
        },
    )


def assess_key(
    config: Any,
    *,
    reference_time: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Evaluate CRYPTO-KEY-001..004 for one key metadata record."""
    data = _mapping(config)
    resource_id, asset_id = _resource_ref(data, "crypto:key:unknown")
    asset_type = data.get("asset_type") or "asymmetric_key"
    if not isinstance(asset_type, str) or len(asset_type) > 64:
        raise CryptoValidationError("asset_type must be a string up to 64 characters")
    now = _reference_time(reference_time)

    algorithm = _optional_text(data.get("algorithm"), "algorithm")
    parameter_set = _optional_text(data.get("parameter_set"), "parameter_set")
    key_size = _optional_int(data.get("key_size"), "key_size", minimum=1, maximum=65536)
    rotation_enabled = _optional_bool(data.get("rotation_enabled"), "rotation_enabled")
    rotated_at_raw = data.get("rotated_at")
    rotation_period_days = _optional_int(
        data.get("rotation_period_days"), "rotation_period_days", minimum=1, maximum=3650
    )
    enabled = _optional_bool(data.get("enabled"), "enabled")
    expires_at_raw = data.get("expires_at")
    exportable = _optional_bool(data.get("exportable"), "exportable")
    protection_level = _optional_text(data.get("protection_level"), "protection_level")
    deletion_scheduled = _optional_bool(
        data.get("pending_deletion") if "pending_deletion" in data else data.get("deletion_scheduled"),
        "pending_deletion",
    )

    rotated_at: Optional[str] = None
    if rotated_at_raw is not None:
        if not isinstance(rotated_at_raw, str):
            raise CryptoValidationError("rotated_at must be an ISO-8601 timestamp")
        # Validate through the shared parser so malformed input is a 400 error.
        from scanner.crypto.models import parse_timestamp

        rotated_at = parse_timestamp(rotated_at_raw, "rotated_at")
    expires_at: Optional[str] = None
    if expires_at_raw is not None:
        if not isinstance(expires_at_raw, str):
            raise CryptoValidationError("expires_at must be an ISO-8601 timestamp")
        from scanner.crypto.models import parse_timestamp

        expires_at = parse_timestamp(expires_at_raw, "expires_at")

    evaluations = [_evaluate_key_strength("CRYPTO-KEY-001", resource_id, asset_id, algorithm, parameter_set, key_size)]

    # CRYPTO-KEY-002: rotation metadata and age.
    rotation_fields_present = any(value is not None for value in (rotation_enabled, rotated_at, rotation_period_days))
    if rotation_enabled is False:
        evaluations.append(
            _result(
                "CRYPTO-KEY-002",
                resource_id,
                asset_id,
                "FAIL",
                reason_code="ROTATION_DISABLED",
                reason="Automatic key rotation is disabled.",
                evidence={"rotation_enabled": False, "rotation_period_days": rotation_period_days},
            )
        )
    elif rotated_at is None:
        if rotation_fields_present:
            evaluations.append(
                _result(
                    "CRYPTO-KEY-002",
                    resource_id,
                    asset_id,
                    "FAIL",
                    reason_code="ROTATION_METADATA_MISSING",
                    reason="Key rotation metadata is missing a rotation timestamp.",
                    evidence={"rotation_enabled": rotation_enabled, "rotation_period_days": rotation_period_days},
                )
            )
        else:
            evaluations.append(
                _result(
                    "CRYPTO-KEY-002",
                    resource_id,
                    asset_id,
                    "FAIL",
                    reason_code="ROTATION_METADATA_MISSING",
                    reason="No key rotation metadata was supplied for this key.",
                )
            )
    elif rotation_period_days is None:
        evaluations.append(
            _result(
                "CRYPTO-KEY-002",
                resource_id,
                asset_id,
                "UNKNOWN",
                reason_code="MISSING_ROTATION_PERIOD",
                reason="No rotation period was supplied, so rotation age cannot be judged.",
                evidence={"rotated_at": rotated_at},
            )
        )
    else:
        rotated_dt = parse_timestamp_dt(rotated_at)
        if rotated_dt > now:
            evaluations.append(
                _result(
                    "CRYPTO-KEY-002",
                    resource_id,
                    asset_id,
                    "FAIL",
                    reason_code="ROTATION_TIMESTAMP_IN_FUTURE",
                    reason="Key rotation timestamp is in the future.",
                    evidence={"rotated_at": rotated_at, "reference_time": now.isoformat()},
                )
            )
        else:
            age_days = (now - rotated_dt).total_seconds() / 86400.0
            due = rotated_dt + timedelta(days=rotation_period_days)
            if now > due:
                evaluations.append(
                    _result(
                        "CRYPTO-KEY-002",
                        resource_id,
                        asset_id,
                        "FAIL",
                        reason_code="ROTATION_OVERDUE",
                        reason="Key rotation is overdue for the configured rotation period.",
                        evidence={
                            "rotated_at": rotated_at,
                            "rotation_period_days": rotation_period_days,
                            "age_days": round(age_days, 2),
                        },
                    )
                )
            else:
                evaluations.append(
                    _result(
                        "CRYPTO-KEY-002",
                        resource_id,
                        asset_id,
                        "PASS",
                        evidence={
                            "rotated_at": rotated_at,
                            "rotation_period_days": rotation_period_days,
                            "age_days": round(age_days, 2),
                        },
                    )
                )

    # CRYPTO-KEY-003: expiry and enabled state.
    status_fields_present = any(value is not None for value in (enabled, expires_at, deletion_scheduled))
    if not status_fields_present:
        evaluations.append(
            _result(
                "CRYPTO-KEY-003",
                resource_id,
                asset_id,
                "UNKNOWN",
                reason_code="MISSING_KEY_STATUS_EVIDENCE",
                reason="No key enabled/expiry status evidence was supplied.",
            )
        )
    else:
        reasons: List[str] = []
        evidence: Dict[str, Any] = {}
        if enabled is False:
            reasons.append("KEY_DISABLED")
            evidence["enabled"] = False
        if deletion_scheduled is True:
            reasons.append("KEY_SCHEDULED_FOR_DELETION")
            evidence["pending_deletion"] = True
        if expires_at is not None:
            expires_dt = parse_timestamp_dt(expires_at)
            if expires_dt <= now:
                reasons.append("KEY_EXPIRED")
                evidence["expires_at"] = expires_at
        if reasons:
            evaluations.append(
                _result(
                    "CRYPTO-KEY-003",
                    resource_id,
                    asset_id,
                    "FAIL",
                    reason_code=reasons[0],
                    reason="The key is disabled, expired, or scheduled for deletion.",
                    evidence={**evidence, "reasons": reasons},
                )
            )
        else:
            evaluations.append(
                _result(
                    "CRYPTO-KEY-003",
                    resource_id,
                    asset_id,
                    "PASS",
                    evidence={"enabled": enabled, "expires_at": expires_at},
                )
            )

    # CRYPTO-KEY-004: exportability and protection.
    if asset_type != "asymmetric_key":
        evaluations.append(
            _result(
                "CRYPTO-KEY-004",
                resource_id,
                asset_id,
                "NOT_APPLICABLE",
                reason_code="NOT_ASYMMETRIC_KEY",
                reason="Exportability and key protection checks apply to asymmetric keys only.",
                evidence={"asset_type": asset_type},
            )
        )
    else:
        normalize_protection = protection_level.lower().replace("_", "-") if protection_level else None
        exportability_fields = exportable is not None or normalize_protection is not None
        if not exportability_fields:
            evaluations.append(
                _result(
                    "CRYPTO-KEY-004",
                    resource_id,
                    asset_id,
                    "UNKNOWN",
                    reason_code="MISSING_KEY_PROTECTION_EVIDENCE",
                    reason="No exportability or protection-level evidence was supplied.",
                )
            )
        elif exportable is True or normalize_protection in _WEAK_PROTECTION:
            reasons = []
            evidence = {}
            if exportable is True:
                reasons.append("KEY_EXPORTABLE")
                evidence["exportable"] = True
            if normalize_protection in _WEAK_PROTECTION:
                reasons.append("WEAK_KEY_PROTECTION")
                evidence["protection_level"] = protection_level
            evaluations.append(
                _result(
                    "CRYPTO-KEY-004",
                    resource_id,
                    asset_id,
                    "FAIL",
                    reason_code=reasons[0],
                    reason="The key is exportable or uses weak cryptographic protection.",
                    evidence={**evidence, "reasons": reasons},
                )
            )
        elif exportable is False and normalize_protection in _STRONG_PROTECTION:
            evaluations.append(
                _result(
                    "CRYPTO-KEY-004",
                    resource_id,
                    asset_id,
                    "PASS",
                    evidence={"exportable": False, "protection_level": protection_level},
                )
            )
        else:
            evaluations.append(
                _result(
                    "CRYPTO-KEY-004",
                    resource_id,
                    asset_id,
                    "UNKNOWN",
                    reason_code="INCOMPLETE_KEY_PROTECTION_EVIDENCE",
                    reason="Exportability and protection-level evidence is incomplete or unrecognized.",
                    evidence={"exportable": exportable, "protection_level": protection_level},
                )
            )

    return {
        "resource_id": resource_id,
        "asset_type": asset_type,
        "evaluations": [evaluation_to_dict(item) for item in evaluations],
    }


def key_rule_ids() -> Tuple[str, ...]:
    return KEY_RULE_IDS
