"""Validated, provider-neutral cryptographic evidence and inventory models.

The models in this module deliberately contain metadata about cryptographic
assets only. Private keys, symmetric key material, passphrases and tokens are
rejected by validation rather than stored or truncated.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

SCHEMA_VERSION = "1.0"

PROVIDERS = frozenset({"azure", "aws", "gcp", "contabo", "generic"})

ASSET_TYPES = frozenset(
    {
        "tls_configuration",
        "certificate",
        "asymmetric_key",
        "symmetric_key",
        "hash_configuration",
        "protocol_configuration",
        "cryptographic_library",
        "software_dependency",
        "key_store",
        "trust_anchor",
        "ssh_configuration",
        "vpn_configuration",
        "firmware_signing",
        "application_configuration",
        "unknown",
    }
)

EVIDENCE_SOURCE_KINDS = frozenset(
    {
        "configured",
        "observed",
        "advertised",
        "declared",
        "static_analysis",
        "library_presence",
        "certificate_metadata",
        "fixture",
        "unknown",
    }
)

CONFIDENCE_LEVELS = frozenset({"verified", "reported", "inferred", "unknown"})
CONFIDENCE_WEIGHTS = {"verified": 1.0, "reported": 0.8, "inferred": 0.5, "unknown": 0.2}

_REQUIRED_EVIDENCE_FIELDS = (
    "tenant_id",
    "account_id",
    "provider",
    "resource_id",
    "resource_type",
    "asset_type",
    "source_kind",
    "collector",
    "confidence",
    "observed_at",
)

_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9/][A-Za-z0-9._:/+@-]{0,255}$")
_SENSITIVE_KEY_RE = re.compile(
    r"(private[_-]?key|secret|password|passwd|passphrase|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|client[_-]?secret|key[_-]?material|preshared[_-]?key|psk|"
    r"authorization|credential)",
    re.IGNORECASE,
)
_PRIVATE_KEY_MARKER_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_FORBIDDEN_HEADER_KEY_RE = re.compile(r"^(authorization|x-api-key|proxy-authorization)$", re.IGNORECASE)
MAX_TEXT_LENGTH = 2048
MAX_METADATA_BYTES = 65536
MAX_LIST_ITEMS = 512


class CryptoValidationError(ValueError):
    """Raised when cryptographic evidence fails schema or safety validation."""


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def canonical_json(value: Any) -> str:
    """Deterministic JSON used for identifiers and snapshots."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def parse_timestamp(value: Any, field_name: str) -> str:
    """Validate an ISO-8601 timestamp and return canonical UTC form."""
    if not isinstance(value, str) or not value.strip():
        raise CryptoValidationError(f"{field_name} must be an ISO-8601 timestamp")
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise CryptoValidationError(f"{field_name} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise CryptoValidationError(f"{field_name} must include a timezone")
    return parsed.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_timestamp_dt(value: str) -> datetime:
    raw = value[:-1] + "+00:00" if value.endswith("Z") else value
    return datetime.fromisoformat(raw).astimezone(timezone.utc)


def _token(value: Any, field_name: str, *, max_length: int = 256) -> str:
    if not isinstance(value, str):
        raise CryptoValidationError(f"{field_name} must be a string")
    text = value.strip()
    if not text:
        raise CryptoValidationError(f"{field_name} is required")
    if len(text) > max_length:
        raise CryptoValidationError(f"{field_name} exceeds {max_length} characters")
    if not _SAFE_TOKEN_RE.fullmatch(text):
        raise CryptoValidationError(f"{field_name} contains unsupported characters")
    return text


def _text(value: Any, field_name: str, *, max_length: int = MAX_TEXT_LENGTH, allow_empty: bool = True) -> str:
    if not isinstance(value, str):
        raise CryptoValidationError(f"{field_name} must be a string")
    if len(value) > max_length:
        raise CryptoValidationError(f"{field_name} exceeds {max_length} characters")
    if not allow_empty and not value.strip():
        raise CryptoValidationError(f"{field_name} is required")
    return value


def _assert_no_secret_values(value: Any, field_name: str = "metadata") -> None:
    if isinstance(value, dict):
        if len(value) > MAX_LIST_ITEMS:
            raise CryptoValidationError(f"{field_name} contains too many entries")
        for key, item in value.items():
            if not isinstance(key, str) or not key or len(key) > 128:
                raise CryptoValidationError(f"{field_name} keys must be non-empty strings up to 128 characters")
            if _SENSITIVE_KEY_RE.search(key) or _FORBIDDEN_HEADER_KEY_RE.match(key):
                raise CryptoValidationError(f"{field_name} cannot include secret field '{key}'")
            _assert_no_secret_values(item, f"{field_name}.{key}")
    elif isinstance(value, list):
        if len(value) > MAX_LIST_ITEMS:
            raise CryptoValidationError(f"{field_name} contains too many entries")
        for index, item in enumerate(value):
            _assert_no_secret_values(item, f"{field_name}[{index}]")
    elif isinstance(value, str):
        if len(value) > MAX_TEXT_LENGTH * 4:
            raise CryptoValidationError(f"{field_name} string exceeds maximum length")
        if _PRIVATE_KEY_MARKER_RE.search(value):
            raise CryptoValidationError(f"{field_name} cannot include private key material")
    elif value is not None and not isinstance(value, (bool, int, float)):
        raise CryptoValidationError(f"{field_name} must be JSON-serialisable")


def validate_metadata(metadata: Any, field_name: str = "metadata") -> Dict[str, Any]:
    if metadata is None:
        return {}
    if not isinstance(metadata, dict):
        raise CryptoValidationError(f"{field_name} must be an object")
    _assert_no_secret_values(metadata, field_name)
    encoded = canonical_json(metadata)
    if len(encoded.encode("utf-8")) > MAX_METADATA_BYTES:
        raise CryptoValidationError(f"{field_name} exceeds {MAX_METADATA_BYTES} bytes")
    return json.loads(encoded)


def validate_dependencies(dependencies: Any) -> List[Dict[str, str]]:
    if dependencies is None:
        return []
    if not isinstance(dependencies, list):
        raise CryptoValidationError("dependencies must be a list")
    if len(dependencies) > MAX_LIST_ITEMS:
        raise CryptoValidationError(f"dependencies exceeds {MAX_LIST_ITEMS} items")
    result: List[Dict[str, str]] = []
    for index, item in enumerate(dependencies):
        if not isinstance(item, dict):
            raise CryptoValidationError(f"dependencies[{index}] must be an object")
        unknown = set(item) - {"target_id", "relationship", "target_type"}
        if unknown:
            raise CryptoValidationError(f"dependencies[{index}] has unsupported field '{sorted(unknown)[0]}'")
        target_id = _token(item.get("target_id"), f"dependencies[{index}].target_id")
        relationship = _token(item.get("relationship"), f"dependencies[{index}].relationship", max_length=64)
        entry = {"target_id": target_id, "relationship": relationship}
        if item.get("target_type") is not None:
            entry["target_type"] = _token(item.get("target_type"), f"dependencies[{index}].target_type", max_length=64)
        result.append(entry)
    return result


@dataclass(frozen=True)
class EvidenceRecord:
    """One provenance-bearing observation about a cryptographic asset."""

    tenant_id: str
    account_id: str
    provider: str
    resource_id: str
    resource_type: str
    asset_type: str
    name: str = ""
    location: str = ""
    algorithm: Optional[str] = None
    parameter_set: Optional[str] = None
    protocol: Optional[str] = None
    protocol_version: Optional[str] = None
    key_size: Optional[int] = None
    key_usage: Optional[str] = None
    source_kind: str = "unknown"
    collector: str = "unknown"
    rule_id: Optional[str] = None
    source_reference: Optional[str] = None
    confidence: str = "reported"
    observed_at: str = ""
    collected_at: Optional[str] = None
    freshness_seconds: Optional[int] = None
    component: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    dependencies: List[Dict[str, str]] = field(default_factory=list)

    def asset_id(self) -> str:
        return stable_asset_id(
            tenant_id=self.tenant_id,
            account_id=self.account_id,
            provider=self.provider,
            resource_id=self.resource_id,
            asset_type=self.asset_type,
            component=self.component,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "account_id": self.account_id,
            "provider": self.provider,
            "asset_id": self.asset_id(),
            "resource": {
                "id": self.resource_id,
                "type": self.resource_type,
                "name": self.name,
                "location": self.location,
                "component": self.component,
            },
            "asset_type": self.asset_type,
            "crypto": {
                "algorithm": self.algorithm,
                "parameter_set": self.parameter_set,
                "protocol": self.protocol,
                "protocol_version": self.protocol_version,
                "key_size": self.key_size,
                "key_usage": self.key_usage,
            },
            "provenance": {
                "source_kind": self.source_kind,
                "collector": self.collector,
                "rule_id": self.rule_id,
                "source_reference": self.source_reference,
                "confidence": self.confidence,
                "observed_at": self.observed_at,
                "collected_at": self.collected_at,
                "freshness_seconds": self.freshness_seconds,
            },
            "dependencies": list(self.dependencies),
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "EvidenceRecord":
        if not isinstance(data, dict):
            raise CryptoValidationError("evidence must be an object")
        allowed = {
            "tenant_id",
            "account_id",
            "provider",
            "resource",
            "resource_id",
            "resource_type",
            "asset_type",
            "asset_id",
            "name",
            "location",
            "component",
            "crypto",
            "algorithm",
            "parameter_set",
            "protocol",
            "protocol_version",
            "key_size",
            "key_usage",
            "provenance",
            "source_kind",
            "collector",
            "rule_id",
            "source_reference",
            "confidence",
            "observed_at",
            "collected_at",
            "freshness_seconds",
            "dependencies",
            "metadata",
        }
        unknown = set(data) - allowed
        if unknown:
            raise CryptoValidationError(f"evidence has unsupported field '{sorted(unknown)[0]}'")

        resource = data.get("resource") if isinstance(data.get("resource"), dict) else {}
        crypto = data.get("crypto") if isinstance(data.get("crypto"), dict) else {}
        provenance = data.get("provenance") if isinstance(data.get("provenance"), dict) else {}

        tenant_id = _token(data.get("tenant_id"), "tenant_id")
        account_id = _token(data.get("account_id"), "account_id")
        provider = _token(data.get("provider"), "provider", max_length=32).lower()
        if provider not in PROVIDERS:
            raise CryptoValidationError(f"provider must be one of {sorted(PROVIDERS)}")
        resource_id = _token(
            resource.get("id", data.get("resource_id")),
            "resource.id",
            max_length=1024,
        )
        resource_type = _token(
            resource.get("type", data.get("resource_type")),
            "resource.type",
            max_length=256,
        )
        asset_type = _token(data.get("asset_type"), "asset_type", max_length=64).lower()
        if asset_type not in ASSET_TYPES:
            raise CryptoValidationError(f"asset_type must be one of {sorted(ASSET_TYPES)}")

        def pick(nested: Dict[str, Any], nested_key: str, flat_key: str) -> Any:
            if nested_key in nested:
                return nested[nested_key]
            return data.get(flat_key)

        algorithm = pick(crypto, "algorithm", "algorithm")
        parameter_set = pick(crypto, "parameter_set", "parameter_set")
        protocol = pick(crypto, "protocol", "protocol")
        protocol_version = pick(crypto, "protocol_version", "protocol_version")
        key_usage = pick(crypto, "key_usage", "key_usage")
        key_size = pick(crypto, "key_size", "key_size")
        if key_size is not None:
            if isinstance(key_size, bool) or not isinstance(key_size, int) or not 1 <= key_size <= 65536:
                raise CryptoValidationError("crypto.key_size must be an integer between 1 and 65536")

        source_kind = pick(provenance, "source_kind", "source_kind") or "unknown"
        source_kind = _token(source_kind, "provenance.source_kind", max_length=32).lower()
        if source_kind not in EVIDENCE_SOURCE_KINDS:
            raise CryptoValidationError(f"source_kind must be one of {sorted(EVIDENCE_SOURCE_KINDS)}")
        collector = _token(pick(provenance, "collector", "collector") or "unknown", "provenance.collector")
        confidence = _token(pick(provenance, "confidence", "confidence") or "reported", "provenance.confidence")
        confidence = confidence.lower()
        if confidence not in CONFIDENCE_LEVELS:
            raise CryptoValidationError(f"confidence must be one of {sorted(CONFIDENCE_LEVELS)}")
        observed_at = parse_timestamp(pick(provenance, "observed_at", "observed_at"), "provenance.observed_at")
        collected_raw = pick(provenance, "collected_at", "collected_at")
        collected_at = parse_timestamp(collected_raw, "provenance.collected_at") if collected_raw else None
        freshness_raw = pick(provenance, "freshness_seconds", "freshness_seconds")
        if freshness_raw is not None:
            if isinstance(freshness_raw, bool) or not isinstance(freshness_raw, int) or freshness_raw < 0:
                raise CryptoValidationError("provenance.freshness_seconds must be a non-negative integer")
            if freshness_raw > 10 * 365 * 24 * 3600:
                raise CryptoValidationError("provenance.freshness_seconds is unreasonably large")
        rule_id = pick(provenance, "rule_id", "rule_id")
        if rule_id is not None:
            rule_id = _token(rule_id, "provenance.rule_id", max_length=64)
        reference = pick(provenance, "source_reference", "source_reference")
        if reference is not None:
            reference = _text(reference, "provenance.source_reference", max_length=1024, allow_empty=False)

        def optional_token(value: Any, field_name: str, max_length: int = 128) -> Optional[str]:
            return _token(value, field_name, max_length=max_length) if value is not None else None

        return cls(
            tenant_id=tenant_id,
            account_id=account_id,
            provider=provider,
            resource_id=resource_id,
            resource_type=resource_type,
            asset_type=asset_type,
            name=_text(resource.get("name", data.get("name", "")), "resource.name"),
            location=_text(resource.get("location", data.get("location", "")), "resource.location"),
            algorithm=optional_token(algorithm, "crypto.algorithm", 128),
            parameter_set=optional_token(parameter_set, "crypto.parameter_set", 128),
            protocol=optional_token(protocol, "crypto.protocol", 64),
            protocol_version=optional_token(protocol_version, "crypto.protocol_version", 64),
            key_size=key_size,
            key_usage=optional_token(key_usage, "crypto.key_usage", 128),
            source_kind=source_kind,
            collector=collector,
            rule_id=rule_id,
            source_reference=reference,
            confidence=confidence,
            observed_at=observed_at,
            collected_at=collected_at,
            freshness_seconds=freshness_raw,
            component=_text(
                resource.get("component", data.get("component", "")),
                "resource.component",
            ),
            metadata=validate_metadata(data.get("metadata")),
            dependencies=validate_dependencies(data.get("dependencies")),
        )


def stable_asset_id(
    *,
    tenant_id: str,
    account_id: str,
    provider: str,
    resource_id: str,
    asset_type: str,
    component: str = "",
) -> str:
    """Return a deterministic identifier scoped to tenant and account.

    Algorithm and protocol are intentionally excluded so an asset keeps its
    identity across migrations and algorithm changes.
    """
    for name, value in (
        ("tenant_id", tenant_id),
        ("account_id", account_id),
        ("provider", provider),
        ("resource_id", resource_id),
        ("asset_type", asset_type),
    ):
        if not isinstance(value, str) or not value.strip():
            raise CryptoValidationError(f"{name} is required for asset identity")
    payload = {
        "tenant_id": tenant_id,
        "account_id": account_id,
        "provider": provider.lower(),
        "resource_id": resource_id,
        "asset_type": asset_type.lower(),
        "component": component,
    }
    digest = hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()
    return f"crypto-asset:{digest}"


@dataclass
class CryptographicAsset:
    """Consolidated view of one cryptographic asset and its evidence."""

    asset_id: str
    tenant_id: str
    account_id: str
    provider: str
    resource_id: str
    resource_type: str
    asset_type: str
    name: str = ""
    location: str = ""
    component: str = ""
    algorithm: Optional[str] = None
    parameter_set: Optional[str] = None
    protocol: Optional[str] = None
    protocol_version: Optional[str] = None
    key_size: Optional[int] = None
    key_usage: Optional[str] = None
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    dependencies: List[Dict[str, str]] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    first_observed: str = ""
    last_observed: str = ""
    confidence: str = "unknown"
    quantum_classification: str = "unknown"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "tenant_id": self.tenant_id,
            "account_id": self.account_id,
            "provider": self.provider,
            "resource_id": self.resource_id,
            "resource_type": self.resource_type,
            "asset_type": self.asset_type,
            "name": self.name,
            "location": self.location,
            "component": self.component,
            "algorithm": self.algorithm,
            "parameter_set": self.parameter_set,
            "protocol": self.protocol,
            "protocol_version": self.protocol_version,
            "key_size": self.key_size,
            "key_usage": self.key_usage,
            "evidence": self.evidence,
            "dependencies": self.dependencies,
            "metadata": self.metadata,
            "first_observed": self.first_observed,
            "last_observed": self.last_observed,
            "confidence": self.confidence,
            "quantum_classification": self.quantum_classification,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "CryptographicAsset":
        if not isinstance(data, dict):
            raise CryptoValidationError("asset must be an object")
        required = (
            "asset_id",
            "tenant_id",
            "account_id",
            "provider",
            "resource_id",
            "resource_type",
            "asset_type",
        )
        for field_name in required:
            _token(data.get(field_name), field_name, max_length=1024 if field_name == "resource_id" else 256)
        expected_id = stable_asset_id(
            tenant_id=data["tenant_id"],
            account_id=data["account_id"],
            provider=data["provider"],
            resource_id=data["resource_id"],
            asset_type=data["asset_type"],
            component=data.get("component", "") or "",
        )
        if data["asset_id"] != expected_id:
            raise CryptoValidationError("asset_id does not match scoped asset identity")
        asset = cls(
            asset_id=expected_id,
            tenant_id=data["tenant_id"],
            account_id=data["account_id"],
            provider=data["provider"],
            resource_id=data["resource_id"],
            resource_type=data["resource_type"],
            asset_type=data["asset_type"],
            name=_text(data.get("name", ""), "name"),
            location=_text(data.get("location", ""), "location"),
            component=_text(data.get("component", ""), "component"),
            algorithm=data.get("algorithm"),
            parameter_set=data.get("parameter_set"),
            protocol=data.get("protocol"),
            protocol_version=data.get("protocol_version"),
            key_size=data.get("key_size"),
            key_usage=data.get("key_usage"),
            evidence=list(data.get("evidence") or []),
            dependencies=validate_dependencies(data.get("dependencies")),
            metadata=validate_metadata(data.get("metadata")),
            first_observed=str(data.get("first_observed") or ""),
            last_observed=str(data.get("last_observed") or ""),
            confidence=str(data.get("confidence") or "unknown"),
            quantum_classification=str(data.get("quantum_classification") or "unknown"),
        )
        if asset.key_size is not None and (
            isinstance(asset.key_size, bool) or not isinstance(asset.key_size, int) or not 1 <= asset.key_size <= 65536
        ):
            raise CryptoValidationError("key_size must be an integer between 1 and 65536")
        if asset.confidence not in CONFIDENCE_LEVELS:
            raise CryptoValidationError("confidence is invalid")
        return asset


def sha256_hex(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def ensure_evidence_list(records: Iterable[Any]) -> List[EvidenceRecord]:
    result = []
    for index, record in enumerate(records):
        if isinstance(record, EvidenceRecord):
            result.append(record)
        else:
            try:
                result.append(EvidenceRecord.from_dict(record))
            except CryptoValidationError as exc:
                raise CryptoValidationError(f"evidence[{index}]: {exc}") from exc
    return result
