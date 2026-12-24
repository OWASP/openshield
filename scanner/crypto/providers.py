"""Provider-neutral cryptographic evidence adapters.

Azure adapters normalise existing OpenShield finding records without changing
rule identifiers or API response shapes. AWS, GCP, Contabo and generic adapters
normalise caller-supplied or fixture records only; they do not imply live cloud
collection support.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from scanner.crypto.models import (
    PROVIDERS,
    CryptoValidationError,
    EvidenceRecord,
    parse_timestamp,
    utc_now,
)

PROVIDER_CAPABILITIES: Dict[str, Dict[str, Any]] = {
    "azure": {
        "live_collection": True,
        "collection_source": "existing OpenShield Azure scanner findings",
        "adapter": "AzureFindingAdapter",
    },
    "aws": {
        "live_collection": False,
        "collection_source": "caller_supplied_or_fixture",
        "caveat": "No live AWS collector is implemented in this repository.",
    },
    "gcp": {
        "live_collection": False,
        "collection_source": "caller_supplied_or_fixture",
        "caveat": "No live GCP collector is implemented in this repository.",
    },
    "contabo": {
        "live_collection": False,
        "collection_source": "caller_supplied_or_fixture",
        "caveat": "No live Contabo collector is implemented in this repository.",
    },
    "generic": {
        "live_collection": False,
        "collection_source": "caller_supplied_or_fixture",
        "caveat": "No live infrastructure collector; generic evidence normaliser only.",
    },
}


def _clean(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _algorithm_from_key_type(key_type: Optional[str]) -> Optional[str]:
    if not key_type:
        return None
    upper = key_type.upper().replace("_", "-")
    if upper in {"RSA", "RSA-HSM"}:
        return "RSA"
    if upper in {"EC", "EC-HSM", "ECC"}:
        return "ECDSA"
    if upper in {"ML-DSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}:
        return "ML-DSA"
    if upper in {"ML-KEM", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}:
        return "ML-KEM"
    return None


def _parse_rsa_key_spec(value: str) -> Tuple[Optional[str], Optional[int]]:
    match = re.fullmatch(r"RSA[_-]?(\d{3,4})", value.upper())
    if match:
        return "RSA", int(match.group(1))
    return None, None


def _parse_ec_key_spec(value: str, key_usage: Optional[str]) -> Tuple[Optional[str], Optional[int], Optional[str]]:
    upper = value.upper()
    if "ED25519" in upper:
        return "Ed25519", None, None
    if "ED448" in upper:
        return "Ed25519", None, None
    size = None
    match = re.search(r"(256|384|521)(?:R1|K1)?", upper)
    if match:
        size = int(match.group(1))
    parameter = None
    if "P256" in upper or "P-256" in upper or "_256" in upper or "256R1" in upper:
        parameter = "P-256"
    elif "P384" in upper or "P-384" in upper or "_384" in upper or "384R1" in upper:
        parameter = "P-384"
    elif "P521" in upper or "P-521" in upper or "_521" in upper or "521R1" in upper:
        parameter = "P-521"
    algorithm = "ECDH" if key_usage and "ENCRYPT" in key_usage.upper() else "ECDSA"
    return algorithm, size, parameter


class AzureFindingAdapter:
    """Convert existing Azure PQC finding records into provider-neutral evidence."""

    provider = "azure"

    def to_evidence(self, finding: Dict[str, Any], *, tenant_id: str, account_id: str) -> EvidenceRecord:
        if not isinstance(finding, dict):
            raise CryptoValidationError("Azure finding must be an object")
        metadata = dict(finding.get("metadata") or {})
        quantum_risk = dict(finding.get("quantum_risk") or metadata.get("quantum_risk") or {})
        rule_id = _clean(finding.get("rule_id"))
        cbom_type = _clean(metadata.get("cbom_asset_type")) or _clean(quantum_risk.get("cbom_asset_type"))
        resource_type = _clean(finding.get("resource_type")) or "Azure.Resource"
        resource_id = _clean(finding.get("resource_id")) or f"/subscriptions/{account_id}/unknown"

        if rule_id == "AZ-PQC-001" or cbom_type == "tls_configuration":
            asset_type = "tls_configuration"
            key_type = _clean(metadata.get("key_type"))
            algorithm = _algorithm_from_key_type(key_type)
            protocol = "TLS"
            protocol_version = _clean(metadata.get("min_tls_version"))
            key_size = None
            parameter_set = None
            component = ""
        elif rule_id == "AZ-PQC-003" or cbom_type == "certificate":
            asset_type = "certificate"
            key_type = _clean(metadata.get("key_type"))
            algorithm = _algorithm_from_key_type(key_type)
            protocol = None
            protocol_version = None
            key_size = None
            parameter_set = None
            component = ""
        elif rule_id == "AZ-PQC-002" or cbom_type == "asymmetric_key":
            asset_type = "asymmetric_key"
            key_type = _clean(metadata.get("key_type"))
            algorithm = _algorithm_from_key_type(key_type)
            protocol = None
            protocol_version = None
            key_size = None
            parameter_set = None
            component = _clean(finding.get("resource_name")) or ""
        else:
            asset_type = "unknown"
            key_type = _clean(metadata.get("key_type"))
            algorithm = _algorithm_from_key_type(key_type)
            protocol = _clean(metadata.get("protocol"))
            protocol_version = _clean(metadata.get("protocol_version"))
            key_size = metadata.get("key_size") if isinstance(metadata.get("key_size"), int) else None
            parameter_set = _clean(metadata.get("parameter_set"))
            component = ""

        observed_at = finding.get("detected_at")
        try:
            observed_at = parse_timestamp(observed_at, "detected_at") if observed_at else utc_now()
        except CryptoValidationError:
            observed_at = utc_now()

        merged_metadata = {
            "legacy_rule_name": finding.get("rule_name"),
            "legacy_severity": finding.get("severity"),
            "legacy_category": finding.get("category"),
            "legacy_key_type": key_type,
            "legacy_quantum_risk_score": quantum_risk.get("quantum_risk_score"),
            "legacy_algorithm_type": quantum_risk.get("algorithm_type"),
            "legacy_min_tls_version": metadata.get("min_tls_version"),
        }
        merged_metadata = {key: value for key, value in merged_metadata.items() if value is not None}
        return EvidenceRecord(
            tenant_id=tenant_id,
            account_id=account_id,
            provider="azure",
            resource_id=resource_id,
            resource_type=resource_type,
            asset_type=asset_type,
            name=_clean(finding.get("resource_name")) or resource_id.rstrip("/").split("/")[-1],
            location=_clean(metadata.get("location")) or "",
            algorithm=algorithm,
            parameter_set=parameter_set,
            protocol=protocol,
            protocol_version=protocol_version,
            key_size=key_size,
            key_usage="key_exchange" if asset_type == "tls_configuration" else None,
            source_kind="configured",
            collector="azure-pqc-rule",
            rule_id=rule_id,
            source_reference="scanner/rules/" + (rule_id or "unknown").lower().replace("-", "_") + ".py",
            confidence="reported",
            observed_at=observed_at,
            component=component,
            metadata=merged_metadata,
        )

    def to_evidence_many(
        self, findings: Iterable[Dict[str, Any]], *, tenant_id: str, account_id: str
    ) -> List[EvidenceRecord]:
        return [self.to_evidence(finding, tenant_id=tenant_id, account_id=account_id) for finding in findings]


class MappingProviderAdapter:
    """Normalise a flat provider/host record into canonical evidence."""

    def __init__(self, provider: str) -> None:
        if provider not in PROVIDERS:
            raise CryptoValidationError(f"provider must be one of {sorted(PROVIDERS)}")
        self.provider = provider

    def _extract_crypto(self, record: Dict[str, Any]) -> Dict[str, Any]:
        provider = self.provider
        key_spec = _clean(record.get("key_spec") or record.get("key_type") or record.get("algorithm"))
        key_usage = _clean(record.get("key_usage") or record.get("purpose"))
        key_size = record.get("key_size") if isinstance(record.get("key_size"), int) else None
        parameter_set = _clean(record.get("parameter_set"))
        algorithm = _clean(record.get("algorithm"))
        if provider == "aws" and key_spec:
            upper = key_spec.upper()
            if upper == "SYMMETRIC_DEFAULT":
                algorithm, key_size, parameter_set = "AES", 256, "AES-256"
            elif upper.startswith("RSA_") or upper.startswith("RSA-"):
                algorithm, parsed_size = _parse_rsa_key_spec(key_spec)
                key_size = key_size or parsed_size
            elif upper.startswith("ECC_") or upper.startswith("ECC-"):
                parsed_alg, parsed_size, parsed_param = _parse_ec_key_spec(key_spec, key_usage)
                algorithm, key_size, parameter_set = parsed_alg, key_size or parsed_size, parameter_set or parsed_param
            elif upper.startswith("ML_DSA") or upper.startswith("ML-DSA"):
                algorithm = "ML-DSA"
                match = re.search(r"(44|65|87)", upper)
                if match:
                    parameter_set = f"ML-DSA-{match.group(1)}"
            elif upper.startswith("ML_KEM") or upper.startswith("ML-KEM"):
                algorithm = "ML-KEM"
                match = re.search(r"(512|768|1024)", upper)
                if match:
                    parameter_set = f"ML-KEM-{match.group(1)}"
        if provider == "gcp" and key_spec:
            upper = key_spec.upper()
            if "SYMMETRIC" in upper or "AES" in upper:
                algorithm, key_size, parameter_set = "AES", key_size or 256, parameter_set or "AES-256"
            elif upper.startswith("RSA_") or upper.startswith("RSA-"):
                algorithm = "RSA"
                match = re.search(r"(2048|3072|4096)", upper)
                if match:
                    key_size = key_size or int(match.group(1))
            elif upper.startswith("EC_SIGN") or upper.startswith("EC-"):
                algorithm = "ECDSA"
                parsed_alg, parsed_size, parsed_param = _parse_ec_key_spec(key_spec, key_usage)
                key_size, parameter_set = key_size or parsed_size, parameter_set or parsed_param
            elif "ML_DSA" in upper or "ML-DSA" in upper:
                algorithm = "ML-DSA"
                match = re.search(r"(44|65|87)", upper)
                if match:
                    parameter_set = f"ML-DSA-{match.group(1)}"
            elif "ML_KEM" in upper or "ML-KEM" in upper:
                algorithm = "ML-KEM"
                match = re.search(r"(512|768|1024)", upper)
                if match:
                    parameter_set = f"ML-KEM-{match.group(1)}"
            elif "ED25519" in upper:
                algorithm = "Ed25519"
        # Certificate signature algorithm fields often appear without key_spec.
        signature_algorithm = _clean(record.get("signature_algorithm") or record.get("signatureAlgorithm"))
        if signature_algorithm and not algorithm:
            upper = signature_algorithm.upper()
            if "RSA" in upper:
                algorithm = "RSA"
            elif "ECDSA" in upper or "EC-" in upper:
                algorithm = "ECDSA"
            elif "ED25519" in upper or "EDDSA" in upper:
                algorithm = "Ed25519"
            elif "ML-DSA" in upper or "ML_DSA" in upper:
                algorithm = "ML-DSA"
            elif "SLH-DSA" in upper or "SPHINCS" in upper:
                algorithm = "SLH-DSA"
        return {
            "algorithm": algorithm,
            "parameter_set": parameter_set,
            "key_size": key_size,
            "key_usage": key_usage,
        }

    def to_evidence(
        self,
        record: Dict[str, Any],
        *,
        tenant_id: str,
        account_id: str,
        observed_at: Optional[str] = None,
        source_kind: Optional[str] = None,
        collector: Optional[str] = None,
    ) -> EvidenceRecord:
        if not isinstance(record, dict):
            raise CryptoValidationError("provider record must be an object")
        provider = self.provider
        resource = record.get("resource") if isinstance(record.get("resource"), dict) else {}
        resource_id = _clean(record.get("resource_id") or record.get("id") or record.get("arn") or resource.get("id"))
        if not resource_id:
            raise CryptoValidationError("provider record requires resource_id")
        resource_type = (
            _clean(record.get("resource_type") or record.get("resourceType") or resource.get("type"))
            or f"{provider}.resource"
        )
        asset_type = _clean(record.get("asset_type")) or (
            "certificate"
            if record.get("certificate") is not None or record.get("signature_algorithm")
            else "asymmetric_key"
        )
        crypto = self._extract_crypto(record)
        metadata = dict(record.get("metadata") or {})
        for passthrough in (
            "protection_level",
            "hsm",
            "exportable",
            "rotation_enabled",
            "rotation_period",
            "expires_at",
            "created_at",
            "location",
            "vendor",
        ):
            if record.get(passthrough) is not None:
                metadata[passthrough] = record[passthrough]
        if source_kind is None:
            source_kind = _clean(record.get("source_kind")) or ("fixture" if provider != "azure" else "configured")
        timestamp = observed_at or _clean(record.get("observed_at")) or utc_now()
        return EvidenceRecord(
            tenant_id=tenant_id,
            account_id=account_id,
            provider=provider,
            resource_id=resource_id,
            resource_type=resource_type,
            asset_type=asset_type,
            name=_clean(record.get("name") or record.get("display_name") or resource.get("name")) or resource_id,
            location=_clean(record.get("location") or resource.get("location")) or "",
            algorithm=crypto["algorithm"],
            parameter_set=crypto["parameter_set"],
            protocol=_clean(record.get("protocol")),
            protocol_version=_clean(record.get("protocol_version") or record.get("tls_version")),
            key_size=crypto["key_size"],
            key_usage=crypto["key_usage"],
            source_kind=source_kind,
            collector=collector or f"{provider}-crypto-adapter",
            rule_id=_clean(record.get("rule_id")),
            source_reference=_clean(record.get("source_reference")),
            confidence=_clean(record.get("confidence")) or "reported",
            observed_at=parse_timestamp(timestamp, "observed_at"),
            component=_clean(record.get("component")) or "",
            metadata=metadata,
        )

    def to_evidence_many(
        self,
        records: Iterable[Dict[str, Any]],
        *,
        tenant_id: str,
        account_id: str,
        observed_at: Optional[str] = None,
    ) -> List[EvidenceRecord]:
        return [
            self.to_evidence(record, tenant_id=tenant_id, account_id=account_id, observed_at=observed_at)
            for record in records
        ]


def get_adapter(provider: str) -> Any:
    if provider == "azure":
        return AzureFindingAdapter()
    return MappingProviderAdapter(provider)
