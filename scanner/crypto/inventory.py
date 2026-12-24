"""Provider-neutral CBOM inventory engine, snapshots, comparison and exports."""

from __future__ import annotations

import csv
import io
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from scanner.crypto.models import (
    ASSET_TYPES,
    CONFIDENCE_WEIGHTS,
    PROVIDERS,
    SCHEMA_VERSION,
    CryptographicAsset,
    CryptoValidationError,
    EvidenceRecord,
    canonical_json,
    ensure_evidence_list,
    parse_timestamp,
    parse_timestamp_dt,
    sha256_hex,
    utc_now,
)
from scanner.crypto.registry import classify_algorithm, classify_protocol, lookup_algorithm

_SOURCE_PRIORITY = {
    "observed": 7,
    "configured": 6,
    "advertised": 5,
    "static_analysis": 4,
    "certificate_metadata": 4,
    "declared": 3,
    "library_presence": 2,
    "fixture": 1,
    "unknown": 0,
}

_FIELD_NAMES = (
    "name",
    "location",
    "algorithm",
    "parameter_set",
    "protocol",
    "protocol_version",
    "key_size",
    "key_usage",
)

CYCLE_SAFE_MAX_FILES = 2000


def _observation_rank(record: EvidenceRecord) -> Tuple[int, float, str, str]:
    confidence_rank = CONFIDENCE_WEIGHTS.get(record.confidence, 0.0)
    source_rank = _SOURCE_PRIORITY.get(record.source_kind, 0)
    # Higher tuple wins. Later observation breaks confidence ties.
    return (
        confidence_rank * 10 + source_rank,
        float(parse_timestamp_dt(record.observed_at).timestamp()),
        record.observed_at,
        canonical_json(record.to_dict()),
    )


def _merge_asset(records: Sequence[EvidenceRecord]) -> CryptographicAsset:
    ordered = sorted(records, key=_observation_rank)
    primary = ordered[-1]
    first = min(ordered, key=lambda item: item.observed_at)
    last = max(ordered, key=lambda item: item.observed_at)
    evidence_dicts = sorted((item.to_dict() for item in ordered), key=canonical_json)
    dependencies: List[Dict[str, str]] = []
    seen_deps = set()
    for item in ordered:
        for dependency in item.dependencies:
            key = canonical_json(dependency)
            if key not in seen_deps:
                seen_deps.add(key)
                dependencies.append(dependency)
    dependencies.sort(key=canonical_json)
    asset = CryptographicAsset(
        asset_id=primary.asset_id(),
        tenant_id=primary.tenant_id,
        account_id=primary.account_id,
        provider=primary.provider,
        resource_id=primary.resource_id,
        resource_type=primary.resource_type,
        asset_type=primary.asset_type,
        name=primary.name or primary.resource_id.rstrip("/").split("/")[-1],
        location=primary.location,
        component=primary.component,
        algorithm=primary.algorithm,
        parameter_set=primary.parameter_set,
        protocol=primary.protocol,
        protocol_version=primary.protocol_version,
        key_size=primary.key_size,
        key_usage=primary.key_usage,
        evidence=evidence_dicts,
        dependencies=dependencies,
        metadata=primary.metadata,
        first_observed=first.observed_at,
        last_observed=last.observed_at,
        confidence=primary.confidence,
        quantum_classification=_classify_asset(primary),
    )
    return asset


def _classify_asset(record: EvidenceRecord) -> str:
    if record.asset_type in {"tls_configuration", "ssh_configuration", "vpn_configuration", "protocol_configuration"}:
        protocol_result = classify_protocol(record.protocol, record.protocol_version)
        if record.algorithm:
            algorithm_class = classify_algorithm(record.algorithm, record.parameter_set)
            if algorithm_class != "unknown":
                return algorithm_class
        if protocol_result["recognized"] and record.asset_type == "protocol_configuration":
            return "protocol"
        return "unknown"
    if record.algorithm:
        return classify_algorithm(record.algorithm, record.parameter_set)
    if record.asset_type in {"cryptographic_library", "software_dependency"}:
        return "unknown"
    return "unknown"


def _coverage_for_assets(
    assets: Sequence[CryptographicAsset],
    *,
    reference_time: Optional[datetime] = None,
    default_max_age_seconds: int = 30 * 24 * 3600,
) -> Dict[str, Any]:
    now = reference_time or datetime.now(timezone.utc)
    stale_ids: List[str] = []
    low_confidence_ids: List[str] = []
    unknown_classification_ids: List[str] = []
    missing_algorithm_ids: List[str] = []
    missing_parameter_ids: List[str] = []
    missing_protocol_ids: List[str] = []
    missing_freshness_ids: List[str] = []
    dangling_dependencies: List[Dict[str, str]] = []
    gaps: List[Dict[str, Any]] = []
    all_ids = {asset.asset_id for asset in assets}

    for asset in assets:
        if asset.algorithm is None and asset.asset_type not in {
            "certificate",
            "cryptographic_library",
            "software_dependency",
        }:
            missing_algorithm_ids.append(asset.asset_id)
        if asset.algorithm and asset.parameter_set is None and asset.key_size is None:
            if asset.asset_type in {"asymmetric_key", "certificate", "tls_configuration"}:
                missing_parameter_ids.append(asset.asset_id)
        if (
            asset.asset_type in {"tls_configuration", "ssh_configuration", "vpn_configuration"}
            and not asset.protocol_version
        ):
            missing_protocol_ids.append(asset.asset_id)
        if asset.quantum_classification == "unknown":
            unknown_classification_ids.append(asset.asset_id)

        latest_evidence = (
            max(asset.evidence, key=lambda item: item.get("provenance", {}).get("observed_at", ""))
            if asset.evidence
            else None
        )
        provenance = latest_evidence.get("provenance", {}) if latest_evidence else {}
        observed_at = provenance.get("observed_at")
        freshness_seconds = provenance.get("freshness_seconds")
        max_age = freshness_seconds if isinstance(freshness_seconds, int) else default_max_age_seconds
        if not observed_at:
            missing_freshness_ids.append(asset.asset_id)
        else:
            age = (now - parse_timestamp_dt(observed_at)).total_seconds()
            if age > max_age or age < -300:
                stale_ids.append(asset.asset_id)
                gaps.append(
                    {
                        "asset_id": asset.asset_id,
                        "gap": "STALE_EVIDENCE",
                        "observed_at": observed_at,
                        "max_age_seconds": max_age,
                    }
                )

        if asset.confidence == "unknown" or asset.confidence == "inferred":
            low_confidence_ids.append(asset.asset_id)
        for dependency in asset.dependencies:
            if dependency.get("target_id") not in all_ids:
                entry = {"source_asset_id": asset.asset_id, "target_asset_id": dependency.get("target_id", "")}
                if entry not in dangling_dependencies:
                    dangling_dependencies.append(entry)
                    gaps.append(
                        {
                            "asset_id": asset.asset_id,
                            "gap": "DEPENDENCY_TARGET_MISSING",
                            "target_id": dependency.get("target_id"),
                        }
                    )

        if asset.asset_id in missing_algorithm_ids:
            gaps.append({"asset_id": asset.asset_id, "gap": "ALGORITHM_MISSING"})
        if asset.asset_id in missing_parameter_ids:
            gaps.append({"asset_id": asset.asset_id, "gap": "PARAMETER_SET_OR_KEY_SIZE_MISSING"})
        if asset.asset_id in missing_protocol_ids:
            gaps.append({"asset_id": asset.asset_id, "gap": "PROTOCOL_VERSION_MISSING"})

    total = len(assets)
    assets_with_algorithm = sum(1 for asset in assets if asset.algorithm)
    assets_with_parameters = sum(1 for asset in assets if asset.parameter_set or asset.key_size)
    assets_with_protocol = sum(1 for asset in assets if asset.protocol and asset.protocol_version)
    classified = total - len(unknown_classification_ids)
    by_type: Dict[str, int] = {}
    for asset in assets:
        by_type[asset.asset_type] = by_type.get(asset.asset_type, 0) + 1

    return {
        "assessed_at": now.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "total_assets": total,
        "assets_with_algorithm": assets_with_algorithm,
        "assets_with_parameters": assets_with_parameters,
        "assets_with_protocol": assets_with_protocol,
        "unknown_classification_asset_ids": sorted(unknown_classification_ids),
        "missing_algorithm_asset_ids": sorted(missing_algorithm_ids),
        "missing_parameter_asset_ids": sorted(missing_parameter_ids),
        "missing_protocol_version_asset_ids": sorted(missing_protocol_ids),
        "missing_freshness_asset_ids": sorted(missing_freshness_ids),
        "stale_asset_ids": sorted(set(stale_ids)),
        "low_confidence_asset_ids": sorted(set(low_confidence_ids)),
        "dangling_dependencies": sorted(dangling_dependencies, key=canonical_json),
        "coverage_percent": round((classified / total) * 100.0, 2) if total else 0.0,
        "asset_counts_by_type": dict(sorted(by_type.items())),
        "expected_asset_types": sorted(ASSET_TYPES - {"unknown"}),
        "gaps": sorted(gaps, key=canonical_json),
    }


def _summarize_assets(assets: Sequence[CryptographicAsset], evidence_count: int) -> Dict[str, Any]:
    by_asset_type: Dict[str, int] = {}
    by_algorithm: Dict[str, int] = {}
    by_protocol: Dict[str, int] = {}
    by_classification: Dict[str, int] = {}
    for asset in assets:
        by_asset_type[asset.asset_type] = by_asset_type.get(asset.asset_type, 0) + 1
        if asset.algorithm:
            record = lookup_algorithm(asset.algorithm)
            key = record.name if record else asset.algorithm
            by_algorithm[key] = by_algorithm.get(key, 0) + 1
        if asset.protocol:
            by_protocol[asset.protocol] = by_protocol.get(asset.protocol, 0) + 1
        by_classification[asset.quantum_classification] = by_classification.get(asset.quantum_classification, 0) + 1
    return {
        "total_assets": len(assets),
        "evidence_records": evidence_count,
        "by_asset_type": dict(sorted(by_asset_type.items())),
        "by_algorithm": dict(sorted(by_algorithm.items())),
        "by_protocol": dict(sorted(by_protocol.items())),
        "by_quantum_classification": dict(sorted(by_classification.items())),
    }


def snapshot_id_for(tenant_id: str, account_id: str, assets: Sequence[Dict[str, Any]]) -> str:
    digest = sha256_hex(
        {
            "tenant_id": tenant_id,
            "account_id": account_id,
            "assets": sorted(assets, key=lambda item: item.get("asset_id", "")),
        }
    )
    return f"crypto-snapshot:{digest}"


@dataclass
class InventorySnapshot:
    snapshot_id: str
    tenant_id: str
    account_id: str
    providers: List[str]
    generated_at: str
    assets: List[Dict[str, Any]]
    summary: Dict[str, Any]
    coverage: Dict[str, Any]
    schema_version: str = SCHEMA_VERSION
    limitations: List[str] = field(default_factory=list)

    @property
    def provider(self) -> str:
        return self.providers[0] if len(self.providers) == 1 else ("mixed" if self.providers else "unknown")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "snapshot_id": self.snapshot_id,
            "tenant_id": self.tenant_id,
            "account_id": self.account_id,
            "provider": self.provider,
            "providers": list(self.providers),
            "generated_at": self.generated_at,
            "summary": self.summary,
            "coverage": self.coverage,
            "limitations": list(self.limitations),
            "assets": self.assets,
        }

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, indent=indent, ensure_ascii=True)

    @classmethod
    def from_dict(cls, data: Any) -> "InventorySnapshot":
        if not isinstance(data, dict):
            raise CryptoValidationError("snapshot must be an object")
        tenant_id = data.get("tenant_id")
        account_id = data.get("account_id")
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise CryptoValidationError("snapshot tenant_id is required")
        if not isinstance(account_id, str) or not account_id.strip():
            raise CryptoValidationError("snapshot account_id is required")
        assets_raw = data.get("assets")
        if not isinstance(assets_raw, list):
            raise CryptoValidationError("snapshot assets must be a list")
        assets: List[Dict[str, Any]] = []
        seen_ids = set()
        for index, raw in enumerate(assets_raw):
            try:
                asset = CryptographicAsset.from_dict(raw)
            except CryptoValidationError as exc:
                raise CryptoValidationError(f"snapshot assets[{index}]: {exc}") from exc
            if asset.tenant_id != tenant_id or asset.account_id != account_id:
                raise CryptoValidationError("snapshot asset scope does not match snapshot scope")
            if asset.asset_id in seen_ids:
                raise CryptoValidationError("snapshot contains duplicate asset_id")
            seen_ids.add(asset.asset_id)
            assets.append(asset.to_dict())
        assets.sort(key=lambda item: item["asset_id"])
        expected_id = snapshot_id_for(tenant_id, account_id, assets)
        if data.get("snapshot_id") and data["snapshot_id"] != expected_id:
            raise CryptoValidationError("snapshot_id does not match snapshot content")
        generated_at = parse_timestamp(data.get("generated_at") or utc_now(), "generated_at")
        providers = data.get("providers")
        if not isinstance(providers, list) or not providers:
            derived = sorted({asset["provider"] for asset in assets})
            if not derived:
                providers = []
            else:
                providers = derived
        if not isinstance(providers, list) or any(provider not in PROVIDERS for provider in providers):
            raise CryptoValidationError("snapshot providers must contain supported providers")
        providers = sorted(set(providers))
        asset_objects = [CryptographicAsset.from_dict(item) for item in assets]
        summary = (
            data.get("summary")
            if isinstance(data.get("summary"), dict)
            else _summarize_assets(asset_objects, len(asset_objects))
        )
        coverage = (
            data.get("coverage") if isinstance(data.get("coverage"), dict) else _coverage_for_assets(asset_objects)
        )
        limitations = data.get("limitations") if isinstance(data.get("limitations"), list) else []
        return cls(
            snapshot_id=expected_id,
            tenant_id=tenant_id,
            account_id=account_id,
            providers=providers,
            generated_at=generated_at,
            assets=assets,
            summary=summary,
            coverage=coverage,
            schema_version=str(data.get("schema_version") or SCHEMA_VERSION),
            limitations=[str(item) for item in limitations],
        )


def build_inventory(
    evidence: Iterable[Any],
    *,
    tenant_id: str,
    account_id: str,
    generated_at: Optional[str] = None,
    reference_time: Optional[datetime] = None,
    limitations: Optional[Sequence[str]] = None,
) -> InventorySnapshot:
    """Build a deduplicated CBOM snapshot for one tenant and account scope."""
    records = ensure_evidence_list(evidence)
    for index, record in enumerate(records):
        if record.tenant_id != tenant_id or record.account_id != account_id:
            raise CryptoValidationError(f"evidence[{index}] scope does not match requested tenant/account")
    grouped: Dict[str, List[EvidenceRecord]] = {}
    for record in records:
        grouped.setdefault(record.asset_id(), []).append(record)
    assets = [_merge_asset(grouped[asset_id]) for asset_id in sorted(grouped)]
    assets.sort(key=lambda item: item.asset_id)
    asset_dicts = [asset.to_dict() for asset in assets]
    providers = sorted({asset.provider for asset in assets})
    generated = parse_timestamp(generated_at, "generated_at") if generated_at else utc_now()
    snapshot = InventorySnapshot(
        snapshot_id=snapshot_id_for(tenant_id, account_id, asset_dicts),
        tenant_id=tenant_id,
        account_id=account_id,
        providers=providers,
        generated_at=generated,
        assets=asset_dicts,
        summary=_summarize_assets(assets, len(records)),
        coverage=_coverage_for_assets(
            assets, reference_time=reference_time or datetime.fromisoformat(generated.replace("Z", "+00:00"))
        ),
        limitations=list(limitations or []),
    )
    return snapshot


def deduplicate_evidence(evidence: Iterable[Any]) -> List[Dict[str, Any]]:
    """Return stable de-duplicated evidence serialisations in deterministic order."""
    records = ensure_evidence_list(evidence)
    unique: Dict[str, Dict[str, Any]] = {}
    for record in records:
        serialised = record.to_dict()
        key = sha256_hex(serialised)
        unique[key] = serialised
    return [unique[key] for key in sorted(unique)]


def coverage_report(snapshot: InventorySnapshot, *, reference_time: Optional[datetime] = None) -> Dict[str, Any]:
    assets = [CryptographicAsset.from_dict(item) for item in snapshot.assets]
    report = _coverage_for_assets(assets, reference_time=reference_time)
    report.update(
        {
            "schema_version": snapshot.schema_version,
            "snapshot_id": snapshot.snapshot_id,
            "tenant_id": snapshot.tenant_id,
            "account_id": snapshot.account_id,
            "provider": snapshot.provider,
            "providers": list(snapshot.providers),
        }
    )
    return report


_COMPARE_FIELDS = (
    "name",
    "location",
    "algorithm",
    "parameter_set",
    "protocol",
    "protocol_version",
    "key_size",
    "key_usage",
    "quantum_classification",
    "confidence",
)


def compare_snapshots(before: InventorySnapshot, after: InventorySnapshot) -> Dict[str, Any]:
    if before.tenant_id != after.tenant_id or before.account_id != after.account_id:
        raise CryptoValidationError("cannot compare snapshots from different tenant/account scopes")
    before_map = {asset["asset_id"]: asset for asset in before.assets}
    after_map = {asset["asset_id"]: asset for asset in after.assets}
    added = [after_map[asset_id] for asset_id in sorted(set(after_map) - set(before_map))]
    removed = [before_map[asset_id] for asset_id in sorted(set(before_map) - set(after_map))]
    changed: List[Dict[str, Any]] = []
    for asset_id in sorted(set(before_map) & set(after_map)):
        old = before_map[asset_id]
        new = after_map[asset_id]
        fields = {}
        for field_name in _COMPARE_FIELDS:
            if old.get(field_name) != new.get(field_name):
                fields[field_name] = {"before": old.get(field_name), "after": new.get(field_name)}
        old_deps = {canonical_json(item) for item in old.get("dependencies", [])}
        new_deps = {canonical_json(item) for item in new.get("dependencies", [])}
        if old_deps != new_deps:
            fields["dependencies"] = {
                "added": sorted(json.loads(item) for item in new_deps - old_deps),
                "removed": sorted(json.loads(item) for item in old_deps - new_deps),
            }
        if fields:
            changed.append({"asset_id": asset_id, "changes": fields})
    return {
        "schema_version": SCHEMA_VERSION,
        "tenant_id": before.tenant_id,
        "account_id": before.account_id,
        "before_snapshot_id": before.snapshot_id,
        "after_snapshot_id": after.snapshot_id,
        "summary": {
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
            "unchanged": len(set(before_map) & set(after_map)) - len(changed),
        },
        "added": added,
        "removed": removed,
        "changed": changed,
    }


_CSV_COLUMNS = (
    "asset_id",
    "tenant_id",
    "account_id",
    "provider",
    "resource_id",
    "resource_type",
    "asset_type",
    "name",
    "location",
    "algorithm",
    "parameter_set",
    "protocol",
    "protocol_version",
    "key_size",
    "key_usage",
    "quantum_classification",
    "confidence",
    "first_observed",
    "last_observed",
    "evidence_count",
    "dependencies",
)


def _spreadsheet_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def export_csv(snapshot: InventorySnapshot) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(_CSV_COLUMNS)
    for asset in sorted(snapshot.assets, key=lambda item: item["asset_id"]):
        writer.writerow(
            [
                _spreadsheet_safe(asset.get(column))
                if column not in {"evidence_count", "dependencies"}
                else asset.get("evidence_count" if column == "evidence_count" else "dependencies")
                for column in _CSV_COLUMNS
            ]
        )
    return buffer.getvalue()


_CYCLONEDX_PRIMITIVE = {
    "signature": "sig",
    "key_encapsulation": "kem",
    "key_exchange": "key-agree",
    "block_cipher": "block-cipher",
    "stream_cipher": "stream-cipher",
    "hash": "hash",
    "mac": "mac",
    "hybrid": "combiner",
}

_CYCLONEDX_ASSET_TYPE = {
    "tls_configuration": "protocol",
    "ssh_configuration": "protocol",
    "vpn_configuration": "protocol",
    "protocol_configuration": "protocol",
    "certificate": "certificate",
    "trust_anchor": "certificate",
    "asymmetric_key": "related-crypto-material",
    "symmetric_key": "related-crypto-material",
    "hash_configuration": "algorithm",
    "cryptographic_library": "algorithm",
    "software_dependency": "algorithm",
    "key_store": "related-crypto-material",
    "firmware_signing": "algorithm",
    "application_configuration": "algorithm",
    "unknown": "algorithm",
}


def export_cyclonedx(snapshot: InventorySnapshot) -> Dict[str, Any]:
    """Export a CBOM in CycloneDX 1.6 JSON form."""
    components: List[Dict[str, Any]] = []
    dependencies: List[Dict[str, Any]] = []
    for asset in sorted(snapshot.assets, key=lambda item: item["asset_id"]):
        record = lookup_algorithm(asset.get("algorithm"))
        primitive = _CYCLONEDX_PRIMITIVE.get(record.kind, "unknown") if record else "unknown"
        algorithm_properties: Dict[str, Any] = {
            "primitive": primitive,
            "executionEnvironment": "unknown",
            "implementationPlatform": "unknown",
            "certificationLevel": [],
            "mode": [],
            "padding": [],
            "cryptoFunctions": [],
        }
        if asset.get("parameter_set"):
            algorithm_properties["parameterSetIdentifier"] = asset["parameter_set"]
        if asset.get("key_size"):
            algorithm_properties["classicalSecurityLevel"] = int(asset["key_size"])
        if record:
            algorithm_properties["nistQuantumSecurityLevel"] = (
                0
                if record.quantum_classification == "quantum_vulnerable"
                else (5 if record.quantum_classification == "quantum_resistant" else 0)
            )
        crypto_properties: Dict[str, Any] = {
            "assetType": _CYCLONEDX_ASSET_TYPE.get(asset["asset_type"], "algorithm"),
            "algorithmProperties": algorithm_properties,
        }
        if asset.get("protocol"):
            protocol_properties: Dict[str, Any] = {"type": asset["protocol"]}
            if asset.get("protocol_version"):
                protocol_properties["version"] = asset["protocol_version"]
            crypto_properties["protocolProperties"] = protocol_properties
        properties = [
            {"name": "openshield:asset_id", "value": asset["asset_id"]},
            {"name": "openshield:tenant_id", "value": snapshot.tenant_id},
            {"name": "openshield:account_id", "value": snapshot.account_id},
            {"name": "openshield:provider", "value": asset["provider"]},
            {"name": "openshield:resource_id", "value": asset["resource_id"]},
            {"name": "openshield:asset_type", "value": asset["asset_type"]},
            {"name": "openshield:quantum_classification", "value": asset["quantum_classification"]},
            {"name": "openshield:confidence", "value": asset["confidence"]},
        ]
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": asset["asset_id"],
                "name": asset["name"] or asset["resource_id"],
                "description": f"{asset['asset_type']} observed by OpenShield",
                "cryptoProperties": crypto_properties,
                "properties": properties,
            }
        )
        deps = [dependency["target_id"] for dependency in asset.get("dependencies", []) if dependency.get("target_id")]
        if deps:
            dependencies.append({"ref": asset["asset_id"], "dependsOn": sorted(set(deps))})
    bom_uuid = uuid.uuid5(uuid.NAMESPACE_URL, f"openshield:cbom:{snapshot.snapshot_id}")
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{bom_uuid}",
        "version": 1,
        "metadata": {
            "timestamp": snapshot.generated_at,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "OpenShield",
                        "version": SCHEMA_VERSION,
                    }
                ]
            },
            "properties": [
                {"name": "openshield:tenant_id", "value": snapshot.tenant_id},
                {"name": "openshield:account_id", "value": snapshot.account_id},
                {"name": "openshield:snapshot_id", "value": snapshot.snapshot_id},
            ],
        },
        "components": components,
        "dependencies": dependencies,
    }
    validate_cyclonedx_cbom(bom)
    return bom


def validate_cyclonedx_cbom(bom: Any) -> bool:
    """Validate the structural CBOM contract emitted by OpenShield.

    This is an internal conformance check for the fields OpenShield produces,
    not a claim that the full CycloneDX JSON schema was validated externally.
    """
    if not isinstance(bom, dict):
        raise CryptoValidationError("CBOM must be a JSON object")
    if bom.get("bomFormat") != "CycloneDX":
        raise CryptoValidationError("bomFormat must be CycloneDX")
    if bom.get("specVersion") != "1.6":
        raise CryptoValidationError("specVersion must be 1.6")
    if not isinstance(bom.get("version"), int) or bom["version"] < 1:
        raise CryptoValidationError("CBOM version must be a positive integer")
    if not isinstance(bom.get("metadata"), dict) or not bom["metadata"].get("timestamp"):
        raise CryptoValidationError("CBOM metadata.timestamp is required")
    components = bom.get("components")
    if not isinstance(components, list):
        raise CryptoValidationError("CBOM components must be a list")
    refs = set()
    for index, component in enumerate(components):
        if not isinstance(component, dict):
            raise CryptoValidationError(f"components[{index}] must be an object")
        if component.get("type") != "cryptographic-asset":
            raise CryptoValidationError(f"components[{index}].type must be cryptographic-asset")
        ref = component.get("bom-ref")
        if not isinstance(ref, str) or not ref.strip():
            raise CryptoValidationError(f"components[{index}].bom-ref is required")
        if ref in refs:
            raise CryptoValidationError("duplicate component bom-ref")
        refs.add(ref)
        if not isinstance(component.get("name"), str) or not component["name"]:
            raise CryptoValidationError(f"components[{index}].name is required")
        crypto = component.get("cryptoProperties")
        if not isinstance(crypto, dict) or crypto.get("assetType") not in {
            "algorithm",
            "certificate",
            "protocol",
            "related-crypto-material",
        }:
            raise CryptoValidationError(f"components[{index}].cryptoProperties.assetType is invalid")
    for index, dependency in enumerate(bom.get("dependencies", [])):
        if not isinstance(dependency, dict):
            raise CryptoValidationError(f"dependencies[{index}] must be an object")
        if dependency.get("ref") not in refs:
            raise CryptoValidationError(f"dependencies[{index}].ref does not match a component")
        for target in dependency.get("dependsOn", []):
            if target not in refs:
                raise CryptoValidationError(f"dependencies[{index}].dependsOn references an unknown component")
    return True


def export_snapshot(snapshot: InventorySnapshot, fmt: str) -> Tuple[str, str]:
    """Return (content, media_type) for json, csv or cyclonedx exports."""
    normalized = (fmt or "json").strip().lower()
    if normalized == "json":
        return snapshot.to_json(), "application/json"
    if normalized == "csv":
        return export_csv(snapshot), "text/csv; charset=utf-8"
    if normalized in {"cyclonedx", "cdx", "cyclonedx-json"}:
        return json.dumps(
            export_cyclonedx(snapshot), sort_keys=True, indent=2, ensure_ascii=True
        ), "application/vnd.cyclonedx+json"
    raise CryptoValidationError("format must be one of json, csv, cyclonedx")


class InMemorySnapshotStore:
    """Tenant-scoped snapshot store used for local collaboration and tests."""

    def __init__(self) -> None:
        self._snapshots: List[InventorySnapshot] = []

    def save(self, snapshot: InventorySnapshot) -> None:
        for existing in self._snapshots:
            if (
                existing.tenant_id == snapshot.tenant_id
                and existing.account_id == snapshot.account_id
                and existing.snapshot_id == snapshot.snapshot_id
            ):
                return
        self._snapshots.append(snapshot)

    def list(self, *, tenant_id: str, account_id: Optional[str] = None, limit: int = 50) -> List[InventorySnapshot]:
        matches = [
            item
            for item in self._snapshots
            if item.tenant_id == tenant_id and (account_id is None or item.account_id == account_id)
        ]
        matches.sort(key=lambda item: (item.generated_at, item.snapshot_id), reverse=True)
        return matches[: max(0, min(limit, 200))]

    def get(self, *, tenant_id: str, snapshot_id: str) -> Optional[InventorySnapshot]:
        for item in self._snapshots:
            if item.tenant_id == tenant_id and item.snapshot_id == snapshot_id:
                return item
        return None
