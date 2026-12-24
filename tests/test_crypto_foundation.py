"""Tests for the provider-neutral cryptographic foundation and CBOM API."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import jwt
import pytest

from scanner.crypto import (
    CryptoValidationError,
    EvidenceRecord,
    InMemorySnapshotStore,
    InventorySnapshot,
    build_inventory,
    classify_algorithm,
    classify_protocol,
    compare_snapshots,
    coverage_report,
    deduplicate_evidence,
    export_csv,
    export_cyclonedx,
    export_snapshot,
    lookup_algorithm,
    lookup_protocol,
    stable_asset_id,
    standards_catalog,
    validate_cyclonedx_cbom,
    validate_parameters,
)
from scanner.crypto.providers import (
    PROVIDER_CAPABILITIES,
    AzureFindingAdapter,
    MappingProviderAdapter,
    get_adapter,
)

TENANT = "tenant-alpha"
API_TENANT = "test-tenant-001"
ACCOUNT = "00000000-0000-0000-0000-000000000001"
NOW = "2026-12-22T00:00:00Z"


def _evidence(**overrides):
    base = {
        "tenant_id": TENANT,
        "account_id": ACCOUNT,
        "provider": "azure",
        "resource_id": (
            "/subscriptions/00000000-0000-0000-0000-000000000001/"
            "resourceGroups/rg/providers/Microsoft.KeyVault/vaults/v1"
        ),
        "resource_type": "Microsoft.KeyVault/vaults/keys",
        "asset_type": "asymmetric_key",
        "name": "key1",
        "algorithm": "RSA",
        "key_size": 2048,
        "source_kind": "configured",
        "collector": "test-collector",
        "confidence": "verified",
        "observed_at": NOW,
        "metadata": {"location": "eastus"},
    }
    base.update(overrides)
    return base


def _record(**overrides):
    return EvidenceRecord.from_dict(_evidence(**overrides))


def _snapshot(evidence, **kwargs):
    kwargs.setdefault("tenant_id", TENANT)
    kwargs.setdefault("account_id", ACCOUNT)
    kwargs.setdefault("generated_at", NOW)
    kwargs.setdefault("reference_time", datetime(2026, 12, 22, tzinfo=timezone.utc))
    return build_inventory(evidence, **kwargs)


def _tenant_headers(client, tenant_id):
    token = jwt.encode(
        {
            "sub": f"user-{tenant_id}",
            "role": "admin",
            "tenant": tenant_id,
            "iat": int(time.time()),
            "exp": int(time.time()) + 3600,
        },
        client.application.config["JWT_SECRET"],
        algorithm="HS256",
    )
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------


def test_registry_classifies_classical_and_pqc_algorithms():
    assert classify_algorithm("RSA") == "quantum_vulnerable"
    assert classify_algorithm("ecdsa") == "quantum_vulnerable"
    assert classify_algorithm("x25519") == "quantum_vulnerable"
    assert classify_algorithm("ML-KEM-768") == "quantum_resistant"
    assert classify_algorithm("dilithium3") == "quantum_resistant"
    assert classify_algorithm("SPHINCS+") == "quantum_resistant"
    assert classify_algorithm("AES-256") == "symmetric"
    assert classify_algorithm("SHA256") == "hash"
    assert classify_algorithm("not-a-real-algorithm") == "unknown"


def test_registry_parameter_validation_rejects_unknown_parameter_set():
    result = validate_parameters("ML-KEM", "ML-KEM-999")
    assert result["recognized"] is True
    assert "UNRECOGNIZED_PARAMETER_SET" in result["issues"]
    assert validate_parameters("ML-KEM-768")["parameter_set"] == "ML-KEM-768"
    assert validate_parameters("ML-DSA", "ML-DSA-65")["canonical_algorithm"] == "ML-DSA"
    assert validate_parameters("Kyber768")["canonical_algorithm"] == "ML-KEM"


def test_registry_flags_weak_and_deprecated_algorithms():
    issues = validate_parameters("MD5")["issues"]
    assert "ALGORITHM_STATUS_BROKEN" in issues
    assert "KEY_SIZE_BELOW_MINIMUM" in validate_parameters("RSA", key_size=1024)["issues"] or (
        "RSA_KEY_SIZE_BELOW_2048" in validate_parameters("RSA", key_size=1024)["issues"]
    )
    assert validate_parameters("RSA")["issues"] == ["KEY_SIZE_MISSING", "QUANTUM_VULNERABLE"]


def test_registry_protocols_and_standards_metadata():
    tls = classify_protocol("TLS", "1.1")
    assert tls["recognized"] is True
    assert tls["deprecated"] is True
    assert "DEPRECATED_PROTOCOL_VERSION" in tls["issues"]
    assert classify_protocol("SSLv3")["deprecated"] is True
    assert classify_protocol("TLS1.3")["deprecated"] is False
    assert lookup_protocol("wireguard").name == "WireGuard"
    standards = {item["id"]: item for item in standards_catalog()}
    assert standards["FIPS 203"]["status"] == "final"
    assert standards["NCSC PQC migration guidance"]["status"] == "guidance"
    assert standards["ENISA PQC guidance"]["status"] == "guidance"


def test_registry_unknown_and_malformed_inputs_do_not_raise():
    assert lookup_algorithm(None) is None
    assert classify_algorithm("") == "unknown"
    assert classify_protocol("")["recognized"] is False
    assert validate_parameters(None)["recognized"] is False


# ---------------------------------------------------------------------------
# Identity and evidence validation
# ---------------------------------------------------------------------------


def test_stable_asset_id_is_scoped_and_independent_of_algorithm():
    base = dict(
        tenant_id=TENANT,
        account_id=ACCOUNT,
        provider="azure",
        resource_id="/subscriptions/x/key1",
        asset_type="asymmetric_key",
    )
    first = stable_asset_id(**base)
    assert first == stable_asset_id(**base)
    assert first != stable_asset_id(**{**base, "tenant_id": "tenant-beta"})
    assert first != stable_asset_id(**{**base, "account_id": "other-account"})
    assert first != stable_asset_id(**{**base, "provider": "aws"})
    assert first != stable_asset_id(**{**base, "asset_type": "certificate"})
    assert first != stable_asset_id(**{**base, "component": "key2"})
    with pytest.raises(CryptoValidationError):
        stable_asset_id(**{**base, "tenant_id": ""})


def test_evidence_validation_rejects_secrets_and_private_key_material():
    with pytest.raises(CryptoValidationError, match="secret field"):
        _record(metadata={"private_key": "not-real"})
    with pytest.raises(CryptoValidationError, match="secret field"):
        _record(metadata={"nested": {"client_secret": "not-real"}})
    with pytest.raises(CryptoValidationError, match="private key material"):
        _record(metadata={"pem": "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"})
    with pytest.raises(CryptoValidationError):
        _record(metadata={"Authorization": "Bearer abc"})


def test_evidence_validation_rejects_malformed_fields():
    with pytest.raises(CryptoValidationError):
        _record(observed_at="not-a-timestamp")
    with pytest.raises(CryptoValidationError):
        _record(observed_at="2026-12-22T00:00:00")  # missing timezone
    with pytest.raises(CryptoValidationError):
        _record(provider="unknown-cloud")
    with pytest.raises(CryptoValidationError):
        _record(asset_type="not-a-type")
    with pytest.raises(CryptoValidationError):
        _record(confidence="certain")
    with pytest.raises(CryptoValidationError):
        _record(key_size=0)
    with pytest.raises(CryptoValidationError):
        _record(resource_id="bad resource id with spaces")
    with pytest.raises(CryptoValidationError):
        EvidenceRecord.from_dict("not-an-object")
    with pytest.raises(CryptoValidationError):
        EvidenceRecord.from_dict({**_evidence(), "unexpected": 1})


def test_evidence_round_trip_is_deterministic():
    record = _record(dependencies=[{"target_id": "crypto-asset:" + "a" * 64, "relationship": "signs"}])
    payload = record.to_dict()
    assert EvidenceRecord.from_dict(payload).to_dict() == payload
    assert json.dumps(payload, sort_keys=True) == json.dumps(record.to_dict(), sort_keys=True)


# ---------------------------------------------------------------------------
# Inventory engine, coverage and snapshots
# ---------------------------------------------------------------------------


def test_inventory_deduplicates_and_prefers_higher_confidence_evidence():
    low = _evidence(algorithm="RSA", key_size=1024, confidence="inferred", source_kind="declared")
    high = _evidence(algorithm="RSA", key_size=3072, confidence="verified", source_kind="observed")
    snapshot = _snapshot([low, high])
    assert snapshot.summary["total_assets"] == 1
    assert snapshot.summary["evidence_records"] == 2
    asset = snapshot.assets[0]
    assert asset["algorithm"] == "RSA"
    assert asset["key_size"] == 3072
    assert len(asset["evidence"]) == 2
    assert asset["quantum_classification"] == "quantum_vulnerable"
    assert deduplicate_evidence([low, low, high]) == deduplicate_evidence([high, low])


def test_inventory_is_deterministic_regardless_of_input_order():
    first = _record(resource_id="/subscriptions/x/key1", name="one")
    second = _record(resource_id="/subscriptions/x/key2", name="two", algorithm="ML-KEM", parameter_set="ML-KEM-768")
    a = _snapshot([first, second])
    b = _snapshot([second, first])
    assert a.snapshot_id == b.snapshot_id
    assert a.to_json() == b.to_json()


def test_inventory_preserves_compliant_assets_not_only_findings():
    pqc = _record(
        resource_id="/subscriptions/x/key2",
        algorithm="ML-KEM",
        parameter_set="ML-KEM-768",
        key_size=None,
        asset_type="asymmetric_key",
    )
    snapshot = _snapshot([pqc])
    assert snapshot.summary["total_assets"] == 1
    assert snapshot.assets[0]["quantum_classification"] == "quantum_resistant"
    assert snapshot.coverage["unknown_classification_asset_ids"] == []


def test_inventory_coverage_reports_missing_stale_and_dangling_dependencies():
    missing = _record(
        resource_id="/subscriptions/x/tls1",
        asset_type="tls_configuration",
        resource_type="Microsoft.Web/sites",
        protocol="TLS",
        protocol_version="1.2",
        algorithm=None,
        key_size=None,
        confidence="inferred",
        observed_at="2024-01-01T00:00:00Z",
        freshness_seconds=3600,
        dependencies=[{"target_id": "crypto-asset:" + "b" * 64, "relationship": "uses"}],
    )
    snapshot = _snapshot([missing])
    cov = snapshot.coverage
    assert snapshot.assets[0]["asset_id"] in cov["missing_algorithm_asset_ids"]
    assert snapshot.assets[0]["asset_id"] in cov["stale_asset_ids"]
    assert snapshot.assets[0]["asset_id"] in cov["low_confidence_asset_ids"]
    assert cov["dangling_dependencies"][0]["source_asset_id"] == snapshot.assets[0]["asset_id"]
    assert cov["coverage_percent"] == 0.0
    assert any(gap["gap"] == "ALGORITHM_MISSING" for gap in cov["gaps"])
    assert coverage_report(snapshot)["snapshot_id"] == snapshot.snapshot_id


def test_build_inventory_rejects_scope_mismatch():
    with pytest.raises(CryptoValidationError, match="scope does not match"):
        build_inventory([_evidence(tenant_id="other-tenant")], tenant_id=TENANT, account_id=ACCOUNT)


def test_snapshot_round_trip_and_tamper_detection():
    snapshot = _snapshot([_evidence()])
    payload = snapshot.to_dict()
    restored = InventorySnapshot.from_dict(payload)
    assert restored.to_dict() == payload
    tampered = {**payload, "snapshot_id": "crypto-snapshot:" + "0" * 64}
    with pytest.raises(CryptoValidationError, match="snapshot_id"):
        InventorySnapshot.from_dict(tampered)
    wrong_scope = {**payload, "assets": [{**payload["assets"][0], "tenant_id": "other"}]}
    with pytest.raises(CryptoValidationError):
        InventorySnapshot.from_dict(wrong_scope)
    with pytest.raises(CryptoValidationError):
        InventorySnapshot.from_dict("not-an-object")


def test_compare_snapshots_detects_added_removed_and_changed_assets():
    keep_rsa = _record(resource_id="/subscriptions/x/key1", algorithm="RSA", key_size=2048)
    removed = _record(
        resource_id="/subscriptions/x/old",
        asset_type="certificate",
        algorithm="ECDSA",
        key_size=None,
    )
    added = _record(
        resource_id="/subscriptions/x/new",
        asset_type="asymmetric_key",
        algorithm="ML-KEM",
        parameter_set="ML-KEM-768",
        key_size=None,
    )
    before = _snapshot([keep_rsa, removed], generated_at="2026-12-20T00:00:00Z")
    migrated = _record(
        resource_id="/subscriptions/x/key1", algorithm="ML-DSA", parameter_set="ML-DSA-65", key_size=None
    )
    after = _snapshot([migrated, added], generated_at=NOW)
    diff = compare_snapshots(before, after)
    assert diff["summary"]["added"] == 1
    assert diff["summary"]["removed"] == 1
    assert diff["summary"]["changed"] == 1
    assert diff["changed"][0]["changes"]["algorithm"] == {"before": "RSA", "after": "ML-DSA"}
    assert diff["added"][0]["algorithm"] == "ML-KEM"


def test_compare_rejects_cross_scope_snapshots():
    a = _snapshot([_evidence()])
    b = _snapshot([_evidence(account_id="other-account")], account_id="other-account")
    with pytest.raises(CryptoValidationError):
        compare_snapshots(a, b)


def test_snapshot_store_is_tenant_scoped():
    store = InMemorySnapshotStore()
    first = _snapshot([_evidence()])
    second = _snapshot([_evidence(tenant_id="tenant-beta")], tenant_id="tenant-beta")
    store.save(first)
    store.save(second)
    assert store.get(tenant_id=TENANT, snapshot_id=first.snapshot_id) is first
    assert store.get(tenant_id=TENANT, snapshot_id=second.snapshot_id) is None
    assert store.list(tenant_id=TENANT) == [first]


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------


def test_json_export_is_deterministic_and_matches_schema():
    snapshot = _snapshot([_evidence()])
    content, media = export_snapshot(snapshot, "json")
    assert media == "application/json"
    payload = json.loads(content)
    assert payload["schema_version"] == "1.0"
    assert payload["tenant_id"] == TENANT
    assert payload["assets"][0]["quantum_classification"] == "quantum_vulnerable"
    assert content == snapshot.to_json()


def test_csv_export_neutralises_spreadsheet_formulas_and_handles_missing_values():
    malicious = _record(name="=cmd|' /C calc'!A0", algorithm=None, key_size=None)
    snapshot = _snapshot([malicious])
    csv_text = export_csv(snapshot)
    lines = csv_text.splitlines()
    assert lines[0].startswith("asset_id,tenant_id,account_id,provider")
    assert "'=cmd|' /C calc'!A0" in csv_text
    assert lines[1].count(",") >= 20


def test_cyclonedx_export_is_valid_and_deterministic():
    parent = _record(resource_id="/subscriptions/x/key1")
    child = _record(
        resource_id="/subscriptions/x/cert1",
        asset_type="certificate",
        algorithm="ECDSA",
        key_size=None,
        dependencies=[{"target_id": parent.asset_id(), "relationship": "signed-by"}],
    )
    snapshot = _snapshot([parent, child])
    bom = export_cyclonedx(snapshot)
    assert validate_cyclonedx_cbom(bom) is True
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.6"
    assert len(bom["components"]) == 2
    assert all(component["type"] == "cryptographic-asset" for component in bom["components"])
    assert bom["serialNumber"] == export_cyclonedx(snapshot)["serialNumber"]
    assert bom["dependencies"][0]["ref"] == child.asset_id()


def test_cyclonedx_validator_rejects_malformed_bom():
    snapshot = _snapshot([_evidence()])
    bom = export_cyclonedx(snapshot)
    with pytest.raises(CryptoValidationError):
        validate_cyclonedx_cbom({**bom, "bomFormat": "SPDX"})
    with pytest.raises(CryptoValidationError):
        validate_cyclonedx_cbom({**bom, "specVersion": "1.5"})
    with pytest.raises(CryptoValidationError):
        validate_cyclonedx_cbom({**bom, "components": [{**bom["components"][0], "type": "library"}]})
    with pytest.raises(CryptoValidationError):
        validate_cyclonedx_cbom({**bom, "dependencies": [{"ref": "missing", "dependsOn": []}]})
    with pytest.raises(CryptoValidationError):
        export_snapshot(snapshot, "xml")


# ---------------------------------------------------------------------------
# Provider adapters
# ---------------------------------------------------------------------------


def test_azure_finding_adapter_preserves_rule_ids_and_metadata():
    finding = {
        "id": 1,
        "rule_id": "AZ-PQC-002",
        "rule_name": "Key Vault Key Using Non-Quantum-Safe Algorithm",
        "severity": "HIGH",
        "resource_id": "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/v/keys/k",
        "resource_name": "k",
        "resource_type": "Microsoft.KeyVault/vaults/keys",
        "detected_at": "2026-12-01T00:00:00+00:00",
        "metadata": {"key_type": "RSA", "vault_name": "v", "cbom_asset_type": "asymmetric_key"},
        "quantum_risk": {"quantum_risk_score": 9, "algorithm_type": "RSA"},
    }
    record = AzureFindingAdapter().to_evidence(finding, tenant_id=TENANT, account_id=ACCOUNT)
    assert record.rule_id == "AZ-PQC-002"
    assert record.algorithm == "RSA"
    assert record.asset_type == "asymmetric_key"
    assert record.metadata["legacy_quantum_risk_score"] == 9
    assert record.observed_at == "2026-12-01T00:00:00Z"
    assert _snapshot([record]).assets[0]["metadata"]["legacy_key_type"] == "RSA"


def test_aws_gcp_and_generic_adapters_normalise_fixture_records():
    aws = MappingProviderAdapter("aws").to_evidence(
        {"resource_id": "arn:aws:kms:us-east-1:111122223333:key/abc", "key_spec": "RSA_2048"},
        tenant_id=TENANT,
        account_id=ACCOUNT,
    )
    assert aws.algorithm == "RSA" and aws.key_size == 2048
    aws_sym = MappingProviderAdapter("aws").to_evidence(
        {"resource_id": "arn:aws:kms:us-east-1:111122223333:key/sym", "key_spec": "SYMMETRIC_DEFAULT"},
        tenant_id=TENANT,
        account_id=ACCOUNT,
    )
    assert aws_sym.algorithm == "AES" and aws_sym.parameter_set == "AES-256"
    gcp = MappingProviderAdapter("gcp").to_evidence(
        {"resource_id": "projects/p/locations/l/keyRings/r/cryptoKeys/k", "algorithm": "EC_SIGN_P256_SHA256"},
        tenant_id=TENANT,
        account_id=ACCOUNT,
    )
    assert gcp.algorithm == "ECDSA" and gcp.parameter_set == "P-256"
    contabo = get_adapter("contabo").to_evidence(
        {
            "resource_id": "contabo:tls:example",
            "asset_type": "tls_configuration",
            "protocol": "TLS",
            "protocol_version": "1.2",
        },
        tenant_id=TENANT,
        account_id=ACCOUNT,
    )
    assert contabo.provider == "contabo" and contabo.protocol_version == "1.2"
    with pytest.raises(CryptoValidationError):
        get_adapter("generic").to_evidence({"name": "missing-id"}, tenant_id=TENANT, account_id=ACCOUNT)


def test_provider_capabilities_do_not_claim_live_collection_for_fixture_providers():
    assert PROVIDER_CAPABILITIES["azure"]["live_collection"] is True
    for provider in ("aws", "gcp", "contabo", "generic"):
        assert PROVIDER_CAPABILITIES[provider]["live_collection"] is False
        assert "No live" in PROVIDER_CAPABILITIES[provider]["caveat"]


# ---------------------------------------------------------------------------
# API routes
# ---------------------------------------------------------------------------


def _mock_db():
    db = MagicMock()
    db.save_crypto_snapshot.return_value = True
    db.get_crypto_snapshot.return_value = None
    db.list_crypto_snapshots.return_value = []
    return db


def test_registry_and_provider_routes(client, auth_headers):
    response = client.get("/api/crypto/registry", headers=auth_headers)
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["registry_version"]
    assert any(item["name"] == "ML-KEM" for item in payload["algorithms"])
    providers = client.get("/api/crypto/providers", headers=auth_headers).get_json()["providers"]
    by_name = {item["provider"]: item for item in providers}
    assert by_name["aws"]["live_collection"] is False


def test_create_snapshot_validates_and_persists_scoped_snapshot(client, auth_headers):
    db = _mock_db()
    body = {"account_id": ACCOUNT, "evidence": [_evidence(tenant_id=API_TENANT)]}
    body["evidence"][0].pop("tenant_id")
    body["evidence"][0].pop("account_id")
    with patch("api.routes.crypto._get_db", return_value=db):
        response = client.post("/api/crypto/inventory/snapshots", headers=auth_headers, json=body)
    assert response.status_code == 201
    payload = response.get_json()
    assert payload["created"] is True
    snapshot = payload["snapshot"]
    assert snapshot["tenant_id"] == API_TENANT
    assert snapshot["account_id"] == ACCOUNT
    saved = db.save_crypto_snapshot.call_args[0][0]
    assert saved["tenant_id"] == API_TENANT and len(saved["assets"]) == 1


def test_create_snapshot_from_provider_records_and_deduplicates(client, auth_headers):
    db = _mock_db()
    db.save_crypto_snapshot.return_value = False
    body = {
        "account_id": "111122223333",
        "provider": "aws",
        "records": [{"resource_id": "arn:aws:kms:us-east-1:111122223333:key/a", "key_spec": "RSA_2048"}],
    }
    with patch("api.routes.crypto._get_db", return_value=db):
        response = client.post("/api/crypto/inventory/snapshots", headers=auth_headers, json=body)
    assert response.status_code == 200
    snapshot = response.get_json()["snapshot"]
    assert snapshot["provider"] == "aws"
    assert snapshot["assets"][0]["algorithm"] == "RSA"


@pytest.mark.parametrize(
    "body",
    [
        {"account_id": ACCOUNT, "evidence": []},
        {"account_id": ACCOUNT, "evidence": "not-a-list"},
        {"account_id": ACCOUNT, "records": [{"resource_id": "x"}]},
        {"account_id": ACCOUNT, "evidence": [_evidence()], "unknown": True},
    ],
)
def test_create_snapshot_rejects_invalid_payloads(client, auth_headers, body):
    with patch("api.routes.crypto._get_db", return_value=_mock_db()):
        response = client.post("/api/crypto/inventory/snapshots", headers=auth_headers, json=body)
    assert response.status_code == 400


def test_create_snapshot_enforces_tenant_and_secret_boundaries(client, auth_headers):
    db = _mock_db()
    with patch("api.routes.crypto._get_db", return_value=db):
        wrong_tenant = client.post(
            "/api/crypto/inventory/snapshots",
            headers=auth_headers,
            json={"tenant_id": "tenant-beta", "account_id": ACCOUNT, "evidence": [_evidence()]},
        )
        assert wrong_tenant.status_code == 403
        evidence_wrong_tenant = _evidence(tenant_id="tenant-beta")
        mismatch = client.post(
            "/api/crypto/inventory/snapshots",
            headers=auth_headers,
            json={"account_id": ACCOUNT, "evidence": [evidence_wrong_tenant]},
        )
        assert mismatch.status_code == 403
        secret = client.post(
            "/api/crypto/inventory/snapshots",
            headers=auth_headers,
            json={"account_id": ACCOUNT, "evidence": [_evidence(tenant_id=API_TENANT, metadata={"private_key": "x"})]},
        )
        assert secret.status_code == 400
    db.save_crypto_snapshot.assert_not_called()


def test_new_routes_require_verified_tenant(app_no_tenant_inject, auth_headers):
    client = app_no_tenant_inject.test_client()
    response = client.get("/api/crypto/inventory", headers=auth_headers)
    assert response.status_code == 403


def _legacy_db():
    db = MagicMock()
    db.get_latest_completed_scan_for_scope.return_value = {
        "scan_id": "scan-1",
        "tenant_id": API_TENANT,
        "subscription_id": ACCOUNT,
        "completed_at": "2026-12-22T00:00:00+00:00",
    }
    db.get_findings.return_value = [
        {
            "id": 1,
            "rule_id": "AZ-PQC-001",
            "resource_id": "/subscriptions/x/sites/app1",
            "resource_name": "app1",
            "resource_type": "Microsoft.Web/sites",
            "detected_at": "2026-12-21T00:00:00Z",
            "metadata": {"min_tls_version": "1.2", "cbom_asset_type": "tls_configuration"},
            "quantum_risk": {"quantum_risk_score": 10, "algorithm_type": "RSA/ECDH classical TLS key exchange"},
        },
        {
            "id": 2,
            "rule_id": "AZ-PQC-002",
            "resource_id": "/subscriptions/x/vaults/v/keys/k",
            "resource_name": "k",
            "resource_type": "Microsoft.KeyVault/vaults/keys",
            "detected_at": "2026-12-21T00:00:00Z",
            "metadata": {"key_type": "RSA", "cbom_asset_type": "asymmetric_key"},
            "quantum_risk": {"quantum_risk_score": 9},
        },
    ]
    return db


def test_legacy_inventory_and_exports_are_integrated(client, auth_headers):
    with patch("api.routes.crypto._get_db", return_value=_legacy_db()):
        inventory = client.get("/api/crypto/inventory", headers=auth_headers)
        assert inventory.status_code == 200
        data = inventory.get_json()
        assert data["tenant_id"] == API_TENANT
        assert data["account_id"] == ACCOUNT
        assert data["summary"]["total_assets"] == 2
        assert {
            asset["metadata"]["legacy_key_type"] for asset in data["assets"] if "legacy_key_type" in asset["metadata"]
        } == {"RSA"}
        csv_resp = client.get("/api/cbom/export?format=csv", headers=auth_headers)
        assert csv_resp.status_code == 200
        assert "asset_id,tenant_id" in csv_resp.get_data(as_text=True)
        cdx_resp = client.get("/api/crypto/inventory/export?format=cyclonedx", headers=auth_headers)
        assert cdx_resp.status_code == 200
        assert validate_cyclonedx_cbom(cdx_resp.get_json()) is True
        invalid = client.get("/api/crypto/inventory/export?format=xml", headers=auth_headers)
        assert invalid.status_code == 400


def test_legacy_inventory_is_account_scoped(client, auth_headers):
    with patch("api.routes.crypto._get_db", return_value=_legacy_db()):
        wrong_account = client.get(
            f"/api/crypto/inventory?account_id={'00000000-0000-0000-0000-000000000999'}",
            headers=auth_headers,
        )
    assert wrong_account.status_code == 404


def _interleaved_legacy_db():
    other_account = "00000000-0000-0000-0000-000000000002"
    beta_account = "00000000-0000-0000-0000-000000000003"
    scans = [
        {
            "scan_id": "alpha-current",
            "tenant_id": API_TENANT,
            "subscription_id": ACCOUNT,
            "started_at": "2026-12-21T00:00:00Z",
            "completed_at": "2026-12-21T00:01:00Z",
        },
        {
            "scan_id": "beta-latest",
            "tenant_id": "tenant-beta",
            "subscription_id": beta_account,
            "started_at": "2026-12-22T00:00:00Z",
            "completed_at": "2026-12-22T00:01:00Z",
        },
        {
            "scan_id": "alpha-older-account",
            "tenant_id": API_TENANT,
            "subscription_id": other_account,
            "started_at": "2026-12-20T00:00:00Z",
            "completed_at": "2026-12-20T00:01:00Z",
        },
    ]
    db = MagicMock()

    def latest_for_scope(tenant_id, subscription_id=None):
        candidates = [
            scan
            for scan in scans
            if scan["tenant_id"] == tenant_id
            and (subscription_id is None or scan["subscription_id"].lower() == subscription_id.lower())
        ]
        return max(candidates, key=lambda scan: scan["started_at"]) if candidates else None

    def findings_for_scan(filters):
        scan_id = (filters or {}).get("scan_id")
        finding = {
            "alpha-current": ("/subscriptions/alpha/current", "alpha-current-key"),
            "beta-latest": ("/subscriptions/beta/latest", "beta-secret-key"),
            "alpha-older-account": ("/subscriptions/alpha/older", "alpha-older-key"),
        }.get(scan_id)
        if finding is None:
            return []
        resource_id, name = finding
        return [
            {
                "id": 1,
                "rule_id": "AZ-PQC-002",
                "resource_id": resource_id,
                "resource_name": name,
                "resource_type": "Microsoft.KeyVault/vaults/keys",
                "detected_at": NOW,
                "metadata": {"key_type": "RSA", "cbom_asset_type": "asymmetric_key"},
            }
        ]

    db.get_latest_completed_scan_for_scope.side_effect = latest_for_scope
    db.get_findings.side_effect = findings_for_scan
    return db, other_account, beta_account


def test_legacy_inventory_coverage_and_export_use_interleaved_tenant_scope(client, auth_headers):
    from flask import g, request

    @client.application.before_request
    def _select_beta_tenant_for_test():
        if request.headers.get("X-Test-Tenant") == "tenant-beta":
            g.user = {**g.user, "tenant": "tenant-beta"}

    db, other_account, beta_account = _interleaved_legacy_db()
    beta_headers = {**_tenant_headers(client, "tenant-beta"), "X-Test-Tenant": "tenant-beta"}
    with patch("api.routes.crypto._get_db", return_value=db):
        alpha_inventory = client.get("/api/crypto/inventory", headers=auth_headers)
        beta_inventory = client.get("/api/crypto/inventory", headers=beta_headers)
        alpha_coverage = client.get("/api/crypto/inventory/coverage", headers=auth_headers)
        beta_coverage = client.get("/api/crypto/inventory/coverage", headers=beta_headers)
        alpha_export = client.get("/api/crypto/inventory/export?format=json", headers=auth_headers)
        beta_export = client.get("/api/crypto/inventory/export?format=json", headers=beta_headers)
        older_account = client.get(f"/api/crypto/inventory?account_id={other_account}", headers=auth_headers)

    for response in (
        alpha_inventory,
        beta_inventory,
        alpha_coverage,
        beta_coverage,
        alpha_export,
        beta_export,
        older_account,
    ):
        assert response.status_code == 200
    alpha = alpha_inventory.get_json()
    beta = beta_inventory.get_json()
    assert alpha["tenant_id"] == API_TENANT and alpha["account_id"] == ACCOUNT
    assert beta["tenant_id"] == "tenant-beta" and beta["account_id"] == beta_account
    assert alpha["assets"][0]["resource_id"] == "/subscriptions/alpha/current"
    assert beta["assets"][0]["resource_id"] == "/subscriptions/beta/latest"
    assert "beta-secret-key" not in json.dumps(alpha)
    assert "alpha-current-key" not in json.dumps(beta)
    assert alpha_coverage.get_json()["tenant_id"] == API_TENANT
    assert beta_coverage.get_json()["tenant_id"] == "tenant-beta"
    assert alpha_export.get_json()["assets"][0]["resource_id"] == "/subscriptions/alpha/current"
    assert beta_export.get_json()["assets"][0]["resource_id"] == "/subscriptions/beta/latest"
    older = older_account.get_json()
    assert older["account_id"] == other_account
    assert older["assets"][0]["resource_id"] == "/subscriptions/alpha/older"


def test_legacy_inventory_fails_closed_without_verified_ownership(client, auth_headers):
    db = MagicMock()
    db.get_latest_completed_scan_for_scope.return_value = {
        "scan_id": "foreign-scan",
        "tenant_id": "tenant-beta",
        "subscription_id": ACCOUNT,
        "completed_at": NOW,
    }
    with patch("api.routes.crypto._get_db", return_value=db):
        inventory = client.get("/api/crypto/inventory", headers=auth_headers)
        coverage = client.get("/api/crypto/inventory/coverage", headers=auth_headers)
        exported = client.get("/api/crypto/inventory/export?format=json", headers=auth_headers)
    assert inventory.status_code == 404
    assert coverage.status_code == 404
    assert exported.status_code == 404
    db.get_findings.assert_not_called()


def test_scoped_latest_scan_query_uses_lifecycle_ownership():
    from api.models.finding import DatabaseManager

    db = DatabaseManager("postgresql://example.invalid/openshield")
    conn = MagicMock()
    cursor = conn.cursor.return_value.__enter__.return_value
    cursor.fetchone.return_value = {"scan_id": "scan-1", "tenant_id": API_TENANT, "subscription_id": ACCOUNT}
    db._get_conn = MagicMock(return_value=conn)
    result = db.get_latest_completed_scan_for_scope(API_TENANT, ACCOUNT)
    assert result["tenant_id"] == API_TENANT
    sql, params = cursor.execute.call_args[0]
    assert "scan_lifecycle_applications" in sql
    assert "s.status = 'completed'" in sql
    assert params == (API_TENANT, ACCOUNT, ACCOUNT)


def test_non_azure_stored_snapshot_ignores_azure_default(client, auth_headers, monkeypatch):
    aws_account = "111122223333"
    snapshot = _snapshot(
        [
            _evidence(
                tenant_id=API_TENANT,
                account_id=aws_account,
                provider="aws",
                resource_id="arn:aws:kms:us-east-1:111122223333:key/example",
                resource_type="AWS::KMS::Key",
                asset_type="symmetric_key",
                algorithm="AES",
                key_size=256,
            )
        ],
        tenant_id=API_TENANT,
        account_id=aws_account,
    )
    db = _mock_db()
    db.get_crypto_snapshot.return_value = snapshot.to_dict()
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", ACCOUNT)
    with patch("api.routes.crypto._get_db", return_value=db):
        direct = client.get(f"/api/crypto/inventory/snapshots/{snapshot.snapshot_id}", headers=auth_headers)
        by_id = client.get(f"/api/crypto/inventory?snapshot_id={snapshot.snapshot_id}", headers=auth_headers)
        coverage = client.get(
            f"/api/crypto/inventory/coverage?snapshot_id={snapshot.snapshot_id}", headers=auth_headers
        )
        exported = client.get(
            f"/api/crypto/inventory/export?snapshot_id={snapshot.snapshot_id}&format=json",
            headers=auth_headers,
        )
        direct_export = client.get(
            f"/api/crypto/inventory/snapshots/{snapshot.snapshot_id}/export?format=cyclonedx",
            headers=auth_headers,
        )
        listing = client.get("/api/crypto/inventory/snapshots", headers=auth_headers)
    for response in (direct, by_id, coverage, exported, direct_export, listing):
        assert response.status_code == 200
    assert direct.get_json()["account_id"] == aws_account
    assert by_id.get_json()["account_id"] == aws_account
    assert coverage.get_json()["account_id"] == aws_account
    assert exported.get_json()["account_id"] == aws_account
    assert validate_cyclonedx_cbom(direct_export.get_json()) is True
    db.list_crypto_snapshots.assert_called_with(API_TENANT, account_id=None, limit=50)


def test_stored_snapshot_routes_enforce_tenant_scope_and_compare(client, auth_headers):
    first = _snapshot([_evidence(tenant_id=API_TENANT)], tenant_id=API_TENANT, generated_at="2026-12-20T00:00:00Z")
    second = _snapshot(
        [_evidence(tenant_id=API_TENANT, algorithm="ML-DSA", parameter_set="ML-DSA-65", key_size=None)],
        tenant_id=API_TENANT,
        generated_at=NOW,
    )
    store = {first.snapshot_id: first.to_dict(), second.snapshot_id: second.to_dict()}
    db = _mock_db()
    db.get_crypto_snapshot.side_effect = lambda tenant, sid: store.get(sid) if tenant == API_TENANT else None
    db.list_crypto_snapshots.return_value = [
        {
            "snapshot_id": first.snapshot_id,
            "tenant_id": API_TENANT,
            "account_id": ACCOUNT,
            "provider": "azure",
            "generated_at": datetime(2026, 12, 20, tzinfo=timezone.utc),
        }
    ]
    with patch("api.routes.crypto._get_db", return_value=db):
        listing = client.get("/api/crypto/inventory/snapshots", headers=auth_headers)
        assert listing.status_code == 200
        assert listing.get_json()["snapshots"][0]["snapshot_id"] == first.snapshot_id
        one = client.get(f"/api/crypto/inventory/snapshots/{first.snapshot_id}", headers=auth_headers)
        assert one.status_code == 200
        exported = client.get(
            f"/api/crypto/inventory/snapshots/{first.snapshot_id}/export?format=cyclonedx",
            headers=auth_headers,
        )
        assert exported.status_code == 200
        diff = client.get(
            f"/api/crypto/inventory/compare?from={first.snapshot_id}&to={second.snapshot_id}",
            headers=auth_headers,
        )
        assert diff.status_code == 200
        assert diff.get_json()["summary"]["changed"] == 1
    with patch("api.routes.crypto._get_db", return_value=_mock_db()):
        missing = client.get(f"/api/crypto/inventory/snapshots/{first.snapshot_id}", headers=auth_headers)
    assert missing.status_code == 404


def test_cross_tenant_snapshot_payload_is_not_exposed(client, auth_headers):
    snapshot = _snapshot([_evidence(tenant_id="tenant-beta")], tenant_id="tenant-beta")
    db = _mock_db()
    db.get_crypto_snapshot.return_value = snapshot.to_dict()
    with patch("api.routes.crypto._get_db", return_value=db):
        response = client.get(
            f"/api/crypto/inventory/snapshots/{snapshot.snapshot_id}",
            headers=auth_headers,
        )
    assert response.status_code == 404


def test_legacy_cbom_endpoints_remain_backward_compatible(client, auth_headers):
    legacy_payload = {
        "cbom_version": "1.0",
        "schema": "OpenShield-CBOM",
        "generated_at": "2026-12-22T00:00:00+00:00",
        "subscription_id": ACCOUNT,
        "summary": {
            "total_classical_assets": 1,
            "tls_configurations": 1,
            "asymmetric_keys": 0,
            "certificates": 0,
            "high_risk_assets": 1,
            "harvest_now_decrypt_later_exposed": 1,
        },
        "migration_guidance": {"nist_fips_203": "https://example.invalid"},
        "assets": [{"finding_id": 1, "quantum_risk_score": 10, "cbom_asset_type": "tls_configuration"}],
    }
    with patch("api.routes.cbom._latest_cbom", return_value=legacy_payload):
        full = client.get("/api/cbom", headers=auth_headers)
        summary = client.get("/api/cbom/summary", headers=auth_headers)
    assert full.status_code == 200
    assert full.get_json()["schema"] == "OpenShield-CBOM"
    assert summary.get_json()["top_risk_assets"][0]["quantum_risk_score"] == 10
