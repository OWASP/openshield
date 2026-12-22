"""Tests for deterministic cryptographic assessment rules and discovery."""

from __future__ import annotations

import json
import ssl
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from scanner.crypto import (
    KEY_RULE_IDS,
    ActiveScanConnectionError,
    ActiveScanRateLimitError,
    ActiveScanRateLimiter,
    ActiveScanTargetError,
    ActiveScanTimeoutError,
    scan_tls_endpoint,
    resolve_public_addresses,
    RULES,
    SOFTWARE_RULE_IDS,
    SSH_RULE_IDS,
    TLS_RULE_IDS,
    VPN_RULE_IDS,
    CryptoValidationError,
    EvidenceRecord,
    assess_asset,
    assess_batch,
    assess_certificate,
    assess_certificate_chain,
    assess_certificate_metadata,
    assess_evidence_record,
    assess_key,
    assess_snapshot,
    assess_software_dependency,
    assess_ssh,
    assess_tls,
    assess_vpn,
    build_inventory,
    detect_certificate_reuse,
    parse_certificate,
    parse_dependency_manifest,
    rule_catalogue,
    scan_source_files,
    scan_source_text,
    verify_hostname,
)
from scanner.crypto.rules import error_evaluation, evaluation_to_dict

API_TENANT = "test-tenant-001"
TENANT = "tenant-alpha"
ACCOUNT = "00000000-0000-0000-0000-000000000001"
NOW = "2026-12-22T00:00:00Z"
NOW_DT = datetime(2026, 12, 22, tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _statuses(result):
    return {item["rule_id"]: item["status"] for item in result["evaluations"]}


def _reasons(result):
    return {item["rule_id"]: item.get("reason_code") for item in result["evaluations"]}


def _good_tls():
    return {
        "resource_id": "tls:good",
        "protocol": "TLS",
        "protocol_version": "1.3",
        "cipher_suites": [
            "TLS_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        ],
        "key_exchange": "ECDHE",
        "hostname_verification": True,
        "trust_validation": True,
    }


def _bad_tls():
    return {
        "resource_id": "tls:bad",
        "protocol": "TLS",
        "protocol_version": "1.0",
        "cipher_suites": ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"],
        "key_exchange": "RSA",
        "hostname_verification": False,
        "trust_validation": False,
    }


def _good_key():
    return {
        "resource_id": "key:good",
        "asset_type": "asymmetric_key",
        "algorithm": "RSA",
        "key_size": 3072,
        "rotation_enabled": True,
        "rotated_at": "2026-12-01T00:00:00Z",
        "rotation_period_days": 90,
        "enabled": True,
        "expires_at": "2027-12-01T00:00:00Z",
        "exportable": False,
        "protection_level": "hsm",
    }


def _bad_key():
    return {
        "resource_id": "key:bad",
        "asset_type": "asymmetric_key",
        "algorithm": "RSA",
        "key_size": 1024,
        "rotation_enabled": False,
        "rotated_at": "2020-01-01T00:00:00Z",
        "rotation_period_days": 30,
        "enabled": False,
        "expires_at": "2025-01-01T00:00:00Z",
        "exportable": True,
        "protection_level": "software",
    }


def _evidence(**overrides):
    base = {
        "tenant_id": API_TENANT,
        "account_id": ACCOUNT,
        "provider": "azure",
        "resource_id": "/subscriptions/00000000-0000-0000-0000-000000000001/rg/tls",
        "resource_type": "Microsoft.Web/sites",
        "asset_type": "tls_configuration",
        "name": "tls",
        "source_kind": "configured",
        "collector": "test",
        "confidence": "verified",
        "observed_at": NOW,
        "metadata": {},
    }
    base.update(overrides)
    return base


def _make_name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _make_cert(
    *,
    cn: str = "example.com",
    key=None,
    issuer_name: x509.Name | None = None,
    issuer_key=None,
    not_before: datetime = datetime(2026, 1, 1, tzinfo=timezone.utc),
    not_after: datetime = datetime(2027, 2, 1, tzinfo=timezone.utc),
    san_dns: tuple[str, ...] = ("example.com",),
    key_usage: bool = True,
    extended_key_usage: bool = True,
    is_ca: bool = False,
    key_cert_sign: bool = False,
    signature_hash=hashes.SHA256(),
):
    key = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = _make_name(cn)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name or subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )
    if san_dns:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in san_dns]), critical=False
        )
    if key_usage:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=key_cert_sign or is_ca,
                crl_sign=key_cert_sign or is_ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    if extended_key_usage:
        builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    builder = builder.add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    cert = builder.sign(issuer_key or key, signature_hash)
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    return cert, key, pem


# ---------------------------------------------------------------------------
# Rule catalogue
# ---------------------------------------------------------------------------


def test_rule_catalogue_preserves_stable_unique_rule_ids():
    catalogue = rule_catalogue()
    ids = [item["rule_id"] for item in catalogue]
    assert ids == sorted(ids)
    assert len(ids) == len(set(ids)) == len(RULES) == 17
    assert set(ids) == set(TLS_RULE_IDS + SSH_RULE_IDS + VPN_RULE_IDS + KEY_RULE_IDS + SOFTWARE_RULE_IDS) | {
        "CRYPTO-PKI-001",
        "CRYPTO-PKI-002",
        "CRYPTO-PKI-003",
        "CRYPTO-PKI-004",
        "CRYPTO-EVID-001",
    }
    assert all(item["version"] == "1.0" for item in catalogue)
    assert all(item["severity"] in {"HIGH", "MEDIUM", "UNKNOWN"} for item in catalogue)
    assert all(isinstance(item["evidence_requirements"], list) for item in catalogue)


# ---------------------------------------------------------------------------
# TLS / SSH / VPN rules
# ---------------------------------------------------------------------------


def test_tls_good_configuration_all_pass():
    result = assess_tls(_good_tls())
    assert _statuses(result) == {rule_id: "PASS" for rule_id in TLS_RULE_IDS}
    assert result["asset_type"] == "tls_configuration"
    assert result["resource_id"] == "tls:good"


def test_tls_bad_configuration_reports_each_failure_and_evidence():
    result = assess_tls(_bad_tls())
    assert _statuses(result) == {rule_id: "FAIL" for rule_id in TLS_RULE_IDS}
    assert _reasons(result) == {
        "CRYPTO-TLS-001": "DEPRECATED_TLS_VERSION",
        "CRYPTO-TLS-002": "WEAK_CIPHER_SUITE",
        "CRYPTO-TLS-003": "NO_FORWARD_SECRECY",
        "CRYPTO-TLS-004": "VERIFICATION_DISABLED",
    }
    by_id = {item["rule_id"]: item for item in result["evaluations"]}
    assert by_id["CRYPTO-TLS-002"]["evidence"]["weak_cipher_suites"] == ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"]
    assert by_id["CRYPTO-TLS-004"]["evidence"]["disabled"] == ["hostname_verification", "trust_validation"]
    assert by_id["CRYPTO-TLS-001"]["finding"]["rule_id"] == "CRYPTO-TLS-001"
    assert by_id["CRYPTO-TLS-001"]["finding"]["severity"] == "HIGH"


def test_tls_missing_evidence_is_unknown_not_pass():
    result = assess_tls({"resource_id": "tls:missing"})
    assert _statuses(result) == {rule_id: "UNKNOWN" for rule_id in TLS_RULE_IDS}


def test_tls_forward_secrecy_can_be_derived_from_cipher_suites():
    result = assess_tls(
        {
            "protocol": "TLS",
            "protocol_version": "1.2",
            "cipher_suites": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
        }
    )
    statuses = _statuses(result)
    assert statuses["CRYPTO-TLS-001"] == "PASS"
    assert statuses["CRYPTO-TLS-003"] == "PASS"
    assert statuses["CRYPTO-TLS-002"] == "PASS"
    assert statuses["CRYPTO-TLS-004"] == "UNKNOWN"


def test_tls_partial_verification_evidence_is_unknown():
    result = assess_tls({"protocol_version": "1.2", "hostname_verification": True})
    by_id = {item["rule_id"]: item for item in result["evaluations"]}
    assert by_id["CRYPTO-TLS-004"]["status"] == "UNKNOWN"
    assert by_id["CRYPTO-TLS-004"]["reason_code"] == "MISSING_VERIFICATION_EVIDENCE"


def test_tls_deprecated_tls_versions_list_fails():
    result = assess_tls({"tls_versions": ["TLS1.2", "TLS1.1"], "protocol": "TLS"})
    first = next(item for item in result["evaluations"] if item["rule_id"] == "CRYPTO-TLS-001")
    assert first["status"] == "FAIL"
    assert first["evidence"]["deprecated_versions"] == ["TLS1.1"]


def test_tls_non_tls_protocol_is_not_applicable():
    result = assess_tls({"protocol": "SSH", "protocol_version": "2.0"})
    assert _statuses(result) == {rule_id: "NOT_APPLICABLE" for rule_id in TLS_RULE_IDS}


@pytest.mark.parametrize(
    "config",
    [
        "not-a-dict",
        {"cipher_suites": [1]},
        {"cipher_suites": {"a": 1}},
        {"hostname_verification": "true"},
        {"trust_validation": 1},
        {"protocol_version": 12},
        {"resource_id": 123},
    ],
)
def test_tls_malformed_configuration_raises_validation_error(config):
    with pytest.raises(CryptoValidationError):
        assess_tls(config)


def test_tls_assessment_is_deterministic():
    config = _bad_tls()
    first = assess_tls(config)
    second = assess_tls(dict(reversed(list(config.items()))))
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_ssh_good_bad_and_missing_evidence():
    good = assess_ssh(
        {
            "kex_algorithms": ["curve25519-sha256"],
            "ciphers": ["chacha20-poly1305@openssh.com"],
            "macs": ["hmac-sha2-512-etm@openssh.com"],
            "host_key_algorithms": ["ssh-ed25519"],
        }
    )
    assert _statuses(good) == {"CRYPTO-SSH-001": "PASS"}
    bad = assess_ssh(
        {
            "kex_algorithms": ["diffie-hellman-group1-sha1"],
            "ciphers": ["aes128-cbc"],
            "macs": ["hmac-md5"],
            "host_key_algorithms": ["ssh-dss"],
        }
    )
    assert _statuses(bad) == {"CRYPTO-SSH-001": "FAIL"}
    assert bad["evaluations"][0]["reason_code"] == "DEPRECATED_SSH_ALGORITHMS"
    assert set(bad["evaluations"][0]["evidence"]["deprecated_algorithms"]) == {
        "kex_algorithms",
        "ciphers",
        "macs",
        "host_key_algorithms",
    }
    missing = assess_ssh({})
    assert _statuses(missing) == {"CRYPTO-SSH-001": "UNKNOWN"}
    with pytest.raises(CryptoValidationError):
        assess_ssh({"ciphers": "not-a-list-type"})


def test_vpn_good_bad_and_missing_evidence():
    good = assess_vpn({"protocol": "IKEv2", "encryption": ["AES-256-GCM"], "dh_group": "group14", "pfs": True})
    assert _statuses(good) == {"CRYPTO-VPN-001": "PASS"}
    bad = assess_vpn({"protocol": "IKEv1", "encryption": ["3DES"], "dh_group": "group2", "pfs": False})
    assert _statuses(bad) == {"CRYPTO-VPN-001": "FAIL"}
    assert bad["evaluations"][0]["reason_code"] == "IKEV1_PROTOCOL"
    assert set(bad["evaluations"][0]["evidence"]["reasons"]) == {
        "IKEV1_PROTOCOL",
        "WEAK_VPN_ENCRYPTION",
        "WEAK_DH_GROUP",
        "PFS_DISABLED",
    }
    assert _statuses(assess_vpn({})) == {"CRYPTO-VPN-001": "UNKNOWN"}
    with pytest.raises(CryptoValidationError):
        assess_vpn({"pfs": "yes"})


# ---------------------------------------------------------------------------
# Key management rules
# ---------------------------------------------------------------------------


def test_key_good_configuration_all_pass():
    result = assess_key(_good_key(), reference_time=NOW_DT)
    assert _statuses(result) == {rule_id: "PASS" for rule_id in KEY_RULE_IDS}


def test_key_bad_configuration_reports_failures():
    result = assess_key(_bad_key(), reference_time=NOW_DT)
    assert _statuses(result) == {rule_id: "FAIL" for rule_id in KEY_RULE_IDS}
    assert _reasons(result) == {
        "CRYPTO-KEY-001": "RSA_KEY_SIZE_BELOW_2048",
        "CRYPTO-KEY-002": "ROTATION_DISABLED",
        "CRYPTO-KEY-003": "KEY_DISABLED",
        "CRYPTO-KEY-004": "KEY_EXPORTABLE",
    }


def test_key_missing_and_partial_evidence():
    result = assess_key({}, reference_time=NOW_DT)
    statuses = _statuses(result)
    assert statuses["CRYPTO-KEY-001"] == "UNKNOWN"
    assert statuses["CRYPTO-KEY-002"] == "FAIL"
    assert statuses["CRYPTO-KEY-003"] == "UNKNOWN"
    assert statuses["CRYPTO-KEY-004"] == "UNKNOWN"

    partial = assess_key(
        {"algorithm": "RSA", "rotated_at": "2026-12-01T00:00:00Z"},
        reference_time=NOW_DT,
    )
    assert _statuses(partial)["CRYPTO-KEY-001"] == "UNKNOWN"
    assert _statuses(partial)["CRYPTO-KEY-002"] == "UNKNOWN"


def test_key_rotation_overdue_future_and_missing_timestamp():
    overdue = assess_key(
        {"algorithm": "AES", "key_size": 256, "rotated_at": "2020-01-01T00:00:00Z", "rotation_period_days": 30},
        reference_time=NOW_DT,
    )
    assert _reasons(overdue)["CRYPTO-KEY-002"] == "ROTATION_OVERDUE"
    future = assess_key(
        {"algorithm": "AES", "key_size": 256, "rotated_at": "2027-01-01T00:00:00Z", "rotation_period_days": 30},
        reference_time=NOW_DT,
    )
    assert _reasons(future)["CRYPTO-KEY-002"] == "ROTATION_TIMESTAMP_IN_FUTURE"
    missing_ts = assess_key(
        {"algorithm": "AES", "key_size": 256, "rotation_enabled": True, "rotation_period_days": 90},
        reference_time=NOW_DT,
    )
    assert _reasons(missing_ts)["CRYPTO-KEY-002"] == "ROTATION_METADATA_MISSING"


def test_key_expiry_deletion_and_protection_checks():
    expired = assess_key(
        {"algorithm": "ECDSA", "parameter_set": "P-256", "enabled": True, "expires_at": "2026-01-01T00:00:00Z"},
        reference_time=NOW_DT,
    )
    assert _reasons(expired)["CRYPTO-KEY-003"] == "KEY_EXPIRED"
    deletion = assess_key(
        {"algorithm": "ECDSA", "parameter_set": "P-256", "enabled": True, "pending_deletion": True},
        reference_time=NOW_DT,
    )
    assert _reasons(deletion)["CRYPTO-KEY-003"] == "KEY_SCHEDULED_FOR_DELETION"
    weak_protection = assess_key(
        {"algorithm": "ML-KEM", "parameter_set": "ML-KEM-768", "exportable": False, "protection_level": "software"},
        reference_time=NOW_DT,
    )
    assert _reasons(weak_protection)["CRYPTO-KEY-004"] == "WEAK_KEY_PROTECTION"


def test_key_quantum_resistant_and_symmetric_behavior():
    ml_kem = assess_key({"algorithm": "ML-KEM", "parameter_set": "ML-KEM-768"}, reference_time=NOW_DT)
    assert _statuses(ml_kem)["CRYPTO-KEY-001"] == "PASS"
    symmetric = assess_key(
        {
            "asset_type": "symmetric_key",
            "algorithm": "AES",
            "key_size": 256,
            "exportable": True,
            "protection_level": "hsm",
        },
        reference_time=NOW_DT,
    )
    assert _statuses(symmetric)["CRYPTO-KEY-001"] == "PASS"
    assert _statuses(symmetric)["CRYPTO-KEY-004"] == "NOT_APPLICABLE"
    weak_sym = assess_key(
        {"asset_type": "symmetric_key", "algorithm": "AES", "key_size": 64},
        reference_time=NOW_DT,
    )
    assert _reasons(weak_sym)["CRYPTO-KEY-001"] == "AES_KEY_SIZE_BELOW_128"


def test_key_curves_and_legacy_algorithms():
    ec_good = assess_key({"algorithm": "ECDSA", "parameter_set": "P-256"}, reference_time=NOW_DT)
    assert _statuses(ec_good)["CRYPTO-KEY-001"] == "PASS"
    ec_bad = assess_key({"algorithm": "ECDSA", "parameter_set": "P-192"}, reference_time=NOW_DT)
    assert _reasons(ec_bad)["CRYPTO-KEY-001"] == "WEAK_ELLIPTIC_CURVE"
    dsa = assess_key({"algorithm": "DSA", "key_size": 2048}, reference_time=NOW_DT)
    assert _reasons(dsa)["CRYPTO-KEY-001"] == "DSA_DEPRECATED"
    md5 = assess_key({"algorithm": "MD5"}, reference_time=NOW_DT)
    assert _statuses(md5)["CRYPTO-KEY-001"] == "FAIL"


@pytest.mark.parametrize(
    "config",
    [
        "not-a-dict",
        {"key_size": True},
        {"key_size": "2048"},
        {"enabled": "true"},
        {"rotated_at": "not-a-timestamp"},
        {"expires_at": "2026-12-22T00:00:00"},
        {"rotation_period_days": 0},
        {"algorithm": 123},
    ],
)
def test_key_malformed_input_raises_validation_error(config):
    with pytest.raises(CryptoValidationError):
        assess_key(config, reference_time=NOW_DT)


# ---------------------------------------------------------------------------
# Certificate / PKI rules
# ---------------------------------------------------------------------------


def test_certificate_valid_leaf_passes_pki_rules():
    _, _, pem = _make_cert()
    result = assess_certificate(pem, resource_id="cert:leaf", reference_time=NOW_DT)
    meta = result["certificate"]
    assert meta["public_key_algorithm"] == "RSA"
    assert meta["public_key_size"] == 2048
    assert meta["signature_algorithm"].lower().find("sha256") >= 0
    assert meta["is_ca"] is False
    assert _statuses(result) == {
        "CRYPTO-PKI-001": "PASS",
        "CRYPTO-PKI-002": "PASS",
        "CRYPTO-PKI-003": "PASS",
        "CRYPTO-PKI-004": "PASS",
    }
    assert verify_hostname(meta, "example.com") is True
    assert verify_hostname(meta, "other.example.com") is False


def test_certificate_expired_and_not_yet_valid():
    _, _, expired_pem = _make_cert(
        not_before=datetime(2024, 1, 1, tzinfo=timezone.utc),
        not_after=datetime(2026, 12, 1, tzinfo=timezone.utc),
    )
    expired = assess_certificate(expired_pem, reference_time=NOW_DT)
    statuses = _statuses(expired)
    assert statuses["CRYPTO-PKI-001"] == "FAIL"
    assert _reasons(expired)["CRYPTO-PKI-001"] == "CERTIFICATE_EXPIRED"
    assert statuses["CRYPTO-PKI-003"] == "FAIL"
    _, _, future_pem = _make_cert(
        not_before=datetime(2027, 1, 1, tzinfo=timezone.utc),
        not_after=datetime(2028, 1, 1, tzinfo=timezone.utc),
    )
    future = assess_certificate(future_pem, reference_time=NOW_DT)
    assert _reasons(future)["CRYPTO-PKI-001"] == "CERTIFICATE_NOT_YET_VALID"


def test_certificate_weak_rsa_key_and_missing_usage():
    weak_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    _, _, pem = _make_cert(key=weak_key, key_usage=False, extended_key_usage=False)
    result = assess_certificate(pem, reference_time=NOW_DT)
    reasons = _reasons(result)
    assert reasons["CRYPTO-PKI-002"] == "WEAK_PUBLIC_KEY"
    assert reasons["CRYPTO-PKI-004"] == "MISSING_KEY_USAGE"
    assert "MISSING_EXTENDED_KEY_USAGE" in result["evaluations"][3]["evidence"]["issues"]


def test_certificate_ca_key_usage_requirement():
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _, _, pem = _make_cert(
        cn="Example Root CA",
        key=ca_key,
        is_ca=True,
        key_cert_sign=False,
        extended_key_usage=False,
        san_dns=(),
    )
    # Force key_cert_sign false despite is_ca True by constructing explicitly.
    subject = _make_name("Example Root CA")
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2026, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2029, 1, 1, tzinfo=timezone.utc))
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    )
    bad_ca = builder.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()
    result = assess_certificate(bad_ca, reference_time=NOW_DT)
    assert _reasons(result)["CRYPTO-PKI-004"] == "CA_CERTIFICATE_MISSING_KEY_CERT_SIGN"
    meta = parse_certificate(pem, reference_time=NOW_DT)
    assert meta["is_ca"] is True
    assert "key_cert_sign" in meta["key_usage"]


def test_certificate_weak_signature_metadata_and_excessive_validity():
    meta = {
        "not_before": "2024-01-01T00:00:00Z",
        "not_after": "2028-01-01T00:00:00Z",
        "signature_algorithm": "sha1WithRSAEncryption",
        "signature_hash": "sha1",
        "public_key_algorithm": "RSA",
        "public_key_size": 2048,
        "is_ca": False,
        "key_usage": ["digital_signature"],
        "extended_key_usage": ["SERVER_AUTH"],
    }
    result = assess_certificate_metadata(meta, reference_time=NOW_DT)
    assert _reasons(result)["CRYPTO-PKI-002"] == "WEAK_SIGNATURE_ALGORITHM"
    assert _reasons(result)["CRYPTO-PKI-003"] == "CERTIFICATE_VALIDITY_EXCEEDS_POLICY"


def test_certificate_metadata_missing_evidence_is_unknown():
    result = assess_certificate_metadata({}, resource_id="cert:unknown", reference_time=NOW_DT)
    assert _statuses(result) == {
        rule_id: "UNKNOWN" for rule_id in ("CRYPTO-PKI-001", "CRYPTO-PKI-002", "CRYPTO-PKI-003", "CRYPTO-PKI-004")
    }


def test_certificate_rejects_private_key_and_malformed_input():
    _, private_key, _ = _make_cert()
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    with pytest.raises(CryptoValidationError, match="private key material"):
        assess_certificate(private_pem)
    with pytest.raises(CryptoValidationError):
        assess_certificate("not a certificate")
    with pytest.raises(CryptoValidationError):
        assess_certificate(b"")
    with pytest.raises(CryptoValidationError):
        assess_certificate(123)
    with pytest.raises(CryptoValidationError):
        assess_certificate_metadata({"not_after": "bad-time"})
    with pytest.raises(CryptoValidationError):
        assess_certificate_metadata({"public_key_algorithm": "RSA", "public_key_size": True})


def test_certificate_chain_verification_hostname_trust_and_errors():
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root_name = _make_name("OpenShield Test Root")
    root_cert, _, root_pem = _make_cert(
        cn="OpenShield Test Root",
        key=root_key,
        issuer_name=root_name,
        is_ca=True,
        extended_key_usage=False,
        san_dns=(),
        not_after=datetime(2029, 1, 1, tzinfo=timezone.utc),
    )
    leaf_cert, _, leaf_pem = _make_cert(
        cn="example.com",
        issuer_name=root_name,
        issuer_key=root_key,
    )
    root_meta = parse_certificate(root_pem, reference_time=NOW_DT)
    result = assess_certificate_chain(
        [leaf_pem, root_pem],
        hostname="example.com",
        reference_time=NOW_DT,
        trusted_roots=[root_meta["fingerprint_sha256"]],
    )
    assert result["valid"] is True
    assert result["failures"] == []
    assert result["hostname_match"] is True
    assert result["trust_validated"] is True
    assert result["chain_length"] == 2
    assert all(item["status"] == "PASS" for item in result["evaluations"])

    wrong_host = assess_certificate_chain(
        [leaf_pem, root_pem],
        hostname="wrong.example.com",
        reference_time=NOW_DT,
    )
    assert wrong_host["valid"] is False
    assert "HOSTNAME_MISMATCH" in wrong_host["failures"]
    untrusted = assess_certificate_chain(
        [leaf_pem, root_pem],
        hostname="example.com",
        reference_time=NOW_DT,
        trusted_roots=["0" * 64],
    )
    assert "TRUST_ANCHOR_NOT_IN_TRUSTED_SET" in untrusted["failures"]
    bad_order = assess_certificate_chain([root_pem, leaf_pem], reference_time=NOW_DT)
    assert bad_order["valid"] is False
    duplicated = assess_certificate_chain([leaf_pem, root_pem, root_pem], reference_time=NOW_DT)
    assert duplicated["reuse_detected"] is True
    assert "DUPLICATE_CERTIFICATE_IN_CHAIN" in duplicated["failures"]
    with pytest.raises(CryptoValidationError):
        assess_certificate_chain([])
    with pytest.raises(CryptoValidationError):
        assess_certificate_chain([leaf_pem] * 51)
    assert leaf_cert.issuer == root_cert.subject


def test_certificate_reuse_detection_is_grouped_and_sorted():
    records = [
        {"fingerprint_sha256": "f" * 64, "resource_id": "res-b"},
        {"fingerprint_sha256": "f" * 64, "resource_id": "res-a"},
        {"fingerprint_sha256": "f" * 64, "resource_id": "res-a"},
        {"fingerprint_sha256": "0" * 64, "resource_id": "res-c"},
        {"fingerprint_sha256": "f" * 64},
    ]
    groups = detect_certificate_reuse(records)
    assert len(groups) == 1
    assert groups[0]["resource_ids"] == ["res-a", "res-b", "unknown"]
    assert groups[0]["count"] == 3
    assert detect_certificate_reuse([{"fingerprint_sha256": "f" * 64, "resource_id": "only"}]) == []


# ---------------------------------------------------------------------------
# Software dependency and source rules
# ---------------------------------------------------------------------------


def test_software_dependency_good_bad_weak_and_missing():
    good = assess_software_dependency({"name": "cryptography", "version": "42.0.0", "ecosystem": "pypi"})
    assert _statuses(good) == {"CRYPTO-SW-001": "PASS"}
    deprecated = assess_software_dependency({"name": "pycrypto", "version": "2.6.1", "ecosystem": "pypi"})
    assert _statuses(deprecated) == {"CRYPTO-SW-001": "FAIL"}
    assert _reasons(deprecated)["CRYPTO-SW-001"] == "DEPRECATED_CRYPTO_DEPENDENCY"
    weak = assess_software_dependency({"name": "custom-crypto", "version": "1.0", "algorithms": ["MD5", "RSA"]})
    assert _reasons(weak)["CRYPTO-SW-001"] == "WEAK_CRYPTO_ALGORITHM_DEPENDENCY"
    assert weak["evaluations"][0]["evidence"]["weak_algorithms"] == ["MD5"]
    missing = assess_software_dependency({"name": "cryptography"})
    assert _statuses(missing) == {"CRYPTO-SW-001": "UNKNOWN"}
    with pytest.raises(CryptoValidationError):
        assess_software_dependency("not-an-object")
    with pytest.raises(CryptoValidationError):
        assess_software_dependency({"name": 123, "version": "1.0"})
    with pytest.raises(CryptoValidationError):
        assess_software_dependency({"name": "x", "version": "1", "algorithms": "not-list"})


def test_dependency_manifest_parsers_are_deterministic():
    requirements = """
    # comment
    -r other.txt
    cryptography[ssh]==42.0.0
    PyCrypto==2.6.1 ; python_version >= "3.8"
    requests
    """
    parsed = parse_dependency_manifest(requirements, "pypi")
    assert [item["name"] for item in parsed] == ["cryptography", "PyCrypto", "requests"]
    by_name = {item["name"]: item for item in parsed}
    assert by_name["cryptography"]["version"] == "42.0.0"
    assert by_name["requests"]["version"] == "unspecified"
    assert by_name["PyCrypto"]["ecosystem"] == "pypi"

    package = json.dumps({"dependencies": {"b-pkg": "^2.0.0", "a-pkg": "1.0.0"}, "devDependencies": {"c": "3"}})
    npm = parse_dependency_manifest(package, "npm")
    assert [(item["name"], item["version"]) for item in npm] == [
        ("a-pkg", "1.0.0"),
        ("b-pkg", "^2.0.0"),
        ("c", "3"),
    ]
    go_mod = """
    module example.com/app
    require (
        golang.org/x/crypto v0.31.0
        github.com/dgrijalva/jwt-go v3.2.0+incompatible
    )
    require example.com/other v1.2.3
    """
    go = parse_dependency_manifest(go_mod, "go")
    assert [item["name"] for item in go] == [
        "example.com/other",
        "github.com/dgrijalva/jwt-go",
        "golang.org/x/crypto",
    ]
    with pytest.raises(CryptoValidationError):
        parse_dependency_manifest("{not-json", "npm")
    with pytest.raises(CryptoValidationError):
        parse_dependency_manifest(123)  # type: ignore[arg-type]
    with pytest.raises(CryptoValidationError):
        parse_dependency_manifest("x" * (512 * 1024 + 1), "pypi")


def test_source_scanner_finds_weak_apis_without_returning_source_text():
    source = "\n".join(
        [
            "import hashlib",
            'digest = hashlib.md5(b"TOP_SECRET_VALUE")',
            'const h = crypto.createHash("sha1")',
            'Cipher.getInstance("DESede/CBC/PKCS5Padding")',
            "cipher, _ := des.NewCipher(key)",
            "AES.MODE_ECB",
            'Cipher.getInstance("AES")',
            "ssl.PROTOCOL_TLSv1",
            "safe = hashlib.sha256(b'ok')",
        ]
    )
    matches = scan_source_text(source, "app/crypto.py")
    assert [item["line"] for item in matches] == [2, 3, 4, 5, 6, 7, 8]
    assert {item["pattern_id"] for item in matches} == {
        "weak_hash_api",
        "weak_hash_js",
        "weak_cipher_java",
        "weak_cipher_go",
        "ecb_mode",
        "implicit_aes_ecb_java",
        "deprecated_tls_python",
    }
    for item in matches:
        assert set(item) == {"file_path", "line", "column", "pattern_id", "algorithm", "reason_code"}
    assert "TOP_SECRET_VALUE" not in json.dumps(matches)
    assert scan_source_text("safe = hashlib.sha256(b'ok')", "ok.py") == []


def test_source_scan_files_aggregates_and_dedupes_deterministically():
    files = [
        {"path": "b.py", "content": "hashlib.sha1(b'x')\n"},
        {"path": "a.py", "content": 'createHash("md5")\n'},
    ]
    result = scan_source_files(files)
    assert result["files_scanned"] == 2
    assert result["summary"]["total_findings"] == 2
    assert result["summary"]["files_with_findings"] == ["a.py", "b.py"]
    assert [item["resource_id"] for item in result["findings"]] == [
        "crypto-source:a.py:1",
        "crypto-source:b.py:1",
    ]
    assert all(item["status"] == "FAIL" for item in result["evaluations"])
    assert all(item["rule_id"] == "CRYPTO-SW-002" for item in result["evaluations"])
    assert json.dumps(result, sort_keys=True) == json.dumps(scan_source_files(list(reversed(files))), sort_keys=True)


@pytest.mark.parametrize(
    "files",
    [
        "not-a-list",
        [{"path": "a.py"}],
        [{"path": "a.py", "content": 123}],
        [{"path": "", "content": "x"}],
        [{"path": "a.py", "content": "x", "extra": True}],
        [{"path": "a.py", "content": "x\x00y"}],
        [{"path": f"f{i}.py", "content": "x"} for i in range(201)],
    ],
)
def test_source_scan_rejects_malformed_inputs(files):
    with pytest.raises(CryptoValidationError):
        scan_source_files(files)


# ---------------------------------------------------------------------------
# Unified assessment
# ---------------------------------------------------------------------------


def test_assess_asset_dispatches_by_asset_type_and_metadata():
    tls = assess_asset(
        {
            "asset_type": "tls_configuration",
            "resource_id": "tls:asset",
            "protocol": "TLS",
            "metadata": _good_tls(),
        }
    )
    assert all(item["status"] == "PASS" for item in tls["evaluations"])
    key = assess_asset(
        {
            "asset_type": "asymmetric_key",
            "resource_id": "key:asset",
            "metadata": _bad_key(),
        },
        reference_time=NOW,
    )
    assert any(item["status"] == "FAIL" for item in key["evaluations"])
    cert = assess_asset(
        {
            "asset_type": "certificate",
            "resource_id": "cert:asset",
            "metadata": {
                "not_before": "2026-01-01T00:00:00Z",
                "not_after": "2027-02-01T00:00:00Z",
                "signature_algorithm": "sha256WithRSAEncryption",
                "signature_hash": "sha256",
                "public_key_algorithm": "RSA",
                "public_key_size": 2048,
                "is_ca": False,
                "key_usage": ["digital_signature"],
                "extended_key_usage": ["SERVER_AUTH"],
            },
        },
        reference_time=NOW,
    )
    assert all(item["status"] == "PASS" for item in cert["evaluations"])
    unknown = assess_asset({"asset_type": "key_store", "resource_id": "store:one"})
    assert unknown["evaluations"][0]["status"] == "NOT_APPLICABLE"
    assert unknown["evaluations"][0]["rule_id"] == "CRYPTO-EVID-001"


def test_assess_asset_rejects_secrets_and_malformed_input():
    with pytest.raises(CryptoValidationError, match="secret field"):
        assess_asset(
            {
                "asset_type": "asymmetric_key",
                "resource_id": "key:secret",
                "metadata": {"private_key": "abc"},
            }
        )
    with pytest.raises(CryptoValidationError):
        assess_asset({"asset_type": "tls_configuration", "metadata": "not-object"})
    with pytest.raises(CryptoValidationError):
        assess_asset("not-an-object")


def test_assess_batch_aggregates_findings_deterministically_and_ignores_order():
    assets = [
        {
            "asset_type": "tls_configuration",
            "resource_id": "tls:b",
            "metadata": _bad_tls(),
        },
        {
            "asset_type": "asymmetric_key",
            "resource_id": "key:a",
            "metadata": _good_key(),
        },
    ]
    first = assess_batch(assets, reference_time=NOW)
    second = assess_batch(list(reversed(assets)), reference_time=NOW)
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    assert first["summary"]["assets_assessed"] == 2
    assert first["summary"]["assets_with_findings"] == 1
    assert first["summary"]["status_counts"]["FAIL"] == 4
    assert first["summary"]["status_counts"]["PASS"] == 4
    assert len(first["findings"]) == 4
    finding = next(item for item in first["findings"] if item["rule_id"] == "CRYPTO-TLS-001")
    assert finding["rule_name"] == "Deprecated TLS or SSL protocol version"
    assert finding["severity"] == "HIGH"
    assert finding["resource_id"] == "tls:b"
    assert [result["resource_id"] for result in first["results"]] == ["key:a", "tls:b"]


def test_assess_batch_missing_evidence_yields_unknown():
    result = assess_batch([{"asset_type": "tls_configuration", "resource_id": "tls:empty"}])
    assert result["summary"]["status_counts"]["UNKNOWN"] == 4
    assert result["summary"]["status_counts"]["FAIL"] == 0
    assert result["findings"] == []
    with pytest.raises(CryptoValidationError):
        assess_batch("not-a-list")
    with pytest.raises(CryptoValidationError):
        assess_batch([{"asset_type": "tls_configuration"}] * 1001)


def test_assess_evidence_record_preserves_scope():
    record = EvidenceRecord.from_dict(
        _evidence(
            metadata={
                "cipher_suites": ["TLS_AES_256_GCM_SHA384"],
                "protocol_version": "1.3",
                "key_exchange": "ECDHE",
                "hostname_verification": True,
                "trust_validation": True,
            }
        )
    )
    result = assess_evidence_record(record)
    assert result["tenant_id"] == API_TENANT
    assert result["account_id"] == ACCOUNT
    assert result["asset_type"] == "tls_configuration"
    assert all(item["status"] == "PASS" for item in result["evaluations"])


def test_assess_snapshot_integrates_with_pr1_inventory_and_is_deterministic():
    evidence = [
        _evidence(
            resource_id="/subscriptions/x/tls1",
            asset_type="tls_configuration",
            metadata=_bad_tls(),
        ),
        _evidence(
            resource_id="/subscriptions/x/key1",
            asset_type="asymmetric_key",
            algorithm="RSA",
            key_size=3072,
            metadata=_good_key(),
        ),
    ]
    snapshot = build_inventory(
        evidence,
        tenant_id=API_TENANT,
        account_id=ACCOUNT,
        generated_at=NOW,
    )
    result = assess_snapshot(snapshot, reference_time=NOW)
    assert result["snapshot_id"] == snapshot.snapshot_id
    assert result["tenant_id"] == API_TENANT
    assert result["account_id"] == ACCOUNT
    assert result["summary"]["assets_assessed"] == 2
    assert result["summary"]["status_counts"]["FAIL"] == 4
    assert result["summary"]["status_counts"]["PASS"] == 4
    assert json.dumps(result, sort_keys=True) == json.dumps(
        assess_snapshot(snapshot.to_dict(), reference_time=NOW), sort_keys=True
    )


# ---------------------------------------------------------------------------
# API routes
# ---------------------------------------------------------------------------


def test_rules_routes_are_authenticated_and_return_catalogue(client, auth_headers):
    response = client.get("/api/crypto/rules", headers=auth_headers)
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["rule_count"] == 17
    assert len(payload["rules"]) == 17
    assert "CRYPTO-TLS-001" in {item["rule_id"] for item in payload["rules"]}
    one = client.get("/api/crypto/rules/CRYPTO-KEY-004", headers=auth_headers)
    assert one.status_code == 200
    assert one.get_json()["name"] == "Insecure key protection or exportability"
    missing = client.get("/api/crypto/rules/CRYPTO-NOPE-001", headers=auth_headers)
    assert missing.status_code == 404
    unauthenticated = client.get("/api/crypto/rules")
    assert unauthenticated.status_code == 401


def test_assess_route_returns_scoped_result_and_findings(client, auth_headers):
    body = {
        "account_id": ACCOUNT,
        "reference_time": NOW,
        "assets": [
            {
                "asset_type": "tls_configuration",
                "asset_id": "asset-tls",
                "resource_id": "tls:bad",
                "metadata": _bad_tls(),
            },
            {"asset_type": "asymmetric_key", "resource_id": "key:good", "metadata": _good_key()},
        ],
    }
    response = client.post("/api/crypto/assess", headers=auth_headers, json=body)
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["tenant_id"] == API_TENANT
    assert payload["account_id"] == ACCOUNT
    assert payload["summary"]["assets_assessed"] == 2
    assert payload["summary"]["findings"] == 4
    assert len(payload["findings"]) == 4
    assert {item["rule_id"] for item in payload["findings"]} == set(TLS_RULE_IDS)
    assert payload["findings"][0]["asset_id"] == "asset-tls"


def test_assess_route_enforces_tenant_account_and_secret_boundaries(client, auth_headers):
    cases = [
        ({"account_id": ACCOUNT, "tenant_id": "other-tenant", "assets": [{"asset_type": "tls_configuration"}]}, 403),
        ({"account_id": "00000000-0000-0000-0000-000000000999", "assets": [{"asset_type": "tls_configuration"}]}, 200),
        (
            {
                "account_id": ACCOUNT,
                "assets": [
                    {
                        "asset_type": "tls_configuration",
                        "tenant_id": "other-tenant",
                    }
                ],
            },
            403,
        ),
        (
            {
                "account_id": ACCOUNT,
                "assets": [
                    {
                        "asset_type": "tls_configuration",
                        "account_id": "00000000-0000-0000-0000-000000000999",
                    }
                ],
            },
            403,
        ),
        (
            {
                "account_id": ACCOUNT,
                "assets": [
                    {
                        "asset_type": "asymmetric_key",
                        "metadata": {"private_key": "secret"},
                    }
                ],
            },
            400,
        ),
        (
            {
                "account_id": ACCOUNT,
                "assets": [
                    {
                        "asset_type": "certificate",
                        "metadata": {"certificate": "-----BEGIN PRIVATE KEY-----\nabc"},
                    }
                ],
            },
            400,
        ),
    ]
    for body, expected in cases[:1] + cases[2:]:
        response = client.post("/api/crypto/assess", headers=auth_headers, json=body)
        assert response.status_code == expected, response.get_data(as_text=True)
    # A caller can assess their own account explicitly.
    own = client.post(
        "/api/crypto/assess",
        headers=auth_headers,
        json={"account_id": ACCOUNT, "assets": [{"asset_type": "tls_configuration"}]},
    )
    assert own.status_code == 200


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"account_id": ACCOUNT, "assets": []},
        {"account_id": ACCOUNT, "assets": "not-a-list"},
        {"account_id": ACCOUNT, "assets": ["not-an-object"]},
        {"account_id": ACCOUNT, "assets": [{"asset_type": "tls_configuration", "unknown": 1}]},
        {"account_id": ACCOUNT, "assets": [{"asset_type": "tls_configuration", "metadata": "bad"}]},
        {"account_id": ACCOUNT, "assets": [{"asset_type": "tls_configuration", "metadata": {"cipher_suites": [1]}}]},
        {"account_id": "bad account id", "assets": [{"asset_type": "tls_configuration"}]},
        {"account_id": ACCOUNT, "assets": [{"asset_type": "tls_configuration"}], "unknown": True},
    ],
)
def test_assess_route_rejects_malformed_requests(client, auth_headers, body):
    response = client.post("/api/crypto/assess", headers=auth_headers, json=body)
    assert response.status_code == 400


def test_assessment_routes_require_verified_tenant(app_no_tenant_inject, auth_headers):
    client = app_no_tenant_inject.test_client()
    for path, body in [
        ("/api/crypto/assess", {"account_id": ACCOUNT, "assets": [{"asset_type": "tls_configuration"}]}),
        (
            "/api/crypto/assess/certificate",
            {"account_id": ACCOUNT, "certificate_pem": "x"},
        ),
        ("/api/crypto/assess/source", {"account_id": ACCOUNT, "files": [{"path": "a.py", "content": "x"}]}),
        ("/api/crypto/assess/dependencies", {"account_id": ACCOUNT, "dependencies": [{"name": "x", "version": "1"}]}),
        (
            "/api/crypto/active/tls",
            {"account_id": ACCOUNT, "host": "example.com", "authorization_confirmed": True},
        ),
        ("/api/crypto/inventory/assessment", None),
        ("/api/crypto/rules", None),
        ("/api/crypto/rules/CRYPTO-TLS-001", None),
    ]:
        response = (
            client.post(path, headers=auth_headers, json=body)
            if body is not None
            else client.get(path, headers=auth_headers)
        )
        assert response.status_code == 403, path


def test_assessment_route_does_not_echo_internal_exception_details(client, auth_headers, monkeypatch):
    secret_detail = "internal database password and stack details"
    body = {"account_id": ACCOUNT, "assets": [{"asset_type": "tls_configuration"}]}

    def forbidden(*_args):
        raise PermissionError(secret_detail)

    monkeypatch.setattr("api.routes.crypto.assess_request", forbidden)
    forbidden_response = client.post("/api/crypto/assess", headers=auth_headers, json=body)
    assert forbidden_response.status_code == 403
    assert secret_detail not in forbidden_response.get_data(as_text=True)
    assert forbidden_response.get_json()["error"] == "The requested tenant or account scope is not permitted"

    def invalid(*_args):
        raise CryptoValidationError(secret_detail)

    monkeypatch.setattr("api.routes.crypto.assess_request", invalid)
    invalid_response = client.post("/api/crypto/assess", headers=auth_headers, json=body)
    assert invalid_response.status_code == 400
    assert secret_detail not in invalid_response.get_data(as_text=True)
    assert invalid_response.get_json()["error"] == "Invalid request parameters"


def test_certificate_route_assesses_public_cert_and_rejects_private_key(client, auth_headers):
    _, _, pem = _make_cert()
    response = client.post(
        "/api/crypto/assess/certificate",
        headers=auth_headers,
        json={
            "account_id": ACCOUNT,
            "certificate_pem": pem,
            "reference_time": NOW,
        },
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["tenant_id"] == API_TENANT
    assert payload["account_id"] == ACCOUNT
    assert payload["certificate"]["public_key_algorithm"] == "RSA"
    assert all(item["status"] == "PASS" for item in payload["evaluations"])
    assert payload["resource_id"].startswith("crypto:certificate:")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    rejected = client.post(
        "/api/crypto/assess/certificate",
        headers=auth_headers,
        json={"account_id": ACCOUNT, "certificate_pem": private_pem},
    )
    assert rejected.status_code == 400
    bad = client.post(
        "/api/crypto/assess/certificate",
        headers=auth_headers,
        json={"account_id": ACCOUNT, "certificate_pem": "not-a-cert"},
    )
    assert bad.status_code == 400
    wrong_tenant = client.post(
        "/api/crypto/assess/certificate",
        headers=auth_headers,
        json={"account_id": ACCOUNT, "tenant_id": "other", "certificate_pem": pem},
    )
    assert wrong_tenant.status_code == 403


def test_source_route_scans_without_echoing_source(client, auth_headers):
    response = client.post(
        "/api/crypto/assess/source",
        headers=auth_headers,
        json={
            "account_id": ACCOUNT,
            "files": [
                {"path": "app.py", "content": 'hashlib.md5(b"SECRET_SOURCE_VALUE")\n'},
                {"path": "safe.py", "content": "print('ok')\n"},
            ],
        },
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["tenant_id"] == API_TENANT
    assert payload["files_scanned"] == 2
    assert len(payload["findings"]) == 1
    assert payload["summary"]["status_counts"]["FAIL"] == 1
    assert "SECRET_SOURCE_VALUE" not in response.get_data(as_text=True)
    assert payload["findings"][0]["evidence"]["file_path"] == "app.py"
    for body in [
        {"account_id": ACCOUNT, "files": []},
        {"account_id": ACCOUNT, "files": [{"path": "a.py", "content": "a\x00b"}]},
        {"account_id": ACCOUNT, "files": [{"path": "a.py", "content": "x", "unknown": 1}]},
    ]:
        bad = client.post("/api/crypto/assess/source", headers=auth_headers, json=body)
        assert bad.status_code == 400


def test_dependencies_route_manifest_and_records(client, auth_headers):
    manifest = "cryptography==42.0.0\npycrypto==2.6.1\n"
    response = client.post(
        "/api/crypto/assess/dependencies",
        headers=auth_headers,
        json={"account_id": ACCOUNT, "manifest": manifest, "ecosystem": "pypi"},
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["summary"]["dependencies_assessed"] == 2
    assert payload["summary"]["findings"] == 1
    assert payload["findings"][0]["rule_id"] == "CRYPTO-SW-001"
    direct = client.post(
        "/api/crypto/assess/dependencies",
        headers=auth_headers,
        json={
            "account_id": ACCOUNT,
            "dependencies": [
                {"name": "custom", "version": "1.0", "algorithms": ["MD5"]},
                {"name": "cryptography", "version": "42.0.0"},
            ],
        },
    )
    assert direct.status_code == 200
    assert direct.get_json()["summary"]["status_counts"]["FAIL"] == 1
    for body in [
        {"account_id": ACCOUNT},
        {"account_id": ACCOUNT, "manifest": "x", "dependencies": [{"name": "a", "version": "1"}]},
        {"account_id": ACCOUNT, "manifest": "{bad", "ecosystem": "npm"},
        {"account_id": ACCOUNT, "manifest": "", "ecosystem": "pypi"},
        {"account_id": ACCOUNT, "manifest": "x==1", "ecosystem": "unknown-eco"},
        {"account_id": ACCOUNT, "manifest": "x==1", "ecosystem": "maven"},
        {"account_id": ACCOUNT, "dependencies": [], "ecosystem": "pypi"},
        {"account_id": ACCOUNT, "dependencies": []},
        {"account_id": ACCOUNT, "dependencies": [{"name": "a"}]},
        {"account_id": ACCOUNT, "dependencies": [{"name": "a", "version": "1", "extra": 1}]},
    ]:
        bad = client.post("/api/crypto/assess/dependencies", headers=auth_headers, json=body)
        assert bad.status_code == 400, body


def test_stored_and_derived_inventory_assessment_routes(client, auth_headers):
    evidence = [
        _evidence(
            resource_id="/subscriptions/x/tls-bad",
            metadata=_bad_tls(),
        )
    ]
    snapshot = build_inventory(
        [item for item in evidence],
        tenant_id=API_TENANT,
        account_id=ACCOUNT,
        generated_at=NOW,
    )
    db = MagicMock()
    db.get_crypto_snapshot.side_effect = lambda tenant, sid: snapshot.to_dict() if tenant == API_TENANT else None
    with patch("api.routes.crypto._get_db", return_value=db):
        stored = client.get(
            f"/api/crypto/inventory/snapshots/{snapshot.snapshot_id}/assessment",
            headers=auth_headers,
        )
    assert stored.status_code == 200
    payload = stored.get_json()
    assert payload["snapshot_id"] == snapshot.snapshot_id
    assert payload["summary"]["status_counts"]["FAIL"] == 4
    assert payload["summary"]["status_counts"]["UNKNOWN"] == 0

    # Cross-tenant snapshot IDs are not found.
    with patch("api.routes.crypto._get_db", return_value=MagicMock(get_crypto_snapshot=MagicMock(return_value=None))):
        missing = client.get(
            f"/api/crypto/inventory/snapshots/{snapshot.snapshot_id}/assessment",
            headers=auth_headers,
        )
    assert missing.status_code == 404

    legacy_db = MagicMock()
    legacy_db.get_latest_completed_scan.return_value = {
        "scan_id": "scan-1",
        "subscription_id": ACCOUNT,
        "completed_at": "2026-12-22T00:00:00+00:00",
    }
    legacy_db.get_findings.return_value = [
        {
            "id": 1,
            "rule_id": "AZ-PQC-002",
            "resource_id": "/subscriptions/x/vaults/v/keys/k",
            "resource_name": "k",
            "resource_type": "Microsoft.KeyVault/vaults/keys",
            "detected_at": NOW,
            "metadata": {"key_type": "RSA", "cbom_asset_type": "asymmetric_key"},
        }
    ]
    with patch("api.routes.crypto._get_db", return_value=legacy_db):
        derived = client.get(
            "/api/crypto/inventory/assessment?reference_time=2026-12-22T00:00:00Z", headers=auth_headers
        )
    assert derived.status_code == 200
    derived_payload = derived.get_json()
    assert derived_payload["tenant_id"] == API_TENANT
    assert derived_payload["summary"]["assets_assessed"] == 1
    assert "CRYPTO-KEY-001" in derived_payload["summary"]["by_rule"]


# ---------------------------------------------------------------------------
# Additional PR 2 coverage: partial evidence, cert validation, error statuses
# ---------------------------------------------------------------------------


def test_ssh_and_vpn_partial_evidence_is_unknown_and_cbc_is_weak():
    ssh = assess_ssh({"kex_algorithms": ["curve25519-sha256"]})
    assert _statuses(ssh) == {"CRYPTO-SSH-001": "UNKNOWN"}
    assert ssh["evaluations"][0]["reason_code"] == "MISSING_SSH_ALGORITHM_EVIDENCE"
    assert "ciphers" in ssh["evaluations"][0]["evidence"]["missing_fields"]

    vpn = assess_vpn({"protocol": "IKEv2", "encryption": ["AES-256-GCM"]})
    assert _statuses(vpn) == {"CRYPTO-VPN-001": "UNKNOWN"}
    assert vpn["evaluations"][0]["reason_code"] == "MISSING_VPN_EVIDENCE"
    assert "dh_group" in vpn["evaluations"][0]["evidence"]["missing_fields"]

    cbc = assess_vpn({"protocol": "IKEv2", "encryption": ["AES-256-CBC"], "dh_group": "group14", "pfs": True})
    assert _statuses(cbc) == {"CRYPTO-VPN-001": "FAIL"}
    assert _reasons(cbc) == {"CRYPTO-VPN-001": "WEAK_VPN_ENCRYPTION"}


def test_certificate_metadata_validation_and_unrecognized_public_key():
    strong_sig = {
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2027-02-01T00:00:00Z",
        "signature_algorithm": "sha256WithRSAEncryption",
        "signature_hash": "sha256",
        "is_ca": False,
        "key_usage": ["digital_signature"],
        "extended_key_usage": ["serverAuth"],
    }
    unknown_key = assess_certificate_metadata(
        {**strong_sig, "public_key_algorithm": "ExperimentalKey"}, reference_time=NOW_DT
    )
    assert _statuses(unknown_key)["CRYPTO-PKI-002"] == "UNKNOWN"
    assert _reasons(unknown_key)["CRYPTO-PKI-002"] == "UNRECOGNIZED_PUBLIC_KEY_ALGORITHM"
    missing_key = assess_certificate_metadata(strong_sig, reference_time=NOW_DT)
    assert _statuses(missing_key)["CRYPTO-PKI-002"] == "UNKNOWN"
    assert _reasons(missing_key)["CRYPTO-PKI-002"] == "MISSING_PUBLIC_KEY_ALGORITHM"

    malformed = [
        {**strong_sig, "public_key_algorithm": "RSA", "public_key_size": 2048, "is_ca": "no"},
        {**strong_sig, "public_key_algorithm": "RSA", "public_key_size": 2048, "key_usage": "digital_signature"},
        {**strong_sig, "public_key_algorithm": "RSA", "public_key_size": 2048, "extended_key_usage": [1]},
    ]
    for metadata in malformed:
        with pytest.raises(CryptoValidationError):
            assess_certificate_metadata(metadata, reference_time=NOW_DT)
    with pytest.raises(CryptoValidationError):
        assess_certificate_metadata(
            {**strong_sig, "public_key_algorithm": "RSA", "public_key_size": 2048},
            reference_time="not-a-datetime",  # type: ignore[arg-type]
        )
    with pytest.raises(CryptoValidationError):
        assess_certificate_metadata(
            {**strong_sig, "public_key_algorithm": "RSA", "public_key_size": 2048},
            reference_time=NOW_DT,
            rotation_days=0,
        )
    _, _, pem = _make_cert()
    with pytest.raises(CryptoValidationError):
        parse_certificate(pem, rotation_days=999)


def test_error_evaluation_preserves_status_and_reason_contract():
    evaluation = error_evaluation(
        "CRYPTO-TLS-001",
        resource_id="tls:error",
        resource_type="crypto:tls_configuration",
    )
    assert evaluation.status == "ERROR"
    payload = evaluation_to_dict(evaluation)
    assert payload["status"] == "ERROR"
    assert payload["reason_code"] == "EVALUATION_ERROR"
    assert "finding" not in payload


# ---------------------------------------------------------------------------
# Active TLS assessment safety and API behavior
# ---------------------------------------------------------------------------


def _fake_tls_probe(*, verified: bool = True, failure_category: str | None = None, cert=None):
    cert = cert or _make_cert()[0]
    der = cert.public_bytes(serialization.Encoding.DER)
    calls = []

    def probe(host, port, timeout=3.0):
        calls.append((host, port, timeout))
        result = {
            "tls_version": "TLSv1.3",
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "certificate_der": der,
            "verified": verified,
            "verification_failure": None,
        }
        if not verified:
            result["verification_failure"] = {"category": failure_category or "untrusted_issuer"}
        return result

    return probe, calls


def test_active_target_resolution_blocks_private_and_mixed_addresses():
    with pytest.raises(ActiveScanTargetError):
        resolve_public_addresses("localhost", 443)
    with pytest.raises(ActiveScanTargetError):
        resolve_public_addresses("example.com", 0)
    public_info = [(2, 1, 6, "", ("93.184.216.34", 443))]
    assert resolve_public_addresses("example.com", 443, resolver=lambda *args, **kwargs: public_info) == [
        "93.184.216.34"
    ]
    for address in ("127.0.0.1", "10.1.2.3", "169.254.169.254", "::1", "192.0.2.10", "0.0.0.0"):
        with pytest.raises(ActiveScanTargetError):
            resolve_public_addresses(
                "example.com", 443, resolver=lambda *args, _addr=address, **kwargs: [(2, 1, 6, "", (_addr, 443))]
            )
    mixed = public_info + [(2, 1, 6, "", ("127.0.0.1", 443))]
    with pytest.raises(ActiveScanTargetError):
        resolve_public_addresses("example.com", 443, resolver=lambda *args, **kwargs: mixed)
    with pytest.raises(ActiveScanTargetError):
        resolve_public_addresses("example.com", 443, resolver=lambda *args, **kwargs: [])
    with pytest.raises(ActiveScanTargetError):
        resolve_public_addresses("example.com", 443, resolver=lambda *args, **kwargs: [None])


def test_active_tls_contexts_reject_legacy_protocol_versions():
    from scanner.crypto.active import _tls_contexts

    verified, unverified = _tls_contexts()
    assert verified.minimum_version == ssl.TLSVersion.TLSv1_2
    assert unverified.minimum_version == ssl.TLSVersion.TLSv1_2
    assert verified.check_hostname is True
    assert verified.verify_mode == ssl.CERT_REQUIRED
    assert unverified.check_hostname is False
    assert unverified.verify_mode == ssl.CERT_NONE


def test_active_probe_deadline_includes_dns_resolution(monkeypatch):
    from scanner.crypto.active import probe_tls

    now = [0.0]
    calls = []

    def resolver(*_args, **_kwargs):
        now[0] = 4.0
        return [(2, 1, 6, "", ("93.184.216.34", 443))]

    monkeypatch.setattr("scanner.crypto.active._handshake", lambda *args: calls.append(args))
    with pytest.raises(ActiveScanTimeoutError):
        probe_tls("example.com", timeout=3.0, resolver=resolver, clock=lambda: now[0])
    assert calls == []


def test_active_probe_deadline_is_shared_by_addresses_and_collection_retry(monkeypatch):
    from scanner.crypto.active import probe_tls

    now = [0.0]
    calls = []

    def resolver(*_args, **_kwargs):
        now[0] += 1.0
        return [
            (2, 1, 6, "", ("93.184.216.34", 443)),
            (2, 1, 6, "", ("93.184.216.35", 443)),
        ]

    def handshake(address, port, host, context, deadline):
        calls.append((address, context.verify_mode))
        now[0] += 1.5
        if context.verify_mode == ssl.CERT_REQUIRED:
            raise ssl.SSLCertVerificationError("certificate verify failed: unable to get local issuer certificate")
        raise OSError("simulated collection failure")

    monkeypatch.setattr("scanner.crypto.active._handshake", handshake)
    with pytest.raises(ActiveScanTimeoutError):
        probe_tls("example.com", timeout=3.0, resolver=resolver, clock=lambda: now[0])
    # DNS (1s) + verified handshake (1.5s) + unverified collection (1.5s)
    # exceeds the single 3s operation deadline; no second address is attempted.
    assert calls == [("93.184.216.34", ssl.CERT_REQUIRED), ("93.184.216.34", ssl.CERT_NONE)]


def test_active_probe_deadline_is_not_reset_for_each_address(monkeypatch):
    from scanner.crypto.active import probe_tls

    now = [0.0]
    calls = []

    def resolver(*_args, **_kwargs):
        now[0] += 1.0
        return [
            (2, 1, 6, "", ("93.184.216.34", 443)),
            (2, 1, 6, "", ("93.184.216.35", 443)),
            (2, 1, 6, "", ("93.184.216.36", 443)),
        ]

    def handshake(address, port, host, context, deadline):
        calls.append(address)
        now[0] += 1.0
        raise OSError("simulated connection failure")

    monkeypatch.setattr("scanner.crypto.active._handshake", handshake)
    with pytest.raises(ActiveScanTimeoutError):
        probe_tls("example.com", timeout=3.0, resolver=resolver, clock=lambda: now[0])
    assert calls == ["93.184.216.34", "93.184.216.35"]


def test_active_rate_limiter_is_per_key_sliding_window():
    now = [0.0]
    limiter = ActiveScanRateLimiter(limit=1, window_seconds=60, clock=lambda: now[0])
    limiter.consume("tenant-a")
    with pytest.raises(ActiveScanRateLimitError) as exc:
        limiter.consume("tenant-a")
    assert exc.value.retry_after == 60
    limiter.consume("tenant-b")
    now[0] = 61.0
    limiter.consume("tenant-a")
    with pytest.raises(ValueError):
        limiter.consume("")


def test_active_tls_assessment_requires_authorization_and_uses_probe_evidence():
    probe, calls = _fake_tls_probe(verified=True)
    with pytest.raises(PermissionError):
        scan_tls_endpoint(
            "example.com",
            tenant_id=API_TENANT,
            authorization_confirmed=False,
            probe=probe,
            rate_limiter=ActiveScanRateLimiter(limit=5, window_seconds=60),
        )
    assert calls == []
    result = scan_tls_endpoint(
        "example.com",
        tenant_id=API_TENANT,
        authorization_confirmed=True,
        authorization_reference="CHG-123",
        reference_time=NOW_DT,
        probe=probe,
        rate_limiter=ActiveScanRateLimiter(limit=5, window_seconds=60),
    )
    assert calls == [("example.com", 443, 3.0)]
    assert result["tenant_id"] == API_TENANT
    assert result["target"] == {"host": "example.com", "port": 443}
    assert result["tls"]["negotiated_version"] == "1.3"
    assert result["tls"]["cipher_suite"] == "TLS_AES_256_GCM_SHA384"
    assert result["tls"]["peer_verified"] is True
    assert result["authorization"] == {"confirmed": True, "reference": "CHG-123"}
    assert result["certificate"]["public_key_algorithm"] == "RSA"
    assert result["findings"] == []
    assert all(item["status"] == "PASS" for item in result["evaluations"])
    assert len(result["evaluations"]) == 8
    assert all("PRIVATE KEY" not in json.dumps(item) for item in result["evaluations"])

    unverified = scan_tls_endpoint(
        "example.com",
        tenant_id=API_TENANT,
        authorization_confirmed=True,
        reference_time=NOW_DT,
        probe=_fake_tls_probe(verified=False)[0],
        rate_limiter=ActiveScanRateLimiter(limit=5, window_seconds=60),
    )
    assert _statuses(unverified)["CRYPTO-TLS-004"] == "FAIL"
    assert unverified["tls"]["hostname_verification"] is None
    assert unverified["tls"]["trust_validation"] is False
    assert unverified["tls"]["verification_failure"]["category"] == "untrusted_issuer"
    assert any(item["rule_id"] == "CRYPTO-TLS-004" for item in unverified["findings"])


def test_active_tls_expiry_hostname_mismatch_and_untrusted_issuer_are_independent():
    def assess(category, cert=None):
        probe, _ = _fake_tls_probe(verified=False, failure_category=category, cert=cert)
        return scan_tls_endpoint(
            "example.com",
            tenant_id=API_TENANT,
            authorization_confirmed=True,
            reference_time=NOW_DT,
            probe=probe,
            rate_limiter=ActiveScanRateLimiter(limit=5, window_seconds=60),
        )

    expired_cert, _, _ = _make_cert(
        not_before=datetime(2024, 1, 1, tzinfo=timezone.utc),
        not_after=datetime(2025, 1, 1, tzinfo=timezone.utc),
    )
    expired = assess("expired", expired_cert)
    assert expired["tls"]["verification_failure"] == {
        "category": "expired",
        "reason_code": "CERTIFICATE_EXPIRED",
    }
    assert expired["tls"]["hostname_verification"] is None
    assert expired["tls"]["trust_validation"] is None
    assert _statuses(expired)["CRYPTO-TLS-004"] == "UNKNOWN"
    assert _statuses(expired)["CRYPTO-PKI-001"] == "FAIL"
    assert _reasons(expired)["CRYPTO-PKI-001"] == "CERTIFICATE_EXPIRED"

    mismatch = assess("hostname_mismatch")
    assert mismatch["tls"]["verification_failure"]["reason_code"] == "HOSTNAME_MISMATCH"
    assert mismatch["tls"]["hostname_verification"] is False
    assert mismatch["tls"]["trust_validation"] is None
    mismatch_tls = next(item for item in mismatch["evaluations"] if item["rule_id"] == "CRYPTO-TLS-004")
    assert mismatch_tls["status"] == "FAIL"
    assert mismatch_tls["evidence"]["disabled"] == ["hostname_verification"]
    assert _statuses(mismatch)["CRYPTO-PKI-001"] == "PASS"

    untrusted = assess("untrusted_issuer")
    assert untrusted["tls"]["verification_failure"]["reason_code"] == "UNTRUSTED_ISSUER"
    assert untrusted["tls"]["hostname_verification"] is None
    assert untrusted["tls"]["trust_validation"] is False
    untrusted_tls = next(item for item in untrusted["evaluations"] if item["rule_id"] == "CRYPTO-TLS-004")
    assert untrusted_tls["status"] == "FAIL"
    assert untrusted_tls["evidence"]["disabled"] == ["trust_validation"]
    assert _statuses(untrusted)["CRYPTO-PKI-001"] == "PASS"


@pytest.mark.parametrize(
    "message,category",
    [
        ("certificate verify failed: certificate has expired", "expired"),
        ("certificate verify failed: certificate is not yet valid", "not_yet_valid"),
        ("Hostname mismatch, certificate is not valid for 'example.com'", "hostname_mismatch"),
        ("certificate verify failed: unable to get local issuer certificate", "untrusted_issuer"),
        ("certificate verify failed: unsupported purpose", "verification_failed"),
    ],
)
def test_active_certificate_failures_are_classified_without_exception_text(message, category):
    from scanner.crypto.active import _VERIFICATION_FAILURE_REASONS, _certificate_verification_failure

    failure = _certificate_verification_failure(ssl.SSLCertVerificationError(message))
    assert failure == {"category": category, "reason_code": _VERIFICATION_FAILURE_REASONS[category]}
    assert message not in json.dumps(failure)


def test_active_tls_assessment_rate_limit_happens_before_probe():
    limiter = ActiveScanRateLimiter(limit=1, window_seconds=60, clock=lambda: 0.0)
    probe, calls = _fake_tls_probe()
    kwargs = dict(
        tenant_id=API_TENANT,
        authorization_confirmed=True,
        reference_time=NOW_DT,
        probe=probe,
        rate_limiter=limiter,
    )
    scan_tls_endpoint("example.com", **kwargs)
    with pytest.raises(ActiveScanRateLimitError):
        scan_tls_endpoint("example.com", **kwargs)
    assert len(calls) == 1


def test_active_tls_route_success_and_limits(client, auth_headers, monkeypatch):
    probe, calls = _fake_tls_probe()
    monkeypatch.setattr("api.services.crypto_assessment.ACTIVE_SCAN_LIMITER", ActiveScanRateLimiter(limit=5))
    monkeypatch.setattr("scanner.crypto.active.probe_tls", probe)
    body = {
        "account_id": ACCOUNT,
        "host": "example.com",
        "port": 443,
        "authorization_confirmed": True,
        "authorization_reference": "CHG-123",
        "reference_time": NOW,
    }
    response = client.post("/api/crypto/active/tls", headers=auth_headers, json=body)
    assert response.status_code == 200, response.get_data(as_text=True)
    payload = response.get_json()
    assert payload["tenant_id"] == API_TENANT
    assert payload["account_id"] == ACCOUNT
    assert payload["summary"]["status_counts"]["PASS"] == 8
    assert "PRIVATE KEY" not in response.get_data(as_text=True)
    assert len(calls) == 1

    unconfirmed = client.post(
        "/api/crypto/active/tls",
        headers=auth_headers,
        json={**body, "authorization_confirmed": False},
    )
    assert unconfirmed.status_code == 403
    assert len(calls) == 1
    for bad_body in [
        {**body, "unknown": True},
        {**body, "timeout": 99},
        {**body, "timeout": True},
        {**body, "port": 70000},
        {**body, "tenant_id": "other-tenant"},
        {**body, "account_id": "bad account id"},
        {**body, "authorization_reference": "bad\nref"},
        {k: v for k, v in body.items() if k != "host"},
    ]:
        bad = client.post("/api/crypto/active/tls", headers=auth_headers, json=bad_body)
        assert bad.status_code in {400, 403}, bad_body


def test_active_tls_route_blocks_ssrf_rate_limits_and_translates_connection_errors(client, auth_headers, monkeypatch):
    monkeypatch.setattr("api.services.crypto_assessment.ACTIVE_SCAN_LIMITER", ActiveScanRateLimiter(limit=5))
    body = {
        "account_id": ACCOUNT,
        "host": "127.0.0.1",
        "authorization_confirmed": True,
        "reference_time": NOW,
    }
    # Real probe path: loopback resolves numerically and is rejected before connect.
    blocked = client.post("/api/crypto/active/tls", headers=auth_headers, json=body)
    assert blocked.status_code == 400
    blocked_local = client.post("/api/crypto/active/tls", headers=auth_headers, json={**body, "host": "localhost"})
    assert blocked_local.status_code == 400

    monkeypatch.setattr(
        "api.services.crypto_assessment.ACTIVE_SCAN_LIMITER",
        ActiveScanRateLimiter(limit=1, window_seconds=60),
    )
    probe, calls = _fake_tls_probe()
    monkeypatch.setattr("scanner.crypto.active.probe_tls", probe)
    public_body = {**body, "host": "example.com"}
    first = client.post("/api/crypto/active/tls", headers=auth_headers, json=public_body)
    assert first.status_code == 200
    limited = client.post("/api/crypto/active/tls", headers=auth_headers, json=public_body)
    assert limited.status_code == 429
    assert limited.headers["Retry-After"].isdigit()
    assert limited.get_json()["retry_after_seconds"] >= 1
    assert len(calls) == 1

    monkeypatch.setattr("api.services.crypto_assessment.ACTIVE_SCAN_LIMITER", ActiveScanRateLimiter(limit=5))

    def failing_probe(host, port, timeout=3.0):
        raise ActiveScanConnectionError("TLS connection or handshake failed")

    monkeypatch.setattr("scanner.crypto.active.probe_tls", failing_probe)
    failed = client.post("/api/crypto/active/tls", headers=auth_headers, json=public_body)
    assert failed.status_code == 502

    invalid_probe = client.post(
        "/api/crypto/active/tls",
        headers=auth_headers,
        json={**public_body, "reference_time": "not-a-timestamp"},
    )
    assert invalid_probe.status_code == 400
