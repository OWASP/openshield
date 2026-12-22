"""Deterministic TLS, SSH and VPN/IPsec configuration assessment."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from scanner.crypto.models import CryptoValidationError
from scanner.crypto.registry import classify_protocol
from scanner.crypto.rules import RULES, error_evaluation, evaluation_to_dict, fail, not_applicable, passed, unknown

TLS_RULE_IDS = ("CRYPTO-TLS-001", "CRYPTO-TLS-002", "CRYPTO-TLS-003", "CRYPTO-TLS-004")
SSH_RULE_IDS = ("CRYPTO-SSH-001",)
VPN_RULE_IDS = ("CRYPTO-VPN-001",)

WEAK_CIPHER_TOKENS = (
    "NULL",
    "EXPORT",
    "RC4",
    "RC2",
    "DES",
    "3DES",
    "IDEA",
    "SEED",
    "CBC",
    "ANON",
    "MD5",
    "SHA1",
)
STRONG_AEAD_TOKENS = ("GCM", "CCM", "CHACHA20", "POLY1305")
STREAM_CIPHER_TOKENS = ("CHACHA20", "AES-128", "AES-256")

_DEPRECATED_SSH_KEX = {
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group14-sha256",
    "gss-group1-sha1-",
    "curve25519-sha256@libssh.org",
}
_DEPRECATED_SSH_HOST_KEYS = {
    "ssh-dss",
    "ssh-rsa",
    "ssh-rsa-cert-v01@openssh.com",
    "ssh-dss-cert-v01@openssh.com",
}
_DEPRECATED_SSH_CIPHERS = {
    "3des-cbc",
    "aes128-cbc",
    "aes192-cbc",
    "aes256-cbc",
    "blowfish-cbc",
    "cast128-cbc",
    "arcfour",
    "arcfour128",
    "arcfour256",
    "none",
}
_DEPRECATED_SSH_MACS = {
    "hmac-md5",
    "hmac-md5-96",
    "hmac-sha1",
    "hmac-sha1-96",
    "umac-64@openssh.com",
    "none",
}
_WEAK_VPN_ENCRYPTION = {
    "des",
    "3des",
    "tripledes",
    "blowfish",
    "cast",
    "rc4",
    "null",
    "none",
    "aes-cbc",
}
_WEAK_VPN_DH_GROUPS = {
    "group1",
    "group2",
    "group5",
    "grp1",
    "grp2",
    "grp5",
    "modp768",
    "modp1024",
    "dh-group1",
    "dh-group2",
    "dh-group5",
    "ike1",
}


def _mapping(config: Any) -> Dict[str, Any]:
    if not isinstance(config, dict):
        raise CryptoValidationError("cryptographic assessment input must be an object")
    return config


def _resource_id(config: Dict[str, Any], default: str) -> Tuple[str, str]:
    raw = config.get("resource_id")
    if raw is None:
        raw = config.get("id")
    if raw is None:
        return default, default
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 1024:
        raise CryptoValidationError("resource_id must be a non-empty string up to 1024 characters")
    asset_id = config.get("asset_id")
    if asset_id is not None and (not isinstance(asset_id, str) or len(asset_id) > 192):
        raise CryptoValidationError("asset_id must be a string up to 192 characters")
    return raw.strip(), asset_id


def _string_list(value: Any, field: str) -> Optional[List[str]]:
    if value is None:
        return None
    if not isinstance(value, (list, tuple)):
        raise CryptoValidationError(f"{field} must be a list of strings")
    if len(value) > 512:
        raise CryptoValidationError(f"{field} exceeds 512 entries")
    result: List[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip() or len(item) > 256:
            raise CryptoValidationError(f"{field} entries must be non-empty strings up to 256 characters")
        result.append(item.strip())
    return result


def _optional_bool(value: Any, field: str) -> Optional[bool]:
    if value is None:
        return None
    if not isinstance(value, bool):
        raise CryptoValidationError(f"{field} must be a boolean")
    return value


def _optional_text(value: Any, field: str) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise CryptoValidationError(f"{field} must be a non-empty string up to 256 characters")
    return value.strip()


def _tls_evaluation(
    rule_id: str,
    resource_id: str,
    asset_id: Optional[str],
    status: str,
    *,
    reason_code: Optional[str] = None,
    reason: Optional[str] = None,
    evidence: Optional[Dict[str, Any]] = None,
):
    resource_type = "crypto:tls_configuration"
    if status == "PASS":
        return passed(rule_id, resource_id=resource_id, resource_type=resource_type, evidence=evidence)
    if status == "FAIL":
        return fail(
            rule_id,
            resource_id=resource_id,
            resource_type=resource_type,
            reason_code=reason_code or "POLICY_VIOLATION",
            reason=reason or "Cryptographic configuration violates policy.",
            evidence=evidence,
            asset_id=asset_id,
        )
    if status == "UNKNOWN":
        return unknown(
            rule_id,
            resource_id=resource_id,
            resource_type=resource_type,
            reason_code=reason_code or "MISSING_EVIDENCE",
            reason=reason or "Required cryptographic evidence is unavailable.",
            evidence=evidence,
        )
    if status == "NOT_APPLICABLE":
        return not_applicable(
            rule_id,
            resource_id=resource_id,
            resource_type=resource_type,
            reason_code=reason_code,
            reason=reason,
            evidence=evidence,
        )
    return error_evaluation(
        rule_id,
        resource_id=resource_id,
        resource_type=resource_type,
        reason_code=reason_code or "EVALUATION_ERROR",
        reason=reason or "Cryptographic assessment could not be completed.",
    )


def _strong_ciphers(ciphers: Sequence[str]) -> bool:
    for cipher in ciphers:
        upper = cipher.upper()
        if any(token in upper for token in WEAK_CIPHER_TOKENS):
            return False
    return bool(ciphers)


def _forward_secret_ciphers(ciphers: Sequence[str]) -> bool:
    return any(("ECDHE" in item.upper() or "DHE" in item.upper()) for item in ciphers)


def _is_deprecated_tls(protocol: Optional[str], version: str) -> bool:
    result = classify_protocol(protocol or "TLS", version)
    if result.get("deprecated"):
        return True
    normalized = re.sub(r"[\s_]+", "", version).upper()
    return normalized in {
        "SSLV2",
        "SSLV3",
        "SSL2",
        "SSL3",
        "TLS1.0",
        "TLS1.1",
        "TLSV1",
        "TLSV1.0",
        "TLSV1.1",
        "1.0",
        "1.1",
        "1",
        "TLS10",
        "TLS11",
    }


def assess_tls(config: Any) -> Dict[str, Any]:
    """Evaluate CRYPTO-TLS-001..004 for one TLS configuration."""
    data = _mapping(config)
    resource_id, asset_id = _resource_id(data, "crypto:tls:unknown")
    protocol = _optional_text(data.get("protocol"), "protocol")
    version = _optional_text(data.get("protocol_version"), "protocol_version")
    versions = _string_list(data.get("tls_versions"), "tls_versions")
    if versions is None and version:
        versions = [version]
    ciphers = _string_list(data.get("cipher_suites"), "cipher_suites")
    key_exchange = _optional_text(data.get("key_exchange"), "key_exchange")
    hostname_verification = _optional_bool(data.get("hostname_verification"), "hostname_verification")
    trust_validation = _optional_bool(data.get("trust_validation"), "trust_validation")
    if protocol is None:
        protocol = "TLS"

    evaluations = []
    protocol_record = classify_protocol(protocol)
    if not protocol_record.get("recognized") or protocol_record.get("protocol") != "TLS":
        for rule_id in TLS_RULE_IDS:
            evaluations.append(
                _tls_evaluation(
                    rule_id,
                    resource_id,
                    asset_id,
                    "NOT_APPLICABLE",
                    reason_code="PROTOCOL_NOT_APPLICABLE",
                    reason="The supplied protocol is not a TLS protocol.",
                    evidence={"protocol": protocol},
                )
            )
        return {
            "resource_id": resource_id,
            "asset_type": "tls_configuration",
            "evaluations": [evaluation_to_dict(item) for item in evaluations],
        }

    # CRYPTO-TLS-001: deprecated protocol versions.
    if versions:
        deprecated_versions = [item for item in versions if _is_deprecated_tls(protocol, item)]
        if deprecated_versions:
            evaluations.append(
                _tls_evaluation(
                    "CRYPTO-TLS-001",
                    resource_id,
                    asset_id,
                    "FAIL",
                    reason_code="DEPRECATED_TLS_VERSION",
                    reason="A deprecated TLS/SSL protocol version is permitted.",
                    evidence={"protocol": protocol, "deprecated_versions": sorted(deprecated_versions)},
                )
            )
        else:
            evaluations.append(
                _tls_evaluation(
                    "CRYPTO-TLS-001",
                    resource_id,
                    asset_id,
                    "PASS",
                    evidence={"protocol": protocol, "versions": sorted(versions)},
                )
            )
    else:
        evaluations.append(
            _tls_evaluation(
                "CRYPTO-TLS-001",
                resource_id,
                asset_id,
                "UNKNOWN",
                reason_code="MISSING_TLS_VERSION",
                reason="No TLS protocol version evidence was supplied.",
                evidence={"protocol": protocol},
            )
        )

    # CRYPTO-TLS-002: weak cipher suites.
    if ciphers:
        weak = sorted(item for item in ciphers if any(token in item.upper() for token in WEAK_CIPHER_TOKENS))
        if weak:
            evaluations.append(
                _tls_evaluation(
                    "CRYPTO-TLS-002",
                    resource_id,
                    asset_id,
                    "FAIL",
                    reason_code="WEAK_CIPHER_SUITE",
                    reason="The TLS configuration advertises weak or deprecated cipher suites.",
                    evidence={"weak_cipher_suites": weak},
                )
            )
        elif _strong_ciphers(ciphers):
            evaluations.append(
                _tls_evaluation(
                    "CRYPTO-TLS-002",
                    resource_id,
                    asset_id,
                    "PASS",
                    evidence={"cipher_suite_count": len(ciphers)},
                )
            )
    else:
        evaluations.append(
            _tls_evaluation(
                "CRYPTO-TLS-002",
                resource_id,
                asset_id,
                "UNKNOWN",
                reason_code="MISSING_CIPHER_SUITES",
                reason="No cipher suite evidence was supplied.",
            )
        )

    # CRYPTO-TLS-003: forward secrecy.
    if key_exchange is not None:
        upper = key_exchange.upper()
        if any(token in upper for token in ("ECDHE", "DHE")):
            evaluations.append(
                _tls_evaluation(
                    "CRYPTO-TLS-003",
                    resource_id,
                    asset_id,
                    "PASS",
                    evidence={"key_exchange": key_exchange},
                )
            )
        else:
            evaluations.append(
                _tls_evaluation(
                    "CRYPTO-TLS-003",
                    resource_id,
                    asset_id,
                    "FAIL",
                    reason_code="NO_FORWARD_SECRECY",
                    reason="TLS key exchange does not provide forward secrecy.",
                    evidence={"key_exchange": key_exchange},
                )
            )
    elif ciphers:
        if _forward_secret_ciphers(ciphers):
            evaluations.append(
                _tls_evaluation(
                    "CRYPTO-TLS-003",
                    resource_id,
                    asset_id,
                    "PASS",
                    evidence={
                        "forward_secret_suite_count": sum(
                            1 for item in ciphers if "ECDHE" in item.upper() or "DHE" in item.upper()
                        )
                    },
                )
            )
        else:
            evaluations.append(
                _tls_evaluation(
                    "CRYPTO-TLS-003",
                    resource_id,
                    asset_id,
                    "FAIL",
                    reason_code="NO_FORWARD_SECRECY",
                    reason="No advertised cipher suite provides forward secrecy.",
                    evidence={"cipher_suite_count": len(ciphers)},
                )
            )
    else:
        evaluations.append(
            _tls_evaluation(
                "CRYPTO-TLS-003",
                resource_id,
                asset_id,
                "UNKNOWN",
                reason_code="MISSING_KEY_EXCHANGE",
                reason="No key exchange or cipher suite evidence was supplied.",
            )
        )

    # CRYPTO-TLS-004: hostname and trust verification.
    if hostname_verification is False or trust_validation is False:
        disabled = []
        if hostname_verification is False:
            disabled.append("hostname_verification")
        if trust_validation is False:
            disabled.append("trust_validation")
        evaluations.append(
            _tls_evaluation(
                "CRYPTO-TLS-004",
                resource_id,
                asset_id,
                "FAIL",
                reason_code="VERIFICATION_DISABLED",
                reason="TLS client verification controls are disabled.",
                evidence={"disabled": disabled},
            )
        )
    elif hostname_verification is True and trust_validation is True:
        evaluations.append(
            _tls_evaluation(
                "CRYPTO-TLS-004",
                resource_id,
                asset_id,
                "PASS",
                evidence={"hostname_verification": True, "trust_validation": True},
            )
        )
    else:
        evaluations.append(
            _tls_evaluation(
                "CRYPTO-TLS-004",
                resource_id,
                asset_id,
                "UNKNOWN",
                reason_code="MISSING_VERIFICATION_EVIDENCE",
                reason="Hostname and trust verification evidence is incomplete.",
                evidence={
                    "hostname_verification": hostname_verification,
                    "trust_validation": trust_validation,
                },
            )
        )

    return {
        "resource_id": resource_id,
        "asset_type": "tls_configuration",
        "evaluations": [evaluation_to_dict(item) for item in evaluations],
    }


def assess_ssh(config: Any) -> Dict[str, Any]:
    """Evaluate CRYPTO-SSH-001 for one SSH server/client configuration."""
    data = _mapping(config)
    resource_id, asset_id = _resource_id(data, "crypto:ssh:unknown")
    fields = {
        "kex_algorithms": _string_list(data.get("kex_algorithms"), "kex_algorithms"),
        "ciphers": _string_list(data.get("ciphers"), "ciphers"),
        "macs": _string_list(data.get("macs"), "macs"),
        "host_key_algorithms": _string_list(data.get("host_key_algorithms"), "host_key_algorithms"),
    }
    missing_fields = sorted(name for name, values in fields.items() if not values)
    if len(missing_fields) == len(fields):
        evaluation = unknown(
            "CRYPTO-SSH-001",
            resource_id=resource_id,
            resource_type="crypto:ssh_configuration",
            reason_code="MISSING_SSH_ALGORITHM_EVIDENCE",
            reason="No SSH algorithm configuration evidence was supplied.",
        )
        return {
            "resource_id": resource_id,
            "asset_type": "ssh_configuration",
            "evaluations": [evaluation_to_dict(evaluation)],
        }
    deprecated: Dict[str, List[str]] = {}
    checks = (
        ("kex_algorithms", _DEPRECATED_SSH_KEX),
        ("ciphers", _DEPRECATED_SSH_CIPHERS),
        ("macs", _DEPRECATED_SSH_MACS),
        ("host_key_algorithms", _DEPRECATED_SSH_HOST_KEYS),
    )
    for field, blocked in checks:
        values = fields[field] or []
        hits = sorted(
            value
            for value in values
            if value.lower() in blocked
            or any(value.lower().startswith(prefix) for prefix in blocked if prefix.endswith("-"))
        )
        if hits:
            deprecated[field] = hits
    if deprecated:
        evaluation = fail(
            "CRYPTO-SSH-001",
            resource_id=resource_id,
            resource_type="crypto:ssh_configuration",
            reason_code="DEPRECATED_SSH_ALGORITHMS",
            reason="The SSH configuration permits deprecated cryptographic algorithms.",
            evidence={"deprecated_algorithms": deprecated, "missing_fields": missing_fields},
            asset_id=asset_id,
        )
    elif missing_fields:
        evaluation = unknown(
            "CRYPTO-SSH-001",
            resource_id=resource_id,
            resource_type="crypto:ssh_configuration",
            reason_code="MISSING_SSH_ALGORITHM_EVIDENCE",
            reason="SSH algorithm families are missing, so the configuration cannot be judged complete.",
            evidence={
                "missing_fields": missing_fields,
                "fields_evaluated": sorted(name for name, values in fields.items() if values),
            },
        )
    else:
        evaluation = passed(
            "CRYPTO-SSH-001",
            resource_id=resource_id,
            resource_type="crypto:ssh_configuration",
            evidence={"fields_evaluated": sorted(fields)},
        )
    return {
        "resource_id": resource_id,
        "asset_type": "ssh_configuration",
        "evaluations": [evaluation_to_dict(evaluation)],
    }


def assess_vpn(config: Any) -> Dict[str, Any]:
    """Evaluate CRYPTO-VPN-001 for VPN/IPsec configuration evidence."""
    data = _mapping(config)
    resource_id, asset_id = _resource_id(data, "crypto:vpn:unknown")
    protocol = _optional_text(data.get("protocol"), "protocol")
    encryption_value = data.get("encryption") or data.get("encryption_algorithms")
    if isinstance(encryption_value, str):
        encryption_value = [encryption_value]
    encryption = _string_list(encryption_value, "encryption")
    dh_value = data.get("dh_group") or data.get("dh_groups")
    if isinstance(dh_value, str):
        dh_value = [dh_value]
    dh_group = _string_list(dh_value, "dh_group")
    pfs = _optional_bool(data.get("pfs") if "pfs" in data else data.get("perfect_forward_secrecy"), "pfs")
    if protocol is None and encryption is None and dh_group is None and pfs is None:
        evaluation = unknown(
            "CRYPTO-VPN-001",
            resource_id=resource_id,
            resource_type="crypto:vpn_configuration",
            reason_code="MISSING_VPN_EVIDENCE",
            reason="No VPN or IPsec cryptographic evidence was supplied.",
        )
        return {
            "resource_id": resource_id,
            "asset_type": "vpn_configuration",
            "evaluations": [evaluation_to_dict(evaluation)],
        }
    reasons: List[str] = []
    evidence: Dict[str, Any] = {}
    if protocol is not None and protocol.lower().replace("-", "").replace("_", "") in {"ikev1", "ike1", "isakmpv1"}:
        reasons.append("IKEV1_PROTOCOL")
        evidence["protocol"] = protocol
    if encryption:
        weak_enc = sorted(
            item
            for item in encryption
            if item.lower() in _WEAK_VPN_ENCRYPTION
            or item.lower().startswith(("des", "3des", "rc4"))
            or "cbc" in item.lower()
        )
        if weak_enc:
            reasons.append("WEAK_VPN_ENCRYPTION")
            evidence["weak_encryption"] = weak_enc
    if dh_group:
        weak_dh = sorted(
            item
            for item in dh_group
            if item.lower() in _WEAK_VPN_DH_GROUPS or item.lower().replace("_", "-") in _WEAK_VPN_DH_GROUPS
        )
        if weak_dh:
            reasons.append("WEAK_DH_GROUP")
            evidence["weak_dh_groups"] = weak_dh
    if pfs is False:
        reasons.append("PFS_DISABLED")
        evidence["pfs"] = False
    missing_fields = []
    if protocol is None:
        missing_fields.append("protocol")
    if not encryption:
        missing_fields.append("encryption")
    if not dh_group:
        missing_fields.append("dh_group")
    if pfs is None:
        missing_fields.append("pfs")
    if reasons:
        evaluation = fail(
            "CRYPTO-VPN-001",
            resource_id=resource_id,
            resource_type="crypto:vpn_configuration",
            reason_code=reasons[0],
            reason="The VPN or IPsec configuration uses weak cryptographic settings.",
            evidence={**evidence, "reasons": reasons, "missing_fields": missing_fields},
            asset_id=asset_id,
        )
    elif missing_fields:
        evaluation = unknown(
            "CRYPTO-VPN-001",
            resource_id=resource_id,
            resource_type="crypto:vpn_configuration",
            reason_code="MISSING_VPN_EVIDENCE",
            reason="VPN cryptographic evidence is incomplete.",
            evidence={"missing_fields": missing_fields, "protocol": protocol},
        )
    else:
        evaluation = passed(
            "CRYPTO-VPN-001",
            resource_id=resource_id,
            resource_type="crypto:vpn_configuration",
            evidence={"protocol": protocol, "pfs": pfs},
        )
    return {
        "resource_id": resource_id,
        "asset_type": "vpn_configuration",
        "evaluations": [evaluation_to_dict(evaluation)],
    }


def evaluate_rule(
    rule_id: str,
    config: Any,
) -> Dict[str, Any]:
    """Evaluate one specific rule, marking it NOT_APPLICABLE for other families."""
    data = _mapping(config)
    if rule_id in TLS_RULE_IDS:
        result = assess_tls(data)
    elif rule_id in SSH_RULE_IDS:
        result = assess_ssh(data)
    elif rule_id in VPN_RULE_IDS:
        result = assess_vpn(data)
    else:
        raise ValueError(f"rule {rule_id} is not a transport rule")
    selected = [item for item in result["evaluations"] if item["rule_id"] == rule_id]
    if not selected:
        selected = [
            evaluation_to_dict(
                _tls_evaluation(
                    rule_id,
                    result["resource_id"],
                    None,
                    "NOT_APPLICABLE",
                    reason_code="RULE_NOT_APPLICABLE",
                    reason="Transport rule does not apply to this asset configuration.",
                )
            )
        ]
    return {
        "rule_id": rule_id,
        "definition": RULES[rule_id],
        "resource_id": result["resource_id"],
        "asset_type": result["asset_type"],
        "evaluation": selected[0],
    }


def transport_rule_ids(asset_type: str) -> Tuple[str, ...]:
    if asset_type == "tls_configuration":
        return TLS_RULE_IDS
    if asset_type == "ssh_configuration":
        return SSH_RULE_IDS
    if asset_type == "vpn_configuration":
        return VPN_RULE_IDS
    return ()
