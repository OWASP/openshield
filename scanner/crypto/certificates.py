"""Certificate and PKI metadata assessment without private key access."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from scanner.crypto.models import CryptoValidationError, parse_timestamp, parse_timestamp_dt
from scanner.crypto.rules import fail, passed, unknown
from scanner.crypto.rules import evaluation_to_dict

_MAX_CERT_BYTES = 1024 * 1024
_PRIVATE_KEY_MARKER_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", re.IGNORECASE)
_WEAK_SIGNATURE_HASHES = {"md2", "md4", "md5", "sha1"}
_WEAK_SIGNATURE_ALGORITHM_TOKENS = ("md5", "sha1", "md2")


def _iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _reference_datetime(reference_time: Optional[datetime]) -> datetime:
    if reference_time is None:
        return datetime.now(timezone.utc)
    if not isinstance(reference_time, datetime):
        raise CryptoValidationError("reference_time must be a datetime")
    if reference_time.tzinfo is None:
        return reference_time.replace(tzinfo=timezone.utc)
    return reference_time.astimezone(timezone.utc)


def _rotation_window(rotation_days: Any) -> int:
    if isinstance(rotation_days, bool) or not isinstance(rotation_days, int) or not 1 <= rotation_days <= 365:
        raise CryptoValidationError("rotation_days must be an integer between 1 and 365")
    return rotation_days


def _cert_datetime(cert: x509.Certificate, attr: str) -> datetime:
    value = getattr(cert, f"{attr}_utc", None)
    if value is None:
        value = getattr(cert, attr)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _public_key_info(cert: x509.Certificate) -> Tuple[str, Optional[int], Optional[str]]:
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size, None
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "ECDSA", key.curve.key_size, key.curve.name
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", None, None
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", None, None
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size, None
    return "unknown", None, None


def _extension_names(ext: x509.Extension) -> List[str]:
    try:
        value = ext.value
    except Exception:
        return []
    if isinstance(value, x509.KeyUsage):
        flags = []
        for name in (
            "digital_signature",
            "content_commitment",
            "key_encipherment",
            "data_encipherment",
            "key_agreement",
            "key_cert_sign",
            "crl_sign",
            "encipher_only",
            "decipher_only",
        ):
            try:
                if getattr(value, name):
                    flags.append(name)
            except ValueError:
                continue
        return flags
    if isinstance(value, x509.ExtendedKeyUsage):
        names = []
        for oid in value:
            names.append(getattr(oid, "_name", None) or oid.dotted_string)
        return names
    return []


def parse_certificate(
    data: Any, *, reference_time: Optional[datetime] = None, rotation_days: int = 30
) -> Dict[str, Any]:
    """Parse one public certificate (PEM or DER) into metadata."""
    if isinstance(data, str):
        if _PRIVATE_KEY_MARKER_RE.search(data):
            raise CryptoValidationError("private key material cannot be parsed as a certificate")
        text = data.strip()
        if not text:
            raise CryptoValidationError("certificate data is empty")
        if len(text.encode("utf-8")) > _MAX_CERT_BYTES:
            raise CryptoValidationError("certificate data exceeds 1 MiB")
        raw = text.encode("utf-8")
    elif isinstance(data, (bytes, bytearray)):
        if len(data) > _MAX_CERT_BYTES:
            raise CryptoValidationError("certificate data exceeds 1 MiB")
        if _PRIVATE_KEY_MARKER_RE.search(data.decode("utf-8", errors="ignore")):
            raise CryptoValidationError("private key material cannot be parsed as a certificate")
        raw = bytes(data)
    else:
        raise CryptoValidationError("certificate data must be PEM or DER")

    try:
        if b"-----BEGIN CERTIFICATE-----" in raw:
            cert = x509.load_pem_x509_certificate(raw)
        else:
            cert = x509.load_der_x509_certificate(raw)
    except Exception as exc:
        raise CryptoValidationError("certificate could not be parsed") from exc

    now = _reference_datetime(reference_time)
    not_before = _cert_datetime(cert, "not_valid_before")
    not_after = _cert_datetime(cert, "not_valid_after")
    days_until_expiry = (not_after - now).total_seconds() / 86400.0
    key_alg, key_size, curve = _public_key_info(cert)
    sig_oid_name = getattr(cert.signature_algorithm_oid, "_name", None) or cert.signature_algorithm_oid.dotted_string
    try:
        sig_hash = cert.signature_hash_algorithm.name.lower() if cert.signature_hash_algorithm else None
    except Exception:
        sig_hash = None
    sig_lower = f"{sig_oid_name}".lower()
    if sig_lower.startswith(
        ("sha256", "sha384", "sha512", "ecdsa-with-sha256", "ecdsa-with-sha384", "ecdsa-with-sha512")
    ):
        sig_hash = sig_hash or "sha256"
    weak_signature = (sig_hash in _WEAK_SIGNATURE_HASHES) or any(
        token in sig_lower for token in _WEAK_SIGNATURE_ALGORITHM_TOKENS
    )
    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()
    sans_dns: List[str] = []
    sans_ip: List[str] = []
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        sans_dns = san.get_values_for_type(x509.DNSName)
        sans_ip = [str(item) for item in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass
    common_names = [attr.value for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]

    key_usage: List[str] = []
    extended_key_usage: List[str] = []
    is_ca = False
    has_key_usage = False
    has_extended_key_usage = False
    try:
        ku_ext = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE)
        key_usage = _extension_names(ku_ext)
        has_key_usage = True
    except x509.ExtensionNotFound:
        pass
    try:
        eku_ext = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE)
        extended_key_usage = _extension_names(eku_ext)
        has_extended_key_usage = True
    except x509.ExtensionNotFound:
        pass
    try:
        basic = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        is_ca = bool(basic.ca)
    except x509.ExtensionNotFound:
        pass

    serial_number = format(cert.serial_number, "x")
    fingerprint = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    validity_days = (not_after - not_before).total_seconds() / 86400.0
    rotation_window = _rotation_window(rotation_days)
    return {
        "schema_version": "1.0",
        "subject": subject,
        "issuer": issuer,
        "common_names": common_names,
        "serial_hex": serial_number,
        "fingerprint_sha256": fingerprint,
        "not_before": _iso(not_before),
        "not_after": _iso(not_after),
        "days_until_expiry": round(days_until_expiry, 2),
        "expired": now > not_after,
        "not_yet_valid": now < not_before,
        "expiring_soon": 0 <= days_until_expiry <= rotation_window,
        "rotation_window_days": rotation_window,
        "validity_days": round(validity_days, 2),
        "self_signed": subject == issuer,
        "is_ca": is_ca,
        "signature_algorithm": sig_oid_name,
        "signature_hash": sig_hash,
        "signature_weak": bool(weak_signature),
        "public_key_algorithm": key_alg,
        "public_key_size": key_size,
        "public_key_curve": curve,
        "key_usage": key_usage,
        "extended_key_usage": extended_key_usage,
        "has_key_usage": has_key_usage,
        "has_extended_key_usage": has_extended_key_usage,
        "sans_dns": sans_dns,
        "sans_ip": sans_ip,
        "crl_distribution_points": [],
        "ocsp_responders": [],
        "parsed_at": _iso(now),
    }


def _hostname_matches(pattern: str, hostname: str) -> bool:
    pattern = pattern.lower().rstrip(".")
    hostname = hostname.lower().rstrip(".")
    if pattern == hostname:
        return True
    if pattern.startswith("*."):
        suffix = pattern[2:]
        if "*" in suffix or not suffix:
            return False
        return hostname.count(".") == suffix.count(".") + 1 and hostname.endswith("." + suffix)
    return False


def verify_hostname(cert_meta: Dict[str, Any], hostname: str) -> bool:
    """Check a DNS name or IP literal against SAN entries (CN fallback only when no SAN)."""
    if not isinstance(hostname, str) or not hostname.strip():
        return False
    host = hostname.strip()
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        return host in cert_meta.get("sans_ip", [])
    if cert_meta.get("sans_dns"):
        return any(_hostname_matches(pattern, host) for pattern in cert_meta["sans_dns"])
    return any(_hostname_matches(cn, host) for cn in cert_meta.get("common_names", []))


def assess_certificate_metadata(
    metadata: Any,
    *,
    resource_id: str = "certificate:unknown",
    reference_time: Optional[datetime] = None,
    rotation_days: int = 30,
    max_validity_days: int = 398,
) -> Dict[str, Any]:
    """Evaluate CRYPTO-PKI-001..004 from certificate metadata.

    Missing metadata produces UNKNOWN evaluations rather than fabricated PASS.
    Malformed timestamps or sizes raise CryptoValidationError.
    """
    if not isinstance(metadata, dict):
        raise CryptoValidationError("certificate metadata must be an object")
    if not isinstance(resource_id, str) or not resource_id.strip() or len(resource_id) > 1024:
        raise CryptoValidationError("resource_id must be a non-empty string up to 1024 characters")
    now = _reference_datetime(reference_time)
    rotation_window = _rotation_window(rotation_days)
    if (
        isinstance(max_validity_days, bool)
        or not isinstance(max_validity_days, int)
        or not 1 <= max_validity_days <= 36500
    ):
        raise CryptoValidationError("max_validity_days must be an integer between 1 and 36500")

    not_before = metadata.get("not_before")
    not_after = metadata.get("not_after")
    not_before_dt = parse_timestamp_dt(parse_timestamp(not_before, "not_before")) if not_before is not None else None
    not_after_dt = parse_timestamp_dt(parse_timestamp(not_after, "not_after")) if not_after is not None else None
    expired = None
    not_yet_valid = None
    days_until_expiry = None
    expiring_soon = None
    validity_days = None
    if not_after_dt is not None:
        days_until_expiry = (not_after_dt - now).total_seconds() / 86400.0
        expired = now > not_after_dt
        expiring_soon = 0 <= days_until_expiry <= rotation_window
    if not_before_dt is not None and not_after_dt is not None:
        not_yet_valid = now < not_before_dt
        validity_days = (not_after_dt - not_before_dt).total_seconds() / 86400.0

    evaluations = []
    resource_type = "crypto:certificate"

    if not_before_dt is None or not_after_dt is None:
        evaluations.append(
            unknown(
                "CRYPTO-PKI-001",
                resource_id=resource_id,
                resource_type=resource_type,
                reason_code="MISSING_CERTIFICATE_VALIDITY",
                reason="Certificate not_before/not_after evidence is missing.",
            )
        )
    elif expired or not_yet_valid:
        reason_code = "CERTIFICATE_EXPIRED" if expired else "CERTIFICATE_NOT_YET_VALID"
        evaluations.append(
            fail(
                "CRYPTO-PKI-001",
                resource_id=resource_id,
                resource_type=resource_type,
                reason_code=reason_code,
                reason="Certificate is outside its validity period.",
                evidence={
                    "not_before": metadata.get("not_before"),
                    "not_after": metadata.get("not_after"),
                    "days_until_expiry": round(days_until_expiry, 2) if days_until_expiry is not None else None,
                },
            )
        )
    else:
        evaluations.append(passed("CRYPTO-PKI-001", resource_id=resource_id, resource_type=resource_type))

    signature_algorithm = metadata.get("signature_algorithm")
    signature_hash = metadata.get("signature_hash")
    if signature_hash is not None and not isinstance(signature_hash, str):
        raise CryptoValidationError("signature_hash must be a string")
    if signature_algorithm is not None and (not isinstance(signature_algorithm, str) or len(signature_algorithm) > 256):
        raise CryptoValidationError("signature_algorithm must be a string up to 256 characters")
    public_key_algorithm = metadata.get("public_key_algorithm")
    if public_key_algorithm is not None and (
        not isinstance(public_key_algorithm, str) or len(public_key_algorithm) > 64
    ):
        raise CryptoValidationError("public_key_algorithm must be a string up to 64 characters")
    public_key_size = metadata.get("public_key_size")
    if public_key_size is not None and (
        isinstance(public_key_size, bool) or not isinstance(public_key_size, int) or not 1 <= public_key_size <= 65536
    ):
        raise CryptoValidationError("public_key_size must be an integer between 1 and 65536")
    for field in ("is_ca", "has_key_usage", "has_extended_key_usage"):
        if field in metadata and not isinstance(metadata.get(field), bool):
            raise CryptoValidationError(f"{field} must be a boolean")
    for field in ("key_usage", "extended_key_usage"):
        if field in metadata:
            values = metadata.get(field)
            if not isinstance(values, list) or any(
                not isinstance(item, str) or not item or len(item) > 128 for item in values
            ):
                raise CryptoValidationError(f"{field} must be a list of non-empty strings up to 128 characters")
    sig_lower = (signature_algorithm or "").lower()
    sig_weak = (signature_hash or "").lower() in _WEAK_SIGNATURE_HASHES or any(
        token in sig_lower for token in _WEAK_SIGNATURE_ALGORITHM_TOKENS
    )
    key_alg_upper = (public_key_algorithm or "").upper()
    known_public_key_algorithms = {
        "RSA",
        "ECDSA",
        "DSA",
        "ED25519",
        "ED448",
        "X25519",
        "X448",
        "DH",
        "ML-KEM",
        "ML-DSA",
        "SLH-DSA",
    }
    weak_key = False
    missing_key_evidence = []
    if key_alg_upper == "DSA":
        weak_key = True
    elif key_alg_upper == "RSA":
        if public_key_size is None:
            missing_key_evidence.append("MISSING_RSA_PUBLIC_KEY_SIZE")
        elif public_key_size < 2048:
            weak_key = True
    elif key_alg_upper == "ECDSA":
        if public_key_size is None:
            missing_key_evidence.append("MISSING_ECDSA_PUBLIC_KEY_SIZE")
        elif public_key_size < 256:
            weak_key = True
    elif not key_alg_upper:
        if public_key_algorithm is not None:
            missing_key_evidence.append("MISSING_PUBLIC_KEY_ALGORITHM")
    elif key_alg_upper not in known_public_key_algorithms:
        missing_key_evidence.append("UNRECOGNIZED_PUBLIC_KEY_ALGORITHM")
    if signature_algorithm is None and signature_hash is None and public_key_algorithm is None:
        evaluations.append(
            unknown(
                "CRYPTO-PKI-002",
                resource_id=resource_id,
                resource_type=resource_type,
                reason_code="MISSING_CERTIFICATE_CRYPTO_EVIDENCE",
                reason="Certificate signature and public key evidence is missing.",
            )
        )
    elif public_key_algorithm is None and not sig_weak:
        evaluations.append(
            unknown(
                "CRYPTO-PKI-002",
                resource_id=resource_id,
                resource_type=resource_type,
                reason_code="MISSING_PUBLIC_KEY_ALGORITHM",
                reason="Certificate public key algorithm evidence is missing.",
                evidence={"signature_algorithm": signature_algorithm, "signature_hash": signature_hash},
            )
        )
    elif sig_weak or weak_key:
        reasons = []
        if sig_weak:
            reasons.append("WEAK_SIGNATURE_ALGORITHM")
        if weak_key:
            reasons.append("WEAK_PUBLIC_KEY")
        evaluations.append(
            fail(
                "CRYPTO-PKI-002",
                resource_id=resource_id,
                resource_type=resource_type,
                reason_code=reasons[0],
                reason="Certificate uses a weak signature algorithm or public key.",
                evidence={
                    "signature_algorithm": signature_algorithm,
                    "public_key_algorithm": public_key_algorithm,
                    "public_key_size": public_key_size,
                    "reasons": reasons,
                },
            )
        )
    elif missing_key_evidence:
        evaluations.append(
            unknown(
                "CRYPTO-PKI-002",
                resource_id=resource_id,
                resource_type=resource_type,
                reason_code=missing_key_evidence[0],
                reason="Certificate public key size evidence is missing.",
                evidence={"public_key_algorithm": public_key_algorithm},
            )
        )
    else:
        evaluations.append(passed("CRYPTO-PKI-002", resource_id=resource_id, resource_type=resource_type))

    is_ca = metadata.get("is_ca") is True
    if not_after_dt is None:
        evaluations.append(
            unknown(
                "CRYPTO-PKI-003",
                resource_id=resource_id,
                resource_type=resource_type,
                reason_code="MISSING_CERTIFICATE_EXPIRY",
                reason="Certificate expiry evidence is missing.",
            )
        )
    else:
        rotation_reasons = []
        if expired:
            rotation_reasons.append("CERTIFICATE_EXPIRED")
        elif expiring_soon:
            rotation_reasons.append("CERTIFICATE_EXPIRING_WITHIN_ROTATION_WINDOW")
        if not is_ca and validity_days is not None and validity_days > int(max_validity_days):
            rotation_reasons.append("CERTIFICATE_VALIDITY_EXCEEDS_POLICY")
        if rotation_reasons:
            evaluations.append(
                fail(
                    "CRYPTO-PKI-003",
                    resource_id=resource_id,
                    resource_type=resource_type,
                    reason_code=rotation_reasons[0],
                    reason="Certificate rotation is due or validity exceeds the configured threshold.",
                    evidence={
                        "days_until_expiry": round(days_until_expiry, 2) if days_until_expiry is not None else None,
                        "validity_days": round(validity_days, 2) if validity_days is not None else None,
                        "rotation_window_days": rotation_window,
                        "reasons": rotation_reasons,
                    },
                )
            )
        else:
            evaluations.append(passed("CRYPTO-PKI-003", resource_id=resource_id, resource_type=resource_type))

    usage_fields_present = any(
        key in metadata
        for key in ("is_ca", "key_usage", "extended_key_usage", "has_key_usage", "has_extended_key_usage")
    )
    if not usage_fields_present:
        evaluations.append(
            unknown(
                "CRYPTO-PKI-004",
                resource_id=resource_id,
                resource_type=resource_type,
                reason_code="MISSING_KEY_USAGE_EVIDENCE",
                reason="Certificate key usage evidence is missing.",
            )
        )
    else:
        if "has_key_usage" in metadata:
            has_key_usage = bool(metadata.get("has_key_usage"))
        else:
            has_key_usage = "key_usage" in metadata and isinstance(metadata.get("key_usage"), list)
        if "has_extended_key_usage" in metadata:
            has_extended_key_usage = bool(metadata.get("has_extended_key_usage"))
        else:
            has_extended_key_usage = "extended_key_usage" in metadata and isinstance(
                metadata.get("extended_key_usage"), list
            )
        key_usage = metadata.get("key_usage") if isinstance(metadata.get("key_usage"), list) else []
        if is_ca:
            if not has_key_usage or "key_cert_sign" not in key_usage:
                key_usage_issues = ["CA_CERTIFICATE_MISSING_KEY_CERT_SIGN"]
            else:
                key_usage_issues = []
        else:
            key_usage_issues = []
            if "key_usage" not in metadata and "has_key_usage" not in metadata:
                key_usage_issues.append("MISSING_KEY_USAGE_EVIDENCE")
            elif not has_key_usage:
                key_usage_issues.append("MISSING_KEY_USAGE")
            if "extended_key_usage" not in metadata and "has_extended_key_usage" not in metadata:
                key_usage_issues.append("MISSING_EXTENDED_KEY_USAGE_EVIDENCE")
            elif not has_extended_key_usage:
                key_usage_issues.append("MISSING_EXTENDED_KEY_USAGE")
        if key_usage_issues:
            has_unknown = any(item.endswith("_EVIDENCE") for item in key_usage_issues)
            if has_unknown and all(item.endswith("_EVIDENCE") for item in key_usage_issues):
                evaluations.append(
                    unknown(
                        "CRYPTO-PKI-004",
                        resource_id=resource_id,
                        resource_type=resource_type,
                        reason_code=key_usage_issues[0],
                        reason="Certificate key usage evidence is incomplete.",
                        evidence={"issues": key_usage_issues, "is_ca": is_ca},
                    )
                )
            else:
                evaluations.append(
                    fail(
                        "CRYPTO-PKI-004",
                        resource_id=resource_id,
                        resource_type=resource_type,
                        reason_code=key_usage_issues[0],
                        reason="Certificate key usage configuration is incomplete.",
                        evidence={"issues": key_usage_issues, "is_ca": is_ca},
                    )
                )
        else:
            evaluations.append(passed("CRYPTO-PKI-004", resource_id=resource_id, resource_type=resource_type))

    return {
        "resource_id": resource_id,
        "asset_type": "certificate",
        "evaluations": [evaluation_to_dict(item) for item in evaluations],
    }


def assess_certificate(
    data: Any,
    *,
    resource_id: str = "certificate:unknown",
    reference_time: Optional[datetime] = None,
    rotation_days: int = 30,
    max_validity_days: int = 398,
) -> Dict[str, Any]:
    """Parse one public certificate and evaluate deterministic PKI rules."""
    meta = parse_certificate(data, reference_time=reference_time, rotation_days=rotation_days)
    result = assess_certificate_metadata(
        meta,
        resource_id=resource_id,
        reference_time=reference_time,
        rotation_days=rotation_days,
        max_validity_days=max_validity_days,
    )
    return {
        "certificate": meta,
        "resource_id": resource_id,
        "evaluations": result["evaluations"],
    }


def assess_certificate_chain(
    certificates: Sequence[Any],
    *,
    hostname: Optional[str] = None,
    resource_id: str = "certificate-chain:unknown",
    reference_time: Optional[datetime] = None,
    trusted_roots: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """Assess ordering, signatures, validity, optional hostname and reuse clues."""
    if not isinstance(certificates, (list, tuple)) or not certificates:
        raise CryptoValidationError("certificates must be a non-empty list")
    if len(certificates) > 50:
        raise CryptoValidationError("certificate chain exceeds 50 entries")
    if trusted_roots is not None:
        if isinstance(trusted_roots, (str, bytes)) or not isinstance(trusted_roots, Iterable):
            raise CryptoValidationError("trusted_roots must be an iterable of SHA-256 fingerprints")
        trusted_root_list = list(trusted_roots)
        if len(trusted_root_list) > 1000 or any(
            not isinstance(item, str) or not item.strip() or len(item) > 128 for item in trusted_root_list
        ):
            raise CryptoValidationError("trusted_roots entries must be strings up to 128 characters")
    else:
        trusted_root_list = []
    if hostname is not None and (not isinstance(hostname, str) or not hostname.strip() or len(hostname) > 255):
        raise CryptoValidationError("hostname must be a non-empty string up to 255 characters")
    certs: List[x509.Certificate] = []
    metas: List[Dict[str, Any]] = []
    for index, item in enumerate(certificates):
        if isinstance(item, x509.Certificate):
            cert = item
            der = cert.public_bytes(serialization.Encoding.DER)
            meta = parse_certificate(der, reference_time=reference_time)
        else:
            meta = parse_certificate(item, reference_time=reference_time)
            raw = item.strip().encode("utf-8") if isinstance(item, str) else bytes(item)
            cert = (
                x509.load_pem_x509_certificate(raw)
                if b"-----BEGIN CERTIFICATE-----" in raw
                else x509.load_der_x509_certificate(raw)
            )
        certs.append(cert)
        metas.append(meta)

    failures: List[str] = []
    fingerprints = [meta["fingerprint_sha256"] for meta in metas]
    if len(set(fingerprints)) != len(fingerprints):
        failures.append("DUPLICATE_CERTIFICATE_IN_CHAIN")
    for meta in metas:
        if meta["expired"] or meta["not_yet_valid"]:
            failures.append("CERTIFICATE_OUTSIDE_VALIDITY")
            break
    for index in range(len(certs) - 1):
        child, issuer = certs[index], certs[index + 1]
        if child.issuer != issuer.subject:
            failures.append("CHAIN_ISSUER_SUBJECT_MISMATCH")
            continue
        try:
            child.verify_directly_issued_by(issuer)
        except (InvalidSignature, ValueError, TypeError):
            failures.append("CHAIN_SIGNATURE_INVALID")
    hostname_match = verify_hostname(metas[0], hostname) if hostname else None
    if hostname_match is False:
        failures.append("HOSTNAME_MISMATCH")
    trusted = None
    trusted_set = {item.strip() for item in trusted_root_list}
    if trusted_set:
        trusted = any(fingerprint in trusted_set for fingerprint in fingerprints)
        if not trusted:
            failures.append("TRUST_ANCHOR_NOT_IN_TRUSTED_SET")
    return {
        "resource_id": resource_id,
        "chain_length": len(metas),
        "certificates": metas,
        "fingerprints": fingerprints,
        "reuse_detected": len(set(fingerprints)) != len(fingerprints),
        "hostname": hostname,
        "hostname_match": hostname_match,
        "trust_validated": trusted,
        "valid": not failures,
        "failures": sorted(set(failures)),
        "evaluations": [evaluation_to_dict(item) for item in _chain_evaluations(metas, failures, resource_id)],
    }


def _chain_evaluations(metas: List[Dict[str, Any]], failures: List[str], resource_id: str) -> List[Any]:
    evaluations = []
    pki1_status = "FAIL" if {"CERTIFICATE_OUTSIDE_VALIDITY"} & set(failures) else "PASS"
    if pki1_status == "FAIL":
        evaluations.append(
            fail(
                "CRYPTO-PKI-001",
                resource_id=resource_id,
                resource_type="crypto:certificate-chain",
                reason_code="CERTIFICATE_OUTSIDE_VALIDITY",
                reason="A chain certificate is outside its validity period.",
            )
        )
    else:
        evaluations.append(passed("CRYPTO-PKI-001", resource_id=resource_id, resource_type="crypto:certificate-chain"))
    weak = any(
        meta["signature_weak"]
        or (meta["public_key_algorithm"] == "RSA" and (meta["public_key_size"] or 0) < 2048)
        or (meta["public_key_algorithm"] == "ECDSA" and (meta["public_key_size"] or 0) < 256)
        or meta["public_key_algorithm"] == "DSA"
        for meta in metas
    )
    if weak:
        evaluations.append(
            fail(
                "CRYPTO-PKI-002",
                resource_id=resource_id,
                resource_type="crypto:certificate-chain",
                reason_code="WEAK_CERTIFICATE_PARAMETERS",
                reason="A chain certificate uses weak parameters.",
            )
        )
    else:
        evaluations.append(passed("CRYPTO-PKI-002", resource_id=resource_id, resource_type="crypto:certificate-chain"))
    chain_failure_codes = [
        code
        for code in (
            "HOSTNAME_MISMATCH",
            "TRUST_ANCHOR_NOT_IN_TRUSTED_SET",
            "CHAIN_SIGNATURE_INVALID",
            "CHAIN_ISSUER_SUBJECT_MISMATCH",
            "DUPLICATE_CERTIFICATE_IN_CHAIN",
        )
        if code in failures
    ]
    if chain_failure_codes:
        evaluations.append(
            fail(
                "CRYPTO-PKI-003",
                resource_id=resource_id,
                resource_type="crypto:certificate-chain",
                reason_code=chain_failure_codes[0],
                reason="Certificate chain validation failed.",
            )
        )
    else:
        evaluations.append(passed("CRYPTO-PKI-003", resource_id=resource_id, resource_type="crypto:certificate-chain"))
    return evaluations


def detect_certificate_reuse(records: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Group certificate metadata by SHA-256 fingerprint across resources."""
    groups: Dict[str, List[str]] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        fingerprint = record.get("fingerprint_sha256")
        resource_id = record.get("resource_id") or record.get("id") or "unknown"
        if isinstance(fingerprint, str) and fingerprint:
            groups.setdefault(fingerprint, []).append(str(resource_id))
    return [
        {"fingerprint_sha256": fingerprint, "resource_ids": sorted(set(ids)), "count": len(set(ids))}
        for fingerprint, ids in sorted(groups.items())
        if len(set(ids)) > 1
    ]
