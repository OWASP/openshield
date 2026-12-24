"""Versioned cryptographic algorithm, protocol and standards registry.

References are metadata used to explain findings. Presence in this registry is
not FIPS validation, certification, or a claim that a provider has implemented
an algorithm.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

REGISTRY_VERSION = "2026.1"

STANDARD_REFERENCES: Dict[str, Dict[str, Any]] = {
    "FIPS 203": {
        "title": "Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)",
        "status": "final",
        "published": "2024-08-13",
        "organization": "NIST",
        "url": "https://csrc.nist.gov/pubs/fips/203/final",
    },
    "FIPS 204": {
        "title": "Module-Lattice-Based Digital Signature Standard (ML-DSA)",
        "status": "final",
        "published": "2024-08-13",
        "organization": "NIST",
        "url": "https://csrc.nist.gov/pubs/fips/204/final",
    },
    "FIPS 205": {
        "title": "Stateless Hash-Based Digital Signature Standard (SLH-DSA)",
        "status": "final",
        "published": "2024-08-13",
        "organization": "NIST",
        "url": "https://csrc.nist.gov/pubs/fips/205/final",
    },
    "NIST SP 800-57 Part 1 Rev 5": {
        "title": "Recommendation for Key Management: Part 1 - General",
        "status": "final",
        "published": "2020-05-04",
        "organization": "NIST",
        "url": "https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final",
    },
    "NIST SP 800-131A Rev 2": {
        "title": "Transitioning the Use of Cryptographic Algorithms and Key Lengths",
        "status": "final",
        "published": "2019-03-21",
        "organization": "NIST",
        "url": "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final",
    },
    "NIST SP 800-52 Rev 2": {
        "title": "Guidelines for the Selection, Configuration, and Use of TLS Implementations",
        "status": "final",
        "published": "2019-08-01",
        "organization": "NIST",
        "url": "https://csrc.nist.gov/pubs/sp/800/52/r2/final",
    },
    "RFC 8446": {
        "title": "The Transport Layer Security (TLS) Protocol Version 1.3",
        "status": "final",
        "published": "2018-08-01",
        "organization": "IETF",
        "url": "https://www.rfc-editor.org/rfc/rfc8446",
    },
    "RFC 8391": {
        "title": "XMSS: eXtended Merkle Signature Scheme",
        "status": "final",
        "published": "2018-05-01",
        "organization": "IETF",
        "url": "https://www.rfc-editor.org/rfc/rfc8391",
    },
    "RFC 8554": {
        "title": "Leighton-Micali Hash-Based Signatures",
        "status": "final",
        "published": "2019-04-01",
        "organization": "IETF",
        "url": "https://www.rfc-editor.org/rfc/rfc8554",
    },
    "NCSC PQC migration guidance": {
        "title": "Next steps in preparing for post-quantum cryptography",
        "status": "guidance",
        "published": None,
        "organization": "UK NCSC",
        "url": "https://www.ncsc.gov.uk/guidance/pqc-migration-timelines",
    },
    "ENISA PQC guidance": {
        "title": "Post-Quantum Cryptography: Current state and quantum mitigation",
        "status": "guidance",
        "published": None,
        "organization": "ENISA",
        "url": "https://www.enisa.europa.eu/publications/post-quantum-cryptography-current-state-and-quantum-mitigation",
    },
    "CIS Controls v8": {
        "title": "CIS Critical Security Controls Version 8",
        "status": "final",
        "published": "2021-05-01",
        "organization": "Center for Internet Security",
        "url": "https://www.cisecurity.org/controls/v8",
    },
    "ISO/IEC 27001:2022": {
        "title": "Information security management systems - Requirements",
        "status": "final",
        "published": "2022-10-25",
        "organization": "ISO/IEC",
        "url": "https://www.iso.org/standard/27001",
    },
}


@dataclass(frozen=True)
class AlgorithmRecord:
    name: str
    aliases: Tuple[str, ...] = ()
    kind: str = "unknown"  # signature, key_encapsulation, key_exchange, block_cipher, stream_cipher, hash, mac, hybrid
    family: str = ""
    quantum_classification: str = (
        "unknown"  # quantum_vulnerable, quantum_resistant, symmetric, hash, hybrid, deprecated, weak, unknown
    )
    status: str = "current"  # final, current, legacy, deprecated, experimental, broken
    standards: Tuple[str, ...] = ()
    parameter_sets: Tuple[str, ...] = ()
    minimum_key_size: Optional[int] = None
    deprecated_key_size_below: Optional[int] = None
    notes: str = ""
    symmetric_security_bits: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "aliases": list(self.aliases),
            "kind": self.kind,
            "family": self.family,
            "quantum_classification": self.quantum_classification,
            "status": self.status,
            "standards": list(self.standards),
            "parameter_sets": list(self.parameter_sets),
            "minimum_key_size": self.minimum_key_size,
            "deprecated_key_size_below": self.deprecated_key_size_below,
            "notes": self.notes,
            "symmetric_security_bits": dict(self.symmetric_security_bits),
        }


_ALGORITHM_LIST: Tuple[AlgorithmRecord, ...] = (
    AlgorithmRecord(
        "RSA",
        ("RSA-OAEP", "RSA-PSS", "RSASSA-PKCS1-v1_5", "rsaEncryption", "RSAES-OAEP", "RSAES-PKCS1-v1_5"),
        kind="signature",
        family="RSA",
        quantum_classification="quantum_vulnerable",
        status="legacy",
        standards=("NIST SP 800-131A Rev 2", "NIST SP 800-57 Part 1 Rev 5"),
        parameter_sets=("RSA-2048", "RSA-3072", "RSA-4096"),
        minimum_key_size=2048,
        deprecated_key_size_below=2048,
        notes="Vulnerable to Shor's algorithm; RSA-OAEP is key encapsulation, PSS/PKCS#1 v1.5 are signatures.",
    ),
    AlgorithmRecord(
        "ECDSA",
        ("EC", "ECC", "ECDSA-P256", "ECDSA-P384", "ECDSA-P521", "ecdsa-with-SHA256"),
        kind="signature",
        family="ECC",
        quantum_classification="quantum_vulnerable",
        status="legacy",
        standards=("NIST SP 800-131A Rev 2",),
        parameter_sets=("P-256", "P-384", "P-521", "secp256r1", "secp384r1", "secp521r1"),
        notes="Vulnerable to Shor's algorithm.",
    ),
    AlgorithmRecord(
        "ECDH",
        ("EC-DH", "ECDHE", "X25519", "X448", "Curve25519", "Curve448"),
        kind="key_exchange",
        family="ECC",
        quantum_classification="quantum_vulnerable",
        status="legacy",
        standards=("NIST SP 800-131A Rev 2",),
        notes="Classical ECDH/ECDHE and X25519/X448 are vulnerable to Shor's algorithm.",
    ),
    AlgorithmRecord(
        "Ed25519",
        ("EdDSA", "Ed448"),
        kind="signature",
        family="Edwards",
        quantum_classification="quantum_vulnerable",
        status="legacy",
        standards=("RFC 8032",),
        notes="Vulnerable to Shor's algorithm; implementers often choose it for agile protocols.",
    ),
    AlgorithmRecord(
        "DSA",
        ("Digital Signature Algorithm",),
        kind="signature",
        family="Finite field",
        quantum_classification="quantum_vulnerable",
        status="deprecated",
        standards=("NIST SP 800-131A Rev 2",),
        notes="Deprecated and quantum-vulnerable.",
    ),
    AlgorithmRecord(
        "DH",
        ("Diffie-Hellman", "DHE"),
        kind="key_exchange",
        family="Finite field",
        quantum_classification="quantum_vulnerable",
        status="legacy",
        standards=("NIST SP 800-131A Rev 2",),
        minimum_key_size=2048,
        deprecated_key_size_below=2048,
        notes="Classical finite-field Diffie-Hellman is quantum-vulnerable.",
    ),
    AlgorithmRecord(
        "ML-KEM",
        ("Kyber", "CRYSTALS-Kyber", "FIPS 203", "MLKEM"),
        kind="key_encapsulation",
        family="Module lattice",
        quantum_classification="quantum_resistant",
        status="final",
        standards=("FIPS 203",),
        parameter_sets=("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"),
        notes="NIST standardized post-quantum key encapsulation mechanism.",
    ),
    AlgorithmRecord(
        "ML-DSA",
        ("Dilithium", "CRYSTALS-Dilithium", "FIPS 204", "MLDSA"),
        kind="signature",
        family="Module lattice",
        quantum_classification="quantum_resistant",
        status="final",
        standards=("FIPS 204",),
        parameter_sets=("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"),
        notes="NIST standardized post-quantum digital signature algorithm.",
    ),
    AlgorithmRecord(
        "SLH-DSA",
        ("SPHINCS+", "SPHINCS", "FIPS 205", "SLHDSA"),
        kind="signature",
        family="Stateless hash",
        quantum_classification="quantum_resistant",
        status="final",
        standards=("FIPS 205",),
        parameter_sets=(
            "SLH-DSA-SHA2-128s",
            "SLH-DSA-SHA2-128f",
            "SLH-DSA-SHA2-192s",
            "SLH-DSA-SHA2-192f",
            "SLH-DSA-SHA2-256s",
            "SLH-DSA-SHA2-256f",
            "SLH-DSA-SHAKE-128s",
            "SLH-DSA-SHAKE-128f",
            "SLH-DSA-SHAKE-192s",
            "SLH-DSA-SHAKE-192f",
            "SLH-DSA-SHAKE-256s",
            "SLH-DSA-SHAKE-256f",
        ),
        notes="NIST standardized stateless hash-based signature algorithm.",
    ),
    AlgorithmRecord(
        "XMSS",
        ("XMSS-SHA2_10_256", "XMSS-SHA2_16_256", "XMSS-SHA2_20_256", "XMSSMT"),
        kind="signature",
        family="Stateful hash",
        quantum_classification="quantum_resistant",
        status="standardized-specialized",
        standards=("RFC 8391", "NIST SP 800-208"),
        parameter_sets=("XMSS-SHA2_10_256", "XMSS-SHA2_16_256", "XMSS-SHA2_20_256"),
        notes="Stateful hash-based signature; key reuse/state management is security-critical.",
    ),
    AlgorithmRecord(
        "LMS",
        ("HSS", "LMS-HSS", "Leighton-Micali"),
        kind="signature",
        family="Stateful hash",
        quantum_classification="quantum_resistant",
        status="standardized-specialized",
        standards=("RFC 8554", "NIST SP 800-208"),
        parameter_sets=("LMS_SHA256_M32_H10", "LMS_SHA256_M32_H15", "LMS_SHA256_M32_H20", "LMS_SHA256_M32_H25"),
        notes="Stateful hash-based signature; state reuse can forge signatures.",
    ),
    AlgorithmRecord(
        "X25519MLKEM768",
        (
            "X25519-MLKEM768",
            "x25519mlkem768",
            "X25519+ML-KEM-768",
            "ML-KEM-768+X25519",
            "SecP256r1MLKEM768",
            "SecP256r1-MLKEM768",
        ),
        kind="hybrid",
        family="Hybrid key exchange",
        quantum_classification="hybrid",
        status="current",
        standards=("IETF draft-ietf-tls-ecdhe-mlkem", "FIPS 203"),
        parameter_sets=("X25519MLKEM768", "SecP256r1MLKEM768"),
        notes="Hybrid TLS key establishment; verify both the advertised and negotiated group.",
    ),
    AlgorithmRecord(
        "AES",
        ("AES-GCM", "AES-CBC", "AES-CTR", "AES-KW", "AES-KWP", "AES-CCM"),
        kind="block_cipher",
        family="AES",
        quantum_classification="symmetric",
        status="current",
        standards=("NIST SP 800-131A Rev 2", "NIST SP 800-57 Part 1 Rev 5"),
        parameter_sets=("AES-128", "AES-192", "AES-256"),
        minimum_key_size=128,
        symmetric_security_bits={"AES-128": 128, "AES-192": 192, "AES-256": 256},
        notes="Symmetric; Grover's algorithm reduces effective security but does not break AES-256 outright.",
    ),
    AlgorithmRecord(
        "ChaCha20",
        ("ChaCha20-Poly1305", "XChaCha20-Poly1305"),
        kind="stream_cipher",
        family="ChaCha",
        quantum_classification="symmetric",
        status="current",
        parameter_sets=("ChaCha20-256",),
        minimum_key_size=256,
        notes="Symmetric stream cipher; Poly1305 is a MAC.",
    ),
    AlgorithmRecord(
        "3DES",
        ("Triple DES", "TDEA", "DESede"),
        kind="block_cipher",
        family="DES",
        quantum_classification="weak",
        status="deprecated",
        standards=("NIST SP 800-131A Rev 2",),
        notes="Deprecated and weak; replace with AES.",
    ),
    AlgorithmRecord(
        "DES",
        ("Data Encryption Standard",),
        kind="block_cipher",
        family="DES",
        quantum_classification="weak",
        status="broken",
        standards=("NIST SP 800-131A Rev 2",),
        notes="Broken 56-bit cipher; do not use.",
    ),
    AlgorithmRecord(
        "RC4",
        ("ARC4",),
        kind="stream_cipher",
        family="RC4",
        quantum_classification="weak",
        status="broken",
        standards=("NIST SP 800-131A Rev 2",),
        notes="Broken stream cipher; prohibited by modern TLS guidance.",
    ),
    AlgorithmRecord(
        "SHA-256",
        ("SHA256", "SHA2-256"),
        kind="hash",
        family="SHA-2",
        quantum_classification="hash",
        status="current",
        standards=("NIST SP 800-131A Rev 2",),
        notes="Quantum collision resistance is reduced; Grover preimage impact is limited.",
    ),
    AlgorithmRecord(
        "SHA-384",
        ("SHA384", "SHA2-384"),
        kind="hash",
        family="SHA-2",
        quantum_classification="hash",
        status="current",
        standards=("NIST SP 800-131A Rev 2",),
    ),
    AlgorithmRecord(
        "SHA-512",
        ("SHA512", "SHA2-512"),
        kind="hash",
        family="SHA-2",
        quantum_classification="hash",
        status="current",
        standards=("NIST SP 800-131A Rev 2",),
    ),
    AlgorithmRecord(
        "SHA-1",
        ("SHA1",),
        kind="hash",
        family="SHA-1",
        quantum_classification="weak",
        status="deprecated",
        standards=("NIST SP 800-131A Rev 2",),
        notes="Deprecated; collision attacks make it unsuitable for signatures.",
    ),
    AlgorithmRecord(
        "MD5",
        ("MD-5",),
        kind="hash",
        family="MD",
        quantum_classification="weak",
        status="broken",
        standards=("NIST SP 800-131A Rev 2",),
        notes="Broken hash function.",
    ),
)

_ALGORITHM_MAP: Dict[str, AlgorithmRecord] = {}
for _record in _ALGORITHM_LIST:
    _ALGORITHM_MAP[_record.name.casefold()] = _record
    for _alias in _record.aliases:
        _ALGORITHM_MAP[_alias.casefold()] = _record
# Common parameterised wire names map back to their algorithm family.
_PARAMETER_ALIAS_PREFIXES = {
    "ml-kem-": "ML-KEM",
    "mlkem": "ML-KEM",
    "kyber": "ML-KEM",
    "ml-dsa-": "ML-DSA",
    "mldsa": "ML-DSA",
    "dilithium": "ML-DSA",
    "slh-dsa-": "SLH-DSA",
    "sphincs": "SLH-DSA",
    "x25519mlkem": "X25519MLKEM768",
    "aes-": "AES",
    "rsa-": "RSA",
}


def normalize_algorithm_name(name: str) -> str:
    return re.sub(r"\s+", "", str(name)).strip().casefold()


def lookup_algorithm(name: Optional[str]) -> Optional[AlgorithmRecord]:
    if not name or not isinstance(name, str):
        return None
    key = normalize_algorithm_name(name)
    if key in _ALGORITHM_MAP:
        return _ALGORITHM_MAP[key]
    for prefix, canonical in _PARAMETER_ALIAS_PREFIXES.items():
        if key.startswith(prefix):
            record = _ALGORITHM_MAP[canonical.casefold()]
            if prefix in {"kyber"} and re.fullmatch(r"kyber(512|768|1024)", key):
                return record
            if prefix in {"ml-kem-", "mlkem"} and re.fullmatch(r"(ml-kem-|mlkem)(512|768|1024)", key):
                return record
            if prefix in {"ml-dsa-", "mldsa"} and re.fullmatch(r"(ml-dsa-|mldsa)(44|65|87)", key):
                return record
            if prefix in {"dilithium"} and re.fullmatch(r"dilithium[235]", key):
                return record
            if prefix in {"slh-dsa-", "sphincs"}:
                return record
            if prefix == "x25519mlkem" and key.startswith("x25519mlkem"):
                return record
            if prefix == "aes-" and re.fullmatch(r"aes-?(128|192|256)", key):
                return record
            if prefix == "rsa-" and re.fullmatch(r"rsa-?(2048|3072|4096)", key):
                return record
    return None


def algorithm_catalog() -> List[Dict[str, Any]]:
    return [record.to_dict() for record in _ALGORITHM_LIST]


def _normalize_parameter_set(record: AlgorithmRecord, parameter_set: Optional[str]) -> Optional[str]:
    if not parameter_set:
        return None
    compact = re.sub(r"[\s_]+", "-", str(parameter_set)).strip()
    upper = compact.upper()
    compact_lower = compact.casefold()
    canonical_map = {item.casefold(): item for item in record.parameter_sets}
    if compact_lower in canonical_map:
        return canonical_map[compact_lower]
    if record.name == "ML-KEM":
        match = re.fullmatch(r"(?:ML-?KEM-?|KYBER-?)(512|768|1024)", upper)
        if match:
            return f"ML-KEM-{match.group(1)}"
    if record.name == "ML-DSA":
        match = re.fullmatch(r"(?:ML-?DSA-?|DILITHIUM-?)(2|3|5|44|65|87)", upper)
        if match:
            mapping = {"2": "44", "3": "65", "5": "87", "44": "44", "65": "65", "87": "87"}
            return f"ML-DSA-{mapping[match.group(1)]}"
    if record.name == "SLH-DSA":
        match = re.fullmatch(r"(?:SLH-DSA-?|SPHINCS\+?-?)?(SHA2|SHAKE|SHA)-?(128|192|256)(S|F)?", upper)
        if match:
            family = "SHA2" if match.group(1) == "SHA" else match.group(1)
            strength = f"{match.group(2)}{(match.group(3) or 's').lower()}"
            candidate = f"SLH-DSA-{family}-{strength}"
            return candidate if candidate in record.parameter_sets else None
    if record.name == "AES":
        match = re.fullmatch(r"AES[-_ ]?(128|192|256)", upper)
        if match:
            return f"AES-{match.group(1)}"
    if record.name in {"RSA", "ECDSA", "ECDH", "DH"}:
        return compact
    return None


def validate_parameters(
    algorithm: Optional[str],
    parameter_set: Optional[str] = None,
    key_size: Optional[int] = None,
) -> Dict[str, Any]:
    """Validate an algorithm/parameter combination without inventing support."""
    record = lookup_algorithm(algorithm)
    if record is None:
        return {
            "recognized": False,
            "algorithm": algorithm,
            "canonical_algorithm": None,
            "parameter_set": parameter_set,
            "issues": ["UNRECOGNIZED_ALGORITHM"],
            "quantum_classification": "unknown",
            "standards": [],
        }
    issues: List[str] = []
    canonical_param = _normalize_parameter_set(record, parameter_set)
    if canonical_param is None and parameter_set is None:
        inferred = _normalize_parameter_set(record, algorithm)
        if inferred in record.parameter_sets:
            canonical_param = inferred
    if parameter_set and canonical_param is None:
        issues.append("UNRECOGNIZED_PARAMETER_SET")
    if record.minimum_key_size is not None and key_size is not None and key_size < record.minimum_key_size:
        issues.append("KEY_SIZE_BELOW_MINIMUM")
    if record.name == "RSA":
        if key_size is not None and key_size < 2048:
            issues.append("RSA_KEY_SIZE_BELOW_2048")
        if key_size is None and not parameter_set:
            issues.append("KEY_SIZE_MISSING")
    if record.name == "DH" and key_size is not None and key_size < 2048:
        issues.append("DH_KEY_SIZE_BELOW_2048")
    if record.quantum_classification == "quantum_vulnerable":
        issues.append("QUANTUM_VULNERABLE")
    if record.status in {"deprecated", "broken"}:
        issues.append(f"ALGORITHM_STATUS_{record.status.upper()}")
    if record.name == "SLH-DSA" and parameter_set and canonical_param:
        if canonical_param not in record.parameter_sets:
            issues.append("UNRECOGNIZED_PARAMETER_SET")
    return {
        "recognized": True,
        "algorithm": algorithm,
        "canonical_algorithm": record.name,
        "parameter_set": canonical_param or parameter_set,
        "issues": sorted(set(issues)),
        "quantum_classification": record.quantum_classification,
        "status": record.status,
        "kind": record.kind,
        "standards": list(record.standards),
        "notes": record.notes,
    }


def classify_algorithm(algorithm: Optional[str], parameter_set: Optional[str] = None) -> str:
    record = lookup_algorithm(algorithm)
    if record is None:
        return "unknown"
    if record.name == "SLH-DSA" and parameter_set:
        normalized = _normalize_parameter_set(record, parameter_set)
        if normalized is None:
            return "unknown"
    return record.quantum_classification


@dataclass(frozen=True)
class ProtocolRecord:
    name: str
    aliases: Tuple[str, ...] = ()
    status: str = "current"
    deprecated_versions: Tuple[str, ...] = ()
    recommended_versions: Tuple[str, ...] = ()
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "aliases": list(self.aliases),
            "status": self.status,
            "deprecated_versions": list(self.deprecated_versions),
            "recommended_versions": list(self.recommended_versions),
            "notes": self.notes,
        }


_PROTOCOL_LIST: Tuple[ProtocolRecord, ...] = (
    ProtocolRecord(
        "TLS",
        ("HTTPS", "SSL", "DTLS"),
        status="current",
        deprecated_versions=("SSLv2", "SSLv3", "TLS1.0", "TLS1.1"),
        recommended_versions=("TLS1.2", "TLS1.3"),
        notes="TLS 1.0/1.1 and SSL are deprecated; TLS 1.3 is preferred.",
    ),
    ProtocolRecord(
        "SSH",
        ("SSHv2",),
        status="current",
        deprecated_versions=("SSHv1",),
        recommended_versions=("SSHv2",),
        notes="SSH protocol version 1 is deprecated.",
    ),
    ProtocolRecord(
        "IPsec",
        ("IKE", "ESP", "AH"),
        status="current",
        deprecated_versions=("IKEv1",),
        recommended_versions=("IKEv2",),
        notes="IKEv1 is legacy; prefer IKEv2 with modern cipher suites.",
    ),
    ProtocolRecord(
        "WireGuard",
        (),
        status="current",
        deprecated_versions=(),
        recommended_versions=(),
        notes="WireGuard uses fixed modern cryptography; assess key management and configuration evidence.",
    ),
    ProtocolRecord(
        "S/MIME",
        (),
        status="current",
        deprecated_versions=(),
        recommended_versions=(),
    ),
    ProtocolRecord(
        "CMS",
        (),
        status="current",
        deprecated_versions=(),
        recommended_versions=(),
    ),
)

_PROTOCOL_MAP: Dict[str, ProtocolRecord] = {}
for _protocol in _PROTOCOL_LIST:
    _PROTOCOL_MAP[_protocol.name.casefold()] = _protocol
    for _alias in _protocol.aliases:
        _PROTOCOL_MAP[_alias.casefold()] = _protocol

_VERSION_ALIASES = {
    "sslv2": "SSLv2",
    "sslv3": "SSLv3",
    "tls1.0": "TLS1.0",
    "tls1": "TLS1.0",
    "tls1.1": "TLS1.1",
    "tls1.2": "TLS1.2",
    "tls1.3": "TLS1.3",
    "1.0": "TLS1.0",
    "1.1": "TLS1.1",
    "1.2": "TLS1.2",
    "1.3": "TLS1.3",
    "ikev1": "IKEv1",
    "ikev2": "IKEv2",
    "sshv1": "SSHv1",
    "sshv2": "SSHv2",
}


def lookup_protocol(name: Optional[str]) -> Optional[ProtocolRecord]:
    if not name or not isinstance(name, str):
        return None
    key = normalize_algorithm_name(name)
    record = _PROTOCOL_MAP.get(key)
    if record is not None:
        return record
    # Allow version-only inputs such as "TLS1.2", "SSLv3" or "IKEv2".
    if key.startswith("tls") or key.startswith("ssl") or key.startswith("dtls"):
        return _PROTOCOL_MAP["tls"]
    if key.startswith("ike"):
        return _PROTOCOL_MAP["ipsec"]
    if key.startswith("ssh"):
        return _PROTOCOL_MAP["ssh"]
    return None


def normalize_protocol_version(version: Optional[str]) -> Optional[str]:
    if not version:
        return None
    key = normalize_algorithm_name(version)
    return _VERSION_ALIASES.get(key, str(version).strip())


def protocol_catalog() -> List[Dict[str, Any]]:
    return [record.to_dict() for record in _PROTOCOL_LIST]


def classify_protocol(protocol: Optional[str], version: Optional[str] = None) -> Dict[str, Any]:
    record = lookup_protocol(protocol)
    if record is None:
        return {"recognized": False, "protocol": protocol, "status": "unknown", "deprecated": False, "issues": []}
    effective_version = version
    if effective_version is None:
        key = normalize_algorithm_name(protocol)
        if key.startswith(("tls", "ssl", "dtls")):
            effective_version = protocol
    normalized_version = normalize_protocol_version(effective_version)
    deprecated = normalized_version in record.deprecated_versions if normalized_version else False
    issues: List[str] = []
    if deprecated:
        issues.append("DEPRECATED_PROTOCOL_VERSION")
    if record.status in {"deprecated", "legacy"}:
        issues.append("DEPRECATED_PROTOCOL")
    return {
        "recognized": True,
        "protocol": record.name,
        "version": normalized_version or version,
        "status": "deprecated" if deprecated else record.status,
        "deprecated": deprecated,
        "recommended_versions": list(record.recommended_versions),
        "issues": issues,
        "notes": record.notes,
    }


def standards_catalog() -> List[Dict[str, Any]]:
    return [
        {"id": standard_id, **details, "registry_version": REGISTRY_VERSION}
        for standard_id, details in sorted(STANDARD_REFERENCES.items())
    ]
