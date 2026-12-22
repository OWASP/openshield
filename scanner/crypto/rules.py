"""Deterministic cryptographic security rule catalogue and evaluation helpers."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from scanner.evaluation import EvaluationStatus, RuleEvaluation

RULES: Dict[str, Dict[str, Any]] = {
    "CRYPTO-TLS-001": {
        "name": "Deprecated TLS or SSL protocol version",
        "category": "Transport",
        "severity": "HIGH",
        "description": "A TLS/SSL configuration permits a deprecated protocol version.",
        "evidence_requirements": ["protocol", "protocol_version"],
    },
    "CRYPTO-TLS-002": {
        "name": "Weak TLS cipher configuration",
        "category": "Transport",
        "severity": "HIGH",
        "description": "A TLS configuration advertises weak, NULL, export, RC4, 3DES or CBC-only cipher suites.",
        "evidence_requirements": ["cipher_suites"],
    },
    "CRYPTO-TLS-003": {
        "name": "Forward secrecy not evidenced",
        "category": "Transport",
        "severity": "MEDIUM",
        "description": "A TLS configuration lacks evidence of ECDHE/DHE forward-secret key establishment.",
        "evidence_requirements": ["key_exchange", "cipher_suites"],
    },
    "CRYPTO-TLS-004": {
        "name": "TLS hostname or trust verification disabled",
        "category": "Transport",
        "severity": "HIGH",
        "description": "A TLS client configuration disables hostname verification or certificate trust validation.",
        "evidence_requirements": ["hostname_verification", "trust_validation"],
    },
    "CRYPTO-SSH-001": {
        "name": "Deprecated SSH algorithms configured",
        "category": "Transport",
        "severity": "HIGH",
        "description": "An SSH configuration permits deprecated key exchange, host key, cipher or MAC algorithms.",
        "evidence_requirements": ["kex_algorithms", "ciphers", "macs", "host_key_algorithms"],
    },
    "CRYPTO-VPN-001": {
        "name": "Weak VPN or IPsec cryptographic configuration",
        "category": "Transport",
        "severity": "HIGH",
        "description": "A VPN or IPsec configuration uses IKEv1, weak encryption, weak DH groups or disabled PFS.",
        "evidence_requirements": ["protocol", "encryption", "dh_group", "pfs"],
    },
    "CRYPTO-PKI-001": {
        "name": "Certificate expired or not yet valid",
        "category": "PKI",
        "severity": "HIGH",
        "description": "A certificate is expired or its validity period starts in the future.",
        "evidence_requirements": ["not_before", "not_after"],
    },
    "CRYPTO-PKI-002": {
        "name": "Weak certificate signature or public key",
        "category": "PKI",
        "severity": "HIGH",
        "description": "A certificate uses a weak signature algorithm, curve or public key size.",
        "evidence_requirements": ["signature_algorithm", "public_key_algorithm", "public_key_size"],
    },
    "CRYPTO-PKI-003": {
        "name": "Certificate rotation missing or approaching expiry",
        "category": "PKI",
        "severity": "MEDIUM",
        "description": "A certificate is expiring within the rotation window or has excessive validity.",
        "evidence_requirements": ["not_after"],
    },
    "CRYPTO-PKI-004": {
        "name": "Certificate key usage configuration weakness",
        "category": "PKI",
        "severity": "MEDIUM",
        "description": (
            "A certificate missing key usage, extended key usage or basic constraints "
            "is a CA certificate, or combines incompatible usages."
        ),
        "evidence_requirements": ["is_ca", "key_usage", "extended_key_usage"],
    },
    "CRYPTO-KEY-001": {
        "name": "Weak or deprecated cryptographic key algorithm or size",
        "category": "KeyManagement",
        "severity": "HIGH",
        "description": "A key uses RSA/ECC/DH with weak parameters or a broken/deprecated algorithm.",
        "evidence_requirements": ["algorithm", "key_size", "parameter_set"],
    },
    "CRYPTO-KEY-002": {
        "name": "Key rotation missing or overdue",
        "category": "KeyManagement",
        "severity": "MEDIUM",
        "description": "A key has no rotation metadata, rotation is disabled, or the rotation period has elapsed.",
        "evidence_requirements": ["rotated_at", "rotation_period_days", "rotation_enabled"],
    },
    "CRYPTO-KEY-003": {
        "name": "Expired or disabled key configuration",
        "category": "KeyManagement",
        "severity": "MEDIUM",
        "description": "A key is expired, disabled or scheduled for deletion without protection evidence.",
        "evidence_requirements": ["enabled", "expires_at"],
    },
    "CRYPTO-KEY-004": {
        "name": "Insecure key protection or exportability",
        "category": "KeyManagement",
        "severity": "MEDIUM",
        "description": (
            "An asymmetric key is exportable or cryptographic protection evidence indicates weak protection."
        ),
        "evidence_requirements": ["exportable", "protection_level"],
    },
    "CRYPTO-SW-001": {
        "name": "Weak or deprecated cryptographic dependency",
        "category": "Software",
        "severity": "MEDIUM",
        "description": (
            "A discovered software cryptographic dependency is deprecated, unmaintained or uses weak primitives."
        ),
        "evidence_requirements": ["name", "version"],
    },
    "CRYPTO-SW-002": {
        "name": "Hardcoded or deprecated cryptographic algorithm configuration",
        "category": "Software",
        "severity": "MEDIUM",
        "description": ("Static analysis found hardcoded algorithm identifiers or deprecated cryptographic APIs."),
        "evidence_requirements": ["file_path", "line"],
    },
    "CRYPTO-EVID-001": {
        "name": "Missing cryptographic assessment evidence",
        "category": "Evidence",
        "severity": "UNKNOWN",
        "description": "Required evidence was unavailable, so the cryptographic property cannot be determined.",
        "evidence_requirements": [],
    },
}

REASON_MISSING_EVIDENCE = "MISSING_EVIDENCE"
REASON_POLICY_NOT_APPLICABLE = "NOT_APPLICABLE"
REASON_EVALUATION_ERROR = "EVALUATION_ERROR"


def rule_catalogue() -> List[Dict[str, Any]]:
    return [{"rule_id": rule_id, "version": "1.0", **definition} for rule_id, definition in sorted(RULES.items())]


def make_evaluation(
    rule_id: str,
    *,
    resource_id: str,
    resource_type: str,
    status: str,
    reason_code: Optional[str] = None,
    reason: Optional[str] = None,
    evidence: Optional[Dict[str, Any]] = None,
    finding: Optional[Dict[str, Any]] = None,
) -> RuleEvaluation:
    """Construct a RuleEvaluation compatible with the existing evaluation contract."""
    if rule_id not in RULES:
        raise ValueError(f"unknown cryptographic rule: {rule_id}")
    if (
        status in {EvaluationStatus.UNKNOWN, EvaluationStatus.ERROR, EvaluationStatus.NOT_APPLICABLE}
        and not reason_code
    ):
        reason_code = {
            EvaluationStatus.UNKNOWN: REASON_MISSING_EVIDENCE,
            EvaluationStatus.ERROR: REASON_EVALUATION_ERROR,
            EvaluationStatus.NOT_APPLICABLE: REASON_POLICY_NOT_APPLICABLE,
        }[status]
    return RuleEvaluation(
        rule_id=rule_id,
        resource_id=resource_id or "crypto:unknown-resource",
        resource_type=resource_type or "crypto:unknown-type",
        status=status,
        reason_code=reason_code,
        reason=reason,
        evidence=evidence or {},
        finding=finding,
    )


def evaluation_to_dict(evaluation: RuleEvaluation, *, include_finding: bool = True) -> Dict[str, Any]:
    result = evaluation.to_dict()
    if include_finding and evaluation.finding is not None:
        result["finding"] = evaluation.finding
    return result


def finding_for_rule(
    rule_id: str,
    evaluation: RuleEvaluation,
    *,
    asset_id: Optional[str] = None,
) -> Dict[str, Any]:
    definition = RULES[rule_id]
    finding = {
        "rule_id": rule_id,
        "rule_name": definition["name"],
        "severity": definition["severity"],
        "category": definition["category"],
        "resource_id": evaluation.resource_id,
        "resource_type": evaluation.resource_type,
        "description": definition["description"],
        "reason_code": evaluation.reason_code,
        "reason": evaluation.reason,
        "evidence": evaluation.evidence,
    }
    if asset_id:
        finding["asset_id"] = asset_id
    return finding


def fail(
    rule_id: str,
    *,
    resource_id: str,
    resource_type: str,
    reason_code: str,
    reason: str,
    evidence: Optional[Dict[str, Any]] = None,
    asset_id: Optional[str] = None,
) -> RuleEvaluation:
    base = make_evaluation(
        rule_id,
        resource_id=resource_id,
        resource_type=resource_type,
        status=EvaluationStatus.FAIL,
        reason_code=reason_code,
        reason=reason,
        evidence=evidence,
    )
    return make_evaluation(
        rule_id,
        resource_id=resource_id,
        resource_type=resource_type,
        status=EvaluationStatus.FAIL,
        reason_code=reason_code,
        reason=reason,
        evidence=evidence,
        finding=finding_for_rule(rule_id, base, asset_id=asset_id),
    )


def passed(
    rule_id: str,
    *,
    resource_id: str,
    resource_type: str,
    evidence: Optional[Dict[str, Any]] = None,
) -> RuleEvaluation:
    return make_evaluation(
        rule_id,
        resource_id=resource_id,
        resource_type=resource_type,
        status=EvaluationStatus.PASS,
        evidence=evidence,
    )


def unknown(
    rule_id: str,
    *,
    resource_id: str,
    resource_type: str,
    reason_code: str = REASON_MISSING_EVIDENCE,
    reason: str = "Required cryptographic evidence is unavailable.",
    evidence: Optional[Dict[str, Any]] = None,
) -> RuleEvaluation:
    return make_evaluation(
        rule_id,
        resource_id=resource_id,
        resource_type=resource_type,
        status=EvaluationStatus.UNKNOWN,
        reason_code=reason_code,
        reason=reason,
        evidence=evidence,
    )


def not_applicable(
    rule_id: str,
    *,
    resource_id: str,
    resource_type: str,
    reason_code: str = REASON_POLICY_NOT_APPLICABLE,
    reason: str = "Rule does not apply to this cryptographic asset.",
    evidence: Optional[Dict[str, Any]] = None,
) -> RuleEvaluation:
    return make_evaluation(
        rule_id,
        resource_id=resource_id,
        resource_type=resource_type,
        status=EvaluationStatus.NOT_APPLICABLE,
        reason_code=reason_code,
        reason=reason,
        evidence=evidence,
    )


def error_evaluation(
    rule_id: str,
    *,
    resource_id: str,
    resource_type: str,
    reason_code: str = REASON_EVALUATION_ERROR,
    reason: str = "Cryptographic assessment failed.",
) -> RuleEvaluation:
    return make_evaluation(
        rule_id,
        resource_id=resource_id,
        resource_type=resource_type,
        status=EvaluationStatus.ERROR,
        reason_code=reason_code,
        reason=reason,
    )
