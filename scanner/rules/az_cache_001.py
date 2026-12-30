"""AZ-CACHE-001: managed cache is public or permits TLS below 1.2."""

import logging
from typing import Any, Dict, List

from scanner.evaluation import (
    INTEGRATION_NOT_CONFIGURED,
    MISSING_PROPERTIES,
    EvaluationStatus,
    RuleEvaluation,
    fail_findings,
    inventory_unavailable,
    missing_resource_id,
    no_resources_found,
    subscription_scope_id,
)
from scanner.rules._storage_common import policy_exemption

logger = logging.getLogger(__name__)

RULE_ID = "AZ-CACHE-001"
RULE_NAME = "Managed Cache Public or Non-TLS Access"
SEVERITY = "HIGH"
CATEGORY = "Network"
FRAMEWORKS = {"CIS": "N/A-CACHE-001", "NIST": "PR.AC-5", "ISO27001": "A.8.20", "SOC2": "CC6.6"}
DESCRIPTION = "An explicitly protected managed cache permits public network access or a minimum TLS version below 1.2."
REMEDIATION = "Disable public access and require TLS 1.2 or later for the managed cache."
PLAYBOOK = "playbooks/cli/fix_az_cache_001.sh"
RESOURCE_TYPE = "Microsoft.Cache/Redis"
_REQUIREMENT_TAG = "oshield:cache-private-tls-required"


def _public_access_state(value: Any) -> str:
    """Tri-state public access: only explicit values are evidence.

    ``False``/``"disabled"`` is disabled and ``True``/``"enabled"`` is
    enabled. Anything else (``None``, ``"none"``, ``"false"``, ``""``,
    unrecognized values, an enum whose ``.value`` is ``None``) is unknown
    evidence and must never read as a PASS.
    """
    unwrapped = getattr(value, "value", value)
    if unwrapped is False:
        return "disabled"
    if unwrapped is True:
        return "enabled"
    normalized = str(unwrapped).strip().lower() if isinstance(unwrapped, str) else ""
    if normalized == "disabled":
        return "disabled"
    if normalized == "enabled":
        return "enabled"
    return "unknown"


_WEAK_TLS_VALUES = {"1.0", "1.1", "tls1_0", "tls1_1"}
_SECURE_TLS_VALUES = {"1.2", "1.3", "tls1_2", "tls1_3"}


def _evaluation(resource_id: str, status: str, **kwargs: Any) -> RuleEvaluation:
    return RuleEvaluation(
        rule_id=RULE_ID, resource_id=resource_id, resource_type=RESOURCE_TYPE, status=status, **kwargs
    )


def _finding(cache: Any, public: Any, tls: Any) -> Dict[str, Any]:
    return {
        "rule_id": RULE_ID,
        "rule_name": RULE_NAME,
        "severity": SEVERITY,
        "category": CATEGORY,
        "resource_id": cache.id,
        "resource_name": cache.name,
        "resource_type": RESOURCE_TYPE,
        "description": DESCRIPTION,
        "remediation": REMEDIATION,
        "playbook": PLAYBOOK,
        "frameworks": FRAMEWORKS,
        "metadata": {"public_network_access": str(public), "minimum_tls_version": str(tls)},
    }


def scan(azure_client: Any, subscription_id: str) -> List[Dict[str, Any]]:
    """Return the findings attached to this rule's FAIL evaluations."""
    return fail_findings(evaluate(azure_client, subscription_id))


def evaluate(azure_client: Any, subscription_id: str) -> List[RuleEvaluation]:
    """Report a status for every managed cache, PASS included.

    A confirmed violation is FAIL even when the other inspected value is
    missing. With no confirmed violation, a missing value is UNKNOWN rather
    than a PASS the evidence does not support.
    """
    getter = getattr(azure_client, "get_managed_caches", None)
    if getter is None:
        return [
            _evaluation(
                subscription_scope_id(subscription_id),
                EvaluationStatus.NOT_APPLICABLE,
                reason_code=INTEGRATION_NOT_CONFIGURED,
                reason="The Azure client does not expose managed cache inventory.",
            )
        ]
    caches = getter()
    if caches is None:
        logger.warning("%s: managed cache inventory unavailable; result is indeterminate", RULE_ID)
        return [inventory_unavailable(RULE_ID, RESOURCE_TYPE, subscription_id)]
    if not caches:
        return [no_resources_found(RULE_ID, RESOURCE_TYPE, subscription_id)]

    evaluations: List[RuleEvaluation] = []
    for cache in caches:
        if not getattr(cache, "id", None):
            evaluations.append(missing_resource_id(RULE_ID, RESOURCE_TYPE, subscription_id))
            continue
        exemption = policy_exemption(cache, _REQUIREMENT_TAG)
        if exemption:
            evaluations.append(
                _evaluation(
                    cache.id,
                    EvaluationStatus.NOT_APPLICABLE,
                    reason_code=exemption,
                    reason=f"Private TLS protection is not required by the {_REQUIREMENT_TAG} tag.",
                )
            )
            continue
        public = getattr(cache, "public_network_access", None)
        tls = getattr(cache, "minimum_tls_version", None)
        public_state = _public_access_state(public)
        public_enabled = public_state == "enabled"
        tls_value = "" if tls is None else str(getattr(tls, "value", tls)).strip().lower()
        tls_insecure = tls_value in _WEAK_TLS_VALUES
        # Blank or unrecognized TLS is no evidence TLS 1.2+ is enforced:
        # UNKNOWN, never PASS (a confirmed violation still FAILs below).
        tls_unrecognized = tls_value not in _WEAK_TLS_VALUES and tls_value not in _SECURE_TLS_VALUES
        evidence = {"public_network_access": str(public), "minimum_tls_version": str(tls)}
        if public_enabled or tls_insecure:
            evaluations.append(
                _evaluation(cache.id, EvaluationStatus.FAIL, evidence=evidence, finding=_finding(cache, public, tls))
            )
        elif public_state == "unknown" or tls_unrecognized:
            # Name only the evidence that is actually missing, so a secure
            # TLS value is not reported as a TLS problem (or vice versa).
            if public_state == "unknown" and tls_unrecognized:
                reason = (
                    "Managed cache was returned without a recognized "
                    "public_network_access or minimum_tls_version value."
                )
            elif public_state == "unknown":
                reason = "Managed cache was returned without a recognized public_network_access value."
            else:
                reason = "Managed cache was returned without a recognized minimum_tls_version value."
            evaluations.append(
                _evaluation(
                    cache.id,
                    EvaluationStatus.UNKNOWN,
                    reason_code=MISSING_PROPERTIES,
                    reason=reason,
                    evidence=evidence,
                )
            )
        else:
            evaluations.append(_evaluation(cache.id, EvaluationStatus.PASS, evidence=evidence))
    return evaluations
