"""AZ-CACHE-001: managed cache is public or permits TLS below 1.2."""

import logging
from typing import Any, Dict, List

from scanner.evaluation import (
    MISSING_PROPERTIES,
    EvaluationStatus,
    RuleEvaluation,
    fail_findings,
    inventory_unavailable,
    missing_resource_id,
    no_resources_found,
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


def _evaluation(resource_id: str, status: str, **kwargs: Any) -> RuleEvaluation:
    return RuleEvaluation(
        rule_id=RULE_ID, resource_id=resource_id, resource_type=RESOURCE_TYPE, status=status, **kwargs
    )


def _evaluate_cache(cache: Any, subscription_id: str) -> RuleEvaluation:
    if not getattr(cache, "id", None):
        return missing_resource_id(RULE_ID, RESOURCE_TYPE, subscription_id)
    exemption = policy_exemption(cache, _REQUIREMENT_TAG)
    if exemption:
        return _evaluation(
            cache.id,
            EvaluationStatus.NOT_APPLICABLE,
            reason_code=exemption,
            reason=f"Private access and TLS 1.2 are not required by the {_REQUIREMENT_TAG} tag.",
        )
    public = getattr(cache, "public_network_access", None)
    tls = getattr(cache, "minimum_tls_version", None)
    public_enabled = public is not None and str(getattr(public, "value", public)).strip().lower() not in {
        "disabled",
        "false",
        "none",
    }
    tls_insecure = tls is not None and str(getattr(tls, "value", tls)).strip().lower() in {
        "1.0",
        "1.1",
        "tls1_0",
        "tls1_1",
    }
    evidence = {"public_network_access": str(public), "minimum_tls_version": str(tls)}
    # One bad setting is enough to fail, even when the other one was not returned.
    if public_enabled or tls_insecure:
        return _evaluation(cache.id, EvaluationStatus.FAIL, evidence=evidence, finding=_finding(cache, public, tls))
    if public is None or tls is None:
        logger.warning("%s: public access or minimum TLS version unavailable; reporting UNKNOWN", RULE_ID)
        return _evaluation(
            cache.id,
            EvaluationStatus.UNKNOWN,
            reason_code=MISSING_PROPERTIES,
            reason="Managed cache was returned without public_network_access or minimum_tls_version.",
            evidence=evidence,
        )
    return _evaluation(cache.id, EvaluationStatus.PASS, evidence=evidence)


def scan(azure_client: Any, subscription_id: str) -> List[Dict[str, Any]]:
    """Return the findings attached to this rule's FAIL evaluations."""
    return fail_findings(evaluate(azure_client, subscription_id))


def evaluate(azure_client: Any, subscription_id: str) -> List[RuleEvaluation]:
    """Report a status for every managed cache, PASS included."""
    getter = getattr(azure_client, "get_managed_caches", None)
    caches = getter() if getter is not None else None
    if caches is None:
        logger.warning("%s: managed cache inventory unavailable; result is indeterminate", RULE_ID)
        return [inventory_unavailable(RULE_ID, RESOURCE_TYPE, subscription_id)]
    if not caches:
        return [no_resources_found(RULE_ID, RESOURCE_TYPE, subscription_id)]
    return [_evaluate_cache(cache, subscription_id) for cache in caches]
