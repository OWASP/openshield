"""AZ-COSMOS-001: required Cosmos DB local authentication remains enabled."""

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

RULE_ID = "AZ-COSMOS-001"
RULE_NAME = "Cosmos DB Local Authentication Enabled"
SEVERITY = "HIGH"
CATEGORY = "Database"
FRAMEWORKS = {"CIS": "N/A-COSMOS-001", "NIST": "PR.AC-6", "ISO27001": "A.8.5", "SOC2": "CC6.3"}
DESCRIPTION = "An explicitly protected Cosmos DB account permits local key authentication."
REMEDIATION = "Disable local authentication after confirming all clients use Microsoft Entra authentication."
PLAYBOOK = "playbooks/cli/fix_az_cosmos_001.sh"
RESOURCE_TYPE = "Microsoft.DocumentDB/databaseAccounts"

_REQUIREMENT_TAG = "oshield:cosmos-local-auth-disabled"


def _finding(account: Any, value: Any) -> Dict[str, Any]:
    return {
        "rule_id": RULE_ID,
        "rule_name": RULE_NAME,
        "severity": SEVERITY,
        "category": CATEGORY,
        "resource_id": account.id,
        "resource_name": account.name,
        "resource_type": RESOURCE_TYPE,
        "description": DESCRIPTION,
        "remediation": REMEDIATION,
        "playbook": PLAYBOOK,
        "frameworks": FRAMEWORKS,
        "metadata": {"disable_local_auth": value},
    }


def _evaluation(resource_id: str, status: str, **kwargs: Any) -> RuleEvaluation:
    return RuleEvaluation(
        rule_id=RULE_ID, resource_id=resource_id, resource_type=RESOURCE_TYPE, status=status, **kwargs
    )


def _evaluate_account(account: Any, subscription_id: str) -> RuleEvaluation:
    if not getattr(account, "id", None):
        return missing_resource_id(RULE_ID, RESOURCE_TYPE, subscription_id)
    exemption = policy_exemption(account, _REQUIREMENT_TAG)
    if exemption:
        return _evaluation(
            account.id,
            EvaluationStatus.NOT_APPLICABLE,
            reason_code=exemption,
            reason=f"Local authentication is not required to be disabled by the {_REQUIREMENT_TAG} tag.",
        )
    value = getattr(account, "disable_local_auth", None)
    if value is None:
        logger.warning("%s: disable_local_auth unavailable; reporting UNKNOWN", RULE_ID)
        return _evaluation(
            account.id,
            EvaluationStatus.UNKNOWN,
            reason_code=MISSING_PROPERTIES,
            reason="Cosmos DB account was returned without a disable_local_auth value.",
        )
    evidence = {"disable_local_auth": value}
    if value:
        return _evaluation(account.id, EvaluationStatus.PASS, evidence=evidence)
    return _evaluation(account.id, EvaluationStatus.FAIL, evidence=evidence, finding=_finding(account, value))


def scan(azure_client: Any, subscription_id: str) -> List[Dict[str, Any]]:
    """Return the findings attached to this rule's FAIL evaluations."""
    return fail_findings(evaluate(azure_client, subscription_id))


def evaluate(azure_client: Any, subscription_id: str) -> List[RuleEvaluation]:
    """Report a status for every Cosmos DB account, PASS included."""
    getter = getattr(azure_client, "get_cosmos_accounts", None)
    accounts = getter() if getter is not None else None
    if accounts is None:
        logger.warning("%s: Cosmos DB inventory unavailable; result is indeterminate", RULE_ID)
        return [inventory_unavailable(RULE_ID, RESOURCE_TYPE, subscription_id)]
    if not accounts:
        return [no_resources_found(RULE_ID, RESOURCE_TYPE, subscription_id)]
    return [_evaluate_account(account, subscription_id) for account in accounts]
