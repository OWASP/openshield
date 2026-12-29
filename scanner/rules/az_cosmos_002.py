"""AZ-COSMOS-002: required Cosmos DB private access is not enforced."""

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

RULE_ID = "AZ-COSMOS-002"
RULE_NAME = "Cosmos DB Public Network Access Enabled"
SEVERITY = "HIGH"
CATEGORY = "Network"
FRAMEWORKS = {"CIS": "N/A-COSMOS-002", "NIST": "PR.AC-5", "ISO27001": "A.8.20", "SOC2": "CC6.6"}
DESCRIPTION = "An explicitly protected Cosmos DB account allows public network access."
REMEDIATION = "Disable public network access and use approved private connectivity or an explicit exception."
PLAYBOOK = "playbooks/cli/fix_az_cosmos_002.sh"
RESOURCE_TYPE = "Microsoft.DocumentDB/databaseAccounts"
_REQUIREMENT_TAG = "oshield:cosmos-public-access-disabled"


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


def _evaluation(resource_id: str, status: str, **kwargs: Any) -> RuleEvaluation:
    return RuleEvaluation(
        rule_id=RULE_ID, resource_id=resource_id, resource_type=RESOURCE_TYPE, status=status, **kwargs
    )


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
        "metadata": {"public_network_access": str(value)},
    }


def scan(azure_client: Any, subscription_id: str) -> List[Dict[str, Any]]:
    """Return the findings attached to this rule's FAIL evaluations."""
    return fail_findings(evaluate(azure_client, subscription_id))


def evaluate(azure_client: Any, subscription_id: str) -> List[RuleEvaluation]:
    """Report a status for every Cosmos DB account, PASS included."""
    getter = getattr(azure_client, "get_cosmos_accounts", None)
    if getter is None:
        return [
            _evaluation(
                subscription_scope_id(subscription_id),
                EvaluationStatus.NOT_APPLICABLE,
                reason_code=INTEGRATION_NOT_CONFIGURED,
                reason="The Azure client does not expose Cosmos DB inventory.",
            )
        ]
    accounts = getter()
    if accounts is None:
        logger.warning("%s: Cosmos DB inventory unavailable; result is indeterminate", RULE_ID)
        return [inventory_unavailable(RULE_ID, RESOURCE_TYPE, subscription_id)]
    if not accounts:
        return [no_resources_found(RULE_ID, RESOURCE_TYPE, subscription_id)]

    evaluations: List[RuleEvaluation] = []
    for account in accounts:
        if not getattr(account, "id", None):
            evaluations.append(missing_resource_id(RULE_ID, RESOURCE_TYPE, subscription_id))
            continue
        exemption = policy_exemption(account, _REQUIREMENT_TAG)
        if exemption:
            evaluations.append(
                _evaluation(
                    account.id,
                    EvaluationStatus.NOT_APPLICABLE,
                    reason_code=exemption,
                    reason=f"Private-access protection is not required by the {_REQUIREMENT_TAG} tag.",
                )
            )
            continue
        value = getattr(account, "public_network_access", None)
        evidence = {"public_network_access": str(value)}
        state = _public_access_state(value)
        if state == "disabled":
            evaluations.append(_evaluation(account.id, EvaluationStatus.PASS, evidence=evidence))
        elif state == "enabled":
            evaluations.append(
                _evaluation(account.id, EvaluationStatus.FAIL, evidence=evidence, finding=_finding(account, value))
            )
        else:
            evaluations.append(
                _evaluation(
                    account.id,
                    EvaluationStatus.UNKNOWN,
                    reason_code=MISSING_PROPERTIES,
                    reason="Cosmos DB account was returned without a recognized public_network_access value.",
                    evidence=evidence,
                )
            )
    return evaluations
