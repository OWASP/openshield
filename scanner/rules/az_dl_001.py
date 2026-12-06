"""AZ-DL-001: Enabled ExpressRoute Direct link has no MACsec configuration."""

import logging
from typing import Any, Dict, List

from scanner.evaluation import (
    NO_ENABLED_LINKS,
    EvaluationStatus,
    RuleEvaluation,
    fail_findings,
    inventory_unavailable,
    missing_resource_id,
    no_resources_found,
)
from scanner.rules._data_link_common import (
    InventoryState,
    enabled_links,
    has_macsec,
    inventory_state,
    resource_identity,
    value,
)

logger = logging.getLogger(__name__)

RULE_ID = "AZ-DL-001"
RULE_NAME = "ExpressRoute Direct Link Does Not Use MACsec"
SEVERITY = "HIGH"
CATEGORY = "Data Link"
FRAMEWORKS = {"CIS": "N/A-DL-001", "NIST": "PR.DS-2", "ISO27001": "A.8.20", "SOC2": "CC6.7"}
DESCRIPTION = "An enabled ExpressRoute Direct Ethernet link does not have a MACsec configuration."
REMEDIATION = (
    "Plan a maintenance window, store CAK and CKN values in Azure Key Vault, then enable MACsec on both "
    "ends of the ExpressRoute Direct link. Confirm connectivity before retiring the previous configuration."
)
PLAYBOOK = "playbooks/cli/fix_az_dl_001.sh"
RESOURCE_TYPE = "Microsoft.Network/expressRoutePorts"


def _finding(resource_id: str, resource_name: str, link_name: str) -> Dict[str, Any]:
    return {
        "rule_id": RULE_ID,
        "rule_name": RULE_NAME,
        "severity": SEVERITY,
        "category": CATEGORY,
        "resource_id": resource_id,
        "resource_name": resource_name,
        "resource_type": RESOURCE_TYPE,
        "description": DESCRIPTION,
        "remediation": REMEDIATION,
        "playbook": PLAYBOOK,
        "frameworks": FRAMEWORKS,
        "metadata": {"link_name": link_name},
    }


def _evaluation(resource_id: str, status: str, **kwargs: Any) -> RuleEvaluation:
    return RuleEvaluation(
        rule_id=RULE_ID, resource_id=resource_id, resource_type=RESOURCE_TYPE, status=status, **kwargs
    )


def _evaluate_port(port: Any, subscription_id: str) -> List[RuleEvaluation]:
    links = list(enabled_links(port))
    if not links:
        if not value(port, "id"):
            return [missing_resource_id(RULE_ID, RESOURCE_TYPE, subscription_id)]
        return [
            _evaluation(
                str(value(port, "id")),
                EvaluationStatus.NOT_APPLICABLE,
                reason_code=NO_ENABLED_LINKS,
                reason="The ExpressRoute Direct port has no enabled links to check for MACsec.",
            )
        ]
    evaluations: List[RuleEvaluation] = []
    for _, link in links:
        if not value(port, "id") and not value(link, "id"):
            evaluations.append(missing_resource_id(RULE_ID, RESOURCE_TYPE, subscription_id))
            continue
        resource_id, resource_name, link_name = resource_identity(port, link)
        macsec = has_macsec(link)
        evidence = {"link_name": link_name, "mac_sec_configured": macsec}
        if macsec:
            evaluations.append(_evaluation(resource_id, EvaluationStatus.PASS, evidence=evidence))
        else:
            evaluations.append(
                _evaluation(
                    resource_id,
                    EvaluationStatus.FAIL,
                    evidence=evidence,
                    finding=_finding(resource_id, resource_name, link_name),
                )
            )
    return evaluations


def scan(azure_client: Any, subscription_id: str) -> List[Dict[str, Any]]:
    """Return the findings attached to this rule's FAIL evaluations."""
    return fail_findings(evaluate(azure_client, subscription_id))


def evaluate(azure_client: Any, subscription_id: str) -> List[RuleEvaluation]:
    """Report a status for every enabled ExpressRoute Direct link, PASS included."""
    ports = azure_client.get_express_route_ports()
    state = inventory_state(ports)
    if state is InventoryState.INDETERMINATE:
        logger.warning("%s: ExpressRoute Direct inventory unavailable; result is indeterminate", RULE_ID)
        return [inventory_unavailable(RULE_ID, RESOURCE_TYPE, subscription_id)]
    if state is InventoryState.NOT_APPLICABLE:
        logger.info("%s: no ExpressRoute Direct ports; rule is not applicable", RULE_ID)
        return [no_resources_found(RULE_ID, RESOURCE_TYPE, subscription_id)]

    evaluations: List[RuleEvaluation] = []
    for port in ports:
        evaluations.extend(_evaluate_port(port, subscription_id))
    return evaluations
