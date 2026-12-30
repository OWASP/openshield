"""AZ-DL-001: Enabled ExpressRoute Direct link has no MACsec configuration."""

import logging
from typing import Any, Dict, List

from scanner.evaluation import (
    EVIDENCE_UNAVAILABLE,
    NO_RESOURCES_FOUND,
    EvaluationStatus,
    RuleEvaluation,
    fail_findings,
    inventory_unavailable,
    no_resources_found,
    subscription_scope_id,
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


def _evaluation(resource_id: str, status: str, **kwargs: Any) -> RuleEvaluation:
    return RuleEvaluation(
        rule_id=RULE_ID, resource_id=resource_id, resource_type=RESOURCE_TYPE, status=status, **kwargs
    )


def _finding(port: Any, link: Any) -> Dict[str, Any]:
    resource_id, resource_name, link_name = resource_identity(port, link)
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


def scan(azure_client: Any, subscription_id: str) -> List[Dict[str, Any]]:
    """Report enabled links without MACsec and preserve API failures as indeterminate."""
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
        if value(port, "links") is None:
            evaluations.append(
                _evaluation(
                    str(value(port, "id", "")) or subscription_scope_id(subscription_id),
                    EvaluationStatus.UNKNOWN,
                    reason_code=EVIDENCE_UNAVAILABLE,
                    reason="ExpressRoute Direct port was returned without its links.",
                )
            )
            continue
        for _, link in enabled_links(port):
            resource_id, _, link_name = resource_identity(port, link)
            evidence = {"link_name": link_name, "macsec_configured": has_macsec(link)}
            if has_macsec(link):
                evaluations.append(_evaluation(resource_id, EvaluationStatus.PASS, evidence=evidence))
            else:
                evaluations.append(
                    _evaluation(resource_id, EvaluationStatus.FAIL, evidence=evidence, finding=_finding(port, link))
                )
    if not evaluations:
        return [
            _evaluation(
                subscription_scope_id(subscription_id),
                EvaluationStatus.NOT_APPLICABLE,
                reason_code=NO_RESOURCES_FOUND,
                reason="No enabled ExpressRoute Direct links were returned for this subscription.",
            )
        ]
    return evaluations
