"""AZ-DL-002: High-speed ExpressRoute Direct link uses a non-XPN MACsec cipher."""

import logging
from typing import Any, Dict, List

from scanner.evaluation import (
    BELOW_BANDWIDTH_THRESHOLD,
    MACSEC_NOT_CONFIGURED,
    MISSING_PROPERTIES,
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
    cipher_name,
    enabled_links,
    has_macsec,
    inventory_state,
    resource_identity,
    value,
)

logger = logging.getLogger(__name__)

RULE_ID = "AZ-DL-002"
RULE_NAME = "High-Speed ExpressRoute Direct Link Uses Non-XPN MACsec"
SEVERITY = "MEDIUM"
CATEGORY = "Data Link"
FRAMEWORKS = {"CIS": "N/A-DL-002", "NIST": "PR.DS-2", "ISO27001": "A.8.20", "SOC2": "CC6.7"}
DESCRIPTION = "An enabled ExpressRoute Direct port of 40 Gbps or greater uses a MACsec cipher without XPN."
REMEDIATION = (
    "Confirm both peer devices support an XPN cipher, schedule a maintenance window, update the MACsec "
    "cipher on both ends, and verify link counters and traffic before completing the change."
)
PLAYBOOK = "playbooks/cli/fix_az_dl_002.sh"
RESOURCE_TYPE = "Microsoft.Network/expressRoutePorts"
_MIN_BANDWIDTH_GBPS = 40


def _finding(resource_id: str, resource_name: str, link_name: str, bandwidth: int, cipher: str) -> Dict[str, Any]:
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
        "metadata": {
            "bandwidth_in_gbps": bandwidth,
            "cipher": cipher or "unreported",
            "link_name": link_name,
        },
    }


def _evaluation(resource_id: str, status: str, **kwargs: Any) -> RuleEvaluation:
    return RuleEvaluation(
        rule_id=RULE_ID, resource_id=resource_id, resource_type=RESOURCE_TYPE, status=status, **kwargs
    )


def _evaluate_port(port: Any, subscription_id: str) -> List[RuleEvaluation]:
    port_id = str(value(port, "id", "") or "")
    raw_bandwidth = value(port, "bandwidth_in_gbps")
    try:
        bandwidth = int(raw_bandwidth) if raw_bandwidth is not None else None
    except (TypeError, ValueError):
        bandwidth = None
    if bandwidth is None:
        if not port_id:
            return [missing_resource_id(RULE_ID, RESOURCE_TYPE, subscription_id)]
        logger.warning("%s: port bandwidth unavailable; reporting UNKNOWN", RULE_ID)
        return [
            _evaluation(
                port_id,
                EvaluationStatus.UNKNOWN,
                reason_code=MISSING_PROPERTIES,
                reason="ExpressRoute Direct port was returned without a readable bandwidth_in_gbps value.",
                evidence={"bandwidth_in_gbps": str(raw_bandwidth)},
            )
        ]
    if bandwidth < _MIN_BANDWIDTH_GBPS:
        if not port_id:
            return [missing_resource_id(RULE_ID, RESOURCE_TYPE, subscription_id)]
        return [
            _evaluation(
                port_id,
                EvaluationStatus.NOT_APPLICABLE,
                reason_code=BELOW_BANDWIDTH_THRESHOLD,
                reason=f"The port is below {_MIN_BANDWIDTH_GBPS} Gbps, so the XPN cipher check does not apply.",
                evidence={"bandwidth_in_gbps": bandwidth},
            )
        ]

    links = list(enabled_links(port))
    if not links:
        if not port_id:
            return [missing_resource_id(RULE_ID, RESOURCE_TYPE, subscription_id)]
        return [
            _evaluation(
                port_id,
                EvaluationStatus.NOT_APPLICABLE,
                reason_code=NO_ENABLED_LINKS,
                reason="The ExpressRoute Direct port has no enabled links to check for an XPN cipher.",
                evidence={"bandwidth_in_gbps": bandwidth},
            )
        ]
    evaluations: List[RuleEvaluation] = []
    for _, link in links:
        if not port_id and not value(link, "id"):
            evaluations.append(missing_resource_id(RULE_ID, RESOURCE_TYPE, subscription_id))
            continue
        resource_id, resource_name, link_name = resource_identity(port, link)
        if not has_macsec(link):
            evaluations.append(
                _evaluation(
                    resource_id,
                    EvaluationStatus.NOT_APPLICABLE,
                    reason_code=MACSEC_NOT_CONFIGURED,
                    reason="The link has no MACsec configuration; AZ-DL-001 reports that.",
                    evidence={"link_name": link_name, "bandwidth_in_gbps": bandwidth},
                )
            )
            continue
        cipher = cipher_name(link)
        evidence = {"link_name": link_name, "bandwidth_in_gbps": bandwidth, "cipher": cipher or "unreported"}
        if "xpn" in cipher.lower():
            evaluations.append(_evaluation(resource_id, EvaluationStatus.PASS, evidence=evidence))
        else:
            evaluations.append(
                _evaluation(
                    resource_id,
                    EvaluationStatus.FAIL,
                    evidence=evidence,
                    finding=_finding(resource_id, resource_name, link_name, bandwidth, cipher),
                )
            )
    return evaluations


def scan(azure_client: Any, subscription_id: str) -> List[Dict[str, Any]]:
    """Return the findings attached to this rule's FAIL evaluations."""
    return fail_findings(evaluate(azure_client, subscription_id))


def evaluate(azure_client: Any, subscription_id: str) -> List[RuleEvaluation]:
    """Report a status for every enabled high-speed ExpressRoute Direct link, PASS included."""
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
