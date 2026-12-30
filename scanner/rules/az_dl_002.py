"""AZ-DL-002: High-speed ExpressRoute Direct link uses a non-XPN MACsec cipher."""

import logging
from typing import Any, Dict, List, Optional

from scanner.evaluation import (
    MISSING_PROPERTIES,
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


def _evaluation(resource_id: str, status: str, **kwargs: Any) -> RuleEvaluation:
    return RuleEvaluation(
        rule_id=RULE_ID, resource_id=resource_id, resource_type=RESOURCE_TYPE, status=status, **kwargs
    )


def _bandwidth(port: Any) -> Optional[int]:
    raw = value(port, "bandwidth_in_gbps")
    if raw is None:
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _finding(port: Any, link: Any, bandwidth: int, cipher: str) -> Dict[str, Any]:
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
        "metadata": {
            "bandwidth_in_gbps": bandwidth,
            "cipher": cipher or "unreported",
            "link_name": link_name,
        },
    }


def scan(azure_client: Any, subscription_id: str) -> List[Dict[str, Any]]:
    """Report high-speed enabled links whose configured MACsec cipher is not XPN."""
    return fail_findings(evaluate(azure_client, subscription_id))


def evaluate(azure_client: Any, subscription_id: str) -> List[RuleEvaluation]:
    """Report a status for every in-scope high-speed MACsec link, PASS included.

    Ports below 40 Gbps and links without MACsec are out of scope for this
    rule (AZ-DL-001 covers missing MACsec); when nothing is in scope the
    rule reports NOT_APPLICABLE instead of inventing a PASS.
    """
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
        bandwidth = _bandwidth(port)
        if bandwidth is None:
            evaluations.append(
                _evaluation(
                    str(value(port, "id", "")) or subscription_scope_id(subscription_id),
                    EvaluationStatus.UNKNOWN,
                    reason_code=MISSING_PROPERTIES,
                    reason="ExpressRoute Direct port was returned without bandwidth_in_gbps.",
                )
            )
            continue
        if bandwidth < 40:
            continue
        if value(port, "links") is None:
            evaluations.append(
                _evaluation(
                    str(value(port, "id", "")) or subscription_scope_id(subscription_id),
                    EvaluationStatus.UNKNOWN,
                    reason_code=MISSING_PROPERTIES,
                    reason="ExpressRoute Direct port was returned without its link inventory.",
                )
            )
            continue
        for _, link in enabled_links(port):
            if not has_macsec(link):
                continue
            cipher = cipher_name(link)
            resource_id, _, link_name = resource_identity(port, link)
            evidence = {"bandwidth_in_gbps": bandwidth, "cipher": cipher or "unreported", "link_name": link_name}
            if not cipher.strip() or cipher.strip().lower() == "none":
                evaluations.append(
                    _evaluation(
                        resource_id,
                        EvaluationStatus.UNKNOWN,
                        reason_code=MISSING_PROPERTIES,
                        reason="MACsec is configured but its cipher was not returned.",
                        evidence=evidence,
                    )
                )
            elif "xpn" in cipher.lower():
                evaluations.append(_evaluation(resource_id, EvaluationStatus.PASS, evidence=evidence))
            else:
                evaluations.append(
                    _evaluation(
                        resource_id,
                        EvaluationStatus.FAIL,
                        evidence=evidence,
                        finding=_finding(port, link, bandwidth, cipher),
                    )
                )
    if not evaluations:
        return [
            _evaluation(
                subscription_scope_id(subscription_id),
                EvaluationStatus.NOT_APPLICABLE,
                reason_code=NO_RESOURCES_FOUND,
                reason="No high-speed ExpressRoute Direct links with MACsec were returned for this subscription.",
            )
        ]
    return evaluations
