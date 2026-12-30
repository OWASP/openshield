"""Shared evaluators for the enterprise resilience rule packs.

Each ``evaluate_*`` helper reports a status for every resource in its
inventory, PASS included, per the evaluate() contract in
``scanner/evaluation.py``. The ``scan_*`` helpers stay as thin wrappers
returning only the FAIL findings, so detection is unchanged: a resource
that produced a finding before still produces the same finding, and a
resource whose inspected value is missing is UNKNOWN instead of silently
skipped. These rules have no opt-in policy tag or approved-exception tag,
and the posture inventories carry no tags, so POLICY_NOT_REQUIRED and
APPROVED_EXCEPTION do not apply here.
"""

import logging
from typing import Any, Dict, List, Mapping

from scanner.evaluation import (
    MISSING_PROPERTIES,
    EvaluationStatus,
    RuleEvaluation,
    fail_findings,
    inventory_unavailable,
    missing_resource_id,
    no_resources_found,
)

logger = logging.getLogger(__name__)

FRAMEWORKS = {"CIS": "TBD", "NIST": "PR.AC-5", "ISO27001": "A.8.20", "SOC2": "CC6.6"}

FUNCTION_TYPE = "Microsoft.Web/sites"
VAULT_TYPE = "Microsoft.RecoveryServices/vaults"

RESOURCE_TYPES = {
    "storage": "Microsoft.Storage/storageAccounts",
    "sql": "Microsoft.Sql/servers",
    "postgresql": "Microsoft.DBforPostgreSQL/flexibleServers",
    "web": "Microsoft.Web/sites",
    "recovery": "Microsoft.RecoveryServices/vaults",
    "connection": "Microsoft.Network/privateEndpoints",
}

# Private endpoint connection states that are definitively not an active
# private path; approved is compliant, anything else is unknown evidence.
_UNHEALTHY_CONNECTION_STATES = {"pending", "rejected", "disconnected", "removed"}


def _value(module: Any, name: str) -> Any:
    return module[name] if isinstance(module, Mapping) else getattr(module, name)


def finding(item: Mapping[str, Any], module: Any, resource_type: str, metadata: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "rule_id": _value(module, "RULE_ID"),
        "rule_name": _value(module, "RULE_NAME"),
        "severity": _value(module, "SEVERITY"),
        "category": _value(module, "CATEGORY"),
        "resource_id": item["id"],
        "resource_name": item.get("name"),
        "resource_type": resource_type,
        "description": _value(module, "DESCRIPTION"),
        "remediation": _value(module, "REMEDIATION"),
        "playbook": _value(module, "PLAYBOOK"),
        "frameworks": dict(_value(module, "FRAMEWORKS")),
        "metadata": dict(metadata),
    }


def _evaluation(module: Any, item: Mapping[str, Any], resource_type: str, status: str, **kwargs: Any) -> RuleEvaluation:
    return RuleEvaluation(
        rule_id=_value(module, "RULE_ID"),
        resource_id=item["id"],
        resource_type=resource_type,
        status=status,
        **kwargs,
    )


def _unknown(
    module: Any, item: Mapping[str, Any], resource_type: str, reason: str, evidence: Dict[str, Any]
) -> RuleEvaluation:
    logger.warning("%s: %s", _value(module, "RULE_ID"), reason)
    return _evaluation(
        module,
        item,
        resource_type,
        EvaluationStatus.UNKNOWN,
        reason_code=MISSING_PROPERTIES,
        reason=reason,
        evidence=evidence,
    )


def _verdict(
    module: Any,
    item: Mapping[str, Any],
    resource_type: str,
    is_unsafe: bool,
    evidence: Dict[str, Any],
    metadata: Mapping[str, Any],
) -> RuleEvaluation:
    if is_unsafe:
        return _evaluation(
            module,
            item,
            resource_type,
            EvaluationStatus.FAIL,
            evidence=evidence,
            finding=finding(item, module, resource_type, metadata),
        )
    return _evaluation(module, item, resource_type, EvaluationStatus.PASS, evidence=evidence)


def evaluate_functions(
    client: Any, module: Any, subscription_id: str, field: str, unsafe: Any, recognized: Any = None
) -> List[RuleEvaluation]:
    """Report a status for every Function App, judging one posture field."""
    rule_id = _value(module, "RULE_ID")
    apps = client.get_function_app_security_posture()
    if apps is None:
        return [inventory_unavailable(rule_id, FUNCTION_TYPE, subscription_id)]
    if not apps:
        return [no_resources_found(rule_id, FUNCTION_TYPE, subscription_id)]
    evaluations = []
    for app in apps:
        if not app.get("id"):
            evaluations.append(missing_resource_id(rule_id, FUNCTION_TYPE, subscription_id))
            continue
        value = app.get(field)
        evidence = {field: value}
        if value is None:
            evaluations.append(
                _unknown(
                    module,
                    app,
                    FUNCTION_TYPE,
                    f"{field} was not returned for Function App {app.get('name')}.",
                    evidence,
                )
            )
            continue
        if recognized is not None and not recognized(value):
            evaluations.append(
                _unknown(
                    module,
                    app,
                    FUNCTION_TYPE,
                    f"{field} value {value!r} is not a recognized value for Function App {app.get('name')}.",
                    evidence,
                )
            )
            continue
        evaluations.append(_verdict(module, app, FUNCTION_TYPE, bool(unsafe(value)), evidence, evidence))
    return evaluations


def scan_functions(client: Any, module: Any, field: str, unsafe: Any) -> List[Dict[str, Any]]:
    # The subscription ID only scopes non-FAIL rows, which scan() discards.
    return fail_findings(evaluate_functions(client, module, "", field, unsafe))


def evaluate_private(client: Any, module: Any, subscription_id: str, service: str) -> List[RuleEvaluation]:
    """Report a status for every posture record of one service.

    Records for other services produce no evaluations; when the posture
    holds none of this service the rule is NOT_APPLICABLE.
    """
    rule_id = _value(module, "RULE_ID")
    resource_type = RESOURCE_TYPES[service]
    posture = client.get_private_endpoint_posture()
    if posture is None:
        return [inventory_unavailable(rule_id, resource_type, subscription_id)]
    items = [item for item in posture if item.get("service") == service and not item.get("collection_failed")]
    collection_failed = any(item.get("service") == service and item.get("collection_failed") for item in posture)
    if not items and not collection_failed:
        return [no_resources_found(rule_id, resource_type, subscription_id)]
    # A failed collection for this service is ERROR, never NOT_APPLICABLE:
    # records collected before the failure are still evaluated below.
    evaluations = [inventory_unavailable(rule_id, resource_type, subscription_id)] if collection_failed else []
    for item in items:
        if not item.get("id"):
            evaluations.append(missing_resource_id(rule_id, resource_type, subscription_id))
            continue
        if service == "connection":
            evaluations.append(_evaluate_connection(module, item, resource_type))
            continue
        required = set(item.get("required_groups") or [])
        approved = set(item.get("approved_groups") or [])
        evidence = {
            "public_network_access": item.get("public_network_access"),
            "missing_private_link_groups": sorted(required - approved),
        }
        public = _public_access_state(item.get("public_network_access"))
        if public is None:
            evaluations.append(
                _unknown(
                    module,
                    item,
                    resource_type,
                    f"public network state {item.get('public_network_access')!r} "
                    f"is not a recognized state for {item.get('name')}.",
                    evidence,
                )
            )
            continue
        evaluations.append(_verdict(module, item, resource_type, public == "enabled", evidence, evidence))
    return evaluations


def _public_access_state(value: Any) -> Any:
    """Tri-state public access: "enabled", "disabled", or None (unknown).

    Only a real boolean or the exact Enabled/Disabled spellings (enum values
    unwrapped, surrounding space ignored) are evidence; None, "none",
    "false", numbers and any other value are unknown, never a verdict.
    """
    value = getattr(value, "value", value)
    if value is True:
        return "enabled"
    if value is False:
        return "disabled"
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"enabled", "disabled"}:
            return normalized
    return None


def _evaluate_connection(module: Any, item: Mapping[str, Any], resource_type: str) -> RuleEvaluation:
    # "Failed"/"Provisioning" are provisioning states, not approval states:
    # they are neither Approved (PASS) nor Pending/Rejected/Disconnected/
    # Removed (FAIL), so they read UNKNOWN, never an invented verdict.
    status = item.get("status")
    evidence = {"connection_status": status}
    raw = getattr(status, "value", status)
    normalized = raw.strip().lower() if isinstance(raw, str) else ""
    if normalized == "approved":
        return _evaluation(module, item, resource_type, EvaluationStatus.PASS, evidence=evidence)
    if normalized in _UNHEALTHY_CONNECTION_STATES:
        return _verdict(module, item, resource_type, True, evidence, evidence)
    return _unknown(
        module,
        item,
        resource_type,
        f"private endpoint connection state {status!r} is not a recognized approval state for {item.get('name')}.",
        evidence,
    )


def scan_private(client: Any, module: Any, service: str) -> List[Dict[str, Any]]:
    return fail_findings(evaluate_private(client, module, "", service))


def evaluate_backup(
    client: Any, module: Any, subscription_id: str, unsafe: Any, metadata_fields: List[str]
) -> List[RuleEvaluation]:
    """Report a status for every Recovery Services vault.

    ``unsafe(vault)`` returns True for a violation, False when compliant,
    and None when a required value was not returned.
    """
    rule_id = _value(module, "RULE_ID")
    vaults = client.get_recovery_vault_security_posture()
    if vaults is None:
        return [inventory_unavailable(rule_id, VAULT_TYPE, subscription_id)]
    if not vaults:
        return [no_resources_found(rule_id, VAULT_TYPE, subscription_id)]
    evaluations = []
    for vault in vaults:
        if not vault.get("id"):
            evaluations.append(missing_resource_id(rule_id, VAULT_TYPE, subscription_id))
            continue
        evidence = {key: vault.get(key) for key in metadata_fields}
        verdict = unsafe(vault)
        if verdict is None:
            evaluations.append(
                _unknown(
                    module,
                    vault,
                    VAULT_TYPE,
                    f"required backup state was not returned for vault {vault.get('name')}.",
                    evidence,
                )
            )
            continue
        evaluations.append(_verdict(module, vault, VAULT_TYPE, bool(verdict), evidence, evidence))
    return evaluations


def scan_backup(client: Any, module: Any, unsafe: Any, metadata_fields: List[str]) -> List[Dict[str, Any]]:
    return fail_findings(evaluate_backup(client, module, "", unsafe, metadata_fields))
