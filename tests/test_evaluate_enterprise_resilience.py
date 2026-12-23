"""Evaluate() coverage for issue #379: Functions, Private Endpoint, Backup.

Every rule reports PASS, FAIL, UNKNOWN and NOT_APPLICABLE with the inspected
values as evidence, and a failed inventory is ERROR. These rules have no
opt-in policy tag or approved-exception tag, so POLICY_NOT_REQUIRED and
APPROVED_EXCEPTION never apply. Findings from scan() are unchanged.
"""

from unittest.mock import MagicMock

import pytest

from scanner.evaluation import (
    INVENTORY_UNAVAILABLE,
    MISSING_PROPERTIES,
    NO_RESOURCES_FOUND,
    EvaluationStatus,
)
from scanner.rules import (
    az_bak_001,
    az_bak_002,
    az_bak_004,
    az_bak_006,
    az_func_001,
    az_func_002,
    az_func_003,
    az_func_004,
    az_func_005,
    az_pe_001,
    az_pe_002,
    az_pe_003,
    az_pe_004,
    az_pe_005,
    az_pe_006,
)

SUB = "sub"
SCOPE = f"/subscriptions/{SUB}"


def _statuses(evaluations):
    return [(e.status, e.reason_code) for e in evaluations]


def _client(getter, value):
    client = MagicMock()
    getattr(client, getter).return_value = value
    return client


# ── AZ-FUNC-001..005 ─────────────────────────────────────────────────────────


def _app(name="fn", **changes):
    item = {
        "id": f"{SCOPE}/resourceGroups/rg/providers/Microsoft.Web/sites/{name}",
        "name": name,
        "https_only": True,
        "min_tls_version": "1.2",
        "ftps_state": "Disabled",
        "remote_debugging_enabled": False,
        "identity_type": "SystemAssigned",
    }
    item.update(changes)
    return item


FUNCTION_CASES = [
    (az_func_001, "https_only", True, False),
    (az_func_002, "min_tls_version", "1.2", "1.0"),
    (az_func_003, "ftps_state", "Disabled", "FtpsOnly"),
    (az_func_004, "remote_debugging_enabled", False, True),
    (az_func_005, "identity_type", "SystemAssigned", "None"),
]


@pytest.mark.parametrize(("rule", "field", "good", "bad"), FUNCTION_CASES)
def test_function_evaluate_paths(rule, field, good, bad):
    getter = "get_function_app_security_posture"
    evaluations = rule.evaluate(
        _client(getter, [_app("good"), _app("bad", **{field: bad}), _app("unknown", **{field: None})]), SUB
    )
    assert _statuses(evaluations) == [
        (EvaluationStatus.PASS, None),
        (EvaluationStatus.FAIL, None),
        (EvaluationStatus.UNKNOWN, MISSING_PROPERTIES),
    ]
    assert evaluations[0].evidence == {field: good}
    assert evaluations[0].resource_type == "Microsoft.Web/sites"
    assert evaluations[1].evidence == {field: bad}
    assert evaluations[1].finding["metadata"] == {field: bad}
    assert evaluations[1].finding["rule_id"] == rule.RULE_ID
    assert evaluations[2].evidence == {field: None}
    # scan() is exactly the FAIL findings, as before the migration.
    assert rule.scan(_client(getter, [_app("good"), _app("bad", **{field: bad})]), SUB) == [evaluations[1].finding]


@pytest.mark.parametrize(("rule", "field", "good", "bad"), FUNCTION_CASES)
def test_function_inventory_paths(rule, field, good, bad):
    getter = "get_function_app_security_posture"
    failed = rule.evaluate(_client(getter, None), SUB)
    assert _statuses(failed) == [(EvaluationStatus.ERROR, INVENTORY_UNAVAILABLE)]
    assert failed[0].resource_id == SCOPE
    empty = rule.evaluate(_client(getter, []), SUB)
    assert _statuses(empty) == [(EvaluationStatus.NOT_APPLICABLE, NO_RESOURCES_FOUND)]
    unidentified = rule.evaluate(_client(getter, [_app(id=None)]), SUB)
    assert _statuses(unidentified) == [(EvaluationStatus.UNKNOWN, MISSING_PROPERTIES)]
    assert rule.scan(_client(getter, None), SUB) == []
    assert rule.scan(_client(getter, []), SUB) == []


def test_func_002_tls_recognition_paths():
    getter = "get_function_app_security_posture"
    apps = [
        _app("blank", min_tls_version=""),
        _app("odd", min_tls_version="latest"),
        _app("weak", min_tls_version="1.1"),
        _app("secure", min_tls_version="1.3"),
    ]
    assert _statuses(az_func_002.evaluate(_client(getter, apps), SUB)) == [
        (EvaluationStatus.UNKNOWN, MISSING_PROPERTIES),
        (EvaluationStatus.UNKNOWN, MISSING_PROPERTIES),
        (EvaluationStatus.FAIL, None),
        (EvaluationStatus.PASS, None),
    ]


# ── AZ-PE-001..005 ───────────────────────────────────────────────────────────


def _record(service, name="one", **changes):
    item = {
        "id": f"{SCOPE}/{service}/{name}",
        "name": name,
        "service": service,
        "public_network_access": "Disabled",
        "required_groups": ["target"],
        "approved_groups": ["target"],
    }
    item.update(changes)
    return item


PRIVATE_CASES = [
    (az_pe_001, "storage", "Microsoft.Storage/storageAccounts"),
    (az_pe_002, "sql", "Microsoft.Sql/servers"),
    (az_pe_003, "postgresql", "Microsoft.DBforPostgreSQL/flexibleServers"),
    (az_pe_004, "web", "Microsoft.Web/sites"),
    (az_pe_005, "recovery", "Microsoft.RecoveryServices/vaults"),
]


@pytest.mark.parametrize(("rule", "service", "resource_type"), PRIVATE_CASES)
def test_private_evaluate_paths(rule, service, resource_type):
    getter = "get_private_endpoint_posture"
    posture = [
        _record(service, "good"),
        _record(service, "bad", public_network_access="Enabled", approved_groups=[]),
        _record(service, "unknown", public_network_access=None),
        _record("other-service", "ignored", public_network_access="Enabled"),
    ]
    evaluations = rule.evaluate(_client(getter, posture), SUB)
    # The other service's record produces no evaluation for this rule.
    assert _statuses(evaluations) == [
        (EvaluationStatus.PASS, None),
        (EvaluationStatus.FAIL, None),
        (EvaluationStatus.UNKNOWN, MISSING_PROPERTIES),
    ]
    assert evaluations[0].resource_type == resource_type
    assert evaluations[0].evidence == {"public_network_access": "Disabled", "missing_private_link_groups": []}
    assert evaluations[1].finding["metadata"] == {
        "public_network_access": "Enabled",
        "missing_private_link_groups": ["target"],
    }
    assert evaluations[1].evidence == evaluations[1].finding["metadata"]
    assert rule.scan(_client(getter, posture), SUB) == [evaluations[1].finding]


@pytest.mark.parametrize(("rule", "service", "resource_type"), PRIVATE_CASES)
def test_private_inventory_paths(rule, service, resource_type):
    getter = "get_private_endpoint_posture"
    failed = rule.evaluate(_client(getter, None), SUB)
    assert _statuses(failed) == [(EvaluationStatus.ERROR, INVENTORY_UNAVAILABLE)]
    assert failed[0].resource_type == resource_type
    for posture in ([], [_record("other-service", public_network_access="Enabled")]):
        empty = rule.evaluate(_client(getter, posture), SUB)
        assert _statuses(empty) == [(EvaluationStatus.NOT_APPLICABLE, NO_RESOURCES_FOUND)]
    unidentified = rule.evaluate(_client(getter, [_record(service, id="")]), SUB)
    assert _statuses(unidentified) == [(EvaluationStatus.UNKNOWN, MISSING_PROPERTIES)]
    assert rule.scan(_client(getter, None), SUB) == []


def test_private_unrecognized_public_state_is_unknown():
    posture = [_record("storage", public_network_access="Unknown")]
    evaluations = az_pe_001.evaluate(_client("get_private_endpoint_posture", posture), SUB)
    assert _statuses(evaluations) == [(EvaluationStatus.UNKNOWN, MISSING_PROPERTIES)]
    assert az_pe_001.scan(_client("get_private_endpoint_posture", posture), SUB) == []


# ── AZ-PE-006 ────────────────────────────────────────────────────────────────


def _connection(name, status):
    return {"id": f"{SCOPE}/privateEndpoints/{name}", "name": name, "service": "connection", "status": status}


def test_connection_evaluate_paths():
    getter = "get_private_endpoint_posture"
    posture = [
        _connection("approved", "Approved"),
        _connection("pending", "Pending"),
        _connection("rejected", "Rejected"),
        _connection("disconnected", "Disconnected"),
        _connection("missing", None),
        _record("storage", "ignored", public_network_access="Enabled"),
    ]
    evaluations = az_pe_006.evaluate(_client(getter, posture), SUB)
    assert _statuses(evaluations) == [
        (EvaluationStatus.PASS, None),
        (EvaluationStatus.FAIL, None),
        (EvaluationStatus.FAIL, None),
        (EvaluationStatus.FAIL, None),
        (EvaluationStatus.UNKNOWN, MISSING_PROPERTIES),
    ]
    assert evaluations[0].evidence == {"connection_status": "Approved"}
    assert evaluations[0].resource_type == "Microsoft.Network/privateEndpoints"
    assert evaluations[2].finding["metadata"] == {"connection_status": "Rejected"}
    assert az_pe_006.scan(_client(getter, posture), SUB) == [
        e.finding for e in evaluations if e.status == EvaluationStatus.FAIL
    ]


def test_connection_inventory_paths():
    getter = "get_private_endpoint_posture"
    failed = az_pe_006.evaluate(_client(getter, None), SUB)
    assert _statuses(failed) == [(EvaluationStatus.ERROR, INVENTORY_UNAVAILABLE)]
    # The collector only returns unhealthy connections, so a posture with no
    # connection records is NOT_APPLICABLE, never an invented PASS.
    for posture in ([], [_record("storage")]):
        empty = az_pe_006.evaluate(_client(getter, posture), SUB)
        assert _statuses(empty) == [(EvaluationStatus.NOT_APPLICABLE, NO_RESOURCES_FOUND)]
    unrecognized = az_pe_006.evaluate(_client(getter, [_connection("odd", "Provisioning")]), SUB)
    assert _statuses(unrecognized) == [(EvaluationStatus.UNKNOWN, MISSING_PROPERTIES)]
    assert az_pe_006.scan(_client(getter, None), SUB) == []


# ── AZ-BAK-001, 002, 004, 006 ────────────────────────────────────────────────


def _vault(name="v", **changes):
    item = {
        "id": f"{SCOPE}/providers/Microsoft.RecoveryServices/vaults/{name}",
        "name": name,
        "soft_delete_state": "AlwaysON",
        "soft_delete_retention_days": 35,
        "immutability_state": "Locked",
        "multi_user_authorization": "Enabled",
        "resource_guard_operations": ["Microsoft.RecoveryServices/vaults/backupconfig/write"],
        "monitoring_alerts_for_job_failures": "Enabled",
    }
    item.update(changes)
    return item


BACKUP_CASES = [
    (
        az_bak_001,
        {"soft_delete_retention_days": 14},
        {"soft_delete_state": None},
        {"soft_delete_state": "AlwaysON", "soft_delete_retention_days": 35},
    ),
    (az_bak_002, {"immutability_state": "Disabled"}, {"immutability_state": None}, {"immutability_state": "Locked"}),
    (
        az_bak_004,
        {"multi_user_authorization": "Disabled", "resource_guard_operations": []},
        {"multi_user_authorization": None},
        {
            "multi_user_authorization": "Enabled",
            "resource_guard_operations": ["Microsoft.RecoveryServices/vaults/backupconfig/write"],
        },
    ),
    (
        az_bak_006,
        {"monitoring_alerts_for_job_failures": "Disabled"},
        {"monitoring_alerts_for_job_failures": None},
        {"monitoring_alerts_for_job_failures": "Enabled"},
    ),
]


@pytest.mark.parametrize(("rule", "bad", "unknown", "good_evidence"), BACKUP_CASES)
def test_backup_evaluate_paths(rule, bad, unknown, good_evidence):
    getter = "get_recovery_vault_security_posture"
    evaluations = rule.evaluate(
        _client(getter, [_vault("good"), _vault("bad", **bad), _vault("unknown", **unknown)]), SUB
    )
    assert _statuses(evaluations) == [
        (EvaluationStatus.PASS, None),
        (EvaluationStatus.FAIL, None),
        (EvaluationStatus.UNKNOWN, MISSING_PROPERTIES),
    ]
    assert evaluations[0].evidence == good_evidence
    assert evaluations[0].resource_type == "Microsoft.RecoveryServices/vaults"
    assert evaluations[1].finding["rule_id"] == rule.RULE_ID
    assert evaluations[1].evidence == evaluations[1].finding["metadata"]
    assert rule.scan(_client(getter, [_vault("good"), _vault("bad", **bad)]), SUB) == [evaluations[1].finding]


@pytest.mark.parametrize(("rule", "bad", "unknown", "good_evidence"), BACKUP_CASES)
def test_backup_inventory_paths(rule, bad, unknown, good_evidence):
    getter = "get_recovery_vault_security_posture"
    failed = rule.evaluate(_client(getter, None), SUB)
    assert _statuses(failed) == [(EvaluationStatus.ERROR, INVENTORY_UNAVAILABLE)]
    empty = rule.evaluate(_client(getter, []), SUB)
    assert _statuses(empty) == [(EvaluationStatus.NOT_APPLICABLE, NO_RESOURCES_FOUND)]
    unidentified = rule.evaluate(_client(getter, [_vault(id=None)]), SUB)
    assert _statuses(unidentified) == [(EvaluationStatus.UNKNOWN, MISSING_PROPERTIES)]
    assert rule.scan(_client(getter, None), SUB) == []


def test_backup_non_numeric_retention_is_unknown_not_a_crash():
    getter = "get_recovery_vault_security_posture"
    evaluations = az_bak_001.evaluate(_client(getter, [_vault(soft_delete_retention_days="35")]), SUB)
    assert _statuses(evaluations) == [(EvaluationStatus.UNKNOWN, MISSING_PROPERTIES)]
    assert az_bak_001.scan(_client(getter, [_vault(soft_delete_retention_days="35")]), SUB) == []


def test_function_config_unavailable_is_unknown_not_empty_inventory():
    """A listed app whose configuration fetch failed (config fields None)
    is UNKNOWN for config rules, distinct from an empty inventory."""
    getter = "get_function_app_security_posture"
    listed = _app("cfgdown", min_tls_version=None, ftps_state=None, remote_debugging_enabled=None)
    for rule in (az_func_002, az_func_003, az_func_004):
        assert _statuses(rule.evaluate(_client(getter, [listed]), SUB)) == [
            (EvaluationStatus.UNKNOWN, MISSING_PROPERTIES)
        ]
        assert _statuses(rule.evaluate(_client(getter, []), SUB)) == [
            (EvaluationStatus.NOT_APPLICABLE, NO_RESOURCES_FOUND)
        ]
    # https_only comes from the app itself, so it is still judged.
    assert _statuses(az_func_001.evaluate(_client(getter, [listed]), SUB)) == [(EvaluationStatus.PASS, None)]


@pytest.mark.parametrize(
    ("rule", "field", "value"),
    [
        (az_func_001, "https_only", "false"),
        (az_func_001, "https_only", 0),
        (az_func_003, "ftps_state", "sometimes"),
        (az_func_003, "ftps_state", ""),
        (az_func_004, "remote_debugging_enabled", "true"),
        (az_func_004, "remote_debugging_enabled", 1),
        (az_func_005, "identity_type", "Banana"),
        (az_func_005, "identity_type", ""),
    ],
)
def test_function_malformed_value_is_unknown_not_a_verdict(rule, field, value):
    getter = "get_function_app_security_posture"
    evaluations = rule.evaluate(_client(getter, [_app(**{field: value})]), SUB)
    assert _statuses(evaluations) == [(EvaluationStatus.UNKNOWN, MISSING_PROPERTIES)]
    assert evaluations[0].finding is None
    assert rule.scan(_client(getter, [_app(**{field: value})]), SUB) == []


def test_function_recognized_enum_spellings_still_judged():
    getter = "get_function_app_security_posture"
    apps = [_app("a", ftps_state="AllAllowed"), _app("b", identity_type="SystemAssigned, UserAssigned")]
    assert _statuses(az_func_003.evaluate(_client(getter, apps), SUB)) == [
        (EvaluationStatus.FAIL, None),
        (EvaluationStatus.PASS, None),
    ]
    assert _statuses(az_func_005.evaluate(_client(getter, apps), SUB)) == [
        (EvaluationStatus.PASS, None),
        (EvaluationStatus.PASS, None),
    ]


def test_private_collection_failure_is_error_other_service_still_evaluated():
    getter = "get_private_endpoint_posture"
    posture = [_record("storage", "good"), {"service": "sql", "collection_failed": True}]
    assert _statuses(az_pe_002.evaluate(_client(getter, posture), SUB)) == [
        (EvaluationStatus.ERROR, INVENTORY_UNAVAILABLE)
    ]
    assert _statuses(az_pe_001.evaluate(_client(getter, posture), SUB)) == [(EvaluationStatus.PASS, None)]
    assert az_pe_002.scan(_client(getter, posture), SUB) == []


def test_private_partial_collection_keeps_records_and_reports_error():
    getter = "get_private_endpoint_posture"
    posture = [_record("sql", "good"), {"service": "sql", "collection_failed": True}]
    assert _statuses(az_pe_002.evaluate(_client(getter, posture), SUB)) == [
        (EvaluationStatus.ERROR, INVENTORY_UNAVAILABLE),
        (EvaluationStatus.PASS, None),
    ]
