"""Additions for issue #378: evaluate() paths for Cosmos, Cache and data link rules.

Apply by appending the data-protection tests to tests/test_rules_data_protection.py
and the data-link tests to tests/test_data_link_assurance.py, or keep as a new
test file. Imports below assume a standalone file.
"""

from enum import Enum
from types import SimpleNamespace

import scanner.rules.az_cache_001 as az_cache_001
import scanner.rules.az_cosmos_001 as az_cosmos_001
import scanner.rules.az_cosmos_002 as az_cosmos_002
from scanner.evaluation import (
    APPROVED_EXCEPTION,
    EVIDENCE_UNAVAILABLE,
    INTEGRATION_NOT_CONFIGURED,
    INVENTORY_UNAVAILABLE,
    MISSING_PROPERTIES,
    NO_RESOURCES_FOUND,
    POLICY_NOT_REQUIRED,
    EvaluationStatus,
)
from scanner.rules import az_dl_001, az_dl_002

SUB = "sub"


class _Client:
    """None inventory simulates a failed list call, as the real client reports it."""

    def __init__(self, cosmos=None, cache=None, ports=None):
        self._cosmos = cosmos
        self._cache = cache
        self._ports = ports

    def get_cosmos_accounts(self):
        return self._cosmos

    def get_managed_caches(self):
        return self._cache

    def get_express_route_ports(self):
        return self._ports


def _account(name, tags=None, **kwargs):
    values = {"id": f"/subscriptions/{SUB}/resources/{name}", "name": name, "tags": tags or {}}
    values.update(kwargs)
    return SimpleNamespace(**values)


def _statuses(evaluations):
    return [(e.status, e.reason_code) for e in evaluations]


# ── AZ-COSMOS-001 / 002 ──────────────────────────────────────────────────────


def test_cosmos_001_evaluate_paths():
    tag = {"oshield:cosmos-local-auth-disabled": "true"}
    failing = _account("bad", tags=tag, disable_local_auth=False)
    passing = _account("good", tags=tag, disable_local_auth=True)
    untagged = _account("untagged", disable_local_auth=False)
    exempt = _account("exempt", tags={**tag, "oshield:exception-approved": "true"}, disable_local_auth=False)
    unknown = _account("unknown", tags=tag, disable_local_auth=None)

    evaluations = az_cosmos_001.evaluate(_Client(cosmos=[failing, passing, untagged, exempt, unknown]), SUB)
    assert _statuses(evaluations) == [
        (EvaluationStatus.FAIL, None),
        (EvaluationStatus.PASS, None),
        (EvaluationStatus.NOT_APPLICABLE, POLICY_NOT_REQUIRED),
        (EvaluationStatus.NOT_APPLICABLE, APPROVED_EXCEPTION),
        (EvaluationStatus.UNKNOWN, MISSING_PROPERTIES),
    ]
    assert evaluations[0].finding["metadata"] == {"disable_local_auth": False}
    assert evaluations[1].evidence == {"disable_local_auth": True}
    assert az_cosmos_001.scan(_Client(cosmos=[failing, passing]), SUB) == [evaluations[0].finding]


def test_cosmos_002_evaluate_paths():
    tag = {"oshield:cosmos-public-access-disabled": "true"}
    failing = _account("bad", tags=tag, public_network_access="Enabled")
    passing = _account("good", tags=tag, public_network_access="Disabled")
    unknown = _account("unknown", tags=tag, public_network_access=None)

    evaluations = az_cosmos_002.evaluate(_Client(cosmos=[failing, passing, unknown]), SUB)
    assert _statuses(evaluations) == [
        (EvaluationStatus.FAIL, None),
        (EvaluationStatus.PASS, None),
        (EvaluationStatus.UNKNOWN, MISSING_PROPERTIES),
    ]
    assert evaluations[1].evidence == {"public_network_access": "Disabled"}

    # Only explicit disabled/enabled values are evidence; everything else is
    # UNKNOWN, never a false PASS ("none"/"false") or a false FAIL (garbage).
    class _Access(Enum):
        DISABLED = "Disabled"
        ENABLED = "Enabled"
        UNSET = None

    class _NumericAccess(Enum):
        ZERO = 0
        ONE = 1

    cases = [
        (False, EvaluationStatus.PASS),
        (_Access.DISABLED, EvaluationStatus.PASS),
        (" Disabled ", EvaluationStatus.PASS),
        (True, EvaluationStatus.FAIL),
        (_Access.ENABLED, EvaluationStatus.FAIL),
        (" ENABLED ", EvaluationStatus.FAIL),
        (None, EvaluationStatus.UNKNOWN),
        ("none", EvaluationStatus.UNKNOWN),
        ("None", EvaluationStatus.UNKNOWN),
        ("false", EvaluationStatus.UNKNOWN),
        ("", EvaluationStatus.UNKNOWN),
        ("garbage", EvaluationStatus.UNKNOWN),
        (123, EvaluationStatus.UNKNOWN),
        (_Access.UNSET, EvaluationStatus.UNKNOWN),
        # Bool trap: 0 == False and 1 == True, but neither is the bool
        # itself, so numeric values are unknown evidence, never PASS/FAIL.
        (0, EvaluationStatus.UNKNOWN),
        (1, EvaluationStatus.UNKNOWN),
        (0.0, EvaluationStatus.UNKNOWN),
        (1.0, EvaluationStatus.UNKNOWN),
        (_NumericAccess.ZERO, EvaluationStatus.UNKNOWN),
        (_NumericAccess.ONE, EvaluationStatus.UNKNOWN),
    ]
    accounts = [
        _account(f"case{i}", tags=tag, public_network_access=value) for i, (value, _expected) in enumerate(cases)
    ]
    results = az_cosmos_002.evaluate(_Client(cosmos=accounts), SUB)
    assert [e.status for e in results] == [expected for _value, expected in cases]


def test_cosmos_002_mixed_resources_keep_per_resource_status():
    tag = {"oshield:cosmos-public-access-disabled": "true"}
    disabled = _account("disabled", tags=tag, public_network_access="Disabled")
    enabled = _account("enabled", tags=tag, public_network_access="Enabled")
    unknown = _account("unknown", tags=tag, public_network_access=None)

    # No aggregation: each resource keeps its own status and id, so an
    # UNKNOWN neighbour neither hides a PASS nor softens a FAIL.
    results = az_cosmos_002.evaluate(_Client(cosmos=[disabled, unknown]), SUB)
    assert [(e.resource_id, e.status) for e in results] == [
        (disabled.id, EvaluationStatus.PASS),
        (unknown.id, EvaluationStatus.UNKNOWN),
    ]
    assert results[1].reason_code == MISSING_PROPERTIES
    assert results[1].finding is None

    results = az_cosmos_002.evaluate(_Client(cosmos=[enabled, unknown]), SUB)
    assert [(e.resource_id, e.status) for e in results] == [
        (enabled.id, EvaluationStatus.FAIL),
        (unknown.id, EvaluationStatus.UNKNOWN),
    ]
    assert results[0].finding["resource_id"] == enabled.id
    assert results[1].reason_code == MISSING_PROPERTIES
    assert results[1].finding is None


def test_cosmos_inventory_and_integration_paths():
    for rule in (az_cosmos_001, az_cosmos_002):
        failed = rule.evaluate(_Client(cosmos=None), SUB)
        assert _statuses(failed) == [(EvaluationStatus.ERROR, INVENTORY_UNAVAILABLE)]
        empty = rule.evaluate(_Client(cosmos=[]), SUB)
        assert _statuses(empty) == [(EvaluationStatus.NOT_APPLICABLE, NO_RESOURCES_FOUND)]
        missing = rule.evaluate(SimpleNamespace(), SUB)
        assert _statuses(missing) == [(EvaluationStatus.NOT_APPLICABLE, INTEGRATION_NOT_CONFIGURED)]
        assert rule.scan(_Client(cosmos=None), SUB) == []


# ── AZ-CACHE-001 ─────────────────────────────────────────────────────────────


def test_cache_001_evaluate_paths():
    tag = {"oshield:cache-private-tls-required": "true"}
    public = _account("public", tags=tag, public_network_access="Enabled", minimum_tls_version="1.2")
    weak_tls = _account("weak", tags=tag, public_network_access="Disabled", minimum_tls_version="1.0")
    passing = _account("good", tags=tag, public_network_access="Disabled", minimum_tls_version="1.2")
    untagged = _account("untagged", public_network_access="Enabled", minimum_tls_version="1.0")
    unknown = _account("unknown", tags=tag, public_network_access="Disabled", minimum_tls_version=None)
    blank_tls = _account("blank", tags=tag, public_network_access="Disabled", minimum_tls_version="")
    odd_tls = _account("odd", tags=tag, public_network_access="Disabled", minimum_tls_version="latest")
    # Public access alone still FAILs when TLS evidence is unrecognized.
    public_blank_tls = _account("pubblank", tags=tag, public_network_access="Enabled", minimum_tls_version="")
    # A confirmed violation stays FAIL even when the other value is missing.
    fail_despite_gap = _account("gap", tags=tag, public_network_access="Enabled", minimum_tls_version=None)

    evaluations = az_cache_001.evaluate(
        _Client(
            cache=[
                public,
                weak_tls,
                passing,
                untagged,
                unknown,
                fail_despite_gap,
                blank_tls,
                odd_tls,
                public_blank_tls,
            ]
        ),
        SUB,
    )
    assert _statuses(evaluations) == [
        (EvaluationStatus.FAIL, None),
        (EvaluationStatus.FAIL, None),
        (EvaluationStatus.PASS, None),
        (EvaluationStatus.NOT_APPLICABLE, POLICY_NOT_REQUIRED),
        (EvaluationStatus.UNKNOWN, MISSING_PROPERTIES),
        (EvaluationStatus.FAIL, None),
        (EvaluationStatus.UNKNOWN, MISSING_PROPERTIES),
        (EvaluationStatus.UNKNOWN, MISSING_PROPERTIES),
        (EvaluationStatus.FAIL, None),
    ]
    assert evaluations[2].evidence == {"public_network_access": "Disabled", "minimum_tls_version": "1.2"}

    # Unknown public-access values are UNKNOWN with secure TLS, but a
    # confirmed weak-TLS violation still FAILs despite the gap.
    class _Access(Enum):
        DISABLED = "Disabled"
        ENABLED = "Enabled"
        UNSET = None

    class _NumericAccess(Enum):
        ZERO = 0
        ONE = 1

    cases = [
        (False, "1.2", EvaluationStatus.PASS),
        (_Access.DISABLED, "1.2", EvaluationStatus.PASS),
        (" Disabled ", "1.2", EvaluationStatus.PASS),
        (True, "1.2", EvaluationStatus.FAIL),
        (_Access.ENABLED, "1.2", EvaluationStatus.FAIL),
        (" ENABLED ", "1.2", EvaluationStatus.FAIL),
        (None, "1.2", EvaluationStatus.UNKNOWN),
        ("none", "1.2", EvaluationStatus.UNKNOWN),
        ("None", "1.2", EvaluationStatus.UNKNOWN),
        ("false", "1.2", EvaluationStatus.UNKNOWN),
        ("", "1.2", EvaluationStatus.UNKNOWN),
        ("garbage", "1.2", EvaluationStatus.UNKNOWN),
        (123, "1.2", EvaluationStatus.UNKNOWN),
        (_Access.UNSET, "1.2", EvaluationStatus.UNKNOWN),
        # Bool trap: 0 == False and 1 == True, but neither is the bool
        # itself, so numeric values are unknown evidence, never PASS/FAIL.
        (0, "1.2", EvaluationStatus.UNKNOWN),
        (1, "1.2", EvaluationStatus.UNKNOWN),
        (0.0, "1.2", EvaluationStatus.UNKNOWN),
        (1.0, "1.2", EvaluationStatus.UNKNOWN),
        (_NumericAccess.ZERO, "1.2", EvaluationStatus.UNKNOWN),
        (_NumericAccess.ONE, "1.2", EvaluationStatus.UNKNOWN),
        ("none", "1.0", EvaluationStatus.FAIL),
        (None, "1.0", EvaluationStatus.FAIL),
    ]
    caches = [
        _account(f"case{i}", tags=tag, public_network_access=value, minimum_tls_version=tls)
        for i, (value, tls, _expected) in enumerate(cases)
    ]
    results = az_cache_001.evaluate(_Client(cache=caches), SUB)
    assert [e.status for e in results] == [expected for _value, _tls, expected in cases]


def test_cache_001_public_access_tls_matrix():
    tag = {"oshield:cache-private-tls-required": "true"}
    # Public access {Disabled, Enabled, unknown} x TLS {secure, weak,
    # unrecognized}. A confirmed violation FAILs even when the other value
    # is unknown; with no confirmed violation, unknown evidence is UNKNOWN.
    cases = [
        ("Disabled", "1.2", EvaluationStatus.PASS),
        ("Disabled", "1.0", EvaluationStatus.FAIL),
        ("Disabled", "latest", EvaluationStatus.UNKNOWN),
        ("Enabled", "1.2", EvaluationStatus.FAIL),
        ("Enabled", "1.0", EvaluationStatus.FAIL),
        ("Enabled", "latest", EvaluationStatus.FAIL),
        (None, "1.2", EvaluationStatus.UNKNOWN),
        (None, "1.0", EvaluationStatus.FAIL),
        (None, "latest", EvaluationStatus.UNKNOWN),
        # Blank TLS and "none" public access are the same unknown evidence.
        ("Disabled", "", EvaluationStatus.UNKNOWN),
        ("Enabled", "", EvaluationStatus.FAIL),
        ("none", "1.2", EvaluationStatus.UNKNOWN),
        ("none", "", EvaluationStatus.UNKNOWN),
    ]
    caches = [
        _account(f"matrix{i}", tags=tag, public_network_access=public, minimum_tls_version=tls)
        for i, (public, tls, _expected) in enumerate(cases)
    ]
    results = az_cache_001.evaluate(_Client(cache=caches), SUB)
    assert [e.status for e in results] == [expected for _public, _tls, expected in cases]
    for evaluation, (_public, _tls, expected) in zip(results, cases):
        if expected == EvaluationStatus.UNKNOWN:
            assert evaluation.reason_code == MISSING_PROPERTIES

    # The UNKNOWN reason names only the evidence that is actually missing.
    unknown_public_secure_tls = results[6]
    assert "public_network_access" in unknown_public_secure_tls.reason
    assert "minimum_tls_version" not in unknown_public_secure_tls.reason
    disabled_unrecognized_tls = results[2]
    assert "minimum_tls_version" in disabled_unrecognized_tls.reason
    assert "public_network_access" not in disabled_unrecognized_tls.reason
    both_unknown = results[8]
    assert "public_network_access" in both_unknown.reason
    assert "minimum_tls_version" in both_unknown.reason

    # Unknown public access with weak TLS FAILs on the TLS evidence alone:
    # the finding must not claim public access is enabled.
    unknown_public_weak_tls = results[7]
    assert unknown_public_weak_tls.finding["metadata"] == {
        "public_network_access": "None",
        "minimum_tls_version": "1.0",
    }
    assert "enabled" not in unknown_public_weak_tls.finding["description"].lower()
    assert unknown_public_weak_tls.evidence == {
        "public_network_access": "None",
        "minimum_tls_version": "1.0",
    }


def test_cache_001_mixed_resources_keep_per_resource_status():
    tag = {"oshield:cache-private-tls-required": "true"}
    disabled = _account("disabled", tags=tag, public_network_access="Disabled", minimum_tls_version="1.2")
    enabled = _account("enabled", tags=tag, public_network_access="Enabled", minimum_tls_version="1.2")
    unknown = _account("unknown", tags=tag, public_network_access=None, minimum_tls_version="1.2")

    # No aggregation: each resource keeps its own status and id, so an
    # UNKNOWN neighbour neither hides a PASS nor softens a FAIL.
    results = az_cache_001.evaluate(_Client(cache=[disabled, unknown]), SUB)
    assert [(e.resource_id, e.status) for e in results] == [
        (disabled.id, EvaluationStatus.PASS),
        (unknown.id, EvaluationStatus.UNKNOWN),
    ]
    assert results[1].reason_code == MISSING_PROPERTIES
    assert results[1].finding is None

    results = az_cache_001.evaluate(_Client(cache=[enabled, unknown]), SUB)
    assert [(e.resource_id, e.status) for e in results] == [
        (enabled.id, EvaluationStatus.FAIL),
        (unknown.id, EvaluationStatus.UNKNOWN),
    ]
    assert results[0].finding["resource_id"] == enabled.id
    assert results[1].reason_code == MISSING_PROPERTIES
    assert results[1].finding is None


def test_cache_inventory_and_integration_paths():
    assert _statuses(az_cache_001.evaluate(_Client(cache=None), SUB)) == [
        (EvaluationStatus.ERROR, INVENTORY_UNAVAILABLE)
    ]
    assert _statuses(az_cache_001.evaluate(_Client(cache=[]), SUB)) == [
        (EvaluationStatus.NOT_APPLICABLE, NO_RESOURCES_FOUND)
    ]
    assert _statuses(az_cache_001.evaluate(SimpleNamespace(), SUB)) == [
        (EvaluationStatus.NOT_APPLICABLE, INTEGRATION_NOT_CONFIGURED)
    ]


# ── AZ-DL-001 / 002 ──────────────────────────────────────────────────────────


def _link(cipher="GcmAesXpn256", state="Enabled"):
    config = None if cipher is None else SimpleNamespace(cipher=cipher)
    return SimpleNamespace(
        id="/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/expressRoutePorts/erd1/links/link1",
        name="link1",
        admin_state=state,
        mac_sec_config=config,
    )


def _port(link, bandwidth=100):
    return SimpleNamespace(
        id="/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/expressRoutePorts/erd1",
        name="erd1",
        bandwidth_in_gbps=bandwidth,
        links=[link] if link is not None else None,
    )


def test_dl_001_evaluate_paths():
    assert _statuses(az_dl_001.evaluate(_Client(ports=[_port(_link(cipher=None))]), SUB)) == [
        (EvaluationStatus.FAIL, None)
    ]
    passing = az_dl_001.evaluate(_Client(ports=[_port(_link())]), SUB)
    assert _statuses(passing) == [(EvaluationStatus.PASS, None)]
    assert passing[0].evidence == {"link_name": "link1", "macsec_configured": True}
    assert _statuses(az_dl_001.evaluate(_Client(ports=[_port(None)]), SUB)) == [
        (EvaluationStatus.UNKNOWN, EVIDENCE_UNAVAILABLE)
    ]
    assert _statuses(az_dl_001.evaluate(_Client(ports=[_port(_link(state="Disabled", cipher=None))]), SUB)) == [
        (EvaluationStatus.NOT_APPLICABLE, NO_RESOURCES_FOUND)
    ]
    assert _statuses(az_dl_001.evaluate(_Client(ports=None), SUB)) == [(EvaluationStatus.ERROR, INVENTORY_UNAVAILABLE)]
    assert _statuses(az_dl_001.evaluate(_Client(ports=[]), SUB)) == [
        (EvaluationStatus.NOT_APPLICABLE, NO_RESOURCES_FOUND)
    ]


def test_dl_002_evaluate_paths():
    assert _statuses(az_dl_002.evaluate(_Client(ports=[_port(_link(cipher="GcmAes256"))]), SUB)) == [
        (EvaluationStatus.FAIL, None)
    ]
    passing = az_dl_002.evaluate(_Client(ports=[_port(_link(cipher="GcmAesXpn128"), bandwidth=40)]), SUB)
    assert _statuses(passing) == [(EvaluationStatus.PASS, None)]
    assert passing[0].evidence["cipher"] == "GcmAesXpn128"
    # Out of scope: low speed, or no MACsec at all (AZ-DL-001 covers that).
    assert _statuses(az_dl_002.evaluate(_Client(ports=[_port(_link(cipher="GcmAes256"), bandwidth=10)]), SUB)) == [
        (EvaluationStatus.NOT_APPLICABLE, NO_RESOURCES_FOUND)
    ]
    assert _statuses(az_dl_002.evaluate(_Client(ports=[_port(_link(cipher=None))]), SUB)) == [
        (EvaluationStatus.NOT_APPLICABLE, NO_RESOURCES_FOUND)
    ]
    assert _statuses(az_dl_002.evaluate(_Client(ports=[_port(_link(), bandwidth=None)]), SUB)) == [
        (EvaluationStatus.UNKNOWN, MISSING_PROPERTIES)
    ]
    # Missing link inventory on a high-speed port is UNKNOWN, not NA.
    assert _statuses(az_dl_002.evaluate(_Client(ports=[_port(None)]), SUB)) == [
        (EvaluationStatus.UNKNOWN, MISSING_PROPERTIES)
    ]
    # MACsec configured but cipher blank/missing is UNKNOWN; known non-XPN FAILs above.
    for blank in ("", "  ", None):
        link = _link()
        link.mac_sec_config = SimpleNamespace(cipher=blank)
        assert _statuses(az_dl_002.evaluate(_Client(ports=[_port(link)]), SUB)) == [
            (EvaluationStatus.UNKNOWN, MISSING_PROPERTIES)
        ]
    assert _statuses(az_dl_002.evaluate(_Client(ports=None), SUB)) == [(EvaluationStatus.ERROR, INVENTORY_UNAVAILABLE)]
    assert _statuses(az_dl_002.evaluate(_Client(ports=[]), SUB)) == [
        (EvaluationStatus.NOT_APPLICABLE, NO_RESOURCES_FOUND)
    ]
