"""Additions for issue #378: evaluate() paths for Cosmos, Cache and data link rules.

Apply by appending the data-protection tests to tests/test_rules_data_protection.py
and the data-link tests to tests/test_data_link_assurance.py, or keep as a new
test file. Imports below assume a standalone file.
"""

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
