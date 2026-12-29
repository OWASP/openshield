"""Direct tests for AzureClient management-plane wrappers and failure states."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from scanner.azure_client import AzureClient


@pytest.fixture
def client():
    return AzureClient("sub-1", credential=MagicMock())


def test_parse_resource_id_handles_full_and_short_ids():
    full = "/subscriptions/s/resourceGroups/RG/providers/Microsoft.Web/sites/app"
    assert AzureClient.parse_resource_id(full) == {"resource_group": "RG", "name": "app"}
    assert AzureClient.parse_resource_id("app") == {"name": "app", "resource_group": ""}


@pytest.mark.parametrize(
    ("method", "patch_target", "operation"),
    [
        ("get_storage_accounts", "scanner.azure_client.StorageManagementClient", "storage_accounts.list"),
        (
            "get_network_security_groups",
            "scanner.azure_client.NetworkManagementClient",
            "network_security_groups.list_all",
        ),
        ("get_virtual_networks", "scanner.azure_client.NetworkManagementClient", "virtual_networks.list_all"),
        ("get_public_ip_addresses", "scanner.azure_client.NetworkManagementClient", "public_ip_addresses.list_all"),
        ("get_load_balancers", "scanner.azure_client.NetworkManagementClient", "load_balancers.list_all"),
        ("get_virtual_machines", "scanner.azure_client.ComputeManagementClient", "virtual_machines.list_all"),
        (
            "get_virtual_machine_scale_sets",
            "scanner.azure_client.ComputeManagementClient",
            "virtual_machine_scale_sets.list_all",
        ),
        ("get_postgresql_servers", "scanner.azure_client.PostgreSQLManagementClient", "servers.list"),
        ("get_sql_servers", "scanner.azure_client.SqlManagementClient", "servers.list"),
        ("get_key_vaults", "scanner.azure_client.KeyVaultManagementClient", "vaults.list_by_subscription"),
    ],
)
def test_list_wrappers_return_results_and_fail_closed(client, method, patch_target, operation):
    with patch(patch_target) as constructor:
        sdk = constructor.return_value
        target = sdk
        parts = operation.split(".")
        for part in parts[:-1]:
            target = getattr(target, part)
        call = getattr(target, parts[-1])
        call.return_value = [SimpleNamespace(name="one")]
        assert [item.name for item in getattr(client, method)()] == ["one"]

        call.side_effect = RuntimeError("Azure unavailable")
        assert getattr(client, method)() == []


@pytest.mark.parametrize(
    ("method", "patch_target", "operation"),
    [
        ("list_storage_accounts", "scanner.azure_client.StorageManagementClient", "storage_accounts.list"),
        ("list_key_vaults", "scanner.azure_client.KeyVaultManagementClient", "vaults.list_by_subscription"),
        ("list_sql_servers", "scanner.azure_client.SqlManagementClient", "servers.list"),
    ],
)
def test_fallible_list_wrappers_distinguish_empty_from_failure(client, method, patch_target, operation):
    """evaluate() relies on None meaning "the list call failed" and [] meaning
    "the subscription has none"; collapsing the two hides permission errors."""
    with patch(patch_target) as constructor:
        target = constructor.return_value
        parts = operation.split(".")
        for part in parts[:-1]:
            target = getattr(target, part)
        call = getattr(target, parts[-1])

        call.return_value = [SimpleNamespace(name="one")]
        assert [item.name for item in getattr(client, method)()] == ["one"]

        call.return_value = []
        assert getattr(client, method)() == []

        call.side_effect = RuntimeError("Azure unavailable")
        assert getattr(client, method)() is None


def test_single_resource_and_policy_wrappers(client):
    with patch("scanner.azure_client.NetworkManagementClient") as constructor:
        constructor.return_value.network_interfaces.get.return_value = SimpleNamespace(name="nic")
        assert client.get_network_interface("rg", "nic").name == "nic"
        constructor.return_value.network_interfaces.get.side_effect = RuntimeError("denied")
        assert client.get_network_interface("rg", "nic") is None

    subnet_id = "/subscriptions/s/resourceGroups/RG/providers/Microsoft.Network/virtualNetworks/vnet1/subnets/subnet1"
    with patch("scanner.azure_client.NetworkManagementClient") as constructor:
        constructor.return_value.subnets.get.return_value = SimpleNamespace(name="subnet1")
        result = client.get_subnet(subnet_id)
        assert result.name == "subnet1"
        constructor.return_value.subnets.get.assert_called_once_with("RG", "vnet1", "subnet1")
        assert client.get_subnet(subnet_id) is result
        constructor.return_value.subnets.get.assert_called_once_with("RG", "vnet1", "subnet1")

        failed_client = AzureClient("sub-1", credential=MagicMock())
        constructor.return_value.subnets.get.reset_mock()
        constructor.return_value.subnets.get.side_effect = RuntimeError("denied")
        assert failed_client.get_subnet(subnet_id) is None
        assert failed_client.get_subnet(subnet_id) is None
        constructor.return_value.subnets.get.assert_called_once_with("RG", "vnet1", "subnet1")

    assert client.get_subnet("") is None
    assert client.get_subnet("/not/a/valid/subnet/id") is None

    with patch("scanner.azure_client.SqlManagementClient") as constructor:
        policy = SimpleNamespace(state="Enabled")
        constructor.return_value.server_blob_auditing_policies.get.return_value = policy
        assert client.get_sql_server_auditing_policy("rg", "sql") is policy
        constructor.return_value.server_blob_auditing_policies.get.side_effect = RuntimeError("denied")
        assert client.get_sql_server_auditing_policy("rg", "sql") is None


def test_sql_server_entra_only_authentication_uses_child_resource(client):
    with patch("scanner.azure_client.SqlManagementClient") as constructor:
        get_authentication = constructor.return_value.server_azure_ad_only_authentications.get
        get_authentication.return_value = SimpleNamespace(azure_ad_only_authentication=True)
        assert client.get_sql_server_azure_ad_only_authentication("rg", "sql") is True
        get_authentication.assert_called_once_with("rg", "sql", "Default")
        get_authentication.side_effect = RuntimeError("denied")
        assert client.get_sql_server_azure_ad_only_authentication("rg", "sql") is None


def test_firewall_and_peering_wrappers(client):
    with patch("scanner.azure_client.NetworkManagementClient") as constructor:
        sdk = constructor.return_value
        sdk.azure_firewalls.list.return_value = [SimpleNamespace(name="fw")]
        sdk.azure_firewalls.list_all.return_value = [SimpleNamespace(name="fw-all")]
        sdk.virtual_network_peerings.list.return_value = [SimpleNamespace(name="peer")]

        assert client.get_azure_firewalls("rg")[0].name == "fw"
        assert client.get_all_azure_firewalls()[0].name == "fw-all"
        assert client.get_vnet_peerings("rg", "vnet")[0].name == "peer"

        sdk.azure_firewalls.list.side_effect = RuntimeError("denied")
        sdk.azure_firewalls.list_all.side_effect = RuntimeError("denied")
        sdk.virtual_network_peerings.list.side_effect = RuntimeError("denied")
        assert client.get_azure_firewalls("rg") == []
        assert client.get_all_azure_firewalls() is None
        assert client.get_vnet_peerings("rg", "vnet") == []


def _watcher(name, location, resource_group="NetworkWatcherRG"):
    return SimpleNamespace(
        id=f"/subscriptions/sub-1/resourceGroups/{resource_group}/providers/Microsoft.Network/networkWatchers/{name}",
        name=name,
        location=location,
    )


def test_get_flow_logs_merges_results_across_regions(client):
    with patch("scanner.azure_client.NetworkManagementClient") as constructor:
        sdk = constructor.return_value
        sdk.network_watchers.list_all.return_value = [
            _watcher("watcher-east", "East US"),
            _watcher("watcher-west", "West US"),
        ]
        sdk.flow_logs.list.side_effect = lambda rg, name: (
            [SimpleNamespace(target_resource_id="vnet-east", enabled=True)]
            if name == "watcher-east"
            else [SimpleNamespace(target_resource_id="vnet-west", enabled=False)]
        )

        result = client.get_flow_logs()

        assert set(result) == {"eastus", "westus"}
        assert result["eastus"][0].target_resource_id == "vnet-east"
        assert result["westus"][0].enabled is False


def test_get_flow_logs_top_level_failure_returns_empty_dict(client):
    """Failing to enumerate Network Watchers at all yields {} - every region
    is then indeterminate via .get(region) returning None, never a false pass."""
    with patch("scanner.azure_client.NetworkManagementClient") as constructor:
        constructor.return_value.network_watchers.list_all.side_effect = RuntimeError("denied")
        assert client.get_flow_logs() == {}


def test_get_flow_logs_partial_failure_preserves_other_regions(client):
    """One watcher's flow-log listing failing (403/429/etc) must not discard
    results already collected from a different, healthy region."""
    with patch("scanner.azure_client.NetworkManagementClient") as constructor:
        sdk = constructor.return_value
        sdk.network_watchers.list_all.return_value = [
            _watcher("watcher-ok", "East US"),
            _watcher("watcher-denied", "West US"),
        ]

        def flow_logs_list(rg, name):
            if name == "watcher-denied":
                raise RuntimeError("permission denied")
            return [SimpleNamespace(target_resource_id="vnet-east", enabled=True)]

        sdk.flow_logs.list.side_effect = flow_logs_list

        result = client.get_flow_logs()

        assert result["eastus"][0].target_resource_id == "vnet-east"
        assert result["westus"] is None


def test_vm_extensions_normalize_sdk_page_and_failure(client):
    with patch("scanner.azure_client.ComputeManagementClient") as constructor:
        constructor.return_value.virtual_machine_extensions.list.return_value = SimpleNamespace(
            value=[SimpleNamespace(name="agent")]
        )
        assert client.get_vm_extensions("rg", "vm")[0].name == "agent"
        constructor.return_value.virtual_machine_extensions.list.side_effect = RuntimeError("denied")
        assert client.get_vm_extensions("rg", "vm") is None


def test_private_endpoint_posture_one_service_failure_does_not_drop_others(client):
    """One resource type's API call failing (e.g. SQL RP not registered) must
    not discard records already collected for other resource types in the
    same call — only that service's records should be missing."""
    with (
        patch("scanner.azure_client.NetworkManagementClient") as network_ctor,
        patch("scanner.azure_client.StorageManagementClient") as storage_ctor,
        patch("scanner.azure_client.SqlManagementClient") as sql_ctor,
        patch("azure.mgmt.web.WebSiteManagementClient") as web_ctor,
        patch("azure.mgmt.postgresqlflexibleservers.PostgreSQLManagementClient") as pg_ctor,
        patch("azure.mgmt.recoveryservices.RecoveryServicesClient") as recovery_ctor,
    ):
        network_ctor.return_value.private_endpoints.list_by_subscription.return_value = []
        storage_ctor.return_value.storage_accounts.list.return_value = [
            SimpleNamespace(id="/sa1", name="sa1", public_network_access="Enabled")
        ]
        sql_ctor.return_value.servers.list.side_effect = RuntimeError("SQL RP not registered")
        web_ctor.return_value.web_apps.list.return_value = []
        pg_ctor.return_value.servers.list.return_value = []
        recovery_ctor.return_value.vaults.list_by_subscription_id.return_value = []

        records = client.get_private_endpoint_posture()

    assert records is not None
    assert [r["name"] for r in records if r["service"] == "storage"] == ["sa1"]
    # No SQL resource records, but the failure is tracked per service so the
    # SQL rule reports ERROR instead of NOT_APPLICABLE.
    assert [r for r in records if r["service"] == "sql"] == [{"service": "sql", "collection_failed": True}]


def test_private_endpoint_posture_one_web_app_failure_does_not_drop_others(client):
    """A failed configuration request for one Web App must not prevent later
    Web or Function Apps from contributing posture records."""
    with (
        patch("scanner.azure_client.NetworkManagementClient") as network_ctor,
        patch("scanner.azure_client.StorageManagementClient") as storage_ctor,
        patch("scanner.azure_client.SqlManagementClient") as sql_ctor,
        patch("azure.mgmt.web.WebSiteManagementClient") as web_ctor,
        patch("azure.mgmt.postgresqlflexibleservers.PostgreSQLManagementClient") as pg_ctor,
        patch("azure.mgmt.recoveryservices.RecoveryServicesClient") as recovery_ctor,
    ):
        network_ctor.return_value.private_endpoints.list_by_subscription.return_value = []
        storage_ctor.return_value.storage_accounts.list.return_value = []
        sql_ctor.return_value.servers.list.return_value = []
        pg_ctor.return_value.servers.list.return_value = []
        recovery_ctor.return_value.vaults.list_by_subscription_id.return_value = []
        bad_app = SimpleNamespace(id="/apps/bad", name="bad", public_network_access="Enabled")
        good_app = SimpleNamespace(id="/apps/good", name="good", public_network_access="Enabled")
        web_ctor.return_value.web_apps.list.return_value = [bad_app, good_app]

        def get_configuration(resource_group, name):
            if name == "bad":
                raise RuntimeError("configuration unavailable")
            return SimpleNamespace(public_network_access="Enabled")

        web_ctor.return_value.web_apps.get_configuration.side_effect = get_configuration

        records = client.get_private_endpoint_posture()

    assert records is not None
    # The failed app is retained with unknown public access (UNKNOWN
    # downstream), never dropped and never judged on its own value alone.
    assert [(record["service"], record["name"], record["public_network_access"]) for record in records] == [
        ("web", "bad", None),
        ("web", "good", "Enabled"),
    ]


def _private_endpoint_records(client, endpoints, web_apps, get_configuration=None):
    with (
        patch("scanner.azure_client.NetworkManagementClient") as network_ctor,
        patch("scanner.azure_client.StorageManagementClient") as storage_ctor,
        patch("scanner.azure_client.SqlManagementClient") as sql_ctor,
        patch("azure.mgmt.web.WebSiteManagementClient") as web_ctor,
        patch("azure.mgmt.postgresqlflexibleservers.PostgreSQLManagementClient") as pg_ctor,
        patch("azure.mgmt.recoveryservices.RecoveryServicesClient") as recovery_ctor,
    ):
        network_ctor.return_value.private_endpoints.list_by_subscription.return_value = endpoints
        storage_ctor.return_value.storage_accounts.list.return_value = []
        sql_ctor.return_value.servers.list.return_value = []
        pg_ctor.return_value.servers.list.return_value = []
        recovery_ctor.return_value.vaults.list_by_subscription_id.return_value = []
        web_ctor.return_value.web_apps.list.return_value = web_apps
        if get_configuration is not None:
            web_ctor.return_value.web_apps.get_configuration.side_effect = get_configuration
        return client.get_private_endpoint_posture()


def test_private_endpoint_posture_sole_bad_web_app_is_retained_unknown(client):
    """The only Web App failing its config lookup must still produce a web
    record, so AZ-PE-004 reads UNKNOWN instead of NOT_APPLICABLE."""
    from scanner.evaluation import EvaluationStatus
    from scanner.rules import az_pe_004

    bad_app = SimpleNamespace(id="/apps/bad", name="bad", public_network_access="Disabled")

    def get_configuration(resource_group, name):
        raise RuntimeError("configuration unavailable")

    records = _private_endpoint_records(client, [], [bad_app], get_configuration)
    assert records is not None
    web_records = [r for r in records if r["service"] == "web"]
    assert [(r["name"], r["public_network_access"]) for r in web_records] == [("bad", None)]

    posture_client = SimpleNamespace(get_private_endpoint_posture=lambda: records)
    evaluations = az_pe_004.evaluate(posture_client, "sub-1")
    assert [e.status for e in evaluations] == [EvaluationStatus.UNKNOWN]


def test_private_endpoint_posture_records_approved_and_pending_connections(client):
    """Approved connections are recorded (AZ-PE-006 PASS), pending ones stay
    recorded (FAIL), and approved groups still reach the target record."""
    from scanner.evaluation import EvaluationStatus
    from scanner.rules import az_pe_006

    def connection(status, target="/apps/good"):
        return SimpleNamespace(
            private_link_service_id=target,
            private_link_service_connection_state=SimpleNamespace(status=status),
            group_ids=["sites"],
        )

    endpoint = SimpleNamespace(
        id="/pe/one",
        name="one",
        private_link_service_connections=[connection("Approved"), connection("Pending", target="/apps/other")],
        manual_private_link_service_connections=[],
    )
    records = _private_endpoint_records(client, [endpoint], [])
    assert records is not None
    connections = [r for r in records if r["service"] == "connection"]
    assert [r["status"] for r in connections] == ["Approved", "Pending"]

    posture_client = SimpleNamespace(get_private_endpoint_posture=lambda: records)
    evaluations = az_pe_006.evaluate(posture_client, "sub-1")
    assert [e.status for e in evaluations] == [EvaluationStatus.PASS, EvaluationStatus.FAIL]

    # Only-approved subscription: PASS, not NOT_APPLICABLE.
    approved_only = [r for r in records if r.get("status") == "Approved"]
    only_client = SimpleNamespace(get_private_endpoint_posture=lambda: approved_only)
    assert [e.status for e in az_pe_006.evaluate(only_client, "sub-1")] == [EvaluationStatus.PASS]


@pytest.mark.parametrize(
    ("good_public", "expected"),
    [("Disabled", "PASS"), ("Enabled", "FAIL")],
)
def test_private_endpoint_posture_mixed_web_apps_bad_config_stays_unknown(client, good_public, expected):
    """A failed Web App beside a healthy one is UNKNOWN, never dropped and
    never judged on the healthy app's public-access state."""
    from scanner.evaluation import EvaluationStatus
    from scanner.rules import az_pe_004

    bad_app = SimpleNamespace(id="/apps/bad", name="bad", public_network_access="Disabled")
    good_app = SimpleNamespace(id="/apps/good", name="good", public_network_access=good_public)

    def get_configuration(resource_group, name):
        if name == "bad":
            raise RuntimeError("configuration unavailable")
        return SimpleNamespace(public_network_access=good_public)

    records = _private_endpoint_records(client, [], [bad_app, good_app], get_configuration)
    posture_client = SimpleNamespace(get_private_endpoint_posture=lambda: records)
    evaluations = az_pe_004.evaluate(posture_client, "sub-1")
    assert [e.status for e in evaluations] == [EvaluationStatus.UNKNOWN, getattr(EvaluationStatus, expected)]


def _connection_records(statuses, target="/apps/good"):
    from enum import Enum

    class _Status(Enum):
        APPROVED = "Approved"

    def connection(status):
        return SimpleNamespace(
            private_link_service_id=target,
            private_link_service_connection_state=SimpleNamespace(
                status=_Status.APPROVED if status == "enum-approved" else status
            ),
            group_ids=["sites"],
        )

    endpoint = SimpleNamespace(
        id="/pe/one",
        name="one",
        private_link_service_connections=[connection(status) for status in statuses],
        manual_private_link_service_connections=[],
    )
    fresh = AzureClient("sub-1", credential=MagicMock())
    records = _private_endpoint_records(fresh, [endpoint], [])
    assert records is not None
    return [r for r in records if r["service"] == "connection"]


def _connection_statuses(records):
    from scanner.rules import az_pe_006

    posture_client = SimpleNamespace(get_private_endpoint_posture=lambda: records)
    return [e.status for e in az_pe_006.evaluate(posture_client, "sub-1")]


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        (["Approved", "Pending"], ["PASS", "FAIL"]),
        (["Approved", "Approved"], ["PASS", "PASS"]),
    ],
)
def test_private_endpoint_posture_duplicate_connections_get_unique_ids(statuses, expected):
    """Several connections on one endpoint are separate records with unique
    ids, so neither evaluation nor finding dedup can collapse them."""
    from scanner.evaluation import EvaluationStatus

    connections = _connection_records(statuses)
    assert len(connections) == 2
    assert [r["id"] for r in connections] == ["/pe/one#connection-0", "/pe/one#connection-1"]
    assert _connection_statuses(connections) == [getattr(EvaluationStatus, name) for name in expected]


@pytest.mark.parametrize(
    ("statuses", "target", "expected"),
    [
        (["Provisioning"], "/apps/good", ["UNKNOWN"]),
        (["Approved", "Provisioning"], "/apps/good", ["PASS", "UNKNOWN"]),
        (["Approved", None], "/apps/good", ["PASS", "UNKNOWN"]),
        (["Removed"], "/apps/good", ["FAIL"]),
        (["Failed"], "/apps/good", ["UNKNOWN"]),
        (["approved"], "/apps/good", ["PASS"]),
        ([" Approved "], "/apps/good", ["PASS"]),
        (["enum-approved"], "/apps/good", ["PASS"]),
        ([123], "/apps/good", ["UNKNOWN"]),
        (["Provisioning"], "", ["UNKNOWN"]),
        (["Approved"], None, ["PASS"]),
    ],
)
def test_private_endpoint_posture_records_every_connection_status(statuses, target, expected):
    """No connection is dropped for its status or a missing target: unknown
    states stay UNKNOWN for AZ-PE-006 instead of reading NOT_APPLICABLE."""
    from scanner.evaluation import EvaluationStatus

    connections = _connection_records(statuses, target=target)
    assert len(connections) == len(statuses)
    assert _connection_statuses(connections) == [getattr(EvaluationStatus, name) for name in expected]


def _endpoint(connection_lists, endpoint_id="/pe/one", name="one"):
    standard, manual = connection_lists
    return SimpleNamespace(
        id=endpoint_id,
        name=name,
        private_link_service_connections=standard,
        manual_private_link_service_connections=manual,
    )


def _raw_connection(status="Approved", **fields):
    return SimpleNamespace(
        private_link_service_connection_state=SimpleNamespace(status=status),
        group_ids=["sites"],
        **fields,
    )


def test_private_endpoint_posture_targetless_approved_passes_and_empty_lists_record_nothing(client):
    """Gemini round-2 condition: a connection with no
    private_link_service_id attribute at all still records its Approved
    status and evaluates PASS in AZ-PE-006; empty/None connection lists
    produce no synthetic UNKNOWN records."""
    from scanner.evaluation import EvaluationStatus

    targetless = _raw_connection("Approved")  # no private_link_service_id attr
    records = _private_endpoint_records(client, [_endpoint(([targetless], []))], [])
    connections = [r for r in records if r["service"] == "connection"]
    assert [(r["status"], r["id"]) for r in connections] == [("Approved", "/pe/one#connection-0")]
    assert _connection_statuses(connections) == [EvaluationStatus.PASS]

    fresh = AzureClient("sub-1", credential=MagicMock())
    empty = _private_endpoint_records(
        fresh,
        [_endpoint((None, None)), _endpoint(([], []), endpoint_id="/pe/two", name="two")],
        [],
    )
    assert [r for r in empty if r["service"] == "connection"] == []


def test_private_endpoint_posture_standard_and_manual_connections_never_collide(client):
    """Fallback index runs across both lists, and named manual connections
    use the manualPrivateLinkServiceConnections segment."""
    nameless = [_raw_connection("Approved"), _raw_connection("Pending")]
    records = _private_endpoint_records(client, [_endpoint(([nameless[0]], [nameless[1]]))], [])
    connections = [r for r in records if r["service"] == "connection"]
    assert [r["id"] for r in connections] == ["/pe/one#connection-0", "/pe/one#connection-1"]

    named = [_raw_connection("Approved", name="same"), _raw_connection("Approved", name="same")]
    fresh = AzureClient("sub-1", credential=MagicMock())
    records = _private_endpoint_records(fresh, [_endpoint(([named[0]], [named[1]]))], [])
    connections = [r for r in records if r["service"] == "connection"]
    assert [r["id"] for r in connections] == [
        "/pe/one/privateLinkServiceConnections/same",
        "/pe/one/manualPrivateLinkServiceConnections/same",
    ]


def test_private_endpoint_posture_missing_endpoint_id_and_whitespace_fields(client):
    """endpoint.id None must not mint "None#connection-0" ids that collide
    across endpoints; whitespace-only connection id/name count as missing."""
    endpoints = [
        _endpoint(([_raw_connection("Approved", id="  ", name=" ")], []), endpoint_id=None, name="one"),
        _endpoint(([_raw_connection("Pending")], []), endpoint_id=None, name="one"),
    ]
    records = _private_endpoint_records(client, endpoints, [])
    connections = [r for r in records if r["service"] == "connection"]
    assert [r["id"] for r in connections] == [
        "private-endpoint-0#connection-0",
        "private-endpoint-1#connection-0",
    ]
    assert connections[0]["name"] == "one"


@pytest.mark.parametrize("status", [0, 1, 123, False])
def test_private_endpoint_posture_non_string_status_is_unknown(status):
    """Non-string statuses record as None and evaluate UNKNOWN, no crash."""
    from scanner.evaluation import EvaluationStatus

    connections = _connection_records([status])
    assert [r["status"] for r in connections] == [None]
    assert _connection_statuses(connections) == [EvaluationStatus.UNKNOWN]


def test_function_app_security_posture_one_app_failure_does_not_drop_others(client):
    """A single Function App's get_configuration() call failing (e.g. the app
    is stopped) must not discard posture data already collected for other
    Function Apps, nor drop the failed app itself: it stays listed with its
    identity and https_only, configuration fields None (UNKNOWN downstream),
    so an inventory holding it never reads as empty."""
    with patch("azure.mgmt.web.WebSiteManagementClient") as web_ctor:
        good_app = SimpleNamespace(id="/apps/good", name="good", kind="functionapp", https_only=True, identity=None)
        bad_app = SimpleNamespace(id="/apps/bad", name="bad", kind="functionapp", https_only=True, identity=None)
        web_ctor.return_value.web_apps.list.return_value = [good_app, bad_app]

        def get_configuration(resource_group, name):
            if name == "bad":
                raise RuntimeError("app is stopped")
            return SimpleNamespace(min_tls_version="1.2", ftps_state="Disabled", remote_debugging_enabled=False)

        web_ctor.return_value.web_apps.get_configuration.side_effect = get_configuration

        result = client.get_function_app_security_posture()

    assert result is not None
    by_name = {app["name"]: app for app in result}
    assert set(by_name) == {"good", "bad"}
    assert by_name["good"]["min_tls_version"] == "1.2"
    assert by_name["bad"]["id"] == "/apps/bad"
    assert by_name["bad"]["https_only"] is True
    assert by_name["bad"]["min_tls_version"] is None
    assert by_name["bad"]["ftps_state"] is None
    assert by_name["bad"]["remote_debugging_enabled"] is None


def test_get_vm_patch_status_returns_summary_and_fails_closed(client):
    with patch("scanner.azure_client.ComputeManagementClient") as constructor:
        summary = SimpleNamespace(status="Succeeded", critical_and_security_patch_count=2)
        constructor.return_value.virtual_machines.instance_view.return_value = SimpleNamespace(
            patch_status=SimpleNamespace(available_patch_summary=summary)
        )
        assert client.get_vm_patch_status("rg", "vm") is summary

        constructor.return_value.virtual_machines.instance_view.side_effect = RuntimeError("denied")
        assert client.get_vm_patch_status("rg", "vm") is None


def test_get_vm_patch_status_missing_patch_status_returns_none(client):
    with patch("scanner.azure_client.ComputeManagementClient") as constructor:
        constructor.return_value.virtual_machines.instance_view.return_value = SimpleNamespace(patch_status=None)
        assert client.get_vm_patch_status("rg", "vm") is None


def test_get_security_assessments_returns_results_and_caches(client):
    with patch("azure.mgmt.security.SecurityCenter") as constructor:
        constructor.return_value.assessments.list.return_value = [SimpleNamespace(display_name="a")]
        result = client.get_security_assessments()
        assert result is not None
        assert [a.display_name for a in result] == ["a"]

        # cached: second call must not hit the SDK again
        constructor.return_value.assessments.list.side_effect = RuntimeError("should not be called")
        assert [a.display_name for a in client.get_security_assessments()] == ["a"]


def test_get_security_assessments_failure_returns_none(client):
    with patch("azure.mgmt.security.SecurityCenter") as constructor:
        constructor.return_value.assessments.list.side_effect = RuntimeError("denied")
        assert client.get_security_assessments() is None


def test_patch_summary_and_assessment_real_sdk_models_have_expected_fields():
    """SDK-shape guard: az_cmp_004/az_cmp_003 read attributes (status,
    critical_and_security_patch_count, resource_details.id, display_name,
    status.code) off real SDK models. This fails loudly if a future SDK bump
    ever renames or drops one of them, instead of the rule silently treating
    every VM as having no real evidence (the exact class of bug fixed for
    AZ-CMP-002's ManagedDiskParameters)."""
    from azure.mgmt.compute.models import AvailablePatchSummary
    from azure.mgmt.security.v2021_06_01.models import AzureResourceDetails, SecurityAssessmentResponse

    assert "critical_and_security_patch_count" in AvailablePatchSummary._attribute_map
    assert "status" in AvailablePatchSummary._attribute_map
    assert "other_patch_count" in AvailablePatchSummary._attribute_map

    assert "resource_details" in SecurityAssessmentResponse._attribute_map
    assert "display_name" in SecurityAssessmentResponse._attribute_map
    assert "status" in SecurityAssessmentResponse._attribute_map
    assert "id" in AzureResourceDetails._attribute_map


def test_get_container_registries_returns_results_and_caches(client):
    with patch("azure.mgmt.containerregistry.ContainerRegistryManagementClient") as constructor:
        constructor.return_value.registries.list.return_value = [SimpleNamespace(name="acr1")]
        result = client.get_container_registries()
        assert result is not None
        assert [r.name for r in result] == ["acr1"]

        # cached: second call must not hit the SDK again
        constructor.return_value.registries.list.side_effect = RuntimeError("should not be called")
        assert [r.name for r in client.get_container_registries()] == ["acr1"]


def test_get_container_registries_failure_returns_none(client):
    with patch("azure.mgmt.containerregistry.ContainerRegistryManagementClient") as constructor:
        constructor.return_value.registries.list.side_effect = RuntimeError("denied")
        assert client.get_container_registries() is None


def test_get_blob_containers_and_service_properties(client):
    with patch("scanner.azure_client.StorageManagementClient") as constructor:
        constructor.return_value.blob_containers.list.return_value = [SimpleNamespace(name="tfstate")]
        result = client.get_blob_containers("rg", "sa1")
        assert result is not None
        assert result[0].name == "tfstate"

        constructor.return_value.blob_containers.list.side_effect = RuntimeError("denied")
        assert client.get_blob_containers("rg", "sa1") is None

        constructor.return_value.blob_services.get_service_properties.return_value = SimpleNamespace(
            is_versioning_enabled=True
        )
        props = client.get_blob_service_properties("rg", "sa1")
        assert props.is_versioning_enabled is True

        constructor.return_value.blob_services.get_service_properties.side_effect = RuntimeError("denied")
        assert client.get_blob_service_properties("rg", "sa1") is None


def test_devops_client_not_built_without_env_vars(monkeypatch):
    monkeypatch.delenv("AZURE_DEVOPS_ORG_URL", raising=False)
    monkeypatch.delenv("AZURE_DEVOPS_PROJECT", raising=False)
    from scanner.azure_client import AzureClient

    fresh_client = AzureClient("sub-1", credential=MagicMock())
    assert fresh_client.devops_client is None


def test_devops_client_built_when_env_vars_present(monkeypatch):
    monkeypatch.setenv("AZURE_DEVOPS_ORG_URL", "https://dev.azure.com/test-org")
    monkeypatch.setenv("AZURE_DEVOPS_PROJECT", "test-project")
    from scanner.azure_client import AzureClient
    from scanner.devops_client import DevOpsClient

    fresh_client = AzureClient("sub-1", credential=MagicMock())
    assert isinstance(fresh_client.devops_client, DevOpsClient)
    assert fresh_client.devops_client.organization_url == "https://dev.azure.com/test-org"
    assert fresh_client.devops_client.project == "test-project"


def test_function_app_without_id_does_not_discard_inventory(client):
    """A listed app lacking id/name attributes stays in the inventory with
    id None (missing_resource_id downstream); the valid app beside it is
    still collected and evaluated."""
    from unittest.mock import MagicMock as _MagicMock

    from scanner.evaluation import MISSING_PROPERTIES, EvaluationStatus
    from scanner.rules import az_func_001

    with patch("azure.mgmt.web.WebSiteManagementClient") as web_ctor:
        unidentified = SimpleNamespace(kind="functionapp", https_only=True, identity=None)
        good_app = SimpleNamespace(id="/apps/good", name="good", kind="functionapp", https_only=True, identity=None)
        web_ctor.return_value.web_apps.list.return_value = [unidentified, good_app]
        web_ctor.return_value.web_apps.get_configuration.return_value = SimpleNamespace(
            min_tls_version="1.2", ftps_state="Disabled", remote_debugging_enabled=False
        )

        result = client.get_function_app_security_posture()

    assert result is not None
    assert len(result) == 2
    assert result[0]["id"] is None
    assert result[0]["name"] is None
    assert result[1]["id"] == "/apps/good"

    rule_client = _MagicMock()
    rule_client.get_function_app_security_posture.return_value = result
    evaluations = az_func_001.evaluate(rule_client, "sub-1")
    assert [(e.status, e.reason_code) for e in evaluations] == [
        (EvaluationStatus.UNKNOWN, MISSING_PROPERTIES),
        (EvaluationStatus.PASS, None),
    ]
