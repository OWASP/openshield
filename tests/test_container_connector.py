"""The Azure container connector against faked SDK responses. No network."""

from types import SimpleNamespace

import pytest
from azure.core.exceptions import HttpResponseError, ResourceNotFoundError, ServiceResponseError

from scanner import container_connector as connector

ACCOUNT = (
    "/subscriptions/aaaaaaaa-0000-4000-8000-000000000001/resourceGroups/rg"
    "/providers/Microsoft.Storage/storageAccounts/stlogs"
)
CONTAINER = f"{ACCOUNT}/blobServices/default/containers/app-logs"
REF = connector.parse_container_id(CONTAINER)


class Credential:
    def get_token(self, *_args, **_kwargs):
        raise AssertionError("no token should be requested")


def http_error(status, headers=None):
    error = HttpResponseError(message="provider said no")
    error.status_code = status
    error.response = SimpleNamespace(status_code=status, headers=headers or {})
    return error


def raising(error):
    def call(*_args, **_kwargs):
        raise error

    return call


@pytest.mark.parametrize(
    "resource_id",
    [
        ACCOUNT,
        f"{CONTAINER}/extra",
        f"{CONTAINER}?x=1",
        CONTAINER.replace("app-logs", "app--logs"),
        CONTAINER.replace("app-logs", "a" * 64),
        CONTAINER.replace("app-logs", "../other"),
        CONTAINER + "\n/x",
        "",
        None,
    ],
)
def test_only_one_exact_container_can_be_named(resource_id):
    with pytest.raises(ValueError):
        connector.parse_container_id(resource_id)


def test_container_ids_are_stored_in_one_form():
    assert connector.parse_container_id(CONTAINER.replace("app-logs", "APP-LOGS")).resource_id == CONTAINER


@pytest.mark.parametrize(
    "error, code, transient, retry_after",
    [
        (http_error(403), "permission_denied", False, None),
        (http_error(429, {"Retry-After": "17"}), "rate_limited", True, 17),
        (http_error(503), "provider_unavailable", True, None),
        (http_error(400), "unsupported", False, None),
        (ResourceNotFoundError("gone"), "not_found", False, None),
        (ServiceResponseError("timed out"), "provider_unavailable", True, None),
    ],
)
def test_read_failures_say_what_happened(error, code, transient, retry_after):
    reader = connector.AzureContainerReader(REF, Credential())
    reader._storage = SimpleNamespace(blob_containers=SimpleNamespace(get=raising(error)))
    with pytest.raises(connector.ReadFailed) as failure:
        reader.read_container()
    assert (failure.value.code, failure.value.transient, failure.value.retry_after) == (code, transient, retry_after)


def test_the_write_changes_one_property_on_one_container():
    calls = []
    writer = connector.AzureContainerWriter(REF, Credential())
    operations = writer._storage.blob_containers
    writer._storage = SimpleNamespace(
        blob_containers=SimpleNamespace(models=operations.models, update=lambda *args: calls.append(args))
    )
    writer.set_private()
    [(group, account, container, body)] = calls
    assert (group, account, container) == ("rg", "stlogs", "app-logs")
    assert body.serialize() == {"properties": {"publicAccess": "None"}}


@pytest.mark.parametrize(
    "error, expected",
    [
        (http_error(403), connector.WriteRejected),
        (http_error(409), connector.WriteRejected),
        (http_error(429), connector.WriteRejected),
        (http_error(408), connector.WriteUncertain),
        (http_error(500), connector.WriteUncertain),
        (ServiceResponseError("connection lost"), connector.WriteUncertain),
    ],
)
def test_a_lost_answer_is_never_reported_as_a_refusal(error, expected):
    writer = connector.AzureContainerWriter(REF, Credential())
    operations = writer._storage.blob_containers
    writer._storage = SimpleNamespace(blob_containers=SimpleNamespace(models=operations.models, update=raising(error)))
    with pytest.raises(expected):
        writer.set_private()


def test_the_sdk_does_not_retry_behind_the_recorded_attempts():
    for client in (
        connector.AzureContainerReader(REF, Credential()),
        connector.AzureContainerWriter(REF, Credential()),
    ):
        assert client._storage._config.retry_policy.total_retries == 0


def test_changes_never_use_the_scanner_identity(monkeypatch):
    monkeypatch.delenv("OPENSHIELD_REMEDIATION_CLIENT_ID", raising=False)
    monkeypatch.setenv("AZURE_CLIENT_ID", "scanner")
    monkeypatch.setenv("OPENSHIELD_APPLY_CHANGES", "true")
    assert not connector.apply_enabled()
    with pytest.raises(connector.WriteRejected, match="apply_disabled"):
        connector.AzureContainerWriter(REF)


@pytest.mark.parametrize(
    "level, status", [("None", "PASS"), ("Blob", "FAIL"), ("Container", "FAIL"), (None, "UNKNOWN"), ("New", "UNKNOWN")]
)
def test_the_check_only_passes_on_a_reported_private_level(level, status):
    assert connector.judge_container({"public_access": level})["status"] == status


def test_the_proposal_states_what_is_not_known():
    container = {"public_access": "Container", "etag": '"1"'}
    proposal = connector.build_proposal(REF, container, None, None)
    assert proposal["precondition"] == {"public_access": "Container", "etag": '"1"'}
    assert proposal["target"]["resource_id"] == CONTAINER
    assert "No owner is recorded." in proposal["unknowns"]
    assert any("could not be determined" in line for line in proposal["unknowns"])
    assert "could not be read" in proposal["impact"][-1]
    assert proposal["manual_command"].endswith("--name app-logs --public-access off")
    blocked = connector.build_proposal(REF, container, {"allow_blob_public_access": False}, None)
    assert "has no effect today" in blocked["impact"][-1]
