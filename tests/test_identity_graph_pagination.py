"""Offline identity pagination regressions."""

import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
import requests

from scanner.rules import az_idn_004, az_idn_005
from scanner.rules._identity_common import graph_collection

BASE = "https://graph.microsoft.com/v1.0/roleManagement/directory/"
ROLE = {"id": "admin-role", "displayName": "Global Administrator"}
ASSIGNMENT = {"id": "assignment", "roleDefinitionId": "admin-role", "principalId": "guest"}
GUEST_URL = "https://graph.microsoft.com/v1.0/users/guest?$select=id,displayName,userPrincipalName,userType"


class PaginationRegression(unittest.TestCase):
    def run_rule(self, rule, pages):
        client = SimpleNamespace(credential=SimpleNamespace(get_token=lambda _: SimpleNamespace(token="fake")))

        def get(url, **kwargs):
            if url not in pages:
                raise AssertionError(f"Unexpected request: {url}")
            return Mock(status_code=200, json=lambda: pages[url], raise_for_status=lambda: None)

        with patch("requests.get", side_effect=get):
            return rule.scan(client, "00000000-0000-0000-0000-000000000001")

    def guest_pages(self):
        return {
            BASE + "roleDefinitions": {"value": [ROLE]},
            BASE + "roleAssignments": {"value": [ASSIGNMENT]},
            GUEST_URL: {"id": "guest", "displayName": "Guest Admin", "userType": "Guest"},
        }

    def test_single_page_guest_is_detected_control(self):
        self.assertEqual(len(self.run_rule(az_idn_005, self.guest_pages())), 1)

    def test_guest_assignment_on_second_page_is_detected(self):
        pages = self.guest_pages()
        next_url = BASE + "roleAssignments?$skiptoken=second"
        pages[next_url] = pages[BASE + "roleAssignments"]
        pages[BASE + "roleAssignments"] = {
            "value": [{"id": "unrelated", "roleDefinitionId": "other", "principalId": "member"}],
            "@odata.nextLink": next_url,
        }
        self.assertEqual(len(self.run_rule(az_idn_005, pages)), 1)

    def test_privileged_role_on_second_page_is_detected(self):
        pages = self.guest_pages()
        next_url = BASE + "roleDefinitions?$skiptoken=second"
        pages[next_url] = pages[BASE + "roleDefinitions"]
        pages[BASE + "roleDefinitions"] = {
            "value": [{"id": "other", "displayName": "Unrelated Role"}],
            "@odata.nextLink": next_url,
        }
        self.assertEqual(len(self.run_rule(az_idn_005, pages)), 1)

    def test_pim_schedule_on_second_page_prevents_false_finding(self):
        next_url = BASE + "roleEligibilitySchedules?$skiptoken=second"
        pages = {
            BASE + "roleDefinitions": {"value": [ROLE]},
            BASE + "roleEligibilitySchedules": {
                "value": [{"roleDefinitionId": "other"}],
                "@odata.nextLink": next_url,
            },
            next_url: {"value": [{"roleDefinitionId": "admin-role"}]},
        }
        self.assertEqual(self.run_rule(az_idn_004, pages), [])


@pytest.mark.parametrize("rule", [az_idn_004, az_idn_005])
@pytest.mark.parametrize("collection", ["roleDefinitions", "dependent"])
@pytest.mark.parametrize("failure", [403, 429, "timeout", "malformed"])
def test_later_page_failure_marks_rule_failed(monkeypatch, mock_azure, subscription_id, rule, collection, failure):
    """A valid first page cannot hide failed collection in the engine result."""
    import scanner.engine as engine_mod

    dependent = "roleEligibilitySchedules" if rule is az_idn_004 else "roleAssignments"
    target = "roleDefinitions" if collection == "roleDefinitions" else dependent
    next_url = BASE + target + "?$skiptoken=second"
    pages = {
        BASE + "roleDefinitions": {"value": [ROLE]},
        BASE + dependent: {"value": []},
    }
    pages[BASE + target]["@odata.nextLink"] = next_url
    requested = []

    def get(url, **kwargs):
        requested.append(url)
        if url == next_url:
            if failure == "timeout":
                raise requests.Timeout("timeout")
            if failure == "malformed":
                return Mock(status_code=200, json=lambda: {}, raise_for_status=lambda: None)
            response = Mock(status_code=failure)
            response.raise_for_status.side_effect = requests.HTTPError(str(failure))
            return response
        assert url in pages
        return Mock(status_code=200, json=lambda: pages[url], raise_for_status=lambda: None)

    monkeypatch.setattr(requests, "get", get)
    monkeypatch.setattr(engine_mod, "AzureClient", lambda _: mock_azure)
    monkeypatch.setattr(engine_mod, "collect_snapshot", lambda *_: None)
    monkeypatch.setattr(engine_mod.ScanEngine, "load_rules", lambda self: None)
    engine = engine_mod.ScanEngine(subscription_id)
    engine.rules = [rule]
    result = engine.run_scan()
    assert next_url in requested
    assert result["failed_rule_ids"] == [rule.RULE_ID]
    assert result["findings"] == []


@pytest.mark.parametrize(
    "rule,collection,field",
    [
        (az_idn_004, "roleDefinitions", "id"),
        (az_idn_004, "roleDefinitions", "displayName"),
        (az_idn_005, "roleDefinitions", "id"),
        (az_idn_005, "roleDefinitions", "displayName"),
        (az_idn_005, "roleAssignments", "id"),
        (az_idn_005, "roleAssignments", "roleDefinitionId"),
        (az_idn_005, "roleAssignments", "principalId"),
        (az_idn_004, "roleEligibilitySchedules", "roleDefinitionId"),
    ],
)
@pytest.mark.parametrize("invalid", ["missing", None, "", " \t", 123, [], {}])
def test_later_page_required_field_failure_marks_rule_failed(
    monkeypatch, mock_azure, subscription_id, rule, collection, field, invalid
):
    """Reject incomplete objects before any findings or principal lookups."""
    import scanner.engine as engine_mod

    records = {
        "roleDefinitions": ROLE,
        "roleAssignments": ASSIGNMENT,
        "roleEligibilitySchedules": {"roleDefinitionId": "other-role"},
    }
    malformed = dict(records[collection])
    if invalid == "missing":
        del malformed[field]
    else:
        malformed[field] = invalid
    next_url = BASE + collection + "?$skiptoken=second"
    pages = {BASE + name: {"value": [record]} for name, record in records.items()}
    pages[BASE + collection]["@odata.nextLink"] = next_url
    pages[next_url] = {"value": [malformed]}
    requested = []

    def get(url, **kwargs):
        requested.append(url)
        assert url in pages
        return Mock(status_code=200, json=lambda: pages[url], raise_for_status=lambda: None)

    monkeypatch.setattr(requests, "get", get)
    monkeypatch.setattr(engine_mod, "AzureClient", lambda _: mock_azure)
    monkeypatch.setattr(engine_mod, "collect_snapshot", lambda *_: None)
    monkeypatch.setattr(engine_mod.ScanEngine, "load_rules", lambda self: None)
    engine = engine_mod.ScanEngine(subscription_id)
    engine.rules = [rule]
    result = engine.run_scan()
    assert next_url in requested
    assert result["failed_rule_ids"] == [rule.RULE_ID]
    assert result["findings"] == []
    assert not any("/users/" in url for url in requested)


@pytest.mark.parametrize(
    "next_link",
    [
        BASE + "roleDefinitions",  # cycle
        "https://example.com/steal-token",
        "http://graph.microsoft.com/page2",
        "https://graph.microsoft.com@example.com/page2",
        123,
        "",
    ],
)
def test_invalid_continuation_never_receives_token(next_link):
    response = Mock(
        status_code=200,
        json=lambda: {"value": [ROLE], "@odata.nextLink": next_link},
        raise_for_status=lambda: None,
    )
    with patch("requests.get", return_value=response) as get:
        with pytest.raises(ValueError):
            graph_collection(BASE + "roleDefinitions", {"Authorization": "Bearer fake"})
        assert get.call_count == 1


@pytest.mark.parametrize("payload", [None, [], {}, {"value": None}, {"value": {}}, {"value": [None]}])
def test_malformed_collection_is_not_empty_success(payload):
    response = Mock(status_code=200, json=lambda: payload, raise_for_status=lambda: None)
    with patch("requests.get", return_value=response):
        with pytest.raises(ValueError):
            graph_collection(BASE + "roleDefinitions", {})


def test_graph_redirect_is_not_followed():
    response = Mock(status_code=302, raise_for_status=lambda: None)
    with patch("requests.get", return_value=response) as get:
        with pytest.raises(ValueError):
            graph_collection(BASE + "roleDefinitions", {})
        assert get.call_args.kwargs["allow_redirects"] is False


def test_empty_page_with_continuation_is_followed():
    next_url = BASE + "roleDefinitions?$skiptoken=opaque%2Btoken"
    responses = [
        Mock(status_code=200, json=lambda: {"value": [], "@odata.nextLink": next_url}, raise_for_status=lambda: None),
        Mock(status_code=200, json=lambda: {"value": [ROLE]}, raise_for_status=lambda: None),
    ]
    with patch("requests.get", side_effect=responses) as get:
        assert graph_collection(BASE + "roleDefinitions", {}) == [ROLE]
        assert get.call_args.args[0] == next_url
