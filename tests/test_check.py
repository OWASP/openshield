"""The connection check tells an installer what to fix. Cloud answers are fakes."""

import pytest
from azure.core.exceptions import ClientAuthenticationError, HttpResponseError

from openshield import check
from tests.test_cloud_scanners import ACCOUNT, PROJECT, amazon, google_cloud  # noqa: F401

SUBSCRIPTION = "aaaaaaaa-0000-4000-8000-000000000001"


@pytest.fixture(autouse=True)
def settings(monkeypatch):
    for name in ("OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS", "OPENSHIELD_AUTHORIZED_ACCOUNTS", "AZURE_SUBSCRIPTION_ID"):
        monkeypatch.delenv(name, raising=False)


def test_every_listed_account_is_checked(amazon, google_cloud, monkeypatch, capsys):  # noqa: F811
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_ACCOUNTS", f"aws:{ACCOUNT},gcp:{PROJECT},oracle:x1")
    assert check.main() == 0
    shown = capsys.readouterr().out
    assert shown.count("OK  ") == 2 and "SKIP  oracle:x1" in shown
    amazon.answers["GetAccountSummary"] = "AccessDenied"
    assert check.main() == 1
    assert "FAIL  aws:" in (shown := capsys.readouterr().out) and "SecurityAudit" in shown


def test_no_account_is_a_failure(capsys):
    assert check.main() == 1
    assert "No account is listed" in capsys.readouterr().out


def refused(status):
    error = HttpResponseError("secret detail")
    error.status_code = status
    return error


@pytest.mark.parametrize(
    "error, shown",
    [
        (None, None),
        (ClientAuthenticationError("secret detail"), "AZURE_CLIENT_SECRET"),
        (refused(403), "Reader role"),
        (refused(500), "HTTP 500"),
        (RuntimeError("secret detail"), "RuntimeError"),
    ],
)
def test_azure_problems_name_the_setting_and_hide_details(monkeypatch, error, shown):
    class Client:
        def __init__(self, *_args, **_options):
            self.resource_groups = self

        def list(self):
            if error:
                raise error
            return iter(())

    monkeypatch.setattr("azure.mgmt.resource.ResourceManagementClient", Client)
    problem = check.check(SUBSCRIPTION)
    assert problem is None if shown is None else shown in problem and "secret" not in problem


def test_contabo_requires_a_pinned_authorized_customer_and_known_identity(monkeypatch, capsys):
    from scanner import contabo_client
    from tests.test_provider_contabo import Session

    session = Session()
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_ACCOUNTS", "contabo:test,contabo:other")
    monkeypatch.setenv("OPENSHIELD_CONTABO_CUSTOMER_ID", "test")
    monkeypatch.setattr(contabo_client, "connect", lambda: contabo_client.Contabo(session, {}))
    assert check.main() == 0
    shown = capsys.readouterr().out
    assert "OK    contabo:test" in shown and "SKIP  contabo:other" in shown
    monkeypatch.setenv("OPENSHIELD_CONTABO_CUSTOMER_ID", "other")
    assert check.main() == 1
    assert "private" not in capsys.readouterr().out
    session.data["users"] = [403]
    assert check.main() == 1
    monkeypatch.setenv("OPENSHIELD_CONTABO_CUSTOMER_ID", "absent")
    assert check.main() == 0
    assert "SKIP  contabo:test" in capsys.readouterr().out
