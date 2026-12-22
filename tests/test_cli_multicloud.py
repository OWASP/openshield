"""Exercise actual provider scans through the public CLI with offline API boundaries."""

import json
import logging
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from openshield import cli
from scanner import aws_client as aws, contabo_client as contabo, gcp_client as gcp
from scanner.cloud import AuthenticationFailed
from tests.test_provider_aws import Client
from tests.test_provider_contabo import Session as ContaboSession
from tests.test_provider_gcp import Session as GoogleSession

SUB = "00000000-0000-0000-0000-000000000001"


@pytest.fixture
def providers(monkeypatch) -> None:
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", SUB)
    monkeypatch.setattr("scanner.engine.AzureClient", Mock(side_effect=AssertionError("Unexpected Azure call")))
    monkeypatch.setattr(aws, "connect", lambda profile: aws.AWS(Client(), None))
    monkeypatch.setattr(gcp, "connect", lambda: gcp.GoogleCloud(GoogleSession(), None))
    session = ContaboSession()
    del session.data["object-storages"]
    monkeypatch.setattr(contabo, "connect", lambda: contabo.Contabo(session, {}))


@pytest.mark.parametrize(
    "provider,flags,expected",
    [
        ("aws", ["--profile", "lab", "--region", "us-west-2", "--account-id", "123456789012"], "ENC-001"),
        ("gcp", ["--project-id", "demo-project"], "NET-001"),
        ("contabo", [], "NET-002"),
    ],
)
def test_provider_output(providers, capsys, provider, flags, expected) -> None:
    args = ["scan", "--provider", provider, *flags]
    assert cli.main(args + ["--format", "json"]) == 0
    output = capsys.readouterr().out
    result = json.loads(output)
    assert SUB not in output and "subscription_id" not in result
    assert result["provider"] == provider and result["scope"].startswith(provider + "://")
    assert result["score"] < 100 and result["inventory"] and result["coverage"]["evaluations"]["FAIL"]
    assert result["coverage"]["control_ids"] == sorted({e["rule_id"] for e in result["evaluations"]})
    assert expected in {finding["rule_id"] for finding in result["findings"]}
    assert all(not e["rule_id"].startswith("AZ-") for e in result["evaluations"])
    assert cli.main(args) == 0
    output = capsys.readouterr().out
    assert expected in output and "Coverage:" in output and "Inventory entries:" in output


@pytest.mark.parametrize(
    "flags",
    [
        ["--provider", "aws", "--subscription-id", SUB],
        ["--provider", "contabo", "--profile", "x"],
        ["--provider", "gcp", "--region", "us-west-2"],
        ["--provider", "aws", "--project-id", "demo-project"],
        ["--provider", "aws", "--account-id", "wrong"],
        ["--provider", "aws", "--region", "unrelated"],
        ["--provider", "aws", "--profile", " "],
        ["--provider", "aws", "--customer-id", "test"],
        ["--provider", "contabo", "--customer-id", "../test"],
        ["--provider", "contabo", "--max-snapshot-age-days", "0"],
        ["--provider", "aws", "--max-snapshot-age-days", "-1"],
        ["--provider", "aws", "--max-snapshot-age-days", "3.5"],
        ["--provider", "gcp", "--max-snapshot-age-days", "7"],
        ["--max-snapshot-age-days", "7"],
        ["--owner-tag", "Team"],
        ["--provider", "gcp", "--owner-tag", "Team"],
        ["--provider", "aws", "--owner-tag", "  "],
        ["--provider", "contabo", "--owner-tag", "Team\n"],
        ["--provider", "aws", "--min-snapshot-valid-days", "2"],
        ["--provider", "contabo", "--min-snapshot-valid-days", "0"],
        ["--provider", "gcp", "--project-id", "../../unrelated"],
        ["--provider", "gcp", "--project-id", ""],
        ["--region", "us-east-1"],
    ],
)
def test_mixed_target_options_rejected_before_authentication(monkeypatch, capsys, flags) -> None:
    scan = Mock()
    monkeypatch.setattr(cli, "_scan", scan)
    assert cli.main(["scan", *flags, "--format", "json"]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "invalid_configuration"
    scan.assert_not_called()


def test_invalid_id_is_not_echoed(capsys) -> None:
    assert cli.main(["scan", "--subscription-id", "private", "--format", "json"]) == 2
    assert "private" not in capsys.readouterr().out


@pytest.mark.parametrize("provider,flags", [("aws", []), ("contabo", ["--customer-id", "test"])])
def test_snapshot_policy_is_opt_in(providers, capsys, provider, flags):
    args = ["scan", "--provider", provider, "--format", "json", *flags]
    assert cli.main(args) == 0
    assert "BAK-009" not in json.loads(capsys.readouterr().out)["coverage"]["control_ids"]
    assert cli.main([*args, "--max-snapshot-age-days", "7"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["coverage"]["max_snapshot_age_days"] == 7
    assert "BAK-009" in report["coverage"]["control_ids"]


def test_wrong_customer_stops_before_server_inventory(providers, capsys):
    assert cli.main(["scan", "--provider", "contabo", "--customer-id", "other", "--format", "json"]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "scope_unavailable"


def test_wrong_aws_account_stops_before_inventory(monkeypatch, capsys) -> None:
    client = Mock(account="123456789012")
    monkeypatch.setattr(aws, "connect", lambda profile: client)
    assert cli.main(["scan", "--provider", "aws", "--account-id", "000000000000", "--format", "json"]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "scope_unavailable"
    client.inventory.assert_not_called()


@pytest.mark.parametrize("provider", [aws, gcp, contabo])
def test_safe_provider_errors(monkeypatch, capsys, provider) -> None:
    previous = logging.root.manager.disable
    name = provider.__name__.rsplit(".", 1)[-1].removesuffix("_client")
    monkeypatch.setattr(provider, "connect", Mock(side_effect=AuthenticationFailed("do-not-print")))
    assert cli.main(["scan", "--provider", name, "--format", "json"]) == 2
    output = capsys.readouterr()
    assert json.loads(output.out)["status"] == "authentication_failed"
    assert "do-not-print" not in output.out + output.err
    assert logging.root.manager.disable == previous


def test_discovery_and_partial_failure(providers, capsys) -> None:
    for provider, scope, code in [("contabo", "test", 0), ("gcp", "demo-project", 0), ("aws", "123456789012", 2)]:
        assert cli.main(["scopes", "--provider", provider, "--format", "json"]) == code
        result = json.loads(capsys.readouterr().out)
        assert result["scopes"] == [scope]
        assert result["status"] == ("incomplete" if code else "completed")


def test_explicit_azure_inventory_and_legacy_invocation(monkeypatch, capsys) -> None:
    engine = Mock()
    engine.snapshot.resources = [SimpleNamespace(resource_type="type", resource_id="item")]
    engine.run_scan.side_effect = lambda: dict(
        scan_id="scan",
        subscription_id=SUB,
        snapshot_status="PARTIAL",
        findings=[],
        total_findings=0,
        score=100,
        status="completed",
        failed_rule_ids=[],
        evaluations=[{"status": "UNKNOWN"}],
    )
    monkeypatch.setattr("scanner.engine.ScanEngine", lambda sub: engine)
    monkeypatch.setattr(cli, "_preflight", lambda *args: "tenant")
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", SUB)
    assert cli.main(["scan", "--format", "json"]) == 0
    legacy = json.loads(capsys.readouterr().out)
    assert "coverage" not in legacy and legacy["subscription_id"] == SUB
    assert cli.main(["scan", "--provider", "azure", "--format", "json"]) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "incomplete" and result["score"] is None
    assert result["inventory"][0]["resource_id"] == "item"
    assert result["coverage"]["evaluations"] == {"UNKNOWN": 1}
    assert engine.client.tenant_id == "tenant"


@pytest.mark.parametrize("provider,expected_count", [("aws", 33), ("contabo", 18)])
def test_extra_cloud_policies_are_opt_in(providers, capsys, provider, expected_count):
    args = ["scan", "--provider", provider, "--format", "json"]
    assert cli.main(args) == 0
    controls = json.loads(capsys.readouterr().out)["coverage"]["control_ids"]
    assert {"BAK-011", "BAK-009", "GOV-011"}.isdisjoint(controls)
    flags = ["--owner-tag", "Team", "--owner-tag", "Ops", "--max-snapshot-age-days", "7"]
    if provider == "contabo":
        flags.extend(["--min-snapshot-valid-days", "2"])
    assert cli.main([*args, *flags]) == 0
    result = json.loads(capsys.readouterr().out)
    selected = result["coverage"]["control_ids"]
    assert len(selected) == expected_count
    assert {"BAK-009", "GOV-011"} <= set(selected)
    assert ("BAK-011" in selected) == (provider == "contabo")
    assert "owner_tag" not in json.dumps(result["inventory"])
