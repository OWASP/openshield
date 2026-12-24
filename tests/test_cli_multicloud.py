"""Exercise actual provider scans through the public CLI with offline API boundaries."""

import json
import logging
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from openshield import cli
from openshield.collection import parse_collection
from openshield.severity import CONTRACT_VERSION
from scanner import aws_client as aws, contabo_client as contabo, gcp_client as gcp
from scanner.cloud import AuthenticationFailed
from tests.test_provider_aws import Client, Estate, estate_report
from tests.test_provider_contabo import ALLOW, FIREWALL, Session as ContaboSession, payload, report as contabo_report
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


@pytest.mark.parametrize("provider,expected_count", [("aws", 37), ("contabo", 18)])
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


@pytest.mark.parametrize("change", ["none", "inventory_region", "patch_total", "patch_mix"])
def test_report_reconciles_aws_evidence_with_approved_scope(tmp_path, capsys, change):
    result = estate_report(Estate())
    plan = tmp_path / "plan.json"
    scan = tmp_path / "scan.json"
    target = {"name": "Orders", "scope": result["scope"], "regions": ["us-east-1"], "expected_servers": 2}
    plan.write_text(json.dumps({"client": "Synthetic", "targets": [target]}), encoding="utf-8")
    if change == "inventory_region":
        # Preserve a consistent set of links and leave the region summary untouched.
        result = json.loads(json.dumps(result).replace("/us-east-1/", "/eu-west-1/"))
    elif change == "patch_total":
        result["coverage"]["servers"]["patch_evidence"]["reported"] = 9
    elif change == "patch_mix":
        result["coverage"]["servers"]["patch_evidence"] = {"reported": 2}
    scan.write_text(json.dumps(result), encoding="utf-8")
    code = cli.main(["report", "--plan", str(plan), str(scan), "--format", "json"])
    output = capsys.readouterr().out
    assert "aws://" not in output and "123456789012" not in output and "sg-shared" not in output
    report = json.loads(output)
    if change == "none":
        assert code == 0 and report["targets"][0]["servers_without_patch_evidence"] == 1
        assert report["summary"]["servers"] == 2
    else:
        assert code == 2 and report["status"] == "invalid_report"
        assert "priorities" not in report and "targets" not in report


@pytest.fixture
def client_files(tmp_path):
    aws_scan = estate_report(Estate())
    session = ContaboSession()
    session.data["firewalls"] = [payload([dict(FIREWALL, rules={"inbound": [dict(ALLOW, destPorts=["22", "5432"])]})])]
    store_scan = contabo_report(session)
    store_scan["findings"][0].update(description="private-message", remediation="private-message")
    store_scan["findings"][0]["metadata"]["secret"] = "private-message"
    plan = {
        "client": "Synthetic",
        "max_scan_age_days": 7,
        "targets": [
            {
                "account": "aws:123456789012",
                "name": "Orders",
                "regions": ["us-east-1"],
                "expected_servers": 2,
                "owner": "Platform",
                "critical": True,
                "required_controls": ["NET-001"],
            },
            {"account": "contabo:test", "name": "Shop", "owner": "Operations", "expected_servers": 2},
        ],
    }
    files = []
    for key, data in (("plan", plan), ("aws", aws_scan), ("contabo", store_scan)):
        path = tmp_path / f"{key}.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        files.append(str(path))
    return files


def test_management_report_is_local_private_and_deduplicated(client_files, capsys, monkeypatch):
    monkeypatch.setattr("socket.socket.connect", Mock(side_effect=AssertionError("Unexpected network")))
    args = ["report", "--plan", *client_files]
    assert cli.main(args + ["--format", "json"]) == 0
    raw = capsys.readouterr().out
    result = json.loads(raw)
    assert all(key not in raw for key in ("123456789012", "contabo://", "sg-shared", "private-message", "score"))
    assert result["summary"]["approved_targets"] == result["summary"]["scans_supplied"] == 2
    assert result["summary"]["servers"] == 4
    assert (
        result["summary"]["inventory"]
        == result["summary"]["directly_assessed"] + result["summary"]["without_direct_decision"]
    )
    first = result["priorities"][0]
    assert first["rule_id"] == "NET-001" and first["findings"] == 2 and first["linked_servers"] == 3
    assert first["owners"] == ["Operations", "Platform"] and first["critical_targets"] == 1
    assert cli.main(["report", "--plan", client_files[0], *reversed(client_files[1:]), "--format", "json"]) == 0
    assert result == json.loads(capsys.readouterr().out)
    assert cli.main(args) == 0
    text = capsys.readouterr().out
    assert "Orders" in text and "Priorities" in text and "private-message" not in text


def test_four_cloud_report_retains_azure_unknowns_and_google_inventory_age(
    client_files, tmp_path, providers, monkeypatch, capsys
):
    monkeypatch.setattr("socket.socket.connect", Mock(side_effect=AssertionError("Unexpected network")))
    plan = Path(client_files[0])
    policy = json.loads(plan.read_text(encoding="utf-8"))
    policy["targets"].extend(
        [
            {"account": "azure:" + SUB, "name": "Payments", "required_controls": ["AZ-NET-001"]},
            {"account": "gcp:demo-project", "name": "Marketing"},
        ]
    )
    plan.write_text(json.dumps(policy), encoding="utf-8")
    assert cli.main(["scan", "--provider", "gcp", "--project-id", "demo-project", "--format", "json"]) == 0
    google = tmp_path / "google.json"
    google.write_text(capsys.readouterr().out, encoding="utf-8")
    resource = "/subscriptions/" + SUB + "/resourceGroups/private"
    times = json.loads(Path(client_files[1]).read_text(encoding="utf-8"))
    engine = Mock()
    engine.snapshot.resources = [SimpleNamespace(resource_type="network", resource_id=resource)]
    engine.run_scan.return_value = {
        "scan_id": "azure-attempt",
        "subscription_id": SUB,
        "snapshot_status": "COMPLETE",
        "status": "completed",
        "severity_contract_version": CONTRACT_VERSION,
        "started_at": times["started_at"],
        "completed_at": times["completed_at"],
        "findings": [{"rule_id": "AZ-NET-001", "resource_id": resource, "severity": "HIGH"}],
        "evaluations": [{"rule_id": "AZ-NET-001", "status": "UNKNOWN", "resource_id": resource}],
        "total_findings": 1,
        "failed_rule_ids": [],
        "score": 90,
    }
    monkeypatch.setattr("scanner.engine.ScanEngine", lambda sub: engine)
    monkeypatch.setattr(cli, "_preflight", lambda *args: "tenant")
    assert cli.main(["scan", "--provider", "azure", "--format", "json"]) == 0
    azure = tmp_path / "azure.json"
    azure.write_text(capsys.readouterr().out, encoding="utf-8")
    assert cli.main(["report", "--plan", *client_files, str(azure), str(google), "--format", "json"]) == 2
    raw = capsys.readouterr().out
    assert all(
        key not in raw
        for key in (SUB, "demo-project", "resourceGroups/private", "private-message", "contabo://", "123456789012")
    )
    result = json.loads(raw)
    assert result["summary"]["scans_supplied"] == 4
    assert result["targets"][2]["unresolved_controls"] == ["AZ-NET-001"]
    assert result["targets"][2]["required_without_decision"] == ["AZ-NET-001"]
    assert "age limit" in " ".join(result["targets"][3]["gaps"])
    ssh = [p for p in result["priorities"] if p["rule_id"] == "NET-001"]
    assert len(ssh) == 1 and ssh[0]["findings"] == 4
    assert ssh[0]["targets"] == ["Marketing", "Orders", "Payments", "Shop"]
    assert cli.main(["report", "--plan", *client_files, str(azure), str(google)]) == 2
    text = capsys.readouterr().out
    assert "Evidence from 2025-11-01" in text and "AWS regions scanned | us-east-1" in text
    assert "| 1 finding |" in text and "| 1 findings |" not in text


def test_report_with_the_full_azure_manifest_does_not_treat_a_failed_inventory_as_empty(tmp_path, monkeypatch, capsys):
    from scanner.engine import RULES_DIR
    from tests.test_engine_integration import _offline_mock

    monkeypatch.setattr("socket.socket.connect", Mock(side_effect=AssertionError("Unexpected network")))
    monkeypatch.setattr("scanner.engine.AzureClient", lambda *_: _offline_mock())
    monkeypatch.setattr("scanner.engine.collect_snapshot", lambda *_: None)
    monkeypatch.setattr(cli, "_preflight", lambda *args: "tenant")
    assert cli.main(["scan", "--provider", "azure", "--subscription-id", SUB, "--format", "json"]) == 2
    scan = tmp_path / "azure.json"
    scan.write_text(capsys.readouterr().out, encoding="utf-8")
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({"client": "Example", "targets": [{"account": "azure:" + SUB, "name": "Shop"}]}))
    args = ["report", "--plan", str(plan), str(scan)]
    assert cli.main(args + ["--format", "json"]) == 2
    result = json.loads(capsys.readouterr().out)
    (target,) = result["targets"]
    assert target["controls_selected"] == len((RULES_DIR / "manifest.txt").read_text().split())
    assert target["inventory_status"] == "unavailable"
    assert target["findings"] == json.loads(scan.read_text())["total_findings"]
    assert result["summary"]["targets_with_inventory"] == 0
    assert cli.main(args) == 2
    text = capsys.readouterr().out
    assert "Inventory unavailable" in text and "0 of 0" not in text and SUB not in text


def test_missing_server_reads_cannot_confirm_an_empty_estate(client_files, capsys):
    session = ContaboSession()
    session.data["compute/instances"] = [403]
    Path(client_files[2]).write_text(json.dumps(contabo_report(session)), encoding="utf-8")
    assert cli.main(["report", "--plan", *client_files]) == 2
    text = capsys.readouterr().out
    assert "Server inventory incomplete" in text and "found 0" not in text


@pytest.mark.parametrize("issue", ["missing", "denial", "stale", "required", "servers", "patch", "region"])
def test_incomplete_report_preserves_confirmed_findings(client_files, capsys, issue):
    plan, account, store = map(Path, client_files)
    policy = json.loads(plan.read_text(encoding="utf-8"))
    target = policy["targets"][0]
    if issue == "missing":
        client_files.pop()
    elif issue == "denial":
        session = ContaboSession()
        session.data["firewalls"] = [403]
        store.write_text(json.dumps(contabo_report(session)), encoding="utf-8")
    elif issue == "stale":
        scan = json.loads(account.read_text(encoding="utf-8"))
        scan["started_at"] = "2021-01-01T00:00:00Z"
        account.write_text(json.dumps(scan), encoding="utf-8")
    elif issue == "required":
        target["required_controls"] = ["BAK-009"]
    elif issue == "patch":
        target["required_controls"] = ["CMP-009"]
    elif issue == "servers":
        target["expected_servers"] = 3
    else:
        target["regions"].append("us-west-2")
    plan.write_text(json.dumps(policy), encoding="utf-8")
    assert cli.main(["report", "--plan", *client_files, "--format", "json"]) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "incomplete" and any(t["gaps"] for t in result["targets"])
    assert any(p["rule_id"] == "NET-001" for p in result["priorities"])
    if issue == "denial":
        assert result["targets"][1]["evaluations"]["ERROR"] > 0
    if issue == "missing":
        assert result["targets"][1]["status"] == "missing" and "inventory" not in result["targets"][1]


@pytest.mark.parametrize(
    "issue",
    [
        "duplicate",
        "foreign",
        "unverified",
        "malformed",
        "extra_field",
        "wrong_region",
        "provider",
        "repeated_key",
        "injected_id",
    ],
)
def test_unsafe_report_is_rejected_atomically(client_files, capsys, issue):
    plan, _, file = map(Path, client_files)
    data = json.loads(file.read_text(encoding="utf-8"))
    policy = json.loads(plan.read_text(encoding="utf-8"))
    if issue == "foreign":
        data["scope"] = "contabo://private-other"
    elif issue == "unverified":
        data["scope"] = "contabo://current"
    elif issue == "duplicate":
        client_files.append(str(file))
    elif issue == "extra_field":
        policy["targets"][0]["path"] = "private-message"
    elif issue == "wrong_region":
        policy["targets"][0]["regions"] = ["eu-west-1"]
    elif issue == "provider":
        data["provider"] = "aws"
    elif issue == "malformed":
        data["coverage"]["evaluations"] = {}
    elif issue == "injected_id":
        data["findings"][0]["resource_id"] = "contabo://private-other/users/user"
    file.write_text(json.dumps(data), encoding="utf-8")
    body = json.dumps(policy)
    plan.write_text(
        body.replace("{", '{"client":"private-message",', 1) if issue == "repeated_key" else body, encoding="utf-8"
    )
    assert cli.main(["report", "--plan", *client_files, "--format", "json"]) == 2
    raw = capsys.readouterr().out
    assert json.loads(raw)["status"] == "invalid_report"
    assert all(x not in raw for x in ("Shop", "Orders", "private", "targets", "123456789012"))


@pytest.mark.parametrize("provider,account", [("contabo", "test"), ("aws", "123456789012"), ("gcp", "demo-project")])
def test_collection_export_round_trips_explicit_scans(providers, provider, account, tmp_path, capsys):
    args = ["scan", "--provider", provider, "--format", "json"]
    if provider == "gcp":
        args += ["--project-id", account]
    assert cli.main(args) == 0
    raw = json.loads(capsys.readouterr().out)
    raw["findings"][0]["metadata"]["secret"] = "private-message"
    path = tmp_path / "scan.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    args = ["export", "--account", f"{provider}:{account}", str(path)]
    assert cli.main(args) == 0
    output = capsys.readouterr().out
    assert "private-message" not in output
    result = parse_collection(json.loads(output))
    assert result["scan_id"] == raw["scan_id"] and len(result["findings"]) == raw["total_findings"]
    assert (result["provider"], result["account_id"]) == (provider, account)
    assert cli.main(args) == 0 and capsys.readouterr().out == output


@pytest.mark.parametrize("issue", ["azure", "mismatch", "subset", "partial", "malformed", "withheld"])
def test_collection_export_never_publishes_incomplete_or_wrong_scope(client_files, issue, capsys):
    _, subset, store = client_files
    file = Path(store)
    account = "contabo:test"
    if issue == "azure":
        account = "azure:" + SUB
    elif issue == "subset":
        account = "aws:123456789012"
        file = Path(subset)
    elif issue == "mismatch":
        account = "contabo:foreign"
    elif issue == "malformed":
        file.write_text("invalid private-message", encoding="utf-8")
    elif issue == "withheld":
        data = json.loads(file.read_text(encoding="utf-8"))
        data["score"] = None
        file.write_text(json.dumps(data), encoding="utf-8")
    else:
        session = ContaboSession()
        session.data["users"] = [403]
        file.write_text(json.dumps(contabo_report(session)), encoding="utf-8")
    assert cli.main(["export", "--account", account, str(file)]) == 2
    output = capsys.readouterr()
    assert not output.out and output.err and "private-message" not in output.err
