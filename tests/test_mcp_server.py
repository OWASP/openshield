"""Smoke and RBAC tests for the OpenShield MCP server module."""

import asyncio
import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import MagicMock, patch

from openshield_mcp.server import TOOLS, _role_allows, _subscription_is_authorized


def test_account_checks_and_tool_definitions_need_no_web_application():
    """The stdio entry point must not pull in Flask or cloud SDKs."""
    subprocess.run(
        [sys.executable, "-B", "-E", "-S", "-c", "from openshield_mcp.server import TOOLS, _target"],
        check=True,
        cwd=Path(__file__).resolve().parents[1],
    )


def test_tools_count():
    """openshield_mcp/server.py must expose exactly 6 CSPM tool definitions."""
    assert len(TOOLS) == 6


def test_tool_names():
    """Each tool spec must have a unique non-empty name."""
    names = [t["name"] for t in TOOLS]
    assert sorted(names) == sorted(
        [
            "scan_subscription",
            "get_findings",
            "get_compliance_posture",
            "get_attack_paths",
            "explain_finding",
            "suggest_remediation",
        ]
    )


def test_tool_schemas():
    """Every tool needs an explicit account in addition to its operation-specific inputs."""
    extra_fields = {
        "get_compliance_posture": {"framework"},
        "get_attack_paths": {"scan_id"},
        "explain_finding": {"finding_id"},
        "suggest_remediation": {"finding_id"},
    }
    for tool in TOOLS:
        schema = tool["inputSchema"]
        assert schema.get("type") == "object"
        required = {"subscription_id"} | extra_fields.get(tool["name"], set())
        assert set(schema["required"]) == required
        assert required <= schema["properties"].keys()


def test_subscription_is_authorized_no_allowlist(monkeypatch):
    """Without an allowlist configured, any subscription_id is accepted."""
    monkeypatch.delenv("OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS", raising=False)
    assert _subscription_is_authorized("any-sub-id") is True


def test_subscription_is_authorized_with_allowlist(monkeypatch):
    """When an allowlist is set, only listed subscriptions pass."""
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS", "sub-aaa,sub-bbb")
    assert _subscription_is_authorized("sub-aaa") is True
    assert _subscription_is_authorized("SUB-BBB") is True  # case-insensitive
    assert _subscription_is_authorized("sub-ccc") is False


def test_role_allows_gates_write_tools(monkeypatch):
    """Write tools need operator/admin; read tools are always allowed."""
    monkeypatch.setenv("OPENSHIELD_MCP_ROLE", "viewer")
    assert _role_allows("scan_subscription") is False
    assert _role_allows("get_findings") is True

    monkeypatch.setenv("OPENSHIELD_MCP_ROLE", "operator")
    assert _role_allows("scan_subscription") is True

    monkeypatch.setenv("OPENSHIELD_MCP_ROLE", "admin")
    assert _role_allows("scan_subscription") is True

    # Unset role defaults to viewer (fail closed for writes).
    monkeypatch.delenv("OPENSHIELD_MCP_ROLE", raising=False)
    assert _role_allows("scan_subscription") is False


# ---------------------------------------------------------------------------
# call_tool wiring
# ---------------------------------------------------------------------------


def _build_call_tool(monkeypatch, fake_db=None, tool_overrides=None):
    """Build the app with mocked mcp SDK + DatabaseManager, returning call_tool.

    ``tool_overrides`` maps api.agent.tools names to fakes; these must be
    patched while _build_app runs because the server imports the tool functions
    by name at build time.
    """
    monkeypatch.setenv("DATABASE_URL", "postgresql://fake")
    monkeypatch.setenv("OPENSHIELD_TENANT_ID", "expected-tenant")

    captured = {}

    def fake_call_tool_decorator():
        def decorator(fn):
            captured["fn"] = fn
            return fn

        return decorator

    server_instance = MagicMock()
    server_instance.call_tool = fake_call_tool_decorator
    server_instance.list_tools = MagicMock(return_value=lambda fn: fn)
    server_cls = MagicMock(return_value=server_instance)

    text_content_cls = MagicMock(side_effect=lambda type, text: MagicMock(text=text))
    mcp_mocks = (server_cls, MagicMock(), MagicMock(), text_content_cls)

    db_instance = fake_db if fake_db is not None else MagicMock()
    db_cls = MagicMock(return_value=db_instance)

    with (
        patch("openshield_mcp.server._import_mcp", return_value=mcp_mocks),
        patch("api.models.finding.DatabaseManager", db_cls),
    ):
        for name, fn in (tool_overrides or {}).items():
            monkeypatch.setattr(f"api.agent.tools.{name}", fn)
        from openshield_mcp.server import _build_app

        _build_app()

    return captured["fn"], db_instance


def _run(fn, name, arguments):
    return asyncio.run(fn(name, arguments))


def test_call_tool_scan_denied_for_viewer_role(monkeypatch):
    """A viewer role is denied scan_subscription before any work happens."""
    monkeypatch.setenv("OPENSHIELD_MCP_ROLE", "viewer")
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS", "")

    fake_db = MagicMock()
    fn, _ = _build_call_tool(monkeypatch, fake_db=fake_db)
    result = _run(fn, "scan_subscription", {"subscription_id": "sub-x"})

    data = json.loads(result[0].text)
    assert data == {"error": "insufficient_permissions"}
    fake_db.admit_scan.assert_not_called()


def test_call_tool_scan_blocked_when_not_authorized(monkeypatch):
    """With a privileged role, an un-allowlisted subscription is still rejected."""
    monkeypatch.setenv("OPENSHIELD_MCP_ROLE", "operator")
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS", "sub-allowed")

    fake_db = MagicMock()
    fn, _ = _build_call_tool(monkeypatch, fake_db=fake_db)
    result = _run(fn, "scan_subscription", {"subscription_id": "sub-blocked"})

    data = json.loads(result[0].text)
    assert "error" in data
    assert "not authorized" in data["error"]
    fake_db.admit_scan.assert_not_called()


def test_call_tool_tenant_id_comes_from_env(monkeypatch):
    """tenant_id is always sourced from OPENSHIELD_TENANT_ID, never from arguments."""
    monkeypatch.setenv("OPENSHIELD_MCP_ROLE", "viewer")
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS", "")

    captured_tenant = {}

    def fake_get_findings(conn, subscription_id, tenant_id, **kwargs):
        captured_tenant["value"] = tenant_id
        return []

    fn, _ = _build_call_tool(monkeypatch, tool_overrides={"get_findings": fake_get_findings})
    _run(fn, "get_findings", {"subscription_id": "sub-x"})

    assert captured_tenant.get("value") == "expected-tenant"


def test_get_findings_severity_schema_matches_contract():
    """get_findings schema must match canonical severities in openshield.severity.LEVELS."""
    from openshield.severity import LEVELS

    tool = next(t for t in TOOLS if t["name"] == "get_findings")
    severities = tool["inputSchema"]["properties"]["severity"]["enum"]
    assert severities == [level.id for level in LEVELS]
    assert "INFO" in severities


def test_get_compliance_posture_framework_schema_matches_backend():
    """get_compliance_posture enum must match the full canonical FRAMEWORK_FILE_MAP."""
    from api.models.finding import FRAMEWORK_FILE_MAP

    tool = next(t for t in TOOLS if t["name"] == "get_compliance_posture")
    frameworks = tool["inputSchema"]["properties"]["framework"]["enum"]
    assert frameworks == sorted(FRAMEWORK_FILE_MAP.keys())
    assert set(frameworks) == {"cis", "nist", "iso27001", "soc2", "ncsc_pqc", "enisa_pqc"}
    assert "mcsb" not in frameworks


def test_existing_tools_pass_the_same_authorized_account_and_tenant(monkeypatch):
    monkeypatch.setenv("OPENSHIELD_MCP_ROLE", "operator")
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_ACCOUNTS", "contabo:demo,aws:123456789012,gcp:demo-project")
    monkeypatch.delenv("OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS", raising=False)
    monkeypatch.delenv("AZURE_SUBSCRIPTION_ID", raising=False)
    fakes = {tool["name"]: MagicMock(return_value={}) for tool in TOOLS}
    fn, db = _build_call_tool(monkeypatch, tool_overrides=fakes)
    for name in fakes:
        arguments = {"subscription_id": "CONTABO:DEMO", "finding_id": 1, "framework": "cis", "scan_id": "scan"}
        assert json.loads(_run(fn, name, arguments)[0].text) == {}
        args, kwargs = fakes[name].call_args
        assert args[-2:] == ("demo", "expected-tenant")
        assert kwargs["cloud"] == "contabo"
        assert args[0] is (db if name in ("scan_subscription", "get_compliance_posture") else db.conn)
        for invalid in ("contabo:other", "aws:12", "gcp:123", "demo", None):
            arguments["subscription_id"] = invalid
            assert "not authorized" in json.loads(_run(fn, name, arguments)[0].text)["error"]
        assert fakes[name].call_count == 1
    for ref in ("aws:123456789012", "gcp:demo-project"):
        _run(fn, "get_findings", {"subscription_id": ref})
        provider, account = ref.split(":")
        fakes["get_findings"].assert_called_with(
            db.conn, account, "expected-tenant", cloud=provider, severity=None, state=None
        )


def test_missing_account_never_dispatches_even_with_an_azure_default(monkeypatch):
    monkeypatch.setenv("OPENSHIELD_MCP_ROLE", "operator")
    monkeypatch.setenv("OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS", "default-azure")
    monkeypatch.delenv("OPENSHIELD_AUTHORIZED_ACCOUNTS", raising=False)
    fakes = {tool["name"]: MagicMock() for tool in TOOLS}
    fn, _ = _build_call_tool(monkeypatch, tool_overrides=fakes)
    for default in (None, "default-azure"):
        if default is None:
            monkeypatch.delenv("AZURE_SUBSCRIPTION_ID", raising=False)
        else:
            monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", default)
        for name, handler in fakes.items():
            arguments = {"scan_id": "00000000-0000-0000-0000-000000000001", "finding_id": 1, "framework": "cis"}
            result = _run(fn, name, arguments)
            assert json.loads(result[0].text) == {"error": "subscription_id is required"}
            handler.assert_not_called()


def test_unlisted_cloud_and_tool_failures_cannot_expose_data(monkeypatch):
    for variable in ("OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS", "OPENSHIELD_AUTHORIZED_ACCOUNTS"):
        monkeypatch.delenv(variable, raising=False)
    detail = MagicMock(side_effect=RuntimeError("private details"))
    fn, db = _build_call_tool(monkeypatch, tool_overrides={"explain_finding": detail})
    result = _run(fn, "explain_finding", {"finding_id": 1, "subscription_id": "aws:123456789012"})
    assert "not authorized" in result[0].text
    detail.assert_not_called()
    result = _run(fn, "explain_finding", {"finding_id": 1, "subscription_id": "default-azure"})
    detail.assert_called_once_with(db.conn, 1, "default-azure", "expected-tenant", cloud="azure")
    assert "private" not in result[0].text and "error" in result[0].text
