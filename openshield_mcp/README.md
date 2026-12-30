# OpenShield MCP Server

This server exposes the 6 OpenShield CSPM tools to any MCP-compatible host
(Claude Desktop, GitHub Copilot, or any other MCP client) over stdio.

## What it does

The server makes the following tools available to connected LLM hosts:

| Tool | Description |
|------|-------------|
| `scan_subscription` | Queue a scan of an authorized native account and return its scan ID |
| `get_findings` | Return security findings, optionally filtered by severity or state |
| `get_compliance_posture` | Return compliance score and gaps for cis, nist, iso27001, soc2, and other supported frameworks |
| `get_attack_paths` | Return BFS attack paths for a completed scan |
| `explain_finding` | Return full detail and risk context for a finding |
| `suggest_remediation` | Return step-by-step remediation guidance for a finding |

This server is single-tenant and local: it serves exactly the one tenant named
by `OPENSHIELD_TENANT_ID`, and the LLM caller never supplies or influences the
tenant identifier. It is not a multi-tenant boundary; run one instance per
tenant.

Every tool call requires `subscription_id`, even when the server has `AZURE_SUBSCRIPTION_ID` set. Pass an Azure UUID or a qualified account such as `aws:123456789012`, `contabo:12345` or `gcp:my-project`. Include `scan_id` for `get_attack_paths` and `finding_id` for `explain_finding` and `suggest_remediation`.

Non-Azure access requires a deployment allowlist. Native scans use the [worker configuration](../docs/multicloud.md), including the Contabo pin. Collection-only accounts support stored findings. Compliance calculations remain Azure-specific, and paths and remediation depend on existing evidence and provider support.

## Prerequisites

- Python 3.11+
- `pip install mcp psycopg2-binary`
- A running PostgreSQL database reachable via `DATABASE_URL`

## Environment variables

| Variable | Required | Description |
|----------|----------|-------------|
| `DATABASE_URL` | Yes | PostgreSQL connection string, e.g. `postgresql://user:pass@host/db` |
| `OPENSHIELD_TENANT_ID` | Yes | Tenant identifier passed to tool functions for audit logging; subscription-level isolation is enforced via subscription_id from the allowlist |
| `OPENSHIELD_MCP_ROLE` | No | `viewer` (default), `operator`, or `admin`. Write tools (`scan_subscription`) require `operator`/`admin` |
| `OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS` | No | Comma-separated Azure subscription IDs |
| `OPENSHIELD_AUTHORIZED_ACCOUNTS` | For non-Azure | Comma-separated provider-qualified account references |
| `OPENSHIELD_CONTABO_CUSTOMER_ID` | For native Contabo | Exact customer ID pinned on the worker |

## Adding to Claude Desktop

Edit `~/Library/Application Support/Claude/claude_desktop_config.json`
(macOS) or `%APPDATA%\Claude\claude_desktop_config.json` (Windows):

```json
{
  "mcpServers": {
    "openshield-cspm": {
      "command": "python",
      "args": ["-m", "openshield_mcp.server"],
      "cwd": "/path/to/openshield",
      "env": {
        "DATABASE_URL": "postgresql://user:pass@localhost/openshield",
        "OPENSHIELD_TENANT_ID": "your-tenant-id"
      }
    }
  }
}
```

Restart Claude Desktop after saving. The six CSPM tools will appear in the
tool picker.

## Running standalone

```bash
DATABASE_URL=postgresql://user:pass@localhost/openshield \
OPENSHIELD_TENANT_ID=my-tenant \
python -m openshield_mcp.server
```

The server speaks JSON-RPC over stdin/stdout and is designed to be launched
by an MCP host process, not run interactively.

## Security notes

- `OPENSHIELD_TENANT_ID` is always read from the environment. The LLM cannot
  override it through tool arguments.
- Write tools are gated by `OPENSHIELD_MCP_ROLE`: `scan_subscription` is denied
  unless the role is `operator` or `admin`, mirroring the HTTP API's RBAC.
- `scan_subscription` goes through the shared scan-admission path (advisory
  lock, idempotency, one-active-scan), so it cannot stampede scans.
- No Flask or HTTP server code is present in this module.
