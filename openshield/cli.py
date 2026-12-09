"""Command line entry point for Azure scans and CSPM AI queries."""

import argparse
import json
import logging
import os
import re
import sys
from importlib.metadata import PackageNotFoundError, version

from azure.core.exceptions import ClientAuthenticationError, HttpResponseError
from azure.identity import CredentialUnavailableError
from azure.mgmt.resource import SubscriptionClient

_SUBSCRIPTION_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _report(result: dict, output_format: str) -> None:
    if output_format == "json":
        print(json.dumps(result, indent=2))
        return
    print(f"OpenShield scan {result['scan_id']}")
    print(f"Subscription: {result['subscription_id']}")
    print(f"Status: {result['status']}")
    print(f"Findings: {result['total_findings']}")
    for finding in result["findings"]:
        print(
            f"  [{finding.get('severity', 'UNKNOWN')}] {finding.get('rule_id', 'UNKNOWN')}: "
            f"{finding.get('resource_id', finding.get('resource_name', 'unknown resource'))}"
        )
    print("Failed rules: " + (", ".join(result["failed_rule_ids"]) or "none"))


def _preflight(credential: object, subscription_id: str) -> None:
    """Reject missing credentials and inaccessible subscriptions before scanning."""
    credential.get_token("https://management.azure.com/.default")
    SubscriptionClient(credential).subscriptions.get(subscription_id)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="openshield", description="Scan Azure subscriptions and query the OpenShield CSPM AI agent."
    )
    try:
        package_version = version("owasp-openshield")
    except PackageNotFoundError:
        package_version = "development"
    parser.add_argument("--version", action="version", version=f"%(prog)s {package_version}")
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="Scan an Azure subscription")
    scan.add_argument(
        "--subscription-id",
        default=os.environ.get("AZURE_SUBSCRIPTION_ID"),
        help="Azure subscription UUID (defaults to AZURE_SUBSCRIPTION_ID)",
    )
    scan.add_argument("--format", choices=("text", "json"), default="text")

    ask = commands.add_parser(
        "ask",
        help="Query a running OpenShield API",
        description="Send a question to the CSPM AI agent on a running OpenShield API.",
    )
    ask.add_argument("question", help="Question to ask the CSPM AI agent")
    ask.add_argument(
        "--subscription",
        "-s",
        dest="subscription",
        default=None,
        help="Azure subscription ID (defaults to AZURE_SUBSCRIPTION_ID)",
    )
    ask.add_argument(
        "--framework", "-f", dest="framework", default=None, help="Optional framework hint: mcsb, cis, or iso27001"
    )
    ask.add_argument(
        "--url",
        dest="url",
        default=None,
        help="API base URL (defaults to OPENSHIELD_API_URL or http://localhost:5000)",
    )
    ask.add_argument("--token", dest="token", default=None, help="Bearer token (defaults to OPENSHIELD_TOKEN)")

    args = parser.parse_args(argv)

    if args.command == "ask":
        return _run_ask(args)
    return _run_scan(args)


def _run_scan(args: argparse.Namespace) -> int:
    if not args.subscription_id or not _SUBSCRIPTION_RE.fullmatch(args.subscription_id):
        return _failure(
            args, "invalid_configuration", "Provide a valid UUID with --subscription-id or AZURE_SUBSCRIPTION_ID."
        )

    # Azure SDK and legacy rule exceptions can contain resource details. The
    # public CLI prints safe status codes and rule IDs instead of raw logs.
    previous_logging_level = logging.root.manager.disable
    logging.disable(logging.CRITICAL)

    try:
        from scanner.engine import ScanEngine

        engine = ScanEngine(args.subscription_id)
        # Fail before rule evaluation if the configured Azure credential chain
        # cannot authenticate. Rules may otherwise turn auth failures into
        # empty inventories and misleading clean results.
        _preflight(engine.client.credential, args.subscription_id)
        result = engine.run_scan()
    except (ClientAuthenticationError, CredentialUnavailableError):
        return _failure(
            args, "authentication_failed", "Azure authentication failed; check your credential configuration."
        )
    except HttpResponseError:
        return _failure(args, "subscription_unavailable", "Azure denied or could not find this subscription.")
    except Exception as exc:
        return _failure(args, "scan_failed", f"Scanner failed before completion ({type(exc).__name__}).")
    finally:
        logging.disable(previous_logging_level)

    if result["failed_rule_ids"]:
        result["status"] = "incomplete"
    _report(result, args.format)
    return 2 if result["status"] != "completed" else 0


def _run_ask(args: argparse.Namespace) -> int:
    """Send a question to the CSPM AI agent at POST /api/agent/query."""
    import requests

    subscription_id = args.subscription or os.environ.get("AZURE_SUBSCRIPTION_ID")
    if not subscription_id:
        print("error: --subscription is required (or set AZURE_SUBSCRIPTION_ID)", file=sys.stderr)
        return 1

    token = args.token or os.environ.get("OPENSHIELD_TOKEN")
    if not token:
        print("error: --token is required (or set OPENSHIELD_TOKEN)", file=sys.stderr)
        return 1

    url = args.url or os.environ.get("OPENSHIELD_API_URL", "http://localhost:5000")
    body: dict = {"question": args.question, "subscription_id": subscription_id}
    if args.framework:
        body["framework"] = args.framework
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    try:
        resp = requests.post(f"{url}/api/agent/query", json=body, headers=headers, timeout=120)
    except requests.exceptions.RequestException as exc:
        print(f"error: cannot connect to {url} ({exc})", file=sys.stderr)
        return 1

    if resp.status_code == 200:
        data = resp.json()
        print(data.get("answer", ""))
        tools = " | ".join(data.get("tools_used") or []) or "-"
        confidence = data.get("confidence", "-")
        iterations = data.get("iterations", "-")
        print(f"\n[tools used: {tools} | confidence: {confidence} | iterations: {iterations}]")
        return 0

    try:
        error_msg = resp.json().get("error", resp.text)
    except Exception:
        error_msg = resp.text
    print(f"error: {error_msg}", file=sys.stderr)
    return 1


def _failure(args: argparse.Namespace, status: str, message: str) -> int:
    if args.format == "json":
        print(
            json.dumps(
                {"status": status, "subscription_id": args.subscription_id, "failed_rule_ids": [], "error": message}
            )
        )
    else:
        print(f"OpenShield {status}: {message}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
