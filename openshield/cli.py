"""Command line entry point for the standalone cloud scanner."""

import argparse
import json
import logging
import os
import re
import sys
from collections import Counter
from collections.abc import Iterator
from importlib.metadata import PackageNotFoundError, version

from azure.core.exceptions import ClientAuthenticationError, HttpResponseError
from azure.identity import CredentialUnavailableError
from azure.mgmt.resource import SubscriptionClient

from scanner.cloud import (
    AWS_ACCOUNT,
    AWS_REGION,
    CONTABO_CUSTOMER,
    SUBSCRIPTION_ID,
    AuthenticationFailed,
    InvalidConfiguration,
    ScopeUnavailable,
    identifier,
)

PROVIDERS = ("azure", "aws", "contabo", "gcp")


def _report(result: dict, output_format: str) -> None:
    if output_format == "json":
        print(json.dumps(result, indent=2))
        return
    print(f"OpenShield scan {result['scan_id']}")
    if "scope" in result:
        print(f"Provider: {result['provider']}")
        print(f"Scope: {result['scope']}")
    else:
        print(f"Subscription: {result['subscription_id']}")
    print(f"Status: {result['status']}")
    print(f"Findings: {result['total_findings']}")
    for finding in result["findings"]:
        print(
            f"  [{finding.get('severity', 'UNKNOWN')}] {finding.get('rule_id', 'UNKNOWN')}: "
            f"{finding.get('resource_id', finding.get('resource_name', 'unknown resource'))}"
        )
        related = finding.get("metadata", {}).get("related_server_ids", []) if "coverage" in result else []
        if related and related != [finding.get("resource_id")]:
            print("    Related servers: " + ", ".join(related))
    print("Failed rules: " + (", ".join(result["failed_rule_ids"]) or "none"))
    if "coverage" in result:
        coverage = result["coverage"]
        print(f"Inventory entries: {len(result['inventory'])}")
        if "servers" in coverage:
            servers = coverage["servers"]
            print(f"Servers: {servers['discovered']} discovered, {servers['with_findings']} with linked findings")
            if servers.get("patch_evidence"):
                print("Patch evidence: " + ", ".join(f"{k}={v}" for k, v in servers["patch_evidence"].items()))
        if "max_snapshot_age_days" in coverage:
            print(f"Snapshot age limit: {coverage['max_snapshot_age_days']} days")
        if "min_snapshot_valid_days" in coverage:
            print(f"Minimum remaining snapshot lifetime: {coverage['min_snapshot_valid_days']} days")
        print(f"Selected controls: {len(coverage['control_ids'])}")
        print("Evaluations: " + ", ".join(f"{k}={v}" for k, v in coverage["evaluations"].items()))
        for key in ("regions", "excluded_regions"):
            if coverage.get(key):
                print(f"{key.replace('_', ' ').title()}: " + ", ".join(coverage[key]))
        for gap in coverage["gaps"]:
            print(f"Gap: {gap['scope']} {gap.get('resource_type', '')} {gap['reason_code']}")
        for kind, count in coverage["unsupported"].items():
            print(f"Inventory only: {kind} ({count})")
        for limit in coverage["limitations"]:
            print(f"Coverage: {limit}")


def _preflight(credential: object, subscription_id: str) -> str | None:
    """Reject missing credentials and inaccessible subscriptions before scanning."""
    credential.get_token("https://management.azure.com/.default")
    subscription = SubscriptionClient(credential).subscriptions.get(subscription_id)
    return getattr(subscription, "tenant_id", None)


def _azure_scan(args: argparse.Namespace) -> dict:
    from scanner.engine import ScanEngine

    engine = ScanEngine(args.subscription_id)
    tenant = _preflight(engine.client.credential, args.subscription_id)
    if args.provider and tenant:
        engine.client.tenant_id = tenant
    result = engine.run_scan()
    for evaluation in result.get("evaluations", []):
        if evaluation.get("reason_code") == "EVALUATOR_EXCEPTION":
            evaluation["reason"] = "Rule evaluation failed."
    if not args.provider:
        return result

    scope = f"/subscriptions/{args.subscription_id}"
    snapshot = getattr(engine, "snapshot", None)
    counts = Counter(e["status"] for e in result.get("evaluations", []))
    gaps = []
    if result.get("snapshot_status") != "COMPLETE":
        gaps.append({"scope": scope, "reason_code": "INVENTORY_UNAVAILABLE", "resource_type": "Azure Resource Graph"})
    if counts["ERROR"]:
        gaps.append({"scope": scope, "reason_code": "EVALUATION_ERRORS"})
    result.update(
        provider="azure",
        scope=scope,
        inventory=[{"resource_type": r.resource_type, "resource_id": r.resource_id} for r in snapshot.resources]
        if snapshot
        else [],
        coverage={
            "control_ids": sorted(
                {e["rule_id"] for e in result.get("evaluations", []) if "rule_id" in e} | set(result["failed_rule_ids"])
            ),
            "evaluations": dict(counts),
            "gaps": gaps,
            "unsupported": {},
            "limitations": [
                "Resource Graph inventory and Azure rules have different coverage. Legacy rules report UNKNOWN."
            ],
        },
    )
    if gaps or result["failed_rule_ids"]:
        result["status"] = "incomplete"
    if result["status"] != "completed" or counts["UNKNOWN"]:
        result["score"] = None
    return result


def _scan(args: argparse.Namespace) -> dict:
    from scanner.engine import ScanEngine

    if args.provider == "aws":
        from scanner import aws_client as aws

        client = aws.connect(args.profile)
        if args.account_id and args.account_id != client.account:
            raise ScopeUnavailable
        return ScanEngine(
            inventory=client.inventory(args.region, args.max_snapshot_age_days, args.owner_tag)
        ).run_scan()
    if args.provider == "contabo":
        from scanner import contabo_client as contabo

        return ScanEngine(
            inventory=contabo.connect().inventory(
                args.customer_id, args.max_snapshot_age_days, args.owner_tag, args.min_snapshot_valid_days
            )
        ).run_scan()
    if args.provider == "gcp":
        from scanner import gcp_client as gcp

        return ScanEngine(inventory=gcp.connect().inventory(args.project_id)).run_scan()
    return _azure_scan(args)


def _scopes(args: argparse.Namespace) -> Iterator[str]:
    if args.provider == "aws":
        from scanner import aws_client as aws

        yield from aws.connect(args.profile).accounts()
    elif args.provider == "gcp":
        from scanner import gcp_client as gcp

        yield from gcp.connect().projects()
    elif args.provider == "contabo":
        from scanner import contabo_client as contabo

        client = contabo.connect()
        yield from client.customers()
    else:
        from azure.identity import DefaultAzureCredential

        for subscription in SubscriptionClient(DefaultAzureCredential()).subscriptions.list():
            yield subscription.subscription_id


def _list_scopes(args: argparse.Namespace) -> int:
    scopes = set()
    try:
        for scope in _scopes(args):
            scopes.add(identifier(scope))
    except (AuthenticationFailed, InvalidConfiguration, ClientAuthenticationError, CredentialUnavailableError):
        raise
    except Exception:
        status = "incomplete"
    else:
        status = "completed" if scopes else "incomplete"
    if args.format == "json":
        print(json.dumps({"provider": args.provider, "scopes": sorted(scopes), "status": status}))
    else:
        print(f"{args.provider} scope discovery: {status}")
        for scope in sorted(scopes):
            print(scope)
    return 0 if status == "completed" else 2


def _common_options(parser: argparse.ArgumentParser, *, required: bool) -> None:
    parser.add_argument(
        "--provider", choices=PROVIDERS, required=required, help="Cloud provider (scan defaults to Azure)"
    )
    parser.add_argument("--profile", help="AWS SDK profile")
    parser.add_argument("--format", choices=("text", "json"), default="text")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="openshield", description="Scan Azure, AWS, Contabo or Google Cloud")
    try:
        package_version = version("owasp-openshield")
    except PackageNotFoundError:
        package_version = "development"
    parser.add_argument("--version", action="version", version=f"%(prog)s {package_version}")
    commands = parser.add_subparsers(dest="command", required=True)
    _common_options(
        commands.add_parser("scopes", help="List visible cloud scopes without running checks"), required=True
    )
    report = commands.add_parser("report", help="Summarize approved scan files locally without cloud access")
    report.add_argument("--plan", required=True, help="Local JSON file listing the client's approved targets")
    report.add_argument("--format", choices=("text", "json"), default="text")
    report.add_argument("scans", nargs="+", metavar="SCAN", help="JSON output from scan --provider ... --format json")
    export = commands.add_parser("export", help="Convert one complete scan to collection JSON locally")
    export.add_argument("--account", required=True, help="Expected non-Azure account in provider:account form")
    export.add_argument("scan", metavar="SCAN", help="A complete explicit-provider JSON scan")
    scan = commands.add_parser("scan", help="Scan one cloud scope")
    _common_options(scan, required=False)
    scan.add_argument("--account-id", help="Require this AWS account ID before scanning")
    scan.add_argument("--customer-id", help="Require this Contabo customer ID before scanning")
    scan.add_argument("--max-snapshot-age-days", help="Check AWS EBS and Contabo snapshot freshness against this limit")
    scan.add_argument("--min-snapshot-valid-days", help="Require a Contabo snapshot valid for at least this many days")
    scan.add_argument(
        "--owner-tag",
        action="append",
        help="Approved AWS tag key or Contabo tag name for server ownership (repeatable)",
    )
    scan.add_argument("--region", action="append", help="AWS region (repeatable, defaults to all enabled regions)")
    scan.add_argument("--project-id", help="Google Cloud project ID or number (defaults to the ADC project)")
    scan.add_argument(
        "--subscription-id",
        help="Azure subscription UUID (defaults to AZURE_SUBSCRIPTION_ID)",
    )
    args = parser.parse_args(argv)

    if args.command == "export":
        from openshield.report import ReportError, export_collection

        try:
            document = export_collection(args.scan, args.account)
        except ReportError as exc:
            print(f"OpenShield export failed. {exc}", file=sys.stderr)
            return 2
        print(json.dumps(document, indent=2))
        return 0

    if args.command == "report":
        from openshield.report import ReportError, build_report, render_text

        try:
            result = build_report(args.plan, args.scans)
        except ReportError as exc:
            if args.format == "json":
                print(json.dumps({"status": "invalid_report", "error": str(exc)}))
            else:
                print(f"OpenShield report failed. {exc}", file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2) if args.format == "json" else render_text(result))
        return 0 if result["status"] == "completed" else 2

    if args.profile is not None and (args.provider != "aws" or not args.profile.strip()):
        return _failure(args, "invalid_configuration", "--profile requires AWS and a nonempty profile name.")
    if args.command == "scan":
        if (
            (args.account_id is not None or args.region)
            and args.provider != "aws"
            or args.project_id is not None
            and args.provider != "gcp"
            or args.subscription_id is not None
            and args.provider not in (None, "azure")
            or args.customer_id is not None
            and args.provider != "contabo"
            or args.min_snapshot_valid_days is not None
            and args.provider != "contabo"
            or (args.max_snapshot_age_days is not None or args.owner_tag)
            and args.provider not in ("aws", "contabo")
        ):
            return _failure(args, "invalid_configuration", "Cloud target options must match --provider.")
        if args.provider in (None, "azure"):
            if args.subscription_id is None:
                args.subscription_id = os.environ.get("AZURE_SUBSCRIPTION_ID")
            if not args.subscription_id or not SUBSCRIPTION_ID.fullmatch(args.subscription_id):
                return _failure(
                    args,
                    "invalid_configuration",
                    "Provide a valid UUID with --subscription-id or AZURE_SUBSCRIPTION_ID.",
                )
        if args.account_id is not None and not AWS_ACCOUNT.fullmatch(args.account_id):
            return _failure(args, "invalid_configuration", "Provide a twelve-digit AWS account ID.")
        if args.customer_id is not None and not CONTABO_CUSTOMER.fullmatch(args.customer_id):
            return _failure(args, "invalid_configuration", "Provide a valid Contabo customer ID.")
        if any(
            tag.strip() != tag or not tag or not tag.isprintable() or len(tag) > 128 for tag in args.owner_tag or []
        ):
            return _failure(args, "invalid_configuration", "Provide an explicit ownership tag name.")
        for option in ("max_snapshot_age_days", "min_snapshot_valid_days"):
            days = getattr(args, option)
            if days is not None:
                if not re.fullmatch(r"[1-9][0-9]{0,5}", days):
                    return _failure(args, "invalid_configuration", "Use a positive whole number of days.")
                setattr(args, option, int(days))
        if args.project_id is not None:
            from scanner.gcp_client import PROJECT_ID

            if not PROJECT_ID.fullmatch(args.project_id):
                return _failure(args, "invalid_configuration", "Provide a Google Cloud project ID or number.")
        if any(not AWS_REGION.fullmatch(r) for r in args.region or ()):
            return _failure(args, "invalid_configuration", "Provide a valid AWS region.")

    # Azure SDK and legacy rule exceptions can contain resource details. The
    # public CLI prints safe status codes and rule IDs instead of raw logs.
    previous_logging_level = logging.root.manager.disable
    logging.disable(logging.CRITICAL)

    try:
        if args.command == "scopes":
            return _list_scopes(args)
        result = _scan(args)
    except InvalidConfiguration:
        return _failure(
            args, "invalid_configuration", "Check the provider profile, project or credential configuration."
        )
    except AuthenticationFailed:
        return _failure(args, "authentication_failed", "Check the provider credentials.")
    except ScopeUnavailable:
        return _failure(args, "scope_unavailable", "Check the selected cloud scope and read access.")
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


def _failure(args: argparse.Namespace, status: str, message: str) -> int:
    if args.format == "json":
        target = {}
        if args.provider in (None, "azure"):
            subscription = getattr(args, "subscription_id", None)
            target["subscription_id"] = subscription if SUBSCRIPTION_ID.fullmatch(subscription or "") else None
        if args.provider:
            target["provider"] = args.provider
        print(json.dumps({"status": status, **target, "failed_rule_ids": [], "error": message}))
    else:
        print(f"OpenShield {status}: {message}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
