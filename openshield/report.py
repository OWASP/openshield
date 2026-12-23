"""Build a local management summary from explicit-provider CLI scan files.

Only the operator's plan supplies business labels. Never forward cloud identifiers,
provider error text, tag values or free-form finding text to the client report.
"""

import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from openshield.accounts import parse_account_ref
from openshield.severity import CONTRACT_VERSION, normalize_severity, severity_rank
from scanner.cloud import AWS_ACCOUNT, AWS_REGION, CONTABO_CUSTOMER, SUBSCRIPTION_ID, Row, identifier, rows, timestamp
from scanner.evaluation import STATUSES
from scanner.gcp_client import PROJECT_ID
from scanner.rules._cloud_common import CONTROLS

_PORTABLE = {c.RULE_ID: c for c in CONTROLS}
_SHARED = {c.azure_id: c.RULE_ID for c in CONTROLS if c.azure_id}
_SCOPES = {
    "aws": ("aws://", AWS_ACCOUNT),
    "contabo": ("contabo://", CONTABO_CUSTOMER),
    "azure": ("/subscriptions/", SUBSCRIPTION_ID),
    "gcp": ("gcp://projects/", PROJECT_ID),
}
_SERVER_TYPES = {"aws": "ec2/instance", "contabo": "compute/instances"}
_FIELDS = {
    "name",
    "scope",
    "account",
    "owner",
    "environment",
    "critical",
    "regions",
    "expected_servers",
    "required_controls",
}
_GAP_ACTIONS = {
    "INVENTORY_UNAVAILABLE": "Check read permissions and reconcile the inventory with the provider.",
    "S3_CREDENTIALS_REQUIRED": "Provide read credentials for the approved Contabo Object Storage allocations.",
    "ATTACHMENT_NOT_IN_INVENTORY": "Reconcile missing server attachments with the compute inventory.",
    "RELATED_INVENTORY_UNAVAILABLE": "Verify read access to linked resources.",
    "RESOURCE_EXPLORER_UNAVAILABLE": "Check the AWS Resource Explorer view for the approved regions.",
    "PARTIAL_EVIDENCE": "Review the partial firewall evidence and repeat the affected checks.",
    "AUTHENTICATION_FAILED": "Renew the approved read identity and repeat the scan.",
}
_BAD_INPUT = (OSError, KeyError, ValueError, TypeError, AttributeError, OverflowError, RecursionError)


class ReportError(Exception):
    """A safe error for the CLI. File names and provider payloads stay local."""


def _unique(pairs: list) -> Row:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return result


def _load(path: str) -> Row:
    with Path(path).open(encoding="utf-8-sig") as stream:
        return json.load(stream, object_pairs_hook=_unique)


def _scope(value: str) -> tuple[str, str]:
    for provider, (prefix, pattern) in _SCOPES.items():
        if (
            value.startswith(prefix)
            and pattern.fullmatch(value[len(prefix) :])
            and value.lower() != "contabo://current"
        ):
            return provider, value.lower() if provider == "azure" else value
    raise ValueError("Unverified scope")


def _account(value: str) -> tuple[str, str]:
    """Translate an approved account, keeping the CLI's exact customer boundary."""
    provider, account = parse_account_ref(identifier(value))
    if provider == "contabo":
        account = value.partition(":")[2]
    return _scope(_SCOPES[provider][0] + account)


def _label(value: str) -> str:
    if identifier(value).strip() != value or len(value) > 120:
        raise ValueError("Invalid label")
    return value


def _ids(values: list, pattern: re.Pattern) -> set[str]:
    ids = set(rows(values))
    if len(ids) != len(values) or not all(pattern.fullmatch(v) for v in ids):
        raise ValueError("Invalid or repeated value")
    return ids


_CONTROL_ID = re.compile(r"(?:AZ-)?[A-Z0-9]{2,8}-[0-9]{3}")


def _plan(plan: Row) -> dict[str, Row]:
    if set(plan) - {"client", "targets", "max_scan_age_days"} or not rows(plan["targets"]):
        raise ValueError("Unknown option or empty plan")
    _label(plan["client"])
    days = plan.get("max_scan_age_days", 1)
    if type(days) is not int or not 1 <= days <= 999999:
        raise ValueError("Invalid age")
    targets = {}
    names = set()
    for item in plan["targets"]:
        if ("scope" in item) == ("account" in item):
            raise ValueError("Specify one scope or account")
        provider, scope = _scope(item["scope"]) if "scope" in item else _account(item["account"])
        name = _label(item["name"])
        if set(item) - _FIELDS or name.casefold() in names or scope in targets:
            raise ValueError("Unknown option or duplicate target")
        names.add(name.casefold())
        if "regions" in item and (provider != "aws" or not _ids(item["regions"], AWS_REGION)):
            raise ValueError("Invalid AWS regions")
        if "expected_servers" in item:
            count = item["expected_servers"]
            if provider not in _SERVER_TYPES or type(count) is not int or count < 0:
                raise ValueError("Invalid server count")
        if type(item.get("critical", False)) is not bool:
            raise ValueError("Invalid business criticality")
        _ids(item.get("required_controls", []), _CONTROL_ID)
        targets[scope] = {
            "provider": provider,
            "name": name,
            "owner": _label(item.get("owner", "Unassigned")),
            "environment": _label(item.get("environment", "Unspecified")),
            "critical": item.get("critical", False),
            **{k: item[k] for k in ("regions", "expected_servers", "required_controls") if k in item},
        }
    return targets


def _resource(key: str, scope: str) -> str:
    key = identifier(key)
    if scope.startswith("/subscriptions/"):
        key = key.lower()
        # Some Azure identity rules report directory objects outside ARM.
        if not key.startswith("/subscriptions/"):
            return key
    if key != scope and not key.startswith(scope + "/"):
        raise ReportError("A resource falls outside the approved scan scope.")
    return key


def _regions(target: Row, coverage: Row, gaps: list[str], scope: str, assets: dict[str, Row]) -> None:
    actual = _ids(coverage["regions"], AWS_REGION)
    excluded = _ids(coverage["excluded_regions"], AWS_REGION)
    if actual & excluded:
        raise ValueError("Inconsistent AWS regions")
    approved = set(target.get("regions", actual | excluded))
    if actual - approved:
        raise ReportError("A scan includes AWS regions outside the approved plan.")
    # The account has both global and regional assets. Check the resource IDs
    # independently of the scan's declared region list before aggregating.
    for key, row in assets.items():
        path = key.removeprefix(scope + "/")
        region, _, remainder = path.partition("/")
        if AWS_REGION.fullmatch(region):
            if region not in actual:
                raise ReportError("AWS inventory does not match the scanned regions.")
            path = remainder
        if not path.startswith(identifier(row["resource_type"]) + "/"):
            raise ValueError("Inconsistent AWS resource path")
    if approved - actual:
        gaps.append("Missing AWS regions " + ", ".join(sorted(approved - actual)))
    if not actual:
        gaps.append("No AWS regions verified.")
    target["scanned_regions"] = sorted(actual)
    target["excluded_region_count"] = len(excluded)


def _summarize(scan: Row, scope: str, target: Row, cutoff: datetime | None, priorities: dict) -> None:
    provider = target["provider"]
    if scan["provider"] != provider or scan["status"] not in ("completed", "incomplete"):
        raise ValueError("Invalid scan")
    if scan["severity_contract_version"] != CONTRACT_VERSION:
        raise ValueError("Incompatible severity contract")
    if provider == "azure" and scope != "/subscriptions/" + scan["subscription_id"].lower():
        raise ReportError("The Azure subscription does not match its scan scope.")
    coverage = scan["coverage"]
    gaps = []
    if scan["status"] == "incomplete":
        gaps.append("Scan incomplete. Review the local scan and retry failed reads.")
    started, completed = timestamp(scan["started_at"]), timestamp(scan["completed_at"])
    if completed < started or completed > datetime.now(timezone.utc) + timedelta(minutes=5):
        raise ValueError("Invalid scan interval")
    evidence_at = min(started, timestamp(coverage["read_time"])) if coverage.get("read_time") else started
    if cutoff and evidence_at < cutoff:
        gaps.append("Scan outside the approved age limit. Rescan this target.")
    controls = _ids(coverage["control_ids"], _CONTROL_ID)
    if provider == "azure":
        if not all(rule.startswith("AZ-") for rule in controls):
            raise ValueError("Unexpected Azure control")
    elif not controls <= _PORTABLE.keys():
        raise ValueError("Unrecognized control")
    failed = _ids(scan["failed_rule_ids"], _CONTROL_ID)
    assets = {_resource(row["resource_id"], scope): row for row in rows(scan["inventory"])}
    if len(assets) != len(scan["inventory"]):
        raise ValueError("Duplicate inventory entry")
    if provider == "aws":
        _regions(target, coverage, gaps, scope, assets)
    # Discovery-only assets can share the compute type but have no server evidence.
    servers = {
        key
        for key, row in assets.items()
        if row["resource_type"] == _SERVER_TYPES.get(provider) and "related_resource_ids" in row
    }
    associations = defaultdict(set)
    for server in servers:
        associations[server].add(server)
        for linked_asset in rows(assets[server]["related_resource_ids"]):
            if linked_asset not in assets:
                raise ValueError("Unknown server attachment")
            associations[linked_asset].add(server)
    decisions, assessed, uncertain, failures = set(), set(), set(), set()
    counts = Counter()
    observed = set()
    for row in rows(scan["evaluations"]):
        rule, status = row["rule_id"], row["status"]
        if status not in STATUSES or rule not in controls:
            raise ValueError("Invalid evaluation")
        observed.add(rule)
        counts[status] += 1
        if status in ("PASS", "FAIL"):
            key = _resource(row["resource_id"], scope)
            if provider != "azure" and (key not in assets or assets[key]["resource_type"] != row["resource_type"]):
                raise ValueError("Unmatched evaluation")
            decisions.add(rule)
            if key in assets:
                assessed.add(key)
            if status == "FAIL":
                failures.add((rule, key))
        elif status in ("ERROR", "UNKNOWN"):
            uncertain.add(rule)
    if dict(counts) != coverage["evaluations"] or controls != (observed | failed):
        raise ValueError("Inconsistent control coverage")
    if not decisions:
        gaps.append("No pass or fail decisions. Check permissions and applicability.")
    if failed or uncertain:
        gaps.append(f"Review {len(failed | uncertain)} controls with missing or failed evidence.")
    missing = sorted(set(target.get("required_controls", [])) - decisions)
    if missing:
        gaps.append("Required controls without a decision " + ", ".join(missing))
    actions = Counter(
        _GAP_ACTIONS.get(g["reason_code"], "Review the failed reads in the local scan and collect fresh evidence.")
        for g in rows(coverage["gaps"])
    )
    gaps.extend(f"{action} ({count})" for action, count in sorted(actions.items()))

    linked = set()
    seen = set()
    for finding in rows(scan["findings"]):
        rule, key = finding["rule_id"], _resource(finding["resource_id"], scope)
        if rule not in controls or (provider != "azure" and (rule, key) not in failures):
            raise ValueError("Unmatched finding")
        if (rule, key) in seen and provider != "azure":
            raise ValueError("Duplicate finding")
        seen.add((rule, key))
        related = set(rows(finding.get("metadata", {}).get("related_server_ids", [])))
        if related != associations.get(key, set()):
            raise ValueError("Unmatched server")
        if provider != "azure" and finding["resource_type"] != assets[key]["resource_type"]:
            raise ValueError("Mismatched finding resource type")
        linked.update(related)
        group = priorities[_SHARED.get(rule, rule)]
        group["severities"].append(normalize_severity(finding["severity"]))
        group["targets"][target["name"]] = target
        group["servers"].update(related)
    if failures - seen or scan["total_findings"] != len(scan["findings"]):
        raise ValueError("Missing findings")

    if provider in _SERVER_TYPES:
        reported = coverage["servers"]
        if reported["discovered"] != len(servers) or reported["with_findings"] != len(linked):
            raise ValueError("Inconsistent server counts")
        target.update(servers=len(servers), linked_servers=len(linked))
        if len(servers) != target.get("expected_servers", len(servers)):
            gaps.append(f"Expected {target['expected_servers']} servers and found {len(servers)}. Reconcile inventory.")
        if provider == "aws":
            states = Counter(assets[key]["attributes"]["patch_evidence"] for key in servers)
            summary = reported["patch_evidence"]
            if (
                set(states) - {"reported", "not_observed", "unknown"}
                or any(type(n) is not int for n in summary.values())
                or dict(states) != summary
            ):
                raise ValueError("Inconsistent AWS patch evidence")
            absent = len(servers) - states["reported"]
            target["servers_without_patch_evidence"] = absent
            if absent and "CMP-009" in target.get("required_controls", []):
                gaps.append(f"Missing required patch evidence on {absent} of {len(servers)} servers.")

    unsupported = coverage["unsupported"].values()
    if any(type(n) is not int or n < 0 for n in unsupported) or sum(unsupported) > len(assets) - len(assessed):
        raise ValueError("Invalid inventory-only count")
    target.update(
        status="incomplete" if gaps else "completed",
        completed_at=completed.isoformat(),
        evidence_at=evidence_at.isoformat(),
        findings=len(scan["findings"]),
        inventory=len(assets),
        directly_assessed=len(assessed),
        without_direct_decision=len(assets) - len(assessed),
        inventory_only=sum(unsupported),
        controls_selected=len(controls),
        controls_with_decisions=len(decisions),
        evaluations=dict(counts),
        unresolved_controls=sorted(uncertain | failed),
        required_without_decision=missing,
        gaps=gaps,
    )


def _priorities(groups: dict) -> list[Row]:
    result = []
    for rule, group in groups.items():
        control = _PORTABLE.get(rule)
        targets = list(group["targets"].values())
        result.append(
            {
                "rule_id": rule,
                "title": control.title if control else f"Azure control {rule}",
                "action": control.remediation
                if control
                else "Review the Azure finding and its linked playbook locally.",
                "severity": max(group["severities"], key=severity_rank),
                "critical_targets": sum(t["critical"] for t in targets),
                "targets": sorted(t["name"] for t in targets),
                "owners": sorted({t["owner"] for t in targets}),
                "findings": len(group["severities"]),
                "linked_servers": len(group["servers"]),
            }
        )
    return sorted(
        result,
        key=lambda p: (
            -severity_rank(p["severity"]),
            -p["critical_targets"],
            -len(p["targets"]),
            -p["linked_servers"],
            -p["findings"],
            p["rule_id"],
        ),
    )


def _groups() -> defaultdict:
    return defaultdict(lambda: {"severities": [], "targets": {}, "servers": set()})


def build_report(plan_path: str, scans: list[str]) -> Row:
    """Only explicit CLI arguments are opened. A plan cannot reference additional files."""
    try:
        plan = _load(plan_path)
        targets = _plan(plan)
        days = plan.get("max_scan_age_days")
        cutoff = datetime.now(timezone.utc) - timedelta(days=days) if days else None
    except _BAD_INPUT:
        raise ReportError("Check the client plan, approved scopes and unique target names.") from None

    groups = _groups()
    scan_ids = set()
    for index, path in enumerate(scans, start=1):
        try:
            scan = _load(path)
            _, scope = _scope(scan["scope"])
            if scope not in targets:
                raise ReportError(f"Scan {index} is outside the approved plan.")
            if "status" in targets[scope]:
                raise ReportError(f"Scan {index} repeats a target. Supply a single scan per scope.")
            if identifier(scan["scan_id"]) in scan_ids:
                raise ReportError("Scan IDs must identify different attempts.")
            scan_ids.add(scan["scan_id"])
            _summarize(scan, scope, targets[scope], cutoff, groups)
        except _BAD_INPUT:
            raise ReportError(f"Check scan {index}. Use unmodified JSON from an explicit-provider scan.") from None
    for target in targets.values():
        if "status" not in target:
            target.update(status="missing", gaps=["Missing scan. Collect an approved scan for this target."])
    results = list(targets.values())
    totals = {
        key: sum(t.get(key, 0) for t in results)
        for key in (
            "findings",
            "inventory",
            "directly_assessed",
            "without_direct_decision",
            "inventory_only",
            "servers",
            "linked_servers",
        )
    }
    return {
        "client": plan["client"],
        "status": "completed" if all(t["status"] == "completed" for t in results) else "incomplete",
        "summary": {"approved_targets": len(results), "scans_supplied": len(scans), **totals},
        "targets": results,
        "priorities": _priorities(groups),
        "limitations": [
            "Counts reflect supplied scans and visible resources only. Server links cover AWS and Contabo.",
            "A direct assessment means at least one pass or fail decision. It does not establish compliance.",
            "Reconcile inventory-only resources and missing evidence with each owner before sign-off.",
        ],
    }


def render_text(report: Row) -> str:
    totals = report["summary"]
    lines = [
        f"OpenShield | {report['client']} | {report['status'].upper()}",
        f"{totals['scans_supplied']} of {totals['approved_targets']} approved scans supplied",
        f"{totals['findings']} findings | "
        f"{totals['directly_assessed']} of {totals['inventory']} resources directly assessed",
        f"{totals['linked_servers']} of {totals['servers']} AWS and Contabo servers linked to findings",
        "",
        "Coverage and gaps",
    ]
    for target in report["targets"]:
        critical = " | critical" if target["critical"] else ""
        lines.append(
            f"{target['name']} | {target['provider']} | {target['environment']}{critical} | "
            f"{target['owner']} | {target['status'].upper()}"
        )
        if target["status"] != "missing":
            lines.append(
                f"  {target['completed_at']} | {target['findings']} findings | "
                f"{target['controls_with_decisions']} of {target['controls_selected']} controls with decisions"
            )
            lines.append(
                f"  {target['directly_assessed']} of {target['inventory']} resources directly assessed | "
                f"{target['inventory_only']} inventory only | "
                f"{target['without_direct_decision']} without a direct decision"
            )
            if "servers" in target:
                lines.append(f"  {target['servers']} servers | {target['linked_servers']} with linked findings")
            if target.get("servers_without_patch_evidence") and "CMP-009" not in target.get("required_controls", []):
                lines.append(f"  Servers without reported patch evidence | {target['servers_without_patch_evidence']}")
            if target["unresolved_controls"]:
                counts = target["evaluations"]
                lines.append(f"  {counts.get('UNKNOWN', 0)} unknown and {counts.get('ERROR', 0)} error evaluations")
        lines.extend(f"  * {gap}" for gap in target["gaps"])
    lines.extend(["", "Priorities by severity, business criticality and reach"])
    for index, p in enumerate(report["priorities"], start=1):
        lines.extend(
            [
                f"{index}. [{p['severity']}] {p['rule_id']} | {p['title']}",
                f"   {p['findings']} findings | {p['linked_servers']} linked servers | {', '.join(p['targets'])}",
                f"   {', '.join(p['owners'])} | {p['action']}",
            ]
        )
    if not report["priorities"]:
        lines.append("No findings recorded in the supplied scans. Check coverage before drawing conclusions.")
    return "\n".join([*lines, "", *report["limitations"]])


def export_collection(path: str, account: str) -> Row:
    """Convert a complete scan for explicit delivery. Never send it or infer an account."""
    from openshield.collection import CONTRACT, parse_collection
    from scanner import aws_client, contabo_client, gcp_client
    from scanner.cloud import Inventory
    from scanner.rules._cloud_common import controls_for

    try:
        provider, scope = _account(account)
        if provider == "azure":
            raise ReportError("Azure uses native scans. The collection contract excludes Azure.")
        scan = _load(path)
        if _scope(scan["scope"]) != (provider, scope):
            raise ReportError("The scan does not match the expected account.")
        target = {"name": "Export", "provider": provider}
        _summarize(scan, scope, target, None, _groups())
        if target["status"] != "completed":
            raise ReportError("Export requires a complete scan with all enabled regions. Review gaps locally.")
        module = {"aws": aws_client, "gcp": gcp_client, "contabo": contabo_client}[provider]
        expected = {c.RULE_ID for c in controls_for(Inventory(provider, scope, module.READERS, ()))}
        if not expected.issubset(scan["coverage"]["control_ids"]):
            raise ReportError("Rescan with all current default controls before exporting.")
        findings = []
        for hit in scan["findings"]:
            control = _PORTABLE[hit["rule_id"]]
            # The receiving API stores resource identifiers. Only send the
            # documented evidence, never raw descriptions or arbitrary metadata.
            evidence = {
                k: v
                for k, v in hit["metadata"].items()
                if k
                in (
                    control.field,
                    "port",
                    "unrestricted",
                    "all_tcp",
                    "snapshot_count",
                    "max_snapshot_age_days",
                    "min_snapshot_valid_days",
                    "MissingCount",
                    "FailedCount",
                )
                and type(v) in (int, bool)
            }
            ports = hit["metadata"].get("unrestricted_ports")
            if ports:
                evidence["unrestricted_ports"] = sorted(set(rows(ports)) & set(control.service_ports))
            if hit["metadata"].get("related_server_ids"):
                evidence["linked_server_count"] = len(set(hit["metadata"]["related_server_ids"]))
            findings.append(
                {
                    "rule_id": control.RULE_ID,
                    "rule_name": control.title,
                    "category": control.category,
                    "severity": normalize_severity(hit["severity"]),
                    "remediation": control.remediation,
                    "resource_id": hit["resource_id"],
                    "resource_type": hit["resource_type"],
                    "resource_name": hit["resource_id"].rsplit("/", 1)[-1],
                    "detected_at": hit["detected_at"],
                    "evidence": evidence,
                }
            )
        document = {
            "contract_version": CONTRACT["version"],
            "provider": provider,
            "account_id": scope.removeprefix(_SCOPES[provider][0]),
            "scan_id": scan["scan_id"],
            "started_at": scan["started_at"],
            "completed_at": scan["completed_at"],
            "status": "completed",
            "errors": [],
            "findings": findings,
            "capabilities": sorted(
                {
                    _PORTABLE[row["rule_id"]].category.lower()
                    for row in scan["evaluations"]
                    if row["status"] in ("PASS", "FAIL")
                }.intersection(CONTRACT["capabilities"])
            ),
        }
        parse_collection(document)
        return document
    except _BAD_INPUT:
        raise ReportError("Check the account and complete scan against the installed collection contract.") from None
