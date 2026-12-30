"""Build a management summary from approved local or hosted evidence.

Only the operator's plan supplies business labels. Never forward cloud identifiers,
provider error text, tag values or free-form finding text to the client report.
"""

import json
import re
from collections import Counter, defaultdict
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

from openshield.accounts import account_ref, parse_account_ref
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


def _regions(target: Row, coverage: Row, gaps: list[str]) -> None:
    actual = _ids(coverage["regions"], AWS_REGION)
    excluded = _ids(coverage["excluded_regions"], AWS_REGION)
    if actual & excluded:
        raise ValueError("Inconsistent AWS regions")
    approved = set(target.get("regions", actual | excluded))
    if actual - approved:
        raise ReportError("A scan includes AWS regions outside the approved plan.")
    if approved - actual:
        gaps.append("Missing AWS regions " + ", ".join(sorted(approved - actual)))
    if not actual:
        gaps.append("No AWS regions verified.")
    target["scanned_regions"] = sorted(actual)
    target["excluded_region_count"] = len(excluded)


def _assess(target: Row, scan: Row, cutoff: datetime | None, coverage: Row) -> None:
    """Apply the same scope, age and evidence requirements to both sources."""
    provider = target["provider"]
    gaps = []
    if scan["status"] == "incomplete":
        gaps.append("Scan incomplete. Review the scan and retry failed reads.")
    started, completed = timestamp(scan["started_at"]), timestamp(scan["completed_at"])
    if completed < started or completed > datetime.now(timezone.utc) + timedelta(minutes=5):
        raise ValueError("Invalid scan interval")
    evidence_at = min(started, timestamp(coverage["read_time"])) if coverage.get("read_time") else started
    if cutoff and evidence_at < cutoff:
        gaps.append(
            f"Evidence from {evidence_at:%Y-%m-%d %H:%M UTC} exceeds the approved age limit. Rescan this target."
        )
    if provider == "aws":
        _regions(target, coverage, gaps)
    decisions = _ids(coverage["decided_controls"], _CONTROL_ID)
    unresolved = _ids(coverage["unresolved_controls"], _CONTROL_ID)
    if not decisions:
        gaps.append("No pass or fail decisions. Check permissions and applicability.")
    if unresolved:
        gaps.append(f"Review {_count(len(unresolved), 'control')} with missing or failed evidence.")
    missing = sorted(set(target.get("required_controls", [])) - decisions)
    if missing:
        gaps.append("Required controls without a decision " + ", ".join(missing))
    for code, count in sorted(coverage["gaps"].items()):
        action = _GAP_ACTIONS.get(code, "Review the failed reads and collect fresh evidence.")
        gaps.append(f"{action} ({count})")
    if provider in _SERVER_TYPES:
        reported = coverage["servers"]
        count = reported["discovered"]
        target.update(servers=count, linked_servers=reported["with_findings"])
        if coverage.get("server_inventory_incomplete"):
            gaps.append("Server inventory incomplete. Verify the compute and region reads before comparing counts.")
        elif count != target.get("expected_servers", count):
            gaps.append(f"Expected {target['expected_servers']} servers and found {count}. Reconcile inventory.")
        if provider == "aws":
            absent = count - reported["patch_evidence"].get("reported", 0)
            target["servers_without_patch_evidence"] = absent
            if absent and "CMP-009" in target.get("required_controls", []):
                gaps.append(f"Missing required patch evidence on {absent} of {count} servers.")
    target.update(
        status="incomplete" if gaps else "completed",
        completed_at=completed.isoformat(),
        evidence_at=evidence_at.isoformat(),
        findings=scan["total_findings"],
        inventory=coverage["inventory"],
        inventory_status=coverage["inventory_status"],
        directly_assessed=coverage["directly_assessed"],
        without_direct_decision=coverage["inventory"] - coverage["directly_assessed"],
        inventory_only=coverage["inventory_only"],
        controls_selected=coverage["controls_selected"],
        controls_with_decisions=len(decisions),
        evaluations=coverage["evaluations"],
        unresolved_controls=sorted(unresolved),
        required_without_decision=missing,
        gaps=gaps,
    )


def add_azure_coverage(result: Row, snapshot) -> None:
    """Describe Azure evidence without changing the legacy scan status or score."""
    scope = f"/subscriptions/{result['subscription_id']}"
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


def coverage_summary(scan: Row) -> Row:
    """Reduce engine output to counts and control IDs, without any resource or credential data."""
    coverage = scan["coverage"]
    decided = {row["rule_id"] for row in scan["evaluations"] if row["status"] in ("PASS", "FAIL")}
    unresolved = {row["rule_id"] for row in scan["evaluations"] if row["status"] in ("ERROR", "UNKNOWN")}

    def key(row):
        return row["resource_id"].lower() if scan["provider"] == "azure" else row["resource_id"]

    assessed = {key(row) for row in scan["evaluations"] if row["status"] in ("PASS", "FAIL")}
    linked = defaultdict(set)
    for finding in scan["findings"]:
        linked[finding["rule_id"]].update(finding.get("metadata", {}).get("related_server_ids", []))
    inventory_status = "reported" if scan["inventory"] else "empty"
    if any(gap["reason_code"] == "INVENTORY_UNAVAILABLE" for gap in coverage["gaps"]):
        inventory_status = "partial" if scan["inventory"] else "unavailable"
    server_type = _SERVER_TYPES.get(scan["provider"])
    return {
        "inventory": len(scan["inventory"]),
        "inventory_status": inventory_status,
        "server_inventory_incomplete": bool(server_type)
        and any(gap.get("resource_type") in (server_type, "ec2/regions") for gap in coverage["gaps"]),
        "inventory_only": sum(coverage["unsupported"].values()),
        "directly_assessed": sum(key(row) in assessed for row in scan["inventory"]),
        "controls_selected": len(coverage["control_ids"]),
        "controls_with_decisions": len(decided),
        "decided_controls": sorted(decided),
        "unresolved_controls": sorted(unresolved.union(scan["failed_rule_ids"])),
        "linked_by_control": {rule: len(ids) for rule, ids in linked.items() if ids},
        "gaps": dict(Counter(gap["reason_code"] for gap in coverage["gaps"])),
        "score_withheld": scan["score"] is None,
        **{
            key: coverage[key]
            for key in (
                "evaluations",
                "servers",
                "regions",
                "excluded_regions",
                "read_time",
                "max_snapshot_age_days",
                "min_snapshot_valid_days",
            )
            if key in coverage
        },
    }


def _check_assets(scope: str, assets: dict[str, Row], actual: set[str]) -> None:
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


def _summarize(scan: Row, scope: str, target: Row, cutoff: datetime | None, priorities: dict) -> None:
    provider = target["provider"]
    if scan["provider"] != provider or scan["status"] not in ("completed", "incomplete"):
        raise ValueError("Invalid scan")
    if scan["severity_contract_version"] != CONTRACT_VERSION:
        raise ValueError("Incompatible severity contract")
    if provider == "azure" and scope != "/subscriptions/" + scan["subscription_id"].lower():
        raise ReportError("The Azure subscription does not match its scan scope.")
    coverage = scan["coverage"]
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
        _check_assets(scope, assets, _ids(coverage["regions"], AWS_REGION))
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
    assessed, failures = set(), set()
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
            if key in assets:
                assessed.add(key)
            if status == "FAIL":
                failures.add((rule, key))
    if dict(counts) != coverage["evaluations"] or controls != (observed | failed):
        raise ValueError("Inconsistent control coverage")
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
        group["severities"][normalize_severity(finding["severity"])] += 1
        group["targets"][target["name"]] = target
        group["servers"].update(related)
    if failures - seen or scan["total_findings"] != len(scan["findings"]):
        raise ValueError("Missing findings")

    if provider in _SERVER_TYPES:
        reported = coverage["servers"]
        if reported["discovered"] != len(servers) or reported["with_findings"] != len(linked):
            raise ValueError("Inconsistent server counts")
        if provider == "aws":
            states = Counter(assets[key]["attributes"]["patch_evidence"] for key in servers)
            summary = reported["patch_evidence"]
            if (
                set(states) - {"reported", "not_observed", "unknown"}
                or any(type(n) is not int for n in summary.values())
                or dict(states) != summary
            ):
                raise ValueError("Inconsistent AWS patch evidence")
    unsupported = coverage["unsupported"].values()
    if any(type(n) is not int or n < 0 for n in unsupported) or sum(unsupported) > len(assets) - len(assessed):
        raise ValueError("Invalid inventory-only count")
    _assess(target, scan, cutoff, coverage_summary(scan))


def _priorities(groups: dict) -> list[Row]:
    result = []
    for rule, group in groups.items():
        control = _PORTABLE.get(rule)
        targets = list(group["targets"].values())
        result.append(
            {
                "rule_id": rule,
                "title": control.title if control else f"Review {rule}",
                "action": control.remediation
                if control
                else "Review the original finding and its remediation guidance with the responsible team.",
                "severity": max(group["severities"], key=severity_rank),
                "critical_targets": sum(t["critical"] for t in targets),
                "targets": sorted(t["name"] for t in targets),
                "owners": sorted({t["owner"] for t in targets}),
                "findings": sum(group["severities"].values()),
                "linked_servers": len(group["servers"]) + group["linked_count"],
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
    return defaultdict(lambda: {"severities": Counter(), "targets": {}, "servers": set(), "linked_count": 0})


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
    return _finish(plan, targets, groups, len(scans))


def hosted_report(plan: Row, load: Callable[[list[str]], list[Row]]) -> Row:
    """Apply the same plan to authorized database aggregates. Never accept file paths."""
    try:
        refs = {}
        for scope, target in _plan(plan).items():
            provider = target["provider"]
            ref = account_ref(provider, scope.removeprefix(_SCOPES[provider][0]))
            parse_account_ref(ref)  # Hosted GCP accounts require project IDs.
            if ref in refs:
                raise ValueError("Repeated hosted account")
            refs[ref] = target
    except _BAD_INPUT:
        raise ReportError("Invalid hosted account or client plan.") from None
    days = plan.get("max_scan_age_days")
    cutoff = datetime.now(timezone.utc) - timedelta(days=days) if days else None
    groups = _groups()
    supplied = 0
    for scan in load(list(refs)):
        provider = scan["provider"]
        target = refs[account_ref(provider, scan["subscription_id"])]
        if scan["status"] not in ("completed", "incomplete"):
            target.update(status="missing", gaps=["No finished evidence. Check the latest scan task."])
            continue
        supplied += 1
        counts = scan["counts"]
        total = sum(row["count"] for row in counts)
        coverage = scan["coverage"]
        if coverage:
            _assess(target, scan, cutoff, coverage)
        else:
            # Historical runs and v1 imports contain findings but no resource coverage.
            if target.get("regions"):
                raise ReportError("The saved scan has no verifiable AWS region list.")
            target.update(
                findings=total,
                completed_at=timestamp(scan["completed_at"]).isoformat(),
                gaps=["Inventory coverage unavailable. Run a native inventory scan to verify this scope."],
            )
        if scan["latest_status"] != scan["status"]:
            target["gaps"].append("A newer attempt has no results. Review the latest task before relying on this scan.")
        if total != scan["total_findings"]:
            target["gaps"].append("Saved finding counts disagree. Reconcile the scan before sign-off.")
            target["findings"] = total
        if target["gaps"]:
            target["status"] = "incomplete"
        seen = set()
        for row in counts:
            rule = row["rule_id"] or ""
            # An external collector can supply arbitrary IDs. Keep its free text
            # out of this report and never merge its controls with native ones.
            if provider == "azure" and rule.startswith("AZ-") and _CONTROL_ID.fullmatch(rule):
                key = _SHARED.get(rule, rule)
            elif coverage and rule in _PORTABLE:
                key = rule
            elif re.fullmatch(r"(?:AWS|GCP)-[A-Z0-9]{2,10}-[0-9]{3}", rule) and rule.startswith(provider.upper() + "-"):
                key = rule
            else:
                key = provider.upper() + " collection findings"
            group = groups[key]
            group["severities"][normalize_severity(row["severity"])] += row["count"]
            group["targets"][target["name"]] = target
            if coverage and rule not in seen:
                group["linked_count"] += coverage["linked_by_control"].get(rule, 0)
                seen.add(rule)
    return _finish(plan, refs, groups, supplied)


def _finish(plan: Row, targets: dict[str, Row], groups: dict, supplied: int) -> Row:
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
    totals["targets_with_inventory"] = sum(bool(t.get("inventory")) for t in results)
    return {
        "client": plan["client"],
        "status": "completed" if all(t["status"] == "completed" for t in results) else "incomplete",
        "summary": {"approved_targets": len(results), "scans_supplied": supplied, **totals},
        "targets": results,
        "priorities": _priorities(groups),
        "limitations": [
            "Counts reflect supplied scans and visible resources only. Server links cover AWS and Contabo.",
            "A direct assessment means at least one pass or fail decision. It does not establish compliance.",
            "Reconcile inventory-only resources and missing evidence with each owner before sign-off.",
        ],
    }


def _count(n: int, singular: str) -> str:
    return f"{n} {singular}{'' if n == 1 else 's'}"


def render_text(report: Row) -> str:
    totals = report["summary"]
    lines = [
        f"OpenShield | {report['client']} | {report['status'].upper()}",
        f"{totals['scans_supplied']} of {_count(totals['approved_targets'], 'approved scan')} supplied",
        f"{_count(totals['findings'], 'finding')} | Inventory records for "
        f"{totals['targets_with_inventory']} of {_count(totals['approved_targets'], 'target')}",
    ]
    if totals["targets_with_inventory"]:
        lines.append(f"{totals['directly_assessed']} of {_count(totals['inventory'], 'resource')} directly assessed")
    if totals["servers"]:
        lines.append(
            f"{totals['linked_servers']} of {_count(totals['servers'], 'inventoried server')} linked to findings"
        )
    lines.extend(["", "Coverage and gaps"])
    for target in report["targets"]:
        critical = " | critical" if target["critical"] else ""
        lines.append(
            f"{target['name']} | {target['provider']} | {target['environment']}{critical} | "
            f"{target['owner']} | {target['status'].upper()}"
        )
        if "findings" not in target:
            lines.extend(f"  * {gap}" for gap in target["gaps"])
            continue
        completed = timestamp(target["completed_at"])
        result = f"  {completed:%Y-%m-%d %H:%M UTC} | {_count(target['findings'], 'finding')}"
        if "inventory" in target:
            lines.append(
                f"{result} | {target['controls_with_decisions']} of "
                f"{_count(target['controls_selected'], 'control')} with decisions"
            )
            if target.get("scanned_regions"):
                lines.append("  AWS regions scanned | " + ", ".join(target["scanned_regions"]))
            if target["inventory"]:
                resources = _count(target["inventory"], "resource")
                assessed = f"  {target['directly_assessed']} of {resources} directly assessed"
                if target["without_direct_decision"]:
                    assessed += f" | {target['without_direct_decision']} without a direct decision"
                    if target["inventory_only"]:
                        assessed += f", including {_count(target['inventory_only'], 'inventory-only resource')}"
                lines.append(assessed)
            elif target["inventory_status"] == "unavailable":
                lines.append("  Inventory unavailable. Resource coverage is unknown.")
            else:
                lines.append("  No inventory records returned.")
            if target.get("servers"):
                lines.append(
                    f"  {_count(target['servers'], 'server')} | {target['linked_servers']} with linked findings"
                )
            if target.get("servers_without_patch_evidence") and "CMP-009" not in target.get("required_controls", []):
                lines.append(f"  Servers without reported patch evidence | {target['servers_without_patch_evidence']}")
            if target["unresolved_controls"]:
                counts = target["evaluations"]
                lines.append(f"  {counts.get('UNKNOWN', 0)} unknown and {counts.get('ERROR', 0)} error evaluations")
        else:
            lines.append(f"{result} | Coverage unknown")
        lines.extend(f"  * {gap}" for gap in target["gaps"])
    lines.extend(["", "Priorities by severity, business criticality and reach"])
    for index, p in enumerate(report["priorities"], start=1):
        lines.extend(
            [
                f"{index}. [{p['severity']}] {p['rule_id']} | {p['title']}",
                f"   {_count(p['findings'], 'finding')} | {_count(p['linked_servers'], 'linked server')} | "
                f"{', '.join(p['targets'])}",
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
        if scan["score"] is None or target["inventory_only"]:
            # v1 consumers compute a score from findings alone. Exporting would
            # silently turn an unscored inventory into a scored assessment.
            raise ReportError(
                "Collection v1 cannot preserve a withheld score. Use a native inventory scan or local report."
            )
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
