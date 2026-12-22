"""Run a provider's checks and report what could not be read.

A check that cannot read its evidence is listed as failed. It never counts as a
pass, because missing permissions would otherwise look like a clean account.
"""

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

logger = logging.getLogger(__name__)


class ScanUnavailable(Exception):
    """The scan cannot give a result. The message is shown to users."""


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str
    category: str
    description: str
    remediation: str


@dataclass(frozen=True)
class Hit:
    """One resource that breaks ``rule``."""

    rule: Rule
    resource_id: str
    name: str
    type: str
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Unread:
    """One resource whose evidence for ``rules`` could not be read."""

    rules: Tuple[Rule, ...]


@dataclass(frozen=True)
class Check:
    """``run(client, region)`` yields :class:`Hit` and :class:`Unread`. ``region`` is "" for global checks."""

    rules: Tuple[Rule, ...]
    run: Callable[[Any, str], Iterable[Any]]
    regional: bool = False


class CloudEngine:
    # The evidence graph is built from Azure inventory only.
    snapshot = None

    def __init__(self, account_id: str, client: Any, checks: Iterable[Check]) -> None:
        self.account_id = account_id
        self.client = client
        self.checks = tuple(checks)

    def run_scan(self, scan_id: Optional[str] = None) -> Dict[str, Any]:
        started = datetime.now(timezone.utc).isoformat()
        self.client.connect()
        findings: List[Dict[str, Any]] = []
        failed = set()
        succeeded = 0
        for check in self.checks:
            for region in self.client.regions() if check.regional else [""]:
                try:
                    for item in check.run(self.client, region):
                        if isinstance(item, Unread):
                            failed.update(rule.id for rule in item.rules)
                        else:
                            findings.append(_finding(item))
                    succeeded += 1
                except Exception as exc:
                    failed.update(rule.id for rule in check.rules)
                    logger.warning("Checks %s failed in %s: %s", [r.id for r in check.rules], region or "global", exc)
        if not succeeded:
            raise ScanUnavailable(self.client.nothing_read)
        return {
            "scan_id": scan_id or str(uuid.uuid4()),
            "started_at": started,
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "findings": findings,
            "failed_rule_ids": sorted(failed),
            # CVE lookup knows Azure rules only.
            "cve_enrichment_status": None,
        }


def _finding(hit: Hit) -> Dict[str, Any]:
    rule = hit.rule
    return {
        "rule_id": rule.id,
        "rule_name": rule.name,
        "severity": rule.severity,
        "category": rule.category,
        "resource_id": hit.resource_id,
        "resource_name": hit.name,
        "resource_type": hit.type,
        "description": rule.description,
        "remediation": rule.remediation,
        "metadata": hit.evidence,
        "detected_at": datetime.now(timezone.utc).isoformat(),
    }


ADMIN_PORTS = (22, 3389)
ANYWHERE = ("0.0.0.0/0", "::/0")


def exposed_ports(low: int, high: int) -> List[int]:
    return [port for port in ADMIN_PORTS if low <= port <= high]
