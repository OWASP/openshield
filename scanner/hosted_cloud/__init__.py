"""Read-only scanners for clouds other than Azure."""

import os
from collections import Counter

from openshield.accounts import AWS, CONTABO, GCP, can_scan, contabo_customer, inventory_mode
from scanner.cloud import AWS_REGION, InvalidConfiguration, Row, snapshot_days, valid_owner_tags
from scanner.hosted_cloud.base import CloudEngine, ScanUnavailable


def _list(name: str) -> list[str]:
    raw = os.environ.get(name, "").strip()
    return [value.strip() for value in raw.split(",")] if raw else []


def _days(name: str) -> int | None:
    value = os.environ.get(name, "").strip()
    return snapshot_days(value) if value else None


def _coverage(scan: Row) -> Row:
    """Expose counts only. Keep resource identifiers out of the scan summary."""
    coverage = scan["coverage"]
    decided = [row for row in scan["evaluations"] if row["status"] in ("PASS", "FAIL")]
    return {
        "inventory": len(scan["inventory"]),
        "inventory_only": sum(coverage["unsupported"].values()),
        "directly_assessed": len({row["resource_id"] for row in decided}),
        "controls_selected": len(coverage["control_ids"]),
        "controls_with_decisions": len({row["rule_id"] for row in decided}),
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


class InventoryEngine:
    """Run the same inventory readers and controls as the standalone CLI."""

    snapshot = None

    def __init__(self, provider: str, account_id: str) -> None:
        self.provider, self.account_id = provider, account_id

    def _read(self):
        if self.provider == GCP:
            from scanner.hosted_cloud.gcp import GcpClient

            return GcpClient(self.account_id).inventory_client().inventory(self.account_id)

        tags = _list(f"OPENSHIELD_{self.provider.upper()}_OWNER_TAGS")
        if not valid_owner_tags(tags):
            raise InvalidConfiguration
        age = _days("OPENSHIELD_MAX_SNAPSHOT_AGE_DAYS")
        if self.provider == AWS:
            from scanner.hosted_cloud.aws import REGIONS_ENV, AwsClient

            regions = _list(REGIONS_ENV)
            if any(not AWS_REGION.fullmatch(name) for name in regions):
                raise InvalidConfiguration
            return AwsClient(self.account_id).inventory_client().inventory(regions, age, tags)

        from scanner import contabo_client

        customer = contabo_customer()
        if self.provider != CONTABO or not customer or not can_scan(self.provider, self.account_id):
            raise ScanUnavailable("List and pin the Contabo customer on this worker.")
        lifetime = _days("OPENSHIELD_MIN_SNAPSHOT_VALID_DAYS")
        return contabo_client.connect().inventory(customer, age, tags, lifetime)

    def run_scan(self, scan_id: str | None = None) -> Row:
        from scanner.engine import ScanEngine

        try:
            inventory = self._read()
        except InvalidConfiguration:
            raise ScanUnavailable("Check the inventory settings and credential format on the worker.") from None
        except ScanUnavailable:
            raise
        except Exception:
            raise ScanUnavailable("Verify the worker credentials and authorized cloud account.") from None
        result = ScanEngine(inventory=inventory).run_scan(scan_id)
        result["cve_enrichment_status"] = None
        result["coverage_summary"] = _coverage(result)
        return result


def cloud_engine(provider: str, account_id: str, *, connection_check: bool = False) -> CloudEngine | InventoryEngine:
    # Imported here so a worker loads only the clients it uses.
    if not connection_check and inventory_mode(provider):
        if not can_scan(provider, account_id):
            raise ScanUnavailable("This account has no native scanner configured.")
        return InventoryEngine(provider, account_id)
    if provider == AWS:
        from scanner.hosted_cloud.aws import AwsClient, CHECKS

        return CloudEngine(account_id, AwsClient(account_id), CHECKS)
    if provider == GCP:
        from scanner.hosted_cloud.gcp import CHECKS, GcpClient

        return CloudEngine(account_id, GcpClient(account_id), CHECKS)
    raise ScanUnavailable("OpenShield has no scanner for this provider.")


__all__ = ["CloudEngine", "ScanUnavailable", "cloud_engine"]
