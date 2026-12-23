"""Read-only scanners for clouds other than Azure."""

from openshield.accounts import AWS, GCP
from scanner.hosted_cloud.base import CloudEngine, ScanUnavailable


def cloud_engine(provider: str, account_id: str) -> CloudEngine:
    # Imported here so a worker loads only the clients it uses.
    if provider == AWS:
        from scanner.hosted_cloud.aws import AwsClient, CHECKS

        return CloudEngine(account_id, AwsClient(account_id), CHECKS)
    if provider == GCP:
        from scanner.hosted_cloud.gcp import CHECKS, GcpClient

        return CloudEngine(account_id, GcpClient(account_id), CHECKS)
    raise ScanUnavailable("OpenShield has no scanner for this provider.")


__all__ = ["CloudEngine", "ScanUnavailable", "cloud_engine"]
