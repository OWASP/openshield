"""Check that this install can read every account it is configured for.

    python -m openshield.check

Reads only. Prints one line per account and ends with status 1 if one of them
cannot be scanned, so an installer or a pipeline can stop there.
"""

import os
import sys
from typing import List, Optional

from api.access import deployment_accounts
from openshield.accounts import AZURE, CONTABO, can_scan, contabo_customer, parse_account_ref

_AZURE_SETTINGS = "AZURE_TENANT_ID, AZURE_CLIENT_ID and AZURE_CLIENT_SECRET"


def _check_azure(account_id: str) -> Optional[str]:
    from azure.core.exceptions import AzureError, ClientAuthenticationError, HttpResponseError
    from azure.identity import DefaultAzureCredential
    from azure.mgmt.resource import ResourceManagementClient

    try:
        client = ResourceManagementClient(DefaultAzureCredential(), account_id, retry_total=1)
        next(iter(client.resource_groups.list()), None)
    except ClientAuthenticationError:
        return f"Azure did not accept the credentials. Check {_AZURE_SETTINGS}."
    except HttpResponseError as exc:
        if exc.status_code in (403, 404):
            return "Azure refused to read the subscription. Give the identity the Reader role on it."
        return f"Azure answered with an error (HTTP {exc.status_code})."
    except (AzureError, ValueError):
        return "Azure could not be reached. Check the server's internet access."
    return None


def _check_cloud(provider: str, account_id: str) -> Optional[str]:
    from scanner.hosted_cloud import ScanUnavailable, cloud_engine

    if provider == CONTABO:
        from scanner import contabo_client

        if not can_scan(provider, account_id):
            return "List and pin the Contabo customer on this worker."
        try:
            client = contabo_client.connect()
            next(client.records("users"), None)
            if client.customer == contabo_customer():
                return None
        except Exception:
            pass
        return "Verify the active Contabo customer, credentials and user-list read permission."
    engine = cloud_engine(provider, account_id, connection_check=True)
    # One small check shows whether the scanning role is attached, not only that sign-in works.
    engine.checks = engine.checks[:1]
    try:
        engine.run_scan("connection-check")
    except ScanUnavailable as exc:
        return str(exc)
    return None


def check(reference: str) -> Optional[str]:
    """Return what is wrong with one account, or None when it can be scanned."""
    provider, account_id = parse_account_ref(reference)
    try:
        return _check_azure(account_id) if provider == AZURE else _check_cloud(provider, account_id)
    except Exception as exc:  # A provider library can fail in ways this command should still report.
        return f"The check failed ({type(exc).__name__}). Check the server's internet access and settings."


def main() -> int:
    accounts: List[str] = sorted(deployment_accounts() or ())
    if not accounts and os.environ.get("AZURE_SUBSCRIPTION_ID"):
        accounts = [os.environ["AZURE_SUBSCRIPTION_ID"].strip().lower()]
    if not accounts:
        print("No account is listed. Set OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS or OPENSHIELD_AUTHORIZED_ACCOUNTS.")
        return 1
    failed = 0
    for reference in accounts:
        if not can_scan(*parse_account_ref(reference)):
            print(f"SKIP  {reference}: results come from an outside collector.")
            continue
        problem = check(reference)
        failed += bool(problem)
        print(f"{'FAIL' if problem else 'OK  '}  {reference}{': ' + problem if problem else ''}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
