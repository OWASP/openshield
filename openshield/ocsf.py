"""Send another scanner's results to OpenShield.

    python -m openshield.ocsf results.json --account oracle:my-tenancy --url https://openshield.example.com

``results.json`` holds a list of OCSF findings, which Prowler and other scanners
can write, or one document that already follows ``contracts/collection.v1.json``.
Use ``-`` to read standard input. The token comes from ``OPENSHIELD_TOKEN`` and
needs the operator role.
"""

import argparse
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List
from urllib.parse import urlsplit

import requests

from openshield.accounts import parse_account_ref
from openshield.collection import CONTRACT, CollectionError, parse_collection

TOKEN_ENV = "OPENSHIELD_TOKEN"  # nosec B105
_COMPLIANCE_FINDING = 2003
_DETECTION_FINDING = 2004


def _outcome(event: Dict[str, Any]) -> str:
    compliance = event.get("compliance") or {}
    return str(event.get("status_code") or compliance.get("status") or "").upper()


def _time(event: Dict[str, Any]) -> str:
    if event.get("time_dt"):
        moment = datetime.fromisoformat(str(event["time_dt"]).replace("Z", "+00:00"))
    else:
        # OCSF times are milliseconds. Some scanners write seconds.
        value = event["time"]
        moment = datetime.fromtimestamp(value / 1000 if value > 1e11 else value, timezone.utc)
    return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).isoformat()


def _findings(event: Dict[str, Any], detected: str) -> List[Dict[str, Any]]:
    info = event["finding_info"]
    rule = (event.get("metadata") or {}).get("event_code") or info.get("types", [None])[0] or info["title"]
    remediation = (event.get("remediation") or {}).get("desc")
    found = []
    for resource in event["resources"]:
        resource_id = resource.get("uid") or resource["name"]
        evidence = {"region": resource.get("region"), "detail": event.get("status_detail")}
        found.append(
            {
                "rule_id": str(rule)[:512],
                "rule_name": str(info["title"])[:512],
                "severity": str(event["severity"]).upper(),
                "category": str((resource.get("group") or {}).get("name") or "Cloud"),
                "resource_id": resource_id,
                "resource_name": resource.get("name") or resource_id,
                "resource_type": resource.get("type") or "Resource",
                "description": str(info.get("desc") or "")[:4000] or None,
                "remediation": str(remediation or "")[:4000] or None,
                "evidence": {key: value for key, value in evidence.items() if value},
                "detected_at": detected,
            }
        )
    return found


def convert(events: Any, account: str) -> Dict[str, Any]:
    """Return a collection document holding the failed checks in ``events``."""
    provider, account_id = parse_account_ref(account)
    if not isinstance(events, list) or not events:
        # An empty file is no evidence that the account is clean.
        raise CollectionError("the file has no results")
    findings: Dict[tuple, Dict[str, Any]] = {}
    times = []
    try:
        for event in events:
            if event.get("class_uid") not in (_COMPLIANCE_FINDING, _DETECTION_FINDING) or not _outcome(event):
                raise CollectionError("the file must hold OCSF findings with a pass or fail status")
            owner = ((event.get("cloud") or {}).get("account") or {}).get("uid")
            if owner and str(owner).lower() != account_id:
                raise CollectionError("the file has results of another account")
            times.append(_time(event))
            if _outcome(event) not in ("FAIL", "FAILED"):
                continue
            for finding in _findings(event, times[-1]):
                findings.setdefault((finding["rule_id"], finding["resource_id"]), finding)
    except (KeyError, TypeError, AttributeError, IndexError) as exc:
        raise CollectionError(f"a result has an unexpected shape: {exc}") from exc
    times.sort(key=datetime.fromisoformat)
    return {
        "contract_version": CONTRACT["version"],
        "provider": provider,
        "account_id": account_id,
        # The same results always get the same ID, so sending a file twice adds nothing.
        "scan_id": str(uuid.uuid5(uuid.NAMESPACE_URL, account + json.dumps(events, sort_keys=True, default=str))),
        "started_at": times[0],
        "completed_at": times[-1],
        "status": "completed",
        "capabilities": [],
        "errors": [],
        "findings": list(findings.values()),
    }


def main(arguments: Any = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m openshield.ocsf", description="Send scan results to OpenShield.")
    parser.add_argument("file", help="results file, or - for standard input")
    parser.add_argument("--account", help="Expected provider:account, required for OCSF results")
    parser.add_argument("--url", default="http://127.0.0.1:8000", help="address of the OpenShield server")
    options = parser.parse_args(arguments)
    token, address = os.environ.get(TOKEN_ENV, ""), urlsplit(options.url)
    if not token:
        parser.error(f"set {TOKEN_ENV}")
    if address.scheme != "https" and address.hostname not in ("127.0.0.1", "localhost", "::1"):
        parser.error("--url must use https")
    try:
        if options.file == "-":
            document = json.load(sys.stdin)
        else:
            with open(options.file, encoding="utf-8-sig") as handle:
                document = json.load(handle)
        if not isinstance(document, dict):
            if not options.account:
                parser.error("--account is required for OCSF results")
            document = convert(document, options.account)
        parsed = parse_collection(document)
        if options.account is not None and parse_account_ref(options.account) != (
            parsed["provider"],
            parsed["account_id"],
        ):
            raise CollectionError("The collection does not match the expected account")
    except (OSError, ValueError) as exc:
        print(f"Not sent: {exc}", file=sys.stderr)
        return 1
    try:
        response = requests.post(
            options.url.rstrip("/") + "/api/collections",
            json=document,
            headers={"Authorization": f"Bearer {token}"},
            timeout=60,
            allow_redirects=False,
        )
        answer = response.json()
    except (requests.RequestException, ValueError):
        print("Not sent: the server did not give a usable answer", file=sys.stderr)
        return 1
    if response.status_code not in (200, 201):
        print(f"Refused: {answer.get('error', response.status_code)}", file=sys.stderr)
        return 1
    print(f"Stored {len(document['findings'])} findings as scan {answer['scan_id']} ({answer['outcome']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
