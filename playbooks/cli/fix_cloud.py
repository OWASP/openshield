"""Preview one finding's remediation. Only an explicit --apply can write to a cloud.

Run independently with python -m playbooks.cli.fix_cloud RULE_ID RESOURCE_ID.
The scanner never imports or invokes this playbook.
"""

import argparse
import re
import sys
from uuid import uuid4

from scanner import aws_client, contabo_client, gcp_client
from scanner.cloud import identifier
from scanner.rules._cloud_common import CONTROLS

# Each automated change is restricted to one finding and one native resource.
BUCKET = r"([a-z0-9][a-z0-9._-]{1,220}[a-z0-9])"
REGIONAL = r"aws://([0-9]{12})/([a-z]{2}(?:-[a-z]+)+-[0-9]+)/"
TARGETS = {
    ("aws", "versioning"): r"aws://([0-9]{12})/s3/bucket/" + BUCKET,
    ("aws", "public_blocks"): r"aws://([0-9]{12})/s3/bucket/" + BUCKET,
    ("aws", "metadata_tokens"): REGIONAL + r"ec2/instance/(i-[0-9a-f]+)",
    ("aws", "key_rotation"): REGIONAL + r"kms/key/([a-z0-9-]+)",
    ("gcp", "versioning"): r"gcp://projects/([a-z0-9-]+)/storage\.googleapis\.com/Bucket/storage\.googleapis\.com/"
    + BUCKET,
    ("contabo", "versioning"): r"contabo://([a-zA-Z0-9-]+)/object-storages/([a-zA-Z0-9-]+)/s3/bucket/" + BUCKET,
    ("contabo", "snapshots"): r"contabo://([a-zA-Z0-9-]+)/compute/instances/([0-9]+)",
}
GUIDANCE = {
    "aws": {
        "ingress": "Review EC2 security group rule IDs and narrow the affected inbound CIDR. Keep recovery access.",
        "mfa": "Check Organizations root access management first. Do not create credentials for a credentialless root.",
        "encrypted": "Use the service's encrypted migration or restore workflow and verify the copy before cutover.",
        "metadata_tokens": "Test IMDSv2 on every workload before requiring tokens.",
        "patch_compliant": "Review the Systems Manager baseline and maintenance window before patching or rebooting.",
        "public_ipv4_default": "Check dependencies on public addressing before changing the subnet launch setting.",
        "root_access_key": "Identify key usage, migrate to scoped roles and verify access before removing root keys.",
        "snapshots": "Review EBS snapshot and AWS Backup recovery points and choose a tested recovery plan.",
        "https_only": "Review every CloudFront cache behavior and clients before requiring HTTPS.",
        "immutable_tags": "Review repository exclusions and build pipelines before enforcing immutable tags.",
        "owner_tag": "Use an approved EC2 tag key with a nonempty value that identifies the accountable team.",
        "vault_lock": "Review AWS Backup governance and compliance modes with the recovery owner before changes.",
        "unattached_volume": "Check EBS retention and backups. Never delete based on state alone.",
        "deletion_protection": "For an RDS cluster, review protection on the cluster instead of individual members.",
    },
    "gcp": {
        "ingress": "Review VPC firewall targets and priorities before updating source ranges. Keep recovery access.",
        "secret_schedule": "Set up a Pub/Sub topic and tested rotation handler before setting a notification period.",
        "flow_logs": "Check Network Management API coverage before enabling subnet flow logs.",
    },
    "contabo": {
        "ingress": "Check all attached instances and narrow the inbound source CIDRs in the Contabo firewall.",
        "mfa": "Have the user enroll TOTP in the Control Panel and securely retain recovery codes.",
        "snapshots": "Confirm eligibility and costs. Keep an independent backup.",
        "snapshot_lifetime": "Check the auto-deletion dates in Contabo and confirm the next recovery point.",
        "owner_tag": "Assign the approved Contabo tag after checking its impact on tag-based permissions.",
        "all_resources": "Check each role's accessAllResources flag and its assigned permissions.",
    },
}


def change_aws(field: str, target: tuple[str, ...], profile: str | None) -> None:
    account, *parts = target
    aws = aws_client.connect(profile)
    if account != aws.account:
        raise ValueError("Account mismatch")
    if field in ("versioning", "public_blocks"):
        s3 = aws.client("s3")
        params = {"Bucket": parts[0], "ExpectedBucketOwner": account}
        if field == "versioning":
            s3.put_bucket_versioning(**params, VersioningConfiguration={"Status": "Enabled"})
        else:
            s3.put_public_access_block(
                **params,
                PublicAccessBlockConfiguration={
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            )
    elif field == "metadata_tokens":
        aws.client("ec2", parts[0]).modify_instance_metadata_options(InstanceId=parts[1], HttpTokens="required")
    elif field == "key_rotation":
        aws.client("kms", parts[0]).enable_key_rotation(KeyId=parts[1])
    else:
        raise ValueError("Unsupported AWS change")


def change_contabo(field: str, target: tuple[str, ...]) -> None:
    customer, resource, *parts = target
    client = contabo_client.connect()
    if field == "versioning":
        storage = next(item for item in client.records("object-storages") if item["objectStorageId"] == resource)
        if client.customer != customer:
            raise ValueError("Customer mismatch")
        s3 = contabo_client.storage_client(storage, client.keys[resource])
        if parts[0] not in contabo_client.bucket_names(s3):
            raise ValueError("Bucket not visible to supplied credentials")
        s3.put_bucket_versioning(Bucket=parts[0], VersioningConfiguration={"Status": "Enabled"})
    elif field == "snapshots":
        instance = next(item for item in client.records("compute/instances") if str(item["instanceId"]) == resource)
        if not contabo_client.server_capabilities(instance)[1]:
            raise ValueError("Instance does not support snapshots")
        if client.customer != customer or client.has_snapshot(resource):
            raise ValueError("Customer mismatch or snapshot already exists")
        response = client.session.post(
            f"{contabo_client.API}/compute/instances/{resource}/snapshots",
            json={"name": "OpenShield", "description": "Operator requested recovery point"},
            headers={"x-request-id": str(uuid4())},
            allow_redirects=False,
            timeout=(5, 30),
        )
        if response.status_code != 201:
            raise RuntimeError("Snapshot request failed")
    else:
        raise ValueError("Unsupported Contabo change")


def enable_google_versioning(project: str, bucket: str) -> None:
    client = gcp_client.connect()
    project_name = client.project_name(project)
    url = "https://storage.googleapis.com/storage/v1/b/" + bucket
    metadata = client.session.get(
        url, params={"fields": "projectNumber,metageneration"}, timeout=(5, 30), allow_redirects=False
    )
    if metadata.status_code != 200:
        raise RuntimeError("Cannot check bucket")
    data = metadata.json()
    if project_name != "projects/" + identifier(data["projectNumber"]):
        raise ValueError("Bucket project mismatch")
    response = client.session.patch(
        url,
        params={"ifMetagenerationMatch": identifier(data["metageneration"])},
        json={"versioning": {"enabled": True}},
        timeout=(5, 30),
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise RuntimeError("Bucket update failed")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("rule_id", choices=[c.RULE_ID for c in CONTROLS])
    parser.add_argument("resource_id", help="Full resource_id from the JSON finding")
    parser.add_argument("--profile", help="AWS SDK profile")
    parser.add_argument("--apply", action="store_true", help="Submit this single change after review")
    args = parser.parse_args(argv)
    provider = args.resource_id.partition("://")[0]
    if (
        provider not in GUIDANCE
        or not args.resource_id.isprintable()
        or (args.profile is not None and (provider != "aws" or not args.profile.strip()))
    ):
        parser.error("Use a valid finding resource_id. Only AWS accepts --profile.")
    control = next(c for c in CONTROLS if c.RULE_ID == args.rule_id)
    field = control.field
    print(f"{control.RULE_ID}  {args.resource_id}")
    print(control.remediation)
    if field in GUIDANCE[provider]:
        print(GUIDANCE[provider][field])
    pattern = TARGETS.get((provider, field))
    if not pattern:
        print("Manual review required. No change submitted.")
        return 2 if args.apply else 0
    match = re.fullmatch(pattern, args.resource_id)
    if not match:
        parser.error("Resource does not match this action.")
    if not args.apply:
        print("Preview only. Review the target and potential service impact before using --apply.")
        return 0
    try:
        if provider == "aws":
            change_aws(field, match.groups(), args.profile)
        elif provider == "contabo":
            change_contabo(field, match.groups())
        else:
            enable_google_versioning(*match.groups())
    except Exception:
        print("Change could not be confirmed. Check scope, access and current state before retrying.", file=sys.stderr)
        return 2
    print("Request accepted. Rescan and verify the resource after the change takes effect.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
