"""Read, judge and close public access to one S3 or Google Cloud Storage bucket.

Importing this module adds both providers to ``CONNECTORS``. The rules are those
of ``container_connector``: a read never changes anything, a change uses its own
identity, and a write is never repeated here because the caller records attempts.
"""

import os
import re
import shlex
from typing import Any, Dict, NamedTuple, Optional

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from google.auth.exceptions import GoogleAuthError
from requests import RequestException

from openshield.accounts import AWS, AZURE, GCP
from scanner.cloud.aws import AwsClient, BLOCKS, PUBLIC_GROUPS, unless
from scanner.cloud.base import ScanUnavailable
from scanner.cloud.gcp import BUCKETS, PUBLIC_MEMBERS, GcpClient, GcpError, session_from_key
from scanner.container_connector import (
    AWS_REMEDIATION_ROLE_ENV,
    BLOCK_S3,
    CONNECTORS,
    GCP_REMEDIATION_ENV,
    PREVENT_GCS,
    ReadFailed,
    WriteRejected,
    WriteUncertain,
)
from scanner.evaluation import MISSING_PROPERTIES, EvaluationStatus

_S3_ID = re.compile(r"arn:(?P<partition>aws[a-z-]*):s3:::(?P<name>[a-z0-9][a-z0-9.-]{1,61}[a-z0-9])")
_GCS_ID = re.compile(r"//storage\.googleapis\.com/(?P<name>[a-z0-9][a-z0-9._-]{1,220}[a-z0-9])")
_ONE_ATTEMPT = Config(connect_timeout=10, read_timeout=30, retries={"total_max_attempts": 1})
_MISSING_BLOCK = "NoSuchPublicAccessBlockConfiguration"
_NO_BLOCK: Dict[str, Any] = {"PublicAccessBlockConfiguration": {}}


class BucketRef(NamedTuple):
    account: str
    container: str
    resource_id: str
    group: str = ""


def parse_target(provider: str, resource_id: str, account: str = "") -> Any:
    """Return the reference of one container or bucket, or raise ``ValueError``."""
    if provider == AZURE:
        return CONNECTORS[AZURE]["parse"](resource_id)
    match = {AWS: _S3_ID, GCP: _GCS_ID}[provider].fullmatch((resource_id or "").strip())
    if match is None or not account:
        raise ValueError("not a bucket resource ID")
    return BucketRef(account, match["name"], match[0])


# Amazon S3


def _aws_code(exc: ClientError) -> tuple:
    status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
    code = exc.response.get("Error", {}).get("Code", "")
    if code in ("AccessDenied", "UnauthorizedOperation") or status in (401, 403):
        return "permission_denied", False
    if code == "NoSuchBucket":
        return "not_found", False
    if code in ("SlowDown", "Throttling", "ThrottlingException", "TooManyRequestsException") or status == 429:
        return "rate_limited", True
    return ("provider_unavailable", True) if status >= 500 else ("unsupported", False)


def _s3(aws: AwsClient, ref: BucketRef) -> Any:
    place = aws.client("s3").get_bucket_location(Bucket=ref.container, ExpectedBucketOwner=ref.account)
    region = place.get("LocationConstraint") or "us-east-1"
    return aws.client("s3", "eu-west-1" if region == "EU" else region)


class S3Reader:
    def __init__(self, ref: BucketRef) -> None:
        self._ref = ref
        self._aws = AwsClient(ref.account)

    def _read(self, call: Any) -> Any:
        try:
            if self._aws.ready is False:
                self._aws.connect()
            return call()
        except ScanUnavailable as exc:
            raise ReadFailed("permission_denied") from exc
        except ClientError as exc:
            code, transient = _aws_code(exc)
            raise ReadFailed(code, transient=transient) from exc
        except BotoCoreError as exc:
            raise ReadFailed("provider_unavailable", transient=True) from exc

    def _account_blocks(self) -> Dict[str, bool]:
        control = self._aws.client("s3control")
        answer = unless(control.get_public_access_block, _MISSING_BLOCK, _NO_BLOCK, AccountId=self._ref.account)
        return {key: bool(answer["PublicAccessBlockConfiguration"].get(key)) for key in BLOCKS}

    def read_container(self) -> Dict[str, Any]:
        # Naming the owner makes AWS refuse a bucket that belongs to another account.
        where = {"Bucket": self._ref.container, "ExpectedBucketOwner": self._ref.account}

        def read() -> Dict[str, Any]:
            s3, account = _s3(self._aws, self._ref), self._account_blocks()
            answer = unless(s3.get_public_access_block, _MISSING_BLOCK, _NO_BLOCK, **where)
            own = {key: bool(answer["PublicAccessBlockConfiguration"].get(key)) for key in BLOCKS}
            policy = unless(s3.get_bucket_policy_status, "NoSuchBucketPolicy", {}, **where)
            by_policy = policy.get("PolicyStatus", {}).get("IsPublic", False)
            by_acl = any(
                grant["Grantee"].get("URI", "").endswith(PUBLIC_GROUPS)
                for grant in s3.get_bucket_acl(**where)["Grants"]
            )
            stopped = {key: own[key] or account[key] for key in BLOCKS}
            public = (by_policy and not stopped["RestrictPublicBuckets"]) or (
                by_acl and not stopped["IgnorePublicAcls"]
            )
            level = "None" if all(own.values()) else "Public" if public else "Limited"
            return {"public_access": level, "own_blocks": own, "public_policy": by_policy, "public_acl": by_acl}

        return self._read(read)

    def read_storage_account(self) -> Dict[str, Any]:
        return {"account_blocks": self._read(self._account_blocks)}

    def read_blob_access_logging(self) -> Dict[str, Any]:
        def read() -> Dict[str, Any]:
            answer = _s3(self._aws, self._ref).get_bucket_logging(
                Bucket=self._ref.container, ExpectedBucketOwner=self._ref.account
            )
            return {"read_logging_enabled": "LoggingEnabled" in answer}

        return self._read(read)


class S3Writer:
    """One operation: turn on all four public access blocks of one bucket."""

    def __init__(self, ref: BucketRef) -> None:
        if not os.environ.get(AWS_REMEDIATION_ROLE_ENV, "").strip():
            raise WriteRejected("apply_disabled")
        self._ref = ref
        aws = AwsClient(ref.account, AWS_REMEDIATION_ROLE_ENV, _ONE_ATTEMPT)
        # Nothing has been sent to the bucket yet, so every failure here is a refusal.
        try:
            aws.connect()
            self._client = _s3(aws, ref)
        except (ScanUnavailable, ClientError) as exc:
            raise WriteRejected("permission_denied") from exc
        except BotoCoreError as exc:
            raise WriteRejected("provider_unavailable") from exc

    def set_private(self) -> None:
        try:
            self._client.put_public_access_block(
                Bucket=self._ref.container,
                ExpectedBucketOwner=self._ref.account,
                PublicAccessBlockConfiguration=dict.fromkeys(BLOCKS, True),
            )
        except ClientError as exc:
            code, transient = _aws_code(exc)
            if code == "provider_unavailable":
                raise WriteUncertain from exc
            raise WriteRejected(code if transient or code == "permission_denied" else "provider_rejected") from exc
        except BotoCoreError as exc:
            raise WriteUncertain from exc


# Google Cloud Storage


def _gcp_code(status: int) -> tuple:
    if status in (401, 403):
        return "permission_denied", False
    if status == 404:
        return "not_found", False
    if status == 429:
        return "rate_limited", True
    return ("provider_unavailable", True) if status >= 500 else ("unsupported", False)


class GcsReader:
    def __init__(self, ref: BucketRef) -> None:
        self._ref = ref
        self._gcp = GcpClient(ref.account)

    def _bucket(self) -> Dict[str, Any]:
        # Listing the project's own buckets proves that this one belongs to it.
        for row in self._gcp.rows(BUCKETS, "items", project=self._ref.account, prefix=self._ref.container):
            if row["name"] == self._ref.container:
                return row
        raise ReadFailed("not_found")

    def _read(self, call: Any) -> Any:
        try:
            if self._gcp.ready is False:
                self._gcp.connect()
            return call()
        except ScanUnavailable as exc:
            raise ReadFailed("permission_denied") from exc
        except GcpError as exc:
            code, transient = _gcp_code(exc.status)
            raise ReadFailed(code, transient=transient) from exc
        except (GoogleAuthError, RequestException) as exc:
            raise ReadFailed("provider_unavailable", transient=True) from exc

    def read_container(self) -> Dict[str, Any]:
        def read() -> Dict[str, Any]:
            bucket = self._bucket()
            settings = bucket.get("iamConfiguration", {})
            policy = self._gcp.call(f"{BUCKETS}/{self._ref.container}/iam", {"optionsRequestedPolicyVersion": 3})
            roles = sorted(
                row["role"] for row in policy.get("bindings", []) if PUBLIC_MEMBERS & set(row.get("members", []))
            )
            prevented = settings.get("publicAccessPrevention") == "enforced"
            return {
                "public_access": "None" if prevented else "Public" if roles else "Limited",
                "etag": bucket.get("metageneration"),
                "public_roles": roles,
            }

        return self._read(read)

    def read_storage_account(self) -> Dict[str, Any]:
        def read() -> Dict[str, Any]:
            uniform = self._bucket().get("iamConfiguration", {}).get("uniformBucketLevelAccess", {})
            return {"uniform_bucket_level_access": bool(uniform.get("enabled"))}

        return self._read(read)

    def read_blob_access_logging(self) -> Dict[str, Any]:
        return self._read(lambda: {"read_logging_enabled": bool(self._bucket().get("logging"))})


class GcsWriter:
    """One operation: enforce public access prevention on one bucket."""

    def __init__(self, ref: BucketRef) -> None:
        raw = os.environ.get(GCP_REMEDIATION_ENV, "").strip()
        if not raw:
            raise WriteRejected("apply_disabled")
        self._ref = ref
        try:
            self._session = session_from_key(raw)
        except ValueError as exc:
            raise WriteRejected("permission_denied") from exc

    def set_private(self) -> None:
        try:
            response = self._session.request(
                "PATCH",
                f"{BUCKETS}/{self._ref.container}",
                json={"iamConfiguration": {"publicAccessPrevention": "enforced"}},
                timeout=30,
                allow_redirects=False,
            )
        except GoogleAuthError as exc:
            raise WriteRejected("permission_denied") from exc
        except RequestException as exc:
            raise WriteUncertain from exc
        if response.status_code == 200:
            return
        code, transient = _gcp_code(response.status_code)
        if code == "provider_unavailable":
            raise WriteUncertain
        raise WriteRejected(code if transient or code == "permission_denied" else "provider_rejected")


# Shared by both


def judge_bucket(bucket: Dict[str, Any]) -> Dict[str, Any]:
    level = bucket.get("public_access")
    if level == "None":
        return {"status": EvaluationStatus.PASS, "message": "Public access is blocked on this bucket."}
    if level == "Limited":
        return {
            "status": EvaluationStatus.PASS,
            "message": "The bucket is not public. Public access is not blocked, so a later change could open it.",
        }
    if level == "Public":
        return {"status": EvaluationStatus.FAIL, "message": "The bucket's settings give the public access."}
    return {
        "status": EvaluationStatus.UNKNOWN,
        "reason_code": MISSING_PROPERTIES,
        "message": "The bucket's public access could not be determined.",
    }


def propose_bucket(
    ref: BucketRef, bucket: Dict[str, Any], _account: Optional[Dict[str, Any]], logging: Optional[Dict[str, Any]]
) -> Dict[str, Any]:
    amazon = ref.resource_id.startswith("arn:")
    if amazon:
        precondition = {key: bucket[key] for key in ("public_access", "own_blocks", "public_policy", "public_acl")}
        blocks = ",".join(f"{key}=true" for key in BLOCKS)
        command = ("aws", "s3api", "put-public-access-block", "--bucket", ref.container)
        command += ("--expected-bucket-owner", ref.account, "--public-access-block-configuration", blocks)
        undo = "The previous Block Public Access settings are stored in this proposal."
    else:
        precondition = {key: bucket[key] for key in ("public_access", "etag", "public_roles")}
        command = ("gcloud", "storage", "buckets", "update", f"gs://{ref.container}", "--public-access-prevention")
        undo = "Public access prevention can be turned off again in the bucket's settings."
    logged = (logging or {}).get("read_logging_enabled")
    return {
        "operation": BLOCK_S3 if amazon else PREVENT_GCS,
        "target": {"provider": AWS if amazon else GCP, **ref._asdict()},
        "observed": {"public_access": bucket["public_access"]},
        "intended": {"public_access": "None"},
        "precondition": precondition,
        "impact": [
            "Anyone who opens files here without signing in loses access. A public website served from it stops.",
            "Users and applications that sign in keep the access their own permissions give.",
            "The public policy or access list entry stays in place without effect. Remove it afterwards.",
        ],
        "unknowns": [
            "OpenShield does not know which applications or people use this bucket without signing in.",
            "Access logging is on. Check it for anonymous requests before approving."
            if logged
            else "Access logging is off or could not be read, so past anonymous readers may not be identifiable.",
        ],
        "recovery": [
            "Files are not changed.",
            f"{undo} OpenShield does not do this. It would make the data public again and needs its own review.",
        ],
        "manual_command": " ".join(shlex.quote(part) for part in command),
    }


CONNECTORS[AWS] = {"reader": S3Reader, "writer": S3Writer, "judge": judge_bucket, "propose": propose_bucket}
CONNECTORS[GCP] = {"reader": GcsReader, "writer": GcsWriter, "judge": judge_bucket, "propose": propose_bucket}
