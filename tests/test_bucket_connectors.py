"""Closing public buckets. AWS requests are checked against the AWS service model."""

from types import SimpleNamespace

import pytest

from scanner import bucket_connectors as buckets
from scanner.cloud import aws, gcp
from scanner.container_connector import CONNECTORS, ReadFailed, WriteRejected, WriteUncertain, apply_enabled
from tests.test_cloud_scanners import ACCOUNT, NOW, PROJECT, amazon, google_cloud  # noqa: F401

S3 = buckets.BucketRef(ACCOUNT, "policy", "arn:aws:s3:::policy")
GCS = buckets.BucketRef(PROJECT, "open", "//storage.googleapis.com/open")


@pytest.fixture(autouse=True)
def bucket_answers(amazon):  # noqa: F811
    amazon.answers |= {"GetBucketLocation": {"LocationConstraint": "eu-west-1"}, "GetBucketLogging": {}}


def test_only_one_bucket_can_be_named():
    assert buckets.parse_target("aws", "arn:aws:s3:::my-bucket", ACCOUNT).container == "my-bucket"
    for provider, value, account in (
        ("aws", "arn:aws:s3:::b/*", ACCOUNT),
        ("aws", "arn:aws:s3:::*", ACCOUNT),
        ("aws", "arn:aws:s3:::my-bucket", ""),
        ("gcp", "//storage.googleapis.com/a/../b", PROJECT),
        ("gcp", "arn:aws:s3:::my-bucket", PROJECT),
    ):
        with pytest.raises(ValueError):
            buckets.parse_target(provider, value, account)


def test_s3_evidence_leads_to_one_exact_proposal(amazon):  # noqa: F811
    reader = buckets.S3Reader(S3)
    observed = reader.read_container()
    assert observed["public_access"] == "Public" and observed["public_policy"]
    assert reader.read_storage_account() == {"account_blocks": dict.fromkeys(aws.BLOCKS, False)}
    assert reader.read_blob_access_logging() == {"read_logging_enabled": False}
    assert CONNECTORS["aws"]["judge"](observed)["status"] == "FAIL"
    proposal = CONNECTORS["aws"]["propose"](S3, observed, None, None)
    assert proposal["target"]["container"] == "policy" and proposal["intended"] == {"public_access": "None"}
    assert "--expected-bucket-owner " + ACCOUNT in proposal["manual_command"]
    # AWS itself refuses a bucket of another account.
    owned = [sent for name, sent in amazon.calls if name.startswith("GetBucket") or "Bucket" in sent]
    assert owned and all(sent["ExpectedBucketOwner"] == ACCOUNT for sent in owned)
    assert not [name for name, _ in amazon.calls if name.startswith("Put")]


@pytest.mark.parametrize("bucket, level, status", [("closed", "None", "PASS"), ("safe", "Limited", "PASS")])
def test_a_bucket_that_is_not_public_needs_no_change(bucket, level, status):
    observed = buckets.S3Reader(S3._replace(container=bucket)).read_container()
    assert observed["public_access"] == level
    assert buckets.judge_bucket(observed)["status"] == status
    assert buckets.judge_bucket({})["status"] == "UNKNOWN"


@pytest.mark.parametrize(
    "code, reason, again", [("AccessDenied", "permission_denied", False), ("SlowDown", "rate_limited", True)]
)
def test_a_refused_read_is_not_evidence(amazon, code, reason, again):  # noqa: F811
    amazon.answers["GetBucketAcl"] = code
    with pytest.raises(ReadFailed) as failed:
        buckets.S3Reader(S3).read_container()
    assert (failed.value.code, failed.value.transient) == (reason, again)


def allow_s3(lab, monkeypatch):
    monkeypatch.setenv("OPENSHIELD_AWS_REMEDIATION_ROLE_NAME", "openshield-fixer")
    keys = {"AccessKeyId": "A" * 16, "SecretAccessKey": "s", "SessionToken": "t", "Expiration": NOW}
    lab.answers |= {"AssumeRole": {"Credentials": keys}, "PutPublicAccessBlock": {}}


def test_s3_writes_once_with_its_own_identity(amazon, monkeypatch):  # noqa: F811
    with pytest.raises(WriteRejected, match="apply_disabled"):
        buckets.S3Writer(S3)
    allow_s3(amazon, monkeypatch)
    buckets.S3Writer(S3).set_private()
    assert [sent["RoleArn"] for name, sent in amazon.calls if name == "AssumeRole"] == [
        f"arn:aws:iam::{ACCOUNT}:role/openshield-fixer"
    ]
    assert [sent for name, sent in amazon.calls if name.startswith("Put")] == [
        {
            "Bucket": "policy",
            "ExpectedBucketOwner": ACCOUNT,
            "PublicAccessBlockConfiguration": dict.fromkeys(aws.BLOCKS, True),
        }
    ]


def test_s3_write_failures_say_whether_the_change_may_exist(amazon, monkeypatch):  # noqa: F811
    allow_s3(amazon, monkeypatch)
    amazon.answers["PutPublicAccessBlock"] = "AccessDenied"
    with pytest.raises(WriteRejected, match="permission_denied"):
        buckets.S3Writer(S3).set_private()

    def lost(_sent):
        raise aws.BotoCoreError()

    amazon.answers["PutPublicAccessBlock"] = lost
    with pytest.raises(WriteUncertain):
        buckets.S3Writer(S3).set_private()
    amazon.answers["AssumeRole"] = "AccessDenied"
    with pytest.raises(WriteRejected, match="permission_denied"):
        buckets.S3Writer(S3)


def test_google_evidence_and_ownership(google_cloud):  # noqa: F811
    observed = buckets.GcsReader(GCS).read_container()
    assert observed["public_access"] == "Public" and observed["public_roles"] == ["roles/viewer"]
    proposal = buckets.propose_bucket(GCS, observed, None, {"read_logging_enabled": True})
    assert proposal["manual_command"] == "gcloud storage buckets update gs://open --public-access-prevention"
    with pytest.raises(ReadFailed, match="not_found"):
        buckets.GcsReader(GCS._replace(container="someone-elses")).read_container()


@pytest.mark.parametrize(
    "status, error, code",
    [(200, None, ""), (403, WriteRejected, "permission_denied"), (429, WriteRejected, "rate_limited")]
    + [(400, WriteRejected, "provider_rejected"), (503, WriteUncertain, "")],
)
def test_google_writes_once(monkeypatch, status, error, code):
    sent = []

    def request(method, url, **options):
        sent.append((method, url, options["json"]))
        return SimpleNamespace(status_code=status)

    monkeypatch.setenv("OPENSHIELD_GCP_REMEDIATION_CREDENTIALS", "{}")
    monkeypatch.setattr(buckets, "session_from_key", lambda _raw: SimpleNamespace(request=request))
    writer = buckets.GcsWriter(GCS)
    if error:
        with pytest.raises(error, match=code or None):
            writer.set_private()
    else:
        writer.set_private()
    assert sent == [("PATCH", gcp.BUCKETS + "/open", {"iamConfiguration": {"publicAccessPrevention": "enforced"}})]


def test_each_provider_needs_its_own_identity(monkeypatch):
    names = ("OPENSHIELD_REMEDIATION_CLIENT_ID", "OPENSHIELD_GCP_REMEDIATION_CREDENTIALS")
    for name in names:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("OPENSHIELD_APPLY_CHANGES", "true")
    monkeypatch.setenv("OPENSHIELD_AWS_REMEDIATION_ROLE_NAME", "fixer")
    assert [apply_enabled(name) for name in ("aws", "gcp", "azure", "oracle")] == [True, False, False, False]
    monkeypatch.delenv("OPENSHIELD_APPLY_CHANGES")
    assert not apply_enabled("aws")
