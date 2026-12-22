"""Closing public buckets. AWS requests are checked against the AWS service model."""

import pytest

from scanner import bucket_connectors as buckets
from scanner.hosted_cloud import aws
from scanner.container_connector import CONNECTORS, ReadFailed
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


def test_google_evidence_and_ownership(google_cloud):  # noqa: F811
    observed = buckets.GcsReader(GCS).read_container()
    assert observed["public_access"] == "Public" and observed["public_roles"] == ["roles/viewer"]
    proposal = buckets.propose_bucket(GCS, observed, None, {"read_logging_enabled": True})
    assert proposal["manual_command"] == "gcloud storage buckets update gs://open --public-access-prevention"
    with pytest.raises(ReadFailed, match="not_found"):
        buckets.GcsReader(GCS._replace(container="someone-elses")).read_container()
