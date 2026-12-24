"""Results of other scanners, converted to the collection contract."""

import copy
import json

import pytest

from openshield import ocsf
from openshield.accounts import parse_account_ref
from openshield.collection import CollectionError, parse_collection

ACCOUNT = "oracle:tenancy-1"


def event(status="FAIL", check="public_bucket", resource="bucket-1", **fields):
    return {
        "class_uid": 2004,
        "status_code": status,
        "status_detail": "The bucket is public.",
        "severity": "Informational" if check == "note" else "High",
        "time_dt": "2026-12-22T10:00:00",
        "metadata": {"event_code": check},
        "finding_info": {"title": "Bucket is public", "desc": "Anyone can read it.", "uid": "u1"},
        "remediation": {"desc": "Make it private."},
        "cloud": {"provider": "oraclecloud", "account": {"uid": "Tenancy-1"}},
        "resources": [
            {"uid": resource, "name": resource, "type": "Bucket", "region": "r1", "group": {"name": "storage"}}
        ],
        **fields,
    }


def test_failed_checks_become_findings_and_a_resend_is_the_same_scan():
    events = [event(), event(), event("PASS", resource="ok"), event(check="note", time_dt="2026-12-22T11:00:00Z")]
    document = ocsf.convert(events, ACCOUNT)
    parsed = parse_collection(document)
    assert (parsed["provider"], parsed["account_id"], parsed["status"]) == ("oracle", "tenancy-1", "completed")
    rows = [(row["rule_id"], row["resource_id"], row["severity"]) for row in parsed["findings"]]
    assert rows == [("public_bucket", "bucket-1", "HIGH"), ("note", "bucket-1", "INFO")]
    assert parsed["findings"][0]["evidence"] == {"region": "r1", "detail": "The bucket is public."}
    assert ocsf.convert(copy.deepcopy(events), ACCOUNT)["scan_id"] == document["scan_id"]


@pytest.mark.parametrize(
    "events, reason",
    [
        ([], "no results"),
        ([event(class_uid=1001)], "OCSF findings"),
        ([event(status="")], "pass or fail"),
        ([event(cloud={"account": {"uid": "other"}})], "another account"),
        ([event(finding_info=None)], "unexpected shape"),
    ],
)
def test_a_file_that_proves_nothing_is_refused(events, reason):
    with pytest.raises(CollectionError, match=reason):
        ocsf.convert(events, ACCOUNT)


def test_the_command_sends_the_document_once(tmp_path, monkeypatch, capsys):
    file, sent = tmp_path / "r.json", []
    file.write_text(json.dumps([event()]), encoding="utf-8")

    def post(url, json, headers, **options):
        sent.append((url, headers["Authorization"], options["allow_redirects"]))
        body = {"scan_id": json["scan_id"], "outcome": "created"}
        return type("Answer", (), {"status_code": 201, "json": lambda self: body})()

    monkeypatch.setattr(ocsf.requests, "post", post)
    monkeypatch.setenv(ocsf.TOKEN_ENV, "t")
    assert ocsf.main([str(file), "--account", ACCOUNT]) == 0
    assert sent == [("http://127.0.0.1:8000/api/collections", "Bearer t", False)]
    assert "Stored 1 findings" in capsys.readouterr().out
    assert ocsf.main([str(file), "--account", "azure:00000000-0000-4000-8000-000000000001"]) == 1
    with pytest.raises(SystemExit):
        ocsf.main([str(file), "--account", ACCOUNT, "--url", "http://example.com"])
    assert len(sent) == 1
    file.write_text(json.dumps(ocsf.convert([event()], ACCOUNT)), encoding="utf-8")
    for different in ("oracle:tenancy-2", "contabo:tenancy-1", ""):
        assert ocsf.main([str(file), "--account", different]) == 1
    assert len(sent) == 1
    assert ocsf.main([str(file), "--account", ACCOUNT]) == 0
    assert len(sent) == 2


@pytest.mark.parametrize("value", ["aws:123", "aws:12345678901a", "gcp:X", "gcp:1abcdef", "Bad_Name:1", ":1", "aws:"])
def test_malformed_account_references_are_refused(value):
    with pytest.raises(ValueError):
        parse_account_ref(value)


def test_any_provider_name_is_accepted():
    assert parse_account_ref("AWS:123456789012") == ("aws", "123456789012")
    assert parse_account_ref("alibaba-cloud:abc") == ("alibaba-cloud", "abc")
