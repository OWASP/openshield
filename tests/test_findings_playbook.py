"""Tests for GET /api/findings/<id>/playbook (SEC-005 path traversal guard)."""

from unittest.mock import MagicMock, patch

import pytest

import api.routes.findings as findings_route


def _finding(rule_id, remediation="Do the thing.", cve_references=None):
    return {
        "provider": "azure",
        "rule_id": rule_id,
        "remediation": remediation,
        "cve_references": cve_references or [],
    }


def _mock_db(finding):
    db = MagicMock()
    db.get_finding_by_id.return_value = finding
    return db


def _get_playbook(client, auth_headers, finding):
    with patch.object(findings_route, "_get_db", return_value=_mock_db(finding)):
        return client.get("/api/findings/1/playbook", headers=auth_headers)


def test_valid_rule_id_returns_playbook(client, auth_headers):
    resp = _get_playbook(client, auth_headers, _finding("AZ-STOR-001"))
    assert resp.status_code == 200
    assert resp.get_json()["cli_commands"]


def test_missing_finding_returns_404(client, auth_headers):
    with patch.object(findings_route, "_get_db", return_value=_mock_db(None)):
        resp = client.get("/api/findings/999/playbook", headers=auth_headers)
    assert resp.status_code == 404


def test_dotdot_rule_id_does_not_escape_playbooks_dir(client, auth_headers):
    resp = _get_playbook(client, auth_headers, _finding("../../../../etc/passwd"))
    assert resp.status_code == 200
    assert resp.get_json()["cli_commands"] == []


def test_rule_id_with_path_separator_rejected(client, auth_headers):
    resp = _get_playbook(client, auth_headers, _finding("AZ/STOR/001"))
    assert resp.status_code == 200
    assert resp.get_json()["cli_commands"] == []


def test_absolute_path_rule_id_rejected(client, auth_headers):
    resp = _get_playbook(client, auth_headers, _finding("/etc/passwd"))
    assert resp.status_code == 200
    assert resp.get_json()["cli_commands"] == []


def test_unknown_but_well_formed_rule_id_returns_empty_commands(client, auth_headers):
    resp = _get_playbook(client, auth_headers, _finding("AZ-NOPE-999"))
    assert resp.status_code == 200
    assert resp.get_json()["cli_commands"] == []


@pytest.mark.parametrize("provider,rule,label", [("aws", "AWS-IAM-001", "AWS"), ("gcp", "GCP-IAM-001", "Google Cloud")])
def test_cloud_guidance_uses_scan_provider(client, auth_headers, provider, rule, label):
    finding = _finding(rule, "Review access.") | {"provider": provider}
    resp = _get_playbook(client, auth_headers, finding)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["portal_steps"] == ["Review access."]
    assert label in data["validation_steps"][0]
    assert not data["cli_commands"] and not data["references"]
    assert "azure" not in resp.get_data(as_text=True).lower()


@pytest.mark.parametrize(
    "provider,rule",
    [
        ("aws", "AZ-STOR-001"),
        ("azure", "AWS-S3-001"),
        ("gcp", "AWS-S3-001"),
        ("other", "AZ-STOR-001"),
        ("", "AZ-STOR-001"),
        (None, "AZ-STOR-001"),
        ([], "AZ-STOR-001"),
        ("azure", None),
        ("azure", {}),
        ("azure", "AZ-" + "A" * 62),
        ("aws", "AWS-../test"),
    ],
)
def test_untrusted_provider_or_rule_never_loads_script(client, auth_headers, provider, rule):
    finding = _finding(rule)
    if provider is None:
        del finding["provider"]
    else:
        finding["provider"] = provider
    with patch.object(findings_route, "_PLAYBOOKS_DIR") as directory:
        resp = _get_playbook(client, auth_headers, finding)
        directory.__truediv__.assert_not_called()
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["portal_steps"] == data["cli_commands"] == data["references"] == []
    assert "unavailable" in data["validation_steps"][0]


@pytest.mark.parametrize("guidance", [None, "   ", {}])
def test_missing_aws_guidance_is_explicit(client, auth_headers, guidance):
    finding = _finding("AWS-S3-001", guidance) | {"provider": "aws"}
    data = _get_playbook(client, auth_headers, finding).get_json()
    assert not data["portal_steps"] and "unavailable" in data["validation_steps"][0]


def test_aws_cve_references_do_not_trigger_azure_fallback(client, auth_headers):
    finding = _finding("AWS-S3-001", cve_references=[None, {"cve_id": "CVE-2025-1234"}]) | {"provider": "aws"}
    data = _get_playbook(client, auth_headers, finding).get_json()
    assert data["references"] == ["https://nvd.nist.gov/vuln/detail/CVE-2025-1234"]


def test_azure_script_without_stored_guidance(client, auth_headers):
    data = _get_playbook(client, auth_headers, _finding("AZ-STOR-001", None)).get_json()
    assert data["cli_commands"] and not data["portal_steps"]
    assert "Azure Portal" in data["validation_steps"][0]
    assert data["references"] == ["https://learn.microsoft.com/en-us/azure/security/"]
