"""Deterministic contract tests. No cloud calls or live model are made."""

import json

import pytest

from api.agent.evidence import EvidenceReport

ROW = {
    "finding_id": 11,
    "rule_id": "AZ-STOR-001",
    "resource_id": "/subscriptions/demo/storage/a",
    "severity": "HIGH",
    "state": "open",
}


def selection(id: str, value) -> str:
    return json.dumps({"claims": [{"id": id, "value": value}]})


def test_valid_claim_is_rendered_from_server_values():
    report = EvidenceReport()
    facts = report.capture("get_findings", [ROW])
    ids = {fact["id"] for fact in facts}
    assert ids == {"E1.count", "E1.severities", "E1.finding.11"}
    answer, verified = report.render(selection("E1.finding.11", ROW))
    assert verified
    assert "1 finding record(s) returned" in answer
    assert "HIGH: 1" in answer
    assert "AZ-STOR-001" in answer and ROW["resource_id"] in answer
    assert "not a total-estate count or proof of a clean assessment" in answer


@pytest.mark.parametrize(
    "invalid",
    [
        "Everything is secure.",
        selection("E1.count", 0),
        selection("E1.count", True),
        selection("E1.count", 1.0),
        selection("E99.count", 1),
        selection("E1.finding.11", {**ROW, "resource_id": "/subscriptions/other/storage/b"}),
        selection("E1.finding.11", {**ROW, "rule_id": "AZ-FAKE-999"}),
        '{"claims":[{"id":"E1.count","value":1}],"answer":"all secure"}',
        '{"claims":[{"id":"E1.count","id":"E1.count","value":1}]}',
        '{"claims":[{"id":"E1.count","value":1},{"id":"E1.count","value":1}]}',
        '{"claims":[]}',
    ],
)
def test_unsupported_model_claims_are_not_displayed_as_verified(invalid):
    report = EvidenceReport()
    report.capture("get_findings", [ROW])
    answer, verified = report.render(invalid)
    assert not verified
    assert "could not be verified" in answer and "1 finding record(s)" in answer
    assert "AZ-FAKE" not in answer and "subscriptions/other" not in answer
    assert "Everything is secure" not in answer


def test_summary_from_each_call_is_visible_even_when_model_selects_a_favourable_record():
    report = EvidenceReport()
    report.capture("get_findings", [ROW])
    report.capture("get_findings", [])
    answer, verified = report.render(selection("E2.count", 0))
    assert verified
    assert "1 finding record(s) returned" in answer and "0 finding record(s) returned" in answer
    assert "HIGH: 1" in answer


def test_missing_scan_or_mixed_evidence_is_never_high():
    report = EvidenceReport()
    assert report.capture("get_findings", {"status": "no_completed_scan"})[0]["id"] == "E1.availability"
    report.capture("get_findings", [ROW])
    answer, verified = report.render(selection("E2.count", 1))
    assert not verified and "unavailable or incomplete" in answer and "1 finding record" in answer


def test_compliance_counts_are_technical_evidence_not_certification():
    report = EvidenceReport()
    data = {
        "contract_version": "3",
        "status": "OK",
        "framework": "CIS",
        "scan_id": "demo-scan",
        "passed": 1,
        "failed": 0,
        "unknown": 0,
        "error": 0,
        "evaluated": 1,
        "score_percent": 100,
    }
    candidates = report.capture("get_compliance_posture", data)
    answer, verified = report.render(selection(candidates[0]["id"], candidates[0]["value"]))
    assert verified and "technical evidence score: 100%" in answer and "not compliance certification" in answer
    partial = EvidenceReport()
    facts = partial.capture("get_compliance_posture", {**data, "unknown": 1, "evaluated": 2, "score_percent": 50})
    answer, verified = partial.render(selection(facts[0]["id"], facts[0]["value"]))
    assert not verified and "1 unknown" in answer


def test_attack_path_summary_qualifies_unconfirmed_paths():
    report = EvidenceReport()
    facts = report.capture(
        "get_attack_paths",
        {
            "status": "ok",
            "scan_id": "demo-scan",
            "confirmed_routes": [],
            "possible_backdoors": [],
            "derived_paths": [{}],
            "attack_test": "not run for this scan",
        },
    )
    answer, verified = report.render(selection(facts[0]["id"], facts[0]["value"]))
    assert not verified and "unavailable or incomplete" in answer
    assert "Derived paths are not confirmed tests" in answer


def test_remediation_guidance_is_recorded_not_executed():
    report = EvidenceReport()
    facts = report.capture("suggest_remediation", {**ROW, "steps": "Disable public access after review."})
    answer, verified = report.render(selection(facts[0]["id"], facts[0]["value"]))
    assert verified and "no change executed; human review required" in answer
    assert "Disable public access after review" in answer


def test_context_only_does_not_become_verified_cloud_evidence():
    report = EvidenceReport()
    assert report.capture("search_knowledge", "advisory guidance") == []
    assert report.render("General guidance") == ("General guidance", False)


def test_unbounded_report_is_explicitly_limited_and_not_high():
    report = EvidenceReport()
    for i in range(20):
        report.capture("explain_finding", {**ROW, "finding_id": i + 1, "description": "X" * 500})
    fact = next(iter(report.facts.values()))
    answer, verified = report.render(selection(fact.id, fact.value))
    assert not verified and "omitted due to the report size limit" in answer and len(answer) < 4000


@pytest.mark.parametrize("historical,truncated", [(False, False), (True, False), (False, True), (True, True)])
def test_provenance_is_always_rendered_and_gaps_lower_confidence(historical, truncated):
    report = EvidenceReport()
    result = {
        "status": "ok",
        "scan_id": "scan-a",
        "scan_started_at": "2026-12-26",
        "scan_completed_at": "2026-12-26",
        "latest_attempt_id": "scan-b" if historical else "scan-a",
        "latest_attempt_status": "failed" if historical else "completed",
        "latest_attempt_started_at": "2026-12-27",
        "historical": historical,
        "truncated": truncated,
        "matched_count": 205 if truncated else 1,
        "returned_count": 1,
        "limit": 200,
        "severity_filter": "HIGH",
        "findings": [ROW],
    }
    report.capture("get_findings", result)
    answer, verified = report.render(selection("E1.count", 1))
    assert verified is (not historical and not truncated)
    assert "Completed scan scan-a" in answer and "severity filter: HIGH" in answer
    assert "Historical evidence" in answer if historical else "Historical evidence" not in answer
    assert "Results truncated" in answer if truncated else "Results truncated" not in answer
    if truncated:
        assert "1 of 205 matching finding record(s)" in answer


def test_selected_finding_survives_long_detail_summaries():
    report = EvidenceReport("Azure account demo")
    for i in range(9):
        report.capture("explain_finding", {**ROW, "finding_id": i + 1, "description": "X" * 500})
    report.capture("get_findings", [ROW])
    answer, verified = report.render(selection("E10.finding.11", ROW))
    assert "Finding 11:" in answer and "Scope: Azure account demo" in answer
    assert "omitted due to the report size limit" in answer and not verified
    assert len(answer) <= 3700
