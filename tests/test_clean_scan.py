"""Tests proving that a clean (zero-finding) completed scan is shown by posture
endpoints instead of falling back to stale data from an older scan."""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

from api.models.finding import DatabaseManager


# ── helpers ──────────────────────────────────────────────────────────────────


def _db() -> DatabaseManager:
    """Return a DatabaseManager with a mock DSN (no real connection used)."""
    db = DatabaseManager.__new__(DatabaseManager)
    db.dsn = "postgresql://mock/mock"
    db.subscription_id = "subscription-1"
    db.conn = None
    return db


def _mock_cursor(rows, evaluation_rows=None):
    """Return a context-manager cursor mock that yields *rows* on fetchall().

    get_compliance_score() issues two SELECT/fetchall pairs (findings, then
    rule_evaluations); pass *evaluation_rows* to give the second call its own
    result instead of reusing *rows*.
    """
    cur = MagicMock()
    cur.__enter__ = lambda s: s
    cur.__exit__ = MagicMock(return_value=False)
    if evaluation_rows is not None:
        cur.fetchall.side_effect = [rows, evaluation_rows]
    else:
        cur.fetchall.return_value = rows
    cur.fetchone.return_value = rows[0] if rows else None
    return cur


# ── get_findings ──────────────────────────────────────────────────────────────


def test_get_findings_uses_completed_status_not_total_findings():
    """get_findings() must filter on status='completed', not total_findings > 0."""
    db = _db()
    conn = MagicMock()
    cur = _mock_cursor([])
    conn.cursor.return_value = cur

    with patch.object(db, "_get_conn", return_value=conn):
        db.get_findings()

    executed_sql = conn.cursor.return_value.execute.call_args[0][0]
    assert "status = 'completed'" in executed_sql
    assert "total_findings" not in executed_sql


def test_get_findings_clean_scan_returns_empty_list():
    """When the latest scan has no findings, get_findings() returns []."""
    db = _db()
    conn = MagicMock()
    cur = _mock_cursor([])
    conn.cursor.return_value = cur

    with patch.object(db, "_get_conn", return_value=conn):
        result = db.get_findings()

    assert result == []


# ── get_score ─────────────────────────────────────────────────────────────────


def _mock_score_cursor(scan_row, severity_rows):
    """get_score() now issues two sequential queries on one cursor: a scan-
    existence check (fetchone) and, only if a scan was found, the severity
    breakdown (fetchall). A single rows list can no longer stand in for both,
    since a real completed scan with zero findings and no completed scan at
    all must be distinguishable."""
    cur = MagicMock()
    cur.__enter__ = lambda s: s
    cur.__exit__ = MagicMock(return_value=False)
    cur.fetchone.return_value = scan_row
    cur.fetchall.return_value = severity_rows
    return cur


def test_get_score_uses_completed_status():
    """get_score() must scope to status='completed', not total_findings > 0."""
    db = _db()
    conn = MagicMock()
    cur = _mock_score_cursor(None, [])
    conn.cursor.return_value = cur

    with patch.object(db, "_get_conn", return_value=conn):
        db.get_score(subscription_id="subscription-1")

    executed_sql = conn.cursor.return_value.execute.call_args[0][0]
    assert "status = 'completed'" in executed_sql
    assert conn.cursor.return_value.execute.call_args[0][1] == ("subscription-1",)
    assert "total_findings" not in executed_sql


def test_get_score_is_100_after_clean_scan():
    """A clean scan (no findings) must yield a perfect score of 100."""
    db = _db()
    conn = MagicMock()
    cur = _mock_score_cursor((1,), [])
    conn.cursor.return_value = cur

    with patch.object(db, "_get_conn", return_value=conn):
        score = db.get_score()

    assert score == {"status": "OK", "score": 100, "max_score": 100}


def test_get_score_does_not_include_old_scan_findings():
    """After a clean scan, old HIGH findings must not deduct points."""
    db = _db()
    conn = MagicMock()
    cur = _mock_score_cursor((1,), [])
    conn.cursor.return_value = cur

    with patch.object(db, "_get_conn", return_value=conn):
        score = db.get_score()

    assert score == {"status": "OK", "score": 100, "max_score": 100}


def test_get_score_no_completed_scan_returns_no_scan_data_not_a_pass():
    """No completed scan at all must never be reported as a perfect (or any)
    score - that would present the absence of evidence as a clean pass, the
    same class of bug fixed in get_compliance_score() for issue #302."""
    db = _db()
    conn = MagicMock()
    cur = _mock_score_cursor(None, [])
    conn.cursor.return_value = cur

    with patch.object(db, "_get_conn", return_value=conn):
        score = db.get_score()

    assert score["status"] == "NO_SCAN_DATA"
    assert score["score"] is None
    # Only the scan-existence check should have run - a NO_SCAN_DATA result
    # must not also execute (and discard) the findings/severity query.
    assert conn.cursor.return_value.execute.call_count == 1


# ── get_compliance_score ──────────────────────────────────────────────────────


def test_get_compliance_score_scopes_to_latest_scan():
    """get_compliance_score() must only look at findings from the latest completed
    scan, not the entire findings table."""
    db = _db()
    conn = MagicMock()
    cur = _mock_cursor([])
    cur.fetchone.return_value = {"scan_id": "scan-1", "compliance_mapping_snapshot": None}
    conn.cursor.return_value = cur

    with patch.object(db, "_get_conn", return_value=conn):
        import json

        fake_framework = json.dumps(
            {
                "framework": "Test",
                "version": "1.0",
                "controls": {"AZ-STOR-001": {"control_id": "3.1", "control_name": "Test control"}},
            }
        )
        import io

        with patch("builtins.open", return_value=io.StringIO(fake_framework)):
            from pathlib import Path

            with patch.object(Path, "exists", return_value=True):
                db.get_compliance_score("cis")

    # get_compliance_score() issues three queries: first it resolves the latest
    # completed scan, then it looks up findings scoped to that resolved
    # scan_id, then rule_evaluations for the same scan_id — so "status =
    # 'completed'" and the findings lookup are on different statements, not one
    # combined query.
    executed_statements = [call[0][0] for call in conn.cursor.return_value.execute.call_args_list]
    assert any("status = 'completed'" in sql for sql in executed_statements)
    findings_sql = next(sql for sql in executed_statements if "FROM findings" in sql)
    assert "scan_id = %s" in findings_sql
    assert "total_findings" not in findings_sql
    assert any("FROM rule_evaluations" in sql for sql in executed_statements)


def test_get_compliance_score_all_pass_after_clean_scan():
    """All controls show PASS when the latest scan recorded a PASS evaluation
    for every rule and produced no findings."""
    db = _db()
    conn = MagicMock()
    cur = _mock_cursor(
        [],
        evaluation_rows=[("AZ-STOR-001", "PASS"), ("AZ-NET-001", "PASS")],
    )
    cur.fetchone.return_value = {"scan_id": "scan-1", "compliance_mapping_snapshot": None}
    conn.cursor.return_value = cur

    import json
    import io
    from pathlib import Path

    fake_framework = json.dumps(
        {
            "framework": "CIS Azure",
            "version": "2.0",
            "controls": {
                "AZ-STOR-001": {"control_id": "3.1", "control_name": "No public blobs", "review_status": "reviewed"},
                "AZ-NET-001": {"control_id": "6.1", "control_name": "No unrestricted SSH", "review_status": "reviewed"},
            },
        }
    )

    with patch.object(db, "_get_conn", return_value=conn):
        with patch("builtins.open", return_value=io.StringIO(fake_framework)):
            with patch.object(Path, "exists", return_value=True):
                result = db.get_compliance_score("cis")

    assert result["passed"] == 2
    assert result["failed"] == 0
    assert result["score_percent"] == 100
    statuses = {c["rule_id"]: c["status"] for c in result["controls"]}
    assert statuses["AZ-STOR-001"] == "PASS"
    assert statuses["AZ-NET-001"] == "PASS"


def test_get_compliance_score_no_evaluation_rows_is_unknown_not_pass():
    """A clean (zero-finding) completed scan with no rule_evaluations rows at
    all — a scan that predates #263, or a rule that was never evaluated — must
    report UNKNOWN, never silently default to PASS from the absence of a
    finding (the bug #263 fixes). UNKNOWN stays in the denominator, so the
    missing evidence is reflected in the score."""
    db = _db()
    conn = MagicMock()
    cur = _mock_cursor([], evaluation_rows=[])
    cur.fetchone.return_value = {"scan_id": "scan-1", "compliance_mapping_snapshot": None}
    conn.cursor.return_value = cur

    import json
    import io
    from pathlib import Path

    fake_framework = json.dumps(
        {
            "framework": "CIS Azure",
            "version": "2.0",
            "controls": {
                "AZ-STOR-001": {"control_id": "3.1", "control_name": "No public blobs", "review_status": "reviewed"},
            },
        }
    )

    with patch.object(db, "_get_conn", return_value=conn):
        with patch("builtins.open", return_value=io.StringIO(fake_framework)):
            with patch.object(Path, "exists", return_value=True):
                result = db.get_compliance_score("cis")

    assert result["controls"][0]["status"] == "UNKNOWN"
    assert result["passed"] == 0
    assert result["unknown"] == 1
    assert result["in_scope_controls"] == 1
    assert result["score_percent"] == 0


def test_get_compliance_score_remediated_rule_shows_pass():
    """A rule that failed in scan-1 but recorded a PASS evaluation in scan-2
    (clean, remediated) must show PASS."""
    db = _db()
    conn = MagicMock()
    cur = _mock_cursor([], evaluation_rows=[("AZ-STOR-001", "PASS")])
    cur.fetchone.return_value = {"scan_id": "scan-2", "compliance_mapping_snapshot": None}
    conn.cursor.return_value = cur

    import json
    import io
    from pathlib import Path

    fake_framework = json.dumps(
        {
            "framework": "CIS Azure",
            "version": "2.0",
            "controls": {
                "AZ-STOR-001": {"control_id": "3.1", "control_name": "No public blobs", "review_status": "reviewed"},
            },
        }
    )

    with patch.object(db, "_get_conn", return_value=conn):
        with patch("builtins.open", return_value=io.StringIO(fake_framework)):
            with patch.object(Path, "exists", return_value=True):
                result = db.get_compliance_score("cis")

    assert result["controls"][0]["status"] == "PASS"


def test_get_compliance_score_reports_worst_critical_failure_without_inventing_pass_severity():
    db = _db()
    conn = MagicMock()
    # get_compliance_score() issues two queries on this connection: a
    # scan-existence check (RealDictCursor, fetchone) and, only once a scan
    # is confirmed to exist, the severity/category grouping below (a plain
    # cursor, fetchall - see the comment on that query for why it isn't
    # RealDictCursor too). conn.cursor(...) returns the same mock either way,
    # so fetchone must be configured with a real scan row, independently of
    # the grouped rows fetchall returns.
    cur = _mock_cursor(
        [
            ("AZ-STOR-001", "HIGH", "Storage", 1),
            ("AZ-STOR-001", "CRITICAL", "Storage", 2),
        ],
        evaluation_rows=[("AZ-STOR-001", "FAIL"), ("AZ-NET-001", "PASS")],
    )
    cur.fetchone.return_value = {"scan_id": "scan-1", "compliance_mapping_snapshot": None}
    conn.cursor.return_value = cur

    import io
    import json
    from pathlib import Path

    fake_framework = json.dumps(
        {
            "framework": "CIS Azure",
            "version": "2.0",
            "controls": {
                "AZ-STOR-001": {"control_id": "3.1", "control_name": "No public blobs", "review_status": "reviewed"},
                "AZ-NET-001": {"control_id": "6.1", "control_name": "No unrestricted SSH", "review_status": "reviewed"},
            },
        }
    )

    with patch.object(db, "_get_conn", return_value=conn):
        with patch("builtins.open", return_value=io.StringIO(fake_framework)):
            with patch.object(Path, "exists", return_value=True):
                result = db.get_compliance_score("cis")

    controls = {control["rule_id"]: control for control in result["controls"]}
    assert controls["AZ-STOR-001"] == {
        "rule_id": "AZ-STOR-001",
        "control_id": "3.1",
        "control_name": "No public blobs",
        "status": "FAIL",
        "severity": "CRITICAL",
        "category": "Storage",
        "resources": 3,
        # This fixture marks its mappings reviewed so it can verify the
        # evaluation-derived PASS/FAIL path.
        "mapping_type": "supporting",
        "evidence_type": None,
        "primary_source": None,
        "rationale": None,
        "owner": None,
        "review_status": "reviewed",
        "review_date": None,
    }
    assert controls["AZ-NET-001"]["status"] == "PASS"
    assert controls["AZ-NET-001"]["severity"] is None


# ── get_score subscription scoping ────────────────────────────────────────────


def test_get_score_without_subscription_id_is_unscoped():
    """Omitting subscription_id must produce the plain unscoped query.

    get_score() used to read subscription_id off the instance via getattr,
    which DatabaseManager never sets, so the scoped branch was dead code in
    production. Scoping is now a caller-supplied argument; with no argument
    the SQL must carry no subscription predicate and no parameters.
    """
    db = _db()
    conn = MagicMock()
    cur = _mock_score_cursor(None, [])
    conn.cursor.return_value = cur

    with patch.object(db, "_get_conn", return_value=conn):
        db.get_score()

    call = conn.cursor.return_value.execute.call_args
    assert "subscription_id = %s" not in call[0][0]
    assert len(call[0]) == 1


def test_get_score_ignores_a_stray_subscription_id_attribute():
    """An instance attribute must not silently scope the query.

    _db() sets db.subscription_id, mirroring the old getattr source. Only the
    explicit argument may scope the lookup, so the two cannot disagree.
    """
    db = _db()
    assert db.subscription_id == "subscription-1"
    conn = MagicMock()
    cur = _mock_score_cursor(None, [])
    conn.cursor.return_value = cur

    with patch.object(db, "_get_conn", return_value=conn):
        db.get_score()

    assert "subscription_id = %s" not in conn.cursor.return_value.execute.call_args[0][0]


# ── get_cve_summary subscription scoping ──────────────────────────────────────


def test_get_cve_summary_filters_latest_scan_by_subscription_id():
    """The CVE summary must honour the same scoping contract as get_score().

    Both read the "latest completed scan" selector, and in a shared-database
    deployment an unscoped selector returns whichever subscription scanned
    most recently. get_score() was fixed for this; the CVE summary sitting
    beside it on the dashboard was not.
    """
    db = _db()
    conn = MagicMock()
    cur = _mock_score_cursor(None, [])
    conn.cursor.return_value = cur

    with patch.object(db, "_get_conn", return_value=conn):
        db.get_cve_summary(subscription_id="subscription-1")

    call = conn.cursor.return_value.execute.call_args
    assert "subscription_id = %s" in call[0][0]
    assert call[0][1] == ("subscription-1",)


def test_get_cve_summary_without_subscription_id_is_unscoped():
    """With no argument the SQL carries no subscription predicate and no
    parameters, matching get_score()'s unscoped branch."""
    db = _db()
    conn = MagicMock()
    cur = _mock_score_cursor(None, [])
    conn.cursor.return_value = cur

    with patch.object(db, "_get_conn", return_value=conn):
        db.get_cve_summary()

    call = conn.cursor.return_value.execute.call_args
    assert "subscription_id = %s" not in call[0][0]
    assert len(call[0]) == 1


def test_get_cve_summary_ignores_a_stray_subscription_id_attribute():
    """_db() sets db.subscription_id. Only the explicit argument may scope
    the lookup, so an instance attribute cannot silently disagree with it."""
    db = _db()
    assert db.subscription_id == "subscription-1"
    conn = MagicMock()
    cur = _mock_score_cursor(None, [])
    conn.cursor.return_value = cur

    with patch.object(db, "_get_conn", return_value=conn):
        db.get_cve_summary()

    assert "subscription_id = %s" not in conn.cursor.return_value.execute.call_args[0][0]


# ── route-level latest-scan selectors ─────────────────────────────────────────
#
# The three posture routes resolve "the latest scan" themselves rather than
# going through DatabaseManager, so the fix above does not reach them. These
# tests drive the real HTTP endpoints and use a fake scans table that honours
# whichever predicate the route actually sends, so they measure behaviour
# rather than asserting on SQL text.

_OLD_SCAN = "00000000-0000-0000-0000-00000000aaaa"
_CLEAN_SCAN = "00000000-0000-0000-0000-00000000bbbb"

_SCAN_ROWS = (
    {
        "scan_id": _OLD_SCAN,
        "started_at": datetime(2026, 8, 20, tzinfo=timezone.utc),
        "status": "completed",
        "total_findings": 2,
    },
    {
        "scan_id": _CLEAN_SCAN,
        "started_at": datetime(2026, 8, 21, tzinfo=timezone.utc),
        "status": "completed",
        "total_findings": 0,
    },
)

_OLD_FINDINGS = (
    {
        "scan_id": _OLD_SCAN,
        "rule_id": "AZ-STOR-001",
        "rule_name": "Public Blob Access Enabled on Storage Account",
        "severity": "HIGH",
        "category": "Storage",
        "remediation": "Disable public blob access on the storage account.",
        "resource_id": (
            "/subscriptions/00000000-0000-0000-0000-000000000001/"
            "resourceGroups/rg-prod/providers/Microsoft.Storage/storageAccounts/prodsa"
        ),
        "resource_name": "prodsa",
        "resource_type": "Microsoft.Storage/storageAccounts",
        "detected_at": datetime(2026, 8, 20, tzinfo=timezone.utc),
    },
    {
        "scan_id": _OLD_SCAN,
        "rule_id": "AZ-NET-001",
        "rule_name": "Unrestricted SSH Access",
        "severity": "CRITICAL",
        "category": "Network",
        "remediation": "Restrict the inbound SSH rule to known address ranges.",
        "resource_id": (
            "/subscriptions/00000000-0000-0000-0000-000000000001/"
            "resourceGroups/rg-prod/providers/Microsoft.Network/networkSecurityGroups/prod-nsg"
        ),
        "resource_name": "prod-nsg",
        "resource_type": "Microsoft.Network/networkSecurityGroups",
        "detected_at": datetime(2026, 8, 20, tzinfo=timezone.utc),
    },
)


class _PostureCursor:
    """A cursor over a two-row scans table that applies the route's own filter.

    Both scans completed; the newer one found nothing because the findings in
    the older one were remediated. A route selecting on total_findings > 0
    therefore resolves the older scan, and one selecting on completed status
    resolves the newer one. Nothing here inspects the SQL for a fixed string,
    so a route cannot pass by rewording its query.
    """

    def __init__(self):
        self.queries = []
        self._rows = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    @staticmethod
    def _eligible(sql):
        if "total_findings > 0" in sql:
            return [row for row in _SCAN_ROWS if row["total_findings"] > 0]
        if "status = 'completed'" in sql:
            return [row for row in _SCAN_ROWS if row["status"] == "completed"]
        raise AssertionError(f"scans query carries no latest-scan predicate: {sql}")

    def execute(self, query, params=None):
        self.queries.append(query)
        sql = " ".join(query.split())
        if "FROM scans" in sql:
            eligible = sorted(self._eligible(sql), key=lambda row: row["started_at"], reverse=True)
            limit = 2 if "LIMIT 2" in sql else 1
            self._rows = eligible[:limit]
        elif "FROM findings" in sql:
            wanted = {str(value) for value in (params or ())}
            matched = [f for f in _OLD_FINDINGS if str(f["scan_id"]) in wanted]
            if "risk_rank" in sql:
                self._rows = [
                    {
                        "resource_id": f["resource_id"],
                        "resource_name": f["resource_name"],
                        "resource_type": f["resource_type"],
                        "category": f["category"],
                        "discovered_at": f["detected_at"],
                        "risk_rank": 4,
                    }
                    for f in matched
                ]
            elif "COUNT(DISTINCT resource_id)" in sql:
                self._rows = [
                    {
                        "rule_id": f["rule_id"],
                        "rule_name": f["rule_name"],
                        "severity": f["severity"],
                        "category": f["category"],
                        "remediation": f["remediation"],
                        "affected_count": 1,
                        "resource_name": f["resource_name"],
                    }
                    for f in matched
                ]
            elif "UPPER(severity)" in sql:
                self._rows = [{"severity": f["severity"], "count": 1} for f in matched]
            else:
                self._rows = [dict(f) for f in matched]
        else:
            self._rows = []

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)


def _posture_db():
    cursor = _PostureCursor()
    connection = MagicMock()
    connection.cursor.return_value = cursor
    db = MagicMock()
    db._get_conn.return_value = connection
    return db, cursor


def test_drift_reports_the_remediation_instead_of_two_older_scans(client, auth_headers):
    """A clean completed scan must be drift's latest side.

    Selecting on total_findings > 0 leaves only the older scan eligible, so
    drift sees fewer than two scans, reports no events at all, and stamps
    last_checked with the older scan. The remediation that produced the clean
    scan then never appears as REMOVED.
    """
    import api.routes.drift as drift_route

    db, _ = _posture_db()
    with patch.object(drift_route, "_get_db", return_value=db):
        response = client.get("/api/drift", headers=auth_headers)

    assert response.status_code == 200
    payload = response.get_json()
    assert payload["summary"]["removed"] == 2
    assert payload["summary"]["last_checked"] == "2026-08-21T00:00:00+00:00"
    assert {event["rule_violated"] for event in payload["events"]} == {"AZ-STOR-001", "AZ-NET-001"}
    assert {event["type"] for event in payload["events"]} == {"REMOVED"}


def test_resources_do_not_describe_an_older_scans_inventory(client, auth_headers):
    """/api/resources must report the clean scan's empty inventory."""
    import api.routes.resources as resources_route

    db, _ = _posture_db()
    with patch.object(resources_route, "_get_db", return_value=db):
        response = client.get("/api/resources", headers=auth_headers)

    assert response.status_code == 200
    payload = response.get_json()
    assert payload["resources"] == []
    assert payload["summary"]["total"] == 0
    assert payload["summary"]["last_scan_at"] == "2026-08-21T00:00:00+00:00"


def test_prioritization_does_not_rank_remediated_findings(client, auth_headers):
    """/api/prioritization must not keep ranking fixes that already landed."""
    import api.routes.prioritization as prioritization_route

    db, _ = _posture_db()
    with patch.object(prioritization_route, "_get_db", return_value=db):
        response = client.get("/api/prioritization", headers=auth_headers)

    assert response.status_code == 200
    payload = response.get_json()
    assert payload["rankings"] == []
    assert payload["action_items"] == []
