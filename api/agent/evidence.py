"""Ground agent reports in server-owned, bounded facts from built-in CSPM tools.

The model selects facts; it does not get to author the verified prose. Counts
refer to returned records, never the full estate or compliance certification.
"""

from dataclasses import dataclass
import json
from typing import Any

from api.services.ai_guard import clean_text
from openshield.severity import SeverityContractError, normalize_severity

EVIDENCE_TOOLS = frozenset(
    {
        "get_findings",
        "get_compliance_posture",
        "get_attack_paths",
        "explain_finding",
        "suggest_remediation",
    }
)
_MAX_FACTS_PER_RESULT = 12
_MAX_SELECTIONS = 20
_MAX_VALUE_TEXT = 500
_MAX_MODEL_OUTPUT = 4000
_MAX_RENDERED = 3700
FINAL_INSTRUCTIONS = """
If any built-in CSPM evidence tool was called, return only a JSON object:
{"claims":[{"id":"E1.count","value":1}]}
Select exact IDs and values from the evidence-candidates data shown after tool
results. Do not invent IDs or facts, and do not add prose, keys or claims not in
that data. A returned finding count is not the count of the entire estate.
If evidence is unavailable, return {"claims":[]} rather than guessing.
If no CSPM evidence was requested, ordinary plain-text guidance is permitted.
""".strip()


@dataclass(frozen=True)
class Fact:
    id: str
    value: Any
    text: str
    summary: bool = True
    compact: str = ""


def _label(value: Any, maximum: int = _MAX_VALUE_TEXT) -> str:
    return clean_text(str(value), maximum) if value is not None else "not available"


def _number(value: Any) -> bool:
    return type(value) is int and value >= 0


def _same_value(left: Any, right: Any) -> bool:
    # Python equality would equate True with 1. Exact JSON values avoid that.
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _record(row: dict) -> dict | None:
    if not _number(row.get("finding_id")) or row["finding_id"] == 0:
        return None
    if not all(isinstance(row.get(key), str) and row[key] for key in ("rule_id", "resource_id")):
        return None
    return {
        key: _label(row[key]) for key in ("rule_id", "resource_id", "severity", "state") if row.get(key) is not None
    } | {
        "finding_id": row["finding_id"],
    }


def _facts(ref: str, name: str, result: Any) -> tuple[list[Fact], bool]:
    """Return server-rendered facts and whether the result leaves an evidence gap."""
    if name == "get_findings":
        metadata_facts = []
        metadata_gap = False
        if isinstance(result, dict):
            if result.get("status") == "no_completed_scan":
                attempt = _label(result.get("latest_attempt_status"))
                return [
                    Fact(
                        f"{ref}.availability",
                        {"latest_attempt_status": attempt},
                        f"No completed scan available; latest attempt status: {attempt}.",
                    )
                ], True
            if result.get("status") != "ok" or not isinstance(result.get("findings"), list):
                return [], True
            total, returned, limit = (result.get(key) for key in ("matched_count", "returned_count", "limit"))
            truncated, historical = result.get("truncated"), result.get("historical")
            if (
                not all(_number(value) for value in (total, returned, limit))
                or returned != len(result["findings"])
                or not 0 < limit
                or returned > limit
                or total < returned
                or type(truncated) is not bool
                or truncated != (total > returned)
                or type(historical) is not bool
                or not result.get("scan_id")
                or not result.get("latest_attempt_id")
                or historical != (result["scan_id"] != result["latest_attempt_id"])
            ):
                return [], True
            value = {
                key: _label(result.get(key))
                for key in (
                    "scan_id",
                    "scan_started_at",
                    "scan_completed_at",
                    "latest_attempt_id",
                    "latest_attempt_status",
                    "latest_attempt_started_at",
                    "severity_filter",
                )
            } | {
                "matched_count": total,
                "returned_count": returned,
                "limit": limit,
                "truncated": truncated,
                "historical": historical,
            }
            text = (
                f"Completed scan {value['scan_id']} (started {value['scan_started_at']}, "
                f"completed {value['scan_completed_at']}); severity filter: {value['severity_filter']}. "
                f"{returned} of {total} matching finding record(s) returned (limit {limit}). "
            )
            if truncated:
                text += "Results truncated; not all matching findings are shown. "
            if historical:
                text += (
                    f"Historical evidence: newer scan {value['latest_attempt_id']} "
                    f"started {value['latest_attempt_started_at']} "
                    f"has status {value['latest_attempt_status']}; not current posture."
                )
            else:
                text += "Latest scan attempt is the completed scan; this does not establish live posture."
            metadata_facts.append(Fact(f"{ref}.provenance", value, text))
            metadata_gap = truncated or historical
            result = result["findings"]
        if not isinstance(result, list) or any(not isinstance(row, dict) or "error" in row for row in result):
            return [], True
        count = len(result)
        facts = metadata_facts + [
            Fact(
                f"{ref}.count",
                count,
                f"{count} finding record(s) returned by the completed-scan query. "
                "This is not a total-estate count or proof of a clean assessment.",
            )
        ]
        counts: dict[str, int] = {}
        for row in result:
            try:
                severity = normalize_severity(row.get("severity"))
            except SeverityContractError:
                severity = "UNKNOWN"
            counts[severity] = counts.get(severity, 0) + 1
        if counts:
            counts = dict(sorted(counts.items()))
            detail = ", ".join(f"{key}: {value}" for key, value in counts.items())
            facts.append(Fact(f"{ref}.severities", counts, f"Returned finding severity counts: {detail}."))
        # A bounded set of real rows lets the model identify relevant findings
        # without turning unbounded data or model prose into final claims.
        for row in result[: _MAX_FACTS_PER_RESULT - len(facts)]:
            values = _record(row)
            if values is None:
                continue
            text = f"Finding {values['finding_id']}: {values['rule_id']} on {values['resource_id']}"
            if "severity" in values:
                text += f"; severity {values['severity']}"
            if "state" in values:
                text += f"; returned state {values['state']}"
            facts.append(Fact(f"{ref}.finding.{values['finding_id']}", values, text, summary=False))
        return facts, metadata_gap or any(
            not _number(row.get("finding_id")) or row["finding_id"] == 0 for row in result
        )

    if not isinstance(result, dict):
        return [], True
    if name == "get_compliance_posture":
        # In the versioned v3 response, error is a numeric evaluation count.
        if result.get("contract_version") != "3" or result.get("status") != "OK":
            return [], True
        keys = ("passed", "failed", "unknown", "error", "evaluated")
        score = result.get("score_percent")
        if not all(_number(result.get(key)) for key in keys) or not _number(score) or score > 100:
            return [], True
        value = {key: result[key] for key in keys} | {
            "score_percent": score,
            "framework": _label(result.get("framework")),
            "scan_id": _label(result.get("scan_id")),
        }
        text = (
            f"{value['framework']} technical evidence score: {score}%, for scan {value['scan_id']}; "
            f"{value['passed']} passed, {value['failed']} failed, {value['unknown']} unknown, "
            f"{value['error']} errors, {value['evaluated']} evaluated. This is not compliance certification."
        )
        return [Fact(f"{ref}.compliance", value, text)], bool(value["unknown"] or value["error"])

    if "error" in result:
        return [], True
    if name == "get_attack_paths":
        keys = ("confirmed_routes", "possible_backdoors", "derived_paths")
        if result.get("status") != "ok" or not all(isinstance(result.get(key), list) for key in keys):
            return [], True
        value = {key: len(result[key]) for key in keys} | {
            "scan_id": _label(result.get("scan_id")),
            "attack_test": _label(result.get("attack_test")),
        }
        text = (
            f"Scan {value['scan_id']}: {value['confirmed_routes']} confirmed route(s), "
            f"{value['possible_backdoors']} possible backdoor record(s), "
            f"{value['derived_paths']} derived path(s) returned; "
            f"attack test: {value['attack_test']}. Derived paths are not confirmed tests; results may be capped."
        )
        return [Fact(f"{ref}.paths", value, text)], result.get("attack_test") != "done"

    if name in {"explain_finding", "suggest_remediation"}:
        record = _record(result)
        if record is None:
            return [], True
        key = "description" if name == "explain_finding" else "steps"
        if not isinstance(result.get(key), str) or not result[key].strip():
            return [], True
        value = record | {key: _label(result[key])}
        action = (
            "Recorded finding detail"
            if name == "explain_finding"
            else "Recorded remediation guidance (no change executed; human review required)"
        )
        text = (
            f"{action} for finding {record['finding_id']} ({record['rule_id']}) "
            f"on {record['resource_id']}: {value[key]}"
        )
        compact = f"{action} for finding {record['finding_id']} ({record['rule_id']})."
        return [Fact(f"{ref}.detail", value, text, compact=compact)], False
    return [], True


class EvidenceReport:
    """Record facts from actual server-side tool results, scoped to this run."""

    def __init__(self, scope: str = "") -> None:
        self.scope = _label(scope, 160) if scope else ""
        self.facts: dict[str, Fact] = {}
        self.attempted = False
        self.incomplete = False
        self._sequence = 0

    def capture(self, name: str, result: Any) -> list[dict]:
        if name not in EVIDENCE_TOOLS:
            return []
        self.attempted = True
        self._sequence += 1
        facts, gap = _facts(f"E{self._sequence}", name, result)
        self.incomplete |= gap
        for fact in facts:
            self.facts[fact.id] = fact
        return [{"id": fact.id, "value": fact.value} for fact in facts]

    def note_failure(self) -> None:
        """Retain incomplete context even if a later call succeeds."""
        self.incomplete = True

    def _selected(self, text: Any) -> list[Fact] | None:
        if not isinstance(text, str) or len(text) > _MAX_MODEL_OUTPUT:
            return None
        try:
            payload = json.loads(text, object_pairs_hook=_unique_object)
            if not isinstance(payload, dict) or set(payload) != {"claims"}:
                return None
            claims = payload["claims"]
            if not isinstance(claims, list) or not 1 <= len(claims) <= _MAX_SELECTIONS:
                return None
            selected = []
            seen = set()
            for claim in claims:
                if not isinstance(claim, dict) or set(claim) != {"id", "value"} or not isinstance(claim["id"], str):
                    return None
                fact = self.facts.get(claim["id"])
                if fact is None or fact.id in seen or not _same_value(claim["value"], fact.value):
                    return None
                seen.add(fact.id)
                selected.append(fact)
            return selected
        except (ValueError, TypeError, RecursionError):
            return None

    def render(self, text: Any) -> tuple[str, bool]:
        """Render validated facts, never arbitrary verified model prose.

        Require all summaries for verification. On overflow preserve selected
        facts first, disclose omissions and return an unverified report.
        """
        if not self.attempted:
            return str(text), False  # ordinary guidance, never verified posture
        selected = self._selected(text)
        chosen = {fact.id for fact in selected or []}
        summaries = [fact for fact in self.facts.values() if fact.summary and fact.id not in chosen]
        lines = [fact.text for fact in selected or []]
        lines.extend(fact.text for fact in summaries)
        if selected is None:
            heading = "The model's factual summary could not be verified. Returned evidence only:"
        else:
            heading = "Evidence-backed facts from the returned tool results:"
        if self.scope:
            heading += f" Scope: {self.scope}."
        if not lines:
            lines.append(
                "No usable scan evidence was returned. Complete the relevant check before drawing a conclusion."
            )
        if self.incomplete:
            heading += (
                " Some requested evidence was unavailable or incomplete; no assessment-wide conclusion can be drawn."
            )
        answer = " ".join([heading, *lines])
        if len(answer) <= _MAX_RENDERED:
            return answer, selected is not None and not self.incomplete

        # Reserve the notice before packing whole facts. A long line must not
        # prevent a shorter fact later in the selection from fitting.
        answer = heading + " Some returned evidence is omitted due to the report size limit."
        bounded = [fact.text for fact in selected or []]
        bounded.extend(fact.compact or fact.text for fact in summaries)
        for line in bounded:
            if len(answer) + 1 + len(line) <= _MAX_RENDERED:
                answer += " " + line
        return answer, False
