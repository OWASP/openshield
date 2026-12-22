"""Durable read-only investigations and the one approved change each may lead to.

A worker claims a run, performs a single step, stores the result and releases
the claim. Pausing, cancelling or losing a worker therefore costs at most one
read, which is safe to repeat.

A change is different, so its rules are stricter:

* A proposal cannot be edited. A decision names its ID and content hash.
* ``change_actions`` holds one row per proposal, so it is decided once.
* ``applying`` is stored before the provider is called. After a crash the
  worker reads the resource to learn what happened; it never assumes.
* Only a fresh passing check marks a change ``verified``.
"""

import hashlib
import json
import uuid
from contextlib import contextmanager
from typing import Any, Dict, Iterator, List, Optional, Tuple

import psycopg2.extras

from api.models.finding import DatabaseManager, LostLease, account_predicate

STEPS = ("storage_account", "container", "access_logging", "check", "proposal", "analysis")
FINISHED = ("completed", "stopped", "cancelled")
# A change in one of these states may still call the provider.
IN_PROGRESS = ("approved", "applying", "applied")
PROPOSAL_HOURS = 24


class Refused(Exception):
    """The request conflicts with the stored state. ``code`` is part of the API."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def content_sha256(content: Dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()


_PROPOSAL_ROWS = """
    SELECT p.*, p.expires_at <= clock_timestamp() AS expired, i.current_proposal_id = p.proposal_id AS current,
           i.provider, i.subscription_id, i.requested_by, i.refreshed_by, i.status AS run_status,
           a.decision, a.decided_by, a.note, a.decided_at, a.status AS action_status, a.reason, a.write_attempts,
           a.write_started_at, a.applied_at, a.verified_at, a.before_evidence_id, a.after_evidence_id
    FROM change_proposals p
    JOIN investigations i ON i.run_id = p.run_id
    LEFT JOIN change_actions a ON a.proposal_id = p.proposal_id
"""


class InvestigationStore:
    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    @contextmanager
    def _cursor(self) -> Iterator[Any]:
        """One transaction: committed on success, rolled back on any error."""
        conn = self._db._get_conn()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                yield cur
            conn.commit()
        except Exception:
            self._db.rollback(conn)
            raise

    @staticmethod
    def _event(cur: Any, run_id: str, event: str, actor: str, proposal_id: Optional[str] = None, **detail: Any) -> None:
        cur.execute(
            "INSERT INTO investigation_events (run_id, proposal_id, event, actor, detail) VALUES (%s, %s, %s, %s, %s)",
            (run_id, proposal_id, event, actor, json.dumps(detail, default=str)),
        )

    @staticmethod
    def _evidence(cur: Any, run_id: str, evidence: Dict[str, Any]) -> int:
        cur.execute(
            "INSERT INTO investigation_evidence (run_id, operation, purpose, resource_id, observed, limits) "
            "VALUES (%s, %s, %s, %s, %s, %s) RETURNING evidence_id",
            (
                run_id,
                evidence["operation"],
                evidence["purpose"],
                evidence["resource_id"],
                json.dumps(evidence["observed"]),
                evidence["limits"],
            ),
        )
        return cur.fetchone()["evidence_id"]

    # Requests from the API

    def create(
        self,
        *,
        provider: str,
        subscription_id: str,
        resource_id: str,
        goal: str,
        limits: Dict[str, int],
        requested_by: str,
        finding_id: Optional[int] = None,
        model_profile: Optional[str] = None,
        request_key: Optional[str] = None,
    ) -> Tuple[str, bool]:
        """Return ``(run_id, created)``. Repeating a request key returns the first run."""
        run_id = str(uuid.uuid4())
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO investigations (run_id, provider, subscription_id, resource_id, finding_id, goal,
                                            model_profile, limits, requested_by, request_key)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (requested_by, request_key) WHERE request_key IS NOT NULL DO NOTHING
                RETURNING run_id
                """,
                (
                    run_id,
                    provider,
                    subscription_id,
                    resource_id,
                    finding_id,
                    goal,
                    model_profile,
                    json.dumps(limits),
                    requested_by,
                    request_key,
                ),
            )
            if cur.fetchone() is None:
                cur.execute(
                    "SELECT * FROM investigations WHERE requested_by = %s AND request_key = %s",
                    (requested_by, request_key),
                )
                first = cur.fetchone()
                if (first["resource_id"], first["goal"]) != (resource_id, goal):
                    raise Refused("request_key_reused")
                return str(first["run_id"]), False
            for position, step in enumerate(STEPS):
                cur.execute(
                    "INSERT INTO investigation_steps (run_id, step, position) VALUES (%s, %s, %s)",
                    (run_id, step, position),
                )
            self._event(cur, run_id, "requested", requested_by, limits=limits, model_profile=model_profile)
        return run_id, True

    def list_runs(self, accounts: Optional[List[str]], run_id: Optional[str] = None) -> List[Dict[str, Any]]:
        predicate, scope = account_predicate(accounts, "i")
        with self._cursor() as cur:
            cur.execute(
                f"""
                SELECT i.*, checked.detail AS check_result, a.status AS action_status,
                       (SELECT COUNT(*) FROM investigation_steps s WHERE s.run_id = i.run_id
                          AND s.status <> 'pending') AS steps_finished,
                       (SELECT COUNT(*) FROM investigation_steps s WHERE s.run_id = i.run_id) AS steps_total,
                       (SELECT COUNT(*) FROM investigation_steps s WHERE s.run_id = i.run_id
                          AND s.status = 'gap') AS gaps
                FROM investigations i
                LEFT JOIN investigation_steps checked ON checked.run_id = i.run_id AND checked.step = 'check'
                LEFT JOIN change_actions a ON a.proposal_id = i.current_proposal_id
                WHERE (%s IS NULL OR i.run_id = %s::uuid){predicate}
                ORDER BY i.created_at DESC
                LIMIT 100
                """,  # nosec B608 - predicate is a fixed fragment
                (run_id, run_id, *scope),
            )
            return [dict(row) for row in cur.fetchall()]

    def get_run(self, run_id: str, accounts: Optional[List[str]]) -> Optional[Dict[str, Any]]:
        """Return one run with its steps, evidence, proposals and events."""
        rows = self.list_runs(accounts, run_id)
        if not rows:
            return None
        run = rows[0]
        with self._cursor() as cur:
            for key, table, order in (
                ("steps", "investigation_steps", "position"),
                ("evidence", "investigation_evidence", "evidence_id"),
                ("events", "investigation_events", "event_id"),
            ):
                cur.execute(f"SELECT * FROM {table} WHERE run_id = %s ORDER BY {order}", (run_id,))  # nosec B608
                run[key] = [dict(row) for row in cur.fetchall()]
            cur.execute(_PROPOSAL_ROWS + " WHERE p.run_id = %s ORDER BY p.version DESC", (run_id,))
            run["proposals"] = [dict(row) for row in cur.fetchall()]
        return run

    def control(self, run_id: str, actor: str, command: str) -> None:
        """Pause, resume, cancel, or collect the evidence again."""
        with self._cursor() as cur:
            cur.execute("SELECT * FROM investigations WHERE run_id = %s FOR UPDATE", (run_id,))
            run = cur.fetchone()
            active = run["status"] in ("queued", "running")
            if command == "pause" and active:
                change = "status = 'paused', paused_at = CURRENT_TIMESTAMP"
            elif command == "resume" and run["status"] == "paused":
                # Paused time does not count towards the time limit.
                change = (
                    "status = CASE WHEN started_at IS NULL THEN 'queued' ELSE 'running' END, "
                    "deadline_at = deadline_at + (CURRENT_TIMESTAMP - paused_at), paused_at = NULL, "
                    "next_attempt_at = CURRENT_TIMESTAMP"
                )
            elif command == "cancel" and (active or run["status"] == "paused"):
                change = "status = 'cancelled', completed_at = CURRENT_TIMESTAMP"
            elif command == "refresh" and run["status"] in FINISHED:
                cur.execute(
                    "SELECT 1 FROM change_actions WHERE proposal_id = %s AND status = ANY(%s)",
                    (run["current_proposal_id"], list(IN_PROGRESS)),
                )
                if cur.fetchone():
                    raise Refused("change_in_progress")
                cur.execute(
                    "UPDATE investigation_steps SET status = 'pending', attempts = 0, evidence_id = NULL, "
                    "detail = '{}'::jsonb WHERE run_id = %s",
                    (run_id,),
                )
                # Earlier proposals stay on record but can no longer be approved.
                change = (
                    "status = 'queued', stop_reason = NULL, current_proposal_id = NULL, started_at = NULL, "
                    "deadline_at = NULL, completed_at = NULL, model_calls = 0, next_attempt_at = CURRENT_TIMESTAMP"
                )
            else:
                raise Refused("not_available_in_this_state")
            # Dropping the lease makes a worker that is mid-step discard its result.
            cur.execute(
                f"UPDATE investigations SET {change}, lease_owner = NULL, lease_expires_at = NULL, "  # nosec B608
                "updated_at = CURRENT_TIMESTAMP WHERE run_id = %s",
                (run_id,),
            )
            if command == "refresh":
                cur.execute("UPDATE investigations SET refreshed_by = %s WHERE run_id = %s", (actor, run_id))
            self._event(cur, run_id, command + "_requested", actor)

    # Steps performed by the worker

    def claim_run(self, owner: str, lease_seconds: int) -> Optional[Dict[str, Any]]:
        """Claim one due run and its next step. An expired claim can be taken over."""
        with self._cursor() as cur:
            cur.execute(
                """
                UPDATE investigations SET status = 'running', lease_owner = %s,
                    lease_expires_at = clock_timestamp() + %s * INTERVAL '1 second',
                    fencing_token = fencing_token + 1, updated_at = CURRENT_TIMESTAMP,
                    started_at = COALESCE(started_at, CURRENT_TIMESTAMP),
                    deadline_at = COALESCE(deadline_at,
                        CURRENT_TIMESTAMP + (limits ->> 'minutes')::int * INTERVAL '1 minute')
                WHERE run_id = (
                    SELECT run_id FROM investigations
                    WHERE status IN ('queued', 'running') AND next_attempt_at <= clock_timestamp()
                      AND (lease_expires_at IS NULL OR lease_expires_at < clock_timestamp())
                    ORDER BY next_attempt_at FOR UPDATE SKIP LOCKED LIMIT 1
                )
                RETURNING *, deadline_at < clock_timestamp() AS out_of_time
                """,
                (owner, lease_seconds),
            )
            row = cur.fetchone()
            if row is None:
                return None
            run = dict(row)
            # Counting the attempt now also bounds a step that kills its worker.
            cur.execute(
                """
                UPDATE investigation_steps SET attempts = attempts + 1, updated_at = CURRENT_TIMESTAMP
                WHERE run_id = %s AND position = (
                    SELECT MIN(position) FROM investigation_steps WHERE run_id = %s AND status = 'pending')
                """,
                (run["run_id"], run["run_id"]),
            )
            cur.execute(
                "SELECT s.*, e.observed FROM investigation_steps s "
                "LEFT JOIN investigation_evidence e ON e.evidence_id = s.evidence_id "
                "WHERE s.run_id = %s ORDER BY s.position",
                (run["run_id"],),
            )
            run["steps"] = {step["step"]: dict(step) for step in cur.fetchall()}
        return run

    @staticmethod
    def _held_run(cur: Any, run: Dict[str, Any], change: str, params: Tuple[Any, ...] = ()) -> None:
        cur.execute(
            f"UPDATE investigations SET {change}, updated_at = CURRENT_TIMESTAMP "  # nosec B608 - fixed fragments
            "WHERE run_id = %s AND status = 'running' AND lease_owner = %s AND fencing_token = %s "
            "AND lease_expires_at > clock_timestamp()",
            (*params, run["run_id"], run["lease_owner"], run["fencing_token"]),
        )
        if cur.rowcount != 1:
            raise LostLease(f"Investigation {run['run_id']} is no longer held by this worker")

    def finish_step(
        self,
        run: Dict[str, Any],
        step: str,
        *,
        status: str = "done",
        detail: Optional[Dict[str, Any]] = None,
        evidence: Optional[Dict[str, Any]] = None,
        proposal: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Checkpoint one step. The last one completes the run."""
        run_id, last = run["run_id"], step == STEPS[-1]
        with self._cursor() as cur:
            release = "lease_owner = NULL, lease_expires_at = NULL, next_attempt_at = CURRENT_TIMESTAMP"
            if last:
                release += ", status = 'completed', completed_at = CURRENT_TIMESTAMP"
            self._held_run(cur, run, release)
            evidence_id = self._evidence(cur, run_id, evidence) if evidence else None
            cur.execute(
                "UPDATE investigation_steps SET status = %s, evidence_id = %s, detail = %s, "
                "updated_at = CURRENT_TIMESTAMP WHERE run_id = %s AND step = %s",
                (status, evidence_id, json.dumps(detail or {}), run_id, step),
            )
            self._event(cur, run_id, f"step_{status}", "worker", step=step, evidence_id=evidence_id, **(detail or {}))
            if proposal:
                proposal_id = str(uuid.uuid4())
                cur.execute(
                    """
                    INSERT INTO change_proposals
                        (proposal_id, run_id, version, operation, resource_id, content, content_sha256, expires_at)
                    SELECT %s, %s, COALESCE(MAX(version), 0) + 1, %s, %s, %s, %s,
                           CURRENT_TIMESTAMP + %s * INTERVAL '1 hour'
                    FROM change_proposals WHERE run_id = %s
                    RETURNING version
                    """,
                    (
                        proposal_id,
                        run_id,
                        proposal["operation"],
                        run["resource_id"],
                        json.dumps(proposal),
                        content_sha256(proposal),
                        PROPOSAL_HOURS,
                        run_id,
                    ),
                )
                version = cur.fetchone()["version"]
                cur.execute(
                    "UPDATE investigations SET current_proposal_id = %s WHERE run_id = %s", (proposal_id, run_id)
                )
                self._event(cur, run_id, "proposed", "worker", proposal_id, version=version)
            if last:
                self._event(cur, run_id, "completed", "worker")

    def retry_step(self, run: Dict[str, Any], step: str, code: str, delay_seconds: int) -> None:
        with self._cursor() as cur:
            self._held_run(
                cur,
                run,
                "lease_owner = NULL, lease_expires_at = NULL, "
                "next_attempt_at = CURRENT_TIMESTAMP + %s * INTERVAL '1 second'",
                (delay_seconds,),
            )
            self._event(cur, run["run_id"], "step_retry", "worker", step=step, code=code, delay_seconds=delay_seconds)

    def stop_run(self, run: Dict[str, Any], step: str, code: str) -> None:
        """End the run early. Evidence collected so far stays readable."""
        with self._cursor() as cur:
            self._held_run(
                cur,
                run,
                "status = 'stopped', stop_reason = %s, completed_at = CURRENT_TIMESTAMP, "
                "lease_owner = NULL, lease_expires_at = NULL",
                (code,),
            )
            cur.execute(
                "UPDATE investigation_steps SET status = 'gap', detail = %s WHERE run_id = %s AND step = %s",
                (json.dumps({"code": code}), run["run_id"], step),
            )
            self._event(cur, run["run_id"], "stopped", "worker", step=step, code=code)

    def count_model_call(self, run: Dict[str, Any], lease_seconds: int) -> bool:
        """Spend one model call and renew the claim, or report that none are left."""
        with self._cursor() as cur:
            self._held_run(
                cur,
                run,
                "lease_expires_at = clock_timestamp() + %s * INTERVAL '1 second'",
                (lease_seconds,),
            )
            cur.execute(
                "UPDATE investigations SET model_calls = model_calls + 1 "
                "WHERE run_id = %s AND model_calls < (limits ->> 'model_calls')::int",
                (run["run_id"],),
            )
            return cur.rowcount == 1

    def record_model_read(self, run: Dict[str, Any], tool: str, evidence: Optional[Dict[str, Any]], code: str) -> None:
        with self._cursor() as cur:
            self._held_run(cur, run, "model_profile = model_profile")
            evidence_id = self._evidence(cur, run["run_id"], evidence) if evidence else None
            self._event(cur, run["run_id"], "model_tool_" + code, "model", tool=tool[:64], evidence_id=evidence_id)

    # Decisions

    def open_proposals(self, accounts: Optional[List[str]]) -> List[Dict[str, Any]]:
        """Proposals that can be approved now."""
        predicate, scope = account_predicate(accounts, "i")
        with self._cursor() as cur:
            cur.execute(
                _PROPOSAL_ROWS + " WHERE i.current_proposal_id = p.proposal_id AND i.status = 'completed' "
                f"AND a.proposal_id IS NULL AND p.expires_at > clock_timestamp(){predicate} "
                "ORDER BY p.created_at DESC LIMIT 20",
                scope,
            )
            return [dict(row) for row in cur.fetchall()]

    def get_proposal(self, proposal_id: str, accounts: Optional[List[str]]) -> Optional[Dict[str, Any]]:
        predicate, scope = account_predicate(accounts, "i")
        with self._cursor() as cur:
            cur.execute(_PROPOSAL_ROWS + f" WHERE p.proposal_id = %s{predicate}", (proposal_id, *scope))
            row = cur.fetchone()
        return dict(row) if row else None

    def decide(
        self,
        proposal_id: str,
        reviewer: str,
        decision: str,
        note: str,
        sha256: str,
        *,
        allow_self_approval: bool = False,
    ) -> str:
        """Record one decision on one exact proposal version. Approval queues the change."""
        approving = decision == "approved"
        with self._cursor() as cur:
            # The run lock keeps a refresh from replacing the proposal meanwhile.
            cur.execute(
                "SELECT i.run_id FROM investigations i JOIN change_proposals p ON p.run_id = i.run_id "
                "WHERE p.proposal_id = %s FOR UPDATE OF i",
                (proposal_id,),
            )
            cur.execute(_PROPOSAL_ROWS + " WHERE p.proposal_id = %s", (proposal_id,))
            proposal = cur.fetchone()
            if proposal["decision"]:
                if (proposal["decision"], proposal["decided_by"]) == (decision, reviewer):
                    return "existing"
                raise Refused("already_decided")
            if sha256 != proposal["content_sha256"]:
                raise Refused("proposal_mismatch")
            if approving:
                if content_sha256(proposal["content"]) != proposal["content_sha256"]:
                    raise Refused("proposal_mismatch")
                if not proposal["current"] or proposal["run_status"] != "completed":
                    raise Refused("proposal_replaced")
                if proposal["expired"]:
                    raise Refused("proposal_expired")
                if reviewer in (proposal["requested_by"], proposal["refreshed_by"]) and not allow_self_approval:
                    raise Refused("self_approval")
            cur.execute(
                """
                INSERT INTO change_actions
                    (proposal_id, content_sha256, decision, decided_by, note, status, next_attempt_at)
                VALUES (%s, %s, %s, %s, %s, %s, CASE WHEN %s THEN CURRENT_TIMESTAMP END)
                """,
                (proposal_id, sha256, decision, reviewer, note, decision, approving),
            )
            self._event(
                cur,
                str(proposal["run_id"]),
                decision,
                reviewer,
                proposal_id,
                version=proposal["version"],
                content_sha256=sha256,
                note=note,
            )
        return "recorded"

    def request_check(self, proposal_id: str, actor: str) -> None:
        """Queue another read-only verification. This can never cause a write."""
        with self._cursor() as cur:
            cur.execute(
                """
                UPDATE change_actions a SET status = 'verification_pending', reason = NULL, read_attempts = 0,
                    next_attempt_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
                FROM change_proposals p
                WHERE a.proposal_id = %s AND p.proposal_id = a.proposal_id
                  AND (a.status IN ('verification_pending', 'failed')
                       OR (a.status = 'blocked' AND a.write_attempts > 0))
                  AND (a.lease_expires_at IS NULL OR a.lease_expires_at < clock_timestamp())
                RETURNING p.run_id
                """,
                (proposal_id,),
            )
            row = cur.fetchone()
            if row is None:
                raise Refused("not_available_in_this_state")
            self._event(cur, str(row["run_id"]), "check_requested", actor, proposal_id)

    # Changes performed by the worker

    def claim_action(self, owner: str, lease_seconds: int) -> Optional[Dict[str, Any]]:
        with self._cursor() as cur:
            cur.execute(
                """
                WITH due AS (
                    SELECT proposal_id FROM change_actions
                    WHERE status IN ('approved', 'applying', 'applied', 'verification_pending')
                      AND next_attempt_at <= clock_timestamp()
                      AND (lease_expires_at IS NULL OR lease_expires_at < clock_timestamp())
                    ORDER BY next_attempt_at FOR UPDATE SKIP LOCKED LIMIT 1
                )
                UPDATE change_actions a SET lease_owner = %s, fencing_token = a.fencing_token + 1,
                    lease_expires_at = clock_timestamp() + %s * INTERVAL '1 second'
                FROM due, change_proposals p, investigations i
                WHERE a.proposal_id = due.proposal_id AND p.proposal_id = a.proposal_id AND i.run_id = p.run_id
                RETURNING a.*, p.run_id, p.content, p.resource_id, i.provider, i.subscription_id,
                          p.expires_at <= clock_timestamp() AS expired
                """,
                (owner, lease_seconds),
            )
            row = cur.fetchone()
        return dict(row) if row else None

    def save_action(
        self,
        action: Dict[str, Any],
        event: str,
        *,
        status: Optional[str] = None,
        reason: Optional[str] = None,
        evidence: Optional[Dict[str, Any]] = None,
        delay_seconds: Optional[int] = 0,
        write_starting: bool = False,
        read_attempts: int = 0,
        lease_seconds: int = 0,
    ) -> None:
        """Checkpoint a change. ``delay_seconds=None`` stops automatic attempts.

        ``lease_seconds`` keeps the claim, which only the moment before a write needs.
        """
        with self._cursor() as cur:
            evidence_id = self._evidence(cur, action["run_id"], evidence) if evidence else None
            status = status or action["status"]
            cur.execute(
                """
                UPDATE change_actions SET status = %(status)s, reason = %(reason)s,
                    before_evidence_id = CASE WHEN %(purpose)s = 'before' THEN %(evidence_id)s
                                              ELSE before_evidence_id END,
                    after_evidence_id = CASE WHEN %(purpose)s = 'after' THEN %(evidence_id)s
                                             ELSE after_evidence_id END,
                    write_attempts = write_attempts + %(writes)s, read_attempts = %(reads)s,
                    write_started_at = CASE WHEN %(writes)s = 1 THEN clock_timestamp() ELSE write_started_at END,
                    applied_at = CASE WHEN %(status)s = 'applied' THEN clock_timestamp() ELSE applied_at END,
                    verified_at = CASE WHEN %(status)s = 'verified' THEN clock_timestamp() ELSE verified_at END,
                    next_attempt_at = clock_timestamp() + %(delay)s * INTERVAL '1 second',
                    lease_owner = CASE WHEN %(lease)s > 0 THEN lease_owner END,
                    lease_expires_at = CASE WHEN %(lease)s > 0
                        THEN clock_timestamp() + %(lease)s * INTERVAL '1 second' END,
                    updated_at = CURRENT_TIMESTAMP
                WHERE proposal_id = %(proposal_id)s AND lease_owner = %(owner)s AND fencing_token = %(token)s
                  AND lease_expires_at > clock_timestamp()
                """,
                {
                    "status": status,
                    "reason": reason,
                    "purpose": evidence["purpose"] if evidence else None,
                    "evidence_id": evidence_id,
                    "writes": int(write_starting),
                    "reads": read_attempts,
                    "delay": delay_seconds,
                    "lease": lease_seconds,
                    "proposal_id": action["proposal_id"],
                    "owner": action["lease_owner"],
                    "token": action["fencing_token"],
                },
            )
            if cur.rowcount != 1:
                raise LostLease(f"Change {action['proposal_id']} is no longer held by this worker")
            self._event(
                cur, action["run_id"], event, "worker", action["proposal_id"], reason=reason, evidence_id=evidence_id
            )
