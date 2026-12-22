"""Deliver notifications, run triggered agents and answer the Telegram bot.

This runs beside the scan loop on its own thread. A database lock keeps it to
one worker at a time, so a second worker takes over if the first one stops.

An agent started here has the viewer role: it can read and report, and cannot
request a scan, approve anything or change a resource. Its report is saved on
the Workspace page.
"""

import logging
import os
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

import psycopg2
import psycopg2.extras

from api.access import deployment_accounts
from api.agent.runtime import AgentUnavailable, ask
from api.models.finding import DatabaseManager
from api.models.workspace import Conflict, WorkspaceStore
from api.rate_limit import _check_and_record
from api.services import connections, notifications
from api.services.model_pool import NoModel, server_model
from openshield.accounts import AZURE, account_ref

logger = logging.getLogger("scanner.automation")

POLL_SECONDS = 5
REPORT_FOLDER = "Agent reports"
_LOCK_KEY = 4_350_917
_MAX_AGENT_SECONDS = 900
_CHAT_SECONDS = 80
_MAX_EVENTS = 200
# A scan is saved a little after its completion time, so look back and skip the ones already handled.
_LOOK_BACK = timedelta(hours=6)
_REMEMBERED = 1000
# A schedule missed by more than this, such as during an outage, waits for the next day.
_CATCH_UP = timedelta(hours=1)
_TRIGGERS = {"scan": "Task completed", "proposed": "Finding submitted", "decided": "Review completed"}

# Findings of one scan that the other does not have. ``finding_key`` includes the
# scan ID, so it cannot match across scans.
_FINDINGS = """
    SELECT f.id, f.rule_id, f.rule_name, f.severity, f.category, f.description, f.resource_id, f.resource_name
    FROM findings f JOIN scans later ON later.scan_id = %(later)s
    WHERE f.scan_id = %(scan)s AND NOT EXISTS (
        SELECT 1 FROM findings other WHERE other.scan_id = %(other)s
          AND other.rule_id = f.rule_id AND lower(other.resource_id) IS NOT DISTINCT FROM lower(f.resource_id))
      -- A rule that could not run says nothing about its earlier findings.
      AND NOT (f.scan_id <> later.scan_id AND COALESCE(
          later.compliance_mapping_snapshot -> '_scan_rule_outcomes' -> 'failed_rule_ids', '[]'::jsonb) ? f.rule_id)
    ORDER BY f.id
"""


def _finding_events(rows: List[dict], scan: dict, *, resolved: bool) -> List[Dict[str, Any]]:
    """One event per rule, listing its assets, so a noisy rule is one message."""
    groups: Dict[str, List[dict]] = {}
    for row in rows:
        groups.setdefault(row["rule_id"], []).append(row)
    return [
        {
            "title": ("No longer reported: " if resolved else "") + group[0]["rule_name"],
            "summary": group[0]["description"],
            "severity": str(group[0]["severity"]).upper(),
            "category": group[0]["category"],
            "assets": [row["resource_name"] or row["resource_id"] or "Unknown" for row in group],
            "asset_ids": [row["resource_id"] for row in group],
            "task": scan["scan_id"],
            "account": scan["account"],
            "path": "/function/findings",
            "change": resolved,
        }
        for group in groups.values()
    ]


def collect(db: DatabaseManager, store: WorkspaceStore) -> tuple:
    """Return ``(notification events, agent triggers)`` since the last call, and move the cursor."""
    state = store.get_state("events")
    events: List[Dict[str, Any]] = []
    triggers: List[Dict[str, str]] = []
    conn = db._get_conn()
    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        if not state:
            # History from before the first start is not news.
            cur.execute(
                """SELECT (SELECT COALESCE(MAX(audit_id), 0) FROM remediation_audit_log) AS audit,
                          ARRAY(SELECT scan_id::text FROM scans WHERE status = 'completed'
                                AND completed_at > clock_timestamp() - %s) AS scans""",
                (_LOOK_BACK,),
            )
            first = dict(cur.fetchone())
            conn.commit()
            store.set_state("events", first)
            return [], []
        cur.execute(
            """SELECT scan_id::text, provider, subscription_id, completed_at FROM scans
               WHERE status = 'completed' AND completed_at > clock_timestamp() - %s
                 AND NOT scan_id::text = ANY(%s)
               ORDER BY completed_at LIMIT 20""",
            (_LOOK_BACK, state["scans"]),
        )
        scans = cur.fetchall()
        for scan in scans:
            scan["account"] = account_ref(scan["provider"], scan["subscription_id"])
            cur.execute(
                """SELECT scan_id::text FROM scans WHERE status = 'completed' AND provider = %s
                     AND lower(subscription_id) = lower(%s) AND completed_at < %s
                   ORDER BY completed_at DESC LIMIT 1""",
                (scan["provider"], scan["subscription_id"], scan["completed_at"]),
            )
            previous = (cur.fetchone() or {}).get("scan_id")
            cur.execute(_FINDINGS, {"scan": scan["scan_id"], "other": previous, "later": scan["scan_id"]})
            events += _finding_events(cur.fetchall(), scan, resolved=False)
            if previous:
                cur.execute(_FINDINGS, {"scan": previous, "other": scan["scan_id"], "later": scan["scan_id"]})
                events += _finding_events(cur.fetchall(), scan, resolved=True)
            triggers.append({"kind": "scan", "account": scan["account"], "about": f"Scan {scan['scan_id']} completed."})
        cur.execute(
            """SELECT l.audit_id, l.event, l.actor, f.id AS finding_id, f.rule_name, f.severity, f.category,
                      f.resource_id, f.resource_name, s.scan_id::text, s.provider, s.subscription_id
               FROM remediation_audit_log l JOIN remediation_actions a ON a.action_id = l.action_id
               JOIN findings f ON f.id = a.finding_id JOIN scans s ON s.scan_id = f.scan_id
               WHERE l.audit_id > %s AND l.event IN ('proposed', 'approved', 'rejected')
               ORDER BY l.audit_id LIMIT %s""",
            (state["audit"], _MAX_EVENTS),
        )
        reviews = cur.fetchall()
    conn.commit()
    for row in reviews:
        account = account_ref(row["provider"], row["subscription_id"])
        word = "requested" if row["event"] == "proposed" else row["event"]
        events.append(
            {
                "title": f"Review {word}: {row['rule_name']}",
                "summary": f"By {row['actor']}",
                "severity": str(row["severity"]).upper(),
                "category": row["category"],
                "assets": [row["resource_name"] or "Unknown"],
                "asset_ids": [row["resource_id"]],
                "task": row["scan_id"],
                "account": account,
                "path": "/system/intercept/approvals",
                "change": True,
            }
        )
        kind = "proposed" if row["event"] == "proposed" else "decided"
        about = f"The review of finding {row['finding_id']} was {word}."
        triggers.append({"kind": kind, "account": account, "about": about})
    if scans or reviews:
        store.set_state(
            "events",
            {
                "scans": (state["scans"] + [scan["scan_id"] for scan in scans])[-_REMEMBERED:],
                "audit": max([state["audit"], *(row["audit_id"] for row in reviews)]),
            },
        )
    return events[:_MAX_EVENTS], triggers


def _accounts() -> List[str]:
    allowed = deployment_accounts()
    default = os.environ.get("AZURE_SUBSCRIPTION_ID", "").strip()
    refs = set(allowed or []) or ({account_ref(AZURE, default)} if default else set())
    return sorted(refs)


def due_agents(store: WorkspaceStore, triggers: List[Dict[str, str]], now: Optional[datetime] = None) -> List[tuple]:
    """Return ``(agent, account, about)`` for every run that should start now."""
    now = now or datetime.now(timezone.utc)
    runs = []
    for agent in store.items(collections=["agents"])["agents"]:
        if agent.get("disabled"):
            continue
        if agent["trigger"] == "Scheduled":
            hour, minute = map(int, agent["schedule"].split(":"))
            planned = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
            key = f"schedule-{agent['id']}"
            if planned <= now < planned + _CATCH_UP and store.get_state(key).get("day") != str(now.date()):
                # Recorded first: after a crash a run is skipped, never repeated.
                store.set_state(key, {"day": str(now.date())})
                runs += [(agent, account, "This is the daily scheduled run.") for account in _accounts()]
        else:
            runs += [
                (agent, trigger["account"], trigger["about"])
                for trigger in triggers
                if _TRIGGERS[trigger["kind"]] == agent["trigger"]
            ]
    return runs


def _ask(
    db: DatabaseManager, question: str, agent_id: str, account: str, *, actor: str, session: str, seconds: int
) -> dict:
    allowed = deployment_accounts()
    if allowed is not None and account not in allowed:
        raise AgentUnavailable("account_not_authorized")
    fallback, _ = server_model()
    return ask(
        WorkspaceStore(db),
        db,
        question,
        agent_id=agent_id,
        account=account,
        tenant_id=os.environ.get("OPENSHIELD_TENANT_ID") or os.environ.get("AZURE_TENANT_ID") or "local",
        role="viewer",
        actor=actor,
        session=session,
        fallback=fallback,
        admit=lambda profile, limit: _check_and_record(f"model:{profile}", limit, 60, db),
        max_seconds=seconds,
    )


def run_agent_report(db_url: str, agent: dict, account: str, about: str) -> None:
    """Run one agent and save its answer as a file."""
    db = DatabaseManager(db_url)
    try:
        question = f"{about}\n\n{agent.get('instructions') or agent.get('description') or 'Report what matters.'}"
        try:
            who = {"actor": f"agent:{agent['id']}", "session": str(uuid.uuid4())}
            answer = _ask(db, question, agent["id"], account, **who, seconds=_MAX_AGENT_SECONDS)
            text = f"{answer['answer']}\n\nConfidence: {answer['confidence']}\n"
        except NoModel:
            text = "The agent did not run: no model is configured.\n"
        except AgentUnavailable:
            return
        now = datetime.now(timezone.utc)
        name = f"{agent['name']} {now:%Y-%m-%d %H%M%S} {account.split(':')[1][:8]}.md".replace("/", "-")
        body = f"# {agent['name']}\n\n{about}\nEnvironment: {account}\n\n{text}"
        store = WorkspaceStore(db)
        file = {"name": name, "text": body, "directory": False, "folder": REPORT_FOLDER, "time": now.isoformat()}
        store.save("files", str(uuid.uuid4()), file, 0, f"agent:{agent['id']}", account=account)
        if not any(row["name"] == REPORT_FOLDER for row in store.items(collections=["files"])["files"]):
            folder = {"name": REPORT_FOLDER, "text": "", "directory": True, "folder": "", "time": now.isoformat()}
            store.save("files", "agent-reports", folder, 0, "worker")
    except Conflict as conflict:
        logger.warning("The report of agent %s was not saved: %s", agent["id"], conflict.code)
    except Exception:
        logger.exception("Agent %s failed", agent["id"])
    finally:
        db.close()


def _ids(value: Optional[str]) -> set:
    return {part.strip() for part in (value or "").split(",") if part.strip()}


def answer_message(db_url: str, bot: dict, message: dict) -> None:
    """Answer one Telegram message if its chat and sender are both allowed."""
    chat, sender = str(message.get("chat", {}).get("id", "")), str(message.get("from", {}).get("id", ""))
    text, users = message.get("text"), _ids(bot.get("users"))
    if chat not in _ids(bot.get("chats")) or (users and sender not in users) or not isinstance(text, str):
        return
    # One Azure subscription answers even when other clouds are connected.
    accounts = _accounts()
    accounts = [ref for ref in accounts if ref.startswith(AZURE + ":")] or accounts
    db = DatabaseManager(db_url)
    try:
        if text.split(maxsplit=1)[:1] in (["/start"], ["/help"]):
            reply = "Ask a question about your cloud posture."
        elif len(accounts) != 1:
            reply = "The bot needs exactly one authorized Azure subscription, or exactly one account of another cloud."
        else:
            try:
                who = {"actor": f"telegram:{sender}", "session": f"tg-{chat}"[:64]}
                reply = _ask(db, text, "main", accounts[0], **who, seconds=_CHAT_SECONDS)["answer"]
            except NoModel:
                reply = "No model is configured on the server."
            except AgentUnavailable:
                reply = "The Main agent is turned off."
        connections.telegram("sendMessage", chat_id=chat, text=(reply or "No answer was returned.")[:4000])
    except connections.ConnectionFailed as exc:
        logger.warning("The bot could not reply: %s", exc)
    except Exception:
        logger.exception("The bot failed to answer")
    finally:
        db.close()


def poll_bot(db_url: str, store: WorkspaceStore, submit: Callable[..., Any]) -> None:
    bot = store.settings().get("bot") or {}
    if not bot.get("enabled") or not os.environ.get(connections.TELEGRAM_TOKEN_ENV, "").strip():
        return
    offset = store.get_state("telegram").get("offset", 0)
    updates = connections.telegram("getUpdates", offset=offset, limit=20, allowed_updates=["message"])
    updates = [row for row in updates or [] if isinstance(row, dict) and isinstance(row.get("update_id"), int)]
    if not updates:
        return
    store.set_state("telegram", {"offset": max(row["update_id"] for row in updates) + 1})
    for update in updates:
        if isinstance(update.get("message"), dict):
            submit(answer_message, db_url, bot, update["message"])


def tick(db_url: str, db: DatabaseManager, submit: Callable[..., Any]) -> None:
    """One pass. Each part is separate, so a failing service does not stop the others."""
    store = WorkspaceStore(db)

    def events() -> None:
        news, triggers = collect(db, store)
        notifications.queue_events(store, news)
        for agent, account, about in due_agents(store, triggers):
            submit(run_agent_report, db_url, agent, account, about)

    for name, part in (
        ("events", events),
        ("deliveries", lambda: notifications.deliver(store)),
        ("chat bot", lambda: poll_bot(db_url, store, submit)),
    ):
        try:
            part()
        except connections.ConnectionFailed as exc:
            logger.warning("Automation %s: %s", name, exc)
        except Exception:
            logger.exception("Automation %s failed", name)
            db.rollback()


def run_forever(db_url: str, stopping: Callable[[], bool] = lambda: False) -> None:
    pool: Optional[ThreadPoolExecutor] = None
    size, pruned = 0, 0.0
    while not stopping():
        lock = db = None
        try:
            lock = psycopg2.connect(db_url)
            lock.autocommit = True
            db = DatabaseManager(db_url)
            leading = False
            while not stopping():
                with lock.cursor() as cur:
                    # Also proves the connection, and so the lock, is still alive.
                    cur.execute("SELECT 1" if leading else f"SELECT pg_try_advisory_lock({_LOCK_KEY})")  # nosec B608
                    leading = leading or cur.fetchone()[0]
                if leading:
                    wanted = WorkspaceStore(db).settings()["concurrency"]
                    if pool is None or wanted != size:
                        if pool:
                            pool.shutdown(wait=False)
                        pool, size = ThreadPoolExecutor(wanted, thread_name_prefix="agent"), wanted
                    tick(db_url, db, pool.submit)
                    if time.monotonic() - pruned > 3600:
                        WorkspaceStore(db).prune()
                        pruned = time.monotonic()
                time.sleep(POLL_SECONDS)
        except Exception:
            logger.exception("Automation worker error")
            time.sleep(POLL_SECONDS)
        finally:
            for connection in (lock, db):
                if connection is not None:
                    connection.close()


def start(db_url: str) -> threading.Thread:
    thread = threading.Thread(target=run_forever, args=(db_url,), name="automation", daemon=True)
    thread.start()
    return thread
