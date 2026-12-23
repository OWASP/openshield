"""Console configuration, private chat history and observed activity."""

import json
import uuid
from contextlib import contextmanager
from typing import Any, Dict, Iterable, Iterator, List, Optional

import psycopg2.extras

from api.models.finding import DatabaseManager
from api.services.workspace_schema import BUILT_IN, DEFAULT_SETTINGS, PRIVATE

MAX_ITEMS = {"files": 200, "conversations": 200}
_DEFAULT_MAX_ITEMS = 500
# Files are listed without their text. Everything else is sent whole to the console.
MAX_BYTES = {"files": 20 * 1024 * 1024}
_DEFAULT_MAX_BYTES = 4 * 1024 * 1024
KEEP_DAYS = 30
KEEP_ROWS = 5000


class Conflict(Exception):
    """The item changed, or storage is full. ``code`` is part of the API."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class WorkspaceStore:
    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    @contextmanager
    def _cursor(self) -> Iterator[Any]:
        conn = self._db._get_conn()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                yield cur
            conn.commit()
        except Exception:
            self._db.rollback(conn)
            raise

    def revision(self, owner: str, accounts: Optional[List[str]] = None) -> str:
        """Changes whenever anything this user can see changes, deletions included."""
        with self._cursor() as cur:
            cur.execute(
                """SELECT md5(COALESCE(string_agg(collection || '/' || item_id || '/' || version || '/' ||
                          updated_at::text, ',' ORDER BY collection, owner, item_id), '')) AS revision
                   FROM workspace_items WHERE owner IN ('', %s)
                     AND (%s::text[] IS NULL OR account = '' OR account = ANY(%s))""",
                (owner, accounts, accounts),
            )
            return cur.fetchone()["revision"]

    def items(
        self, owner: str = "", collections: Optional[Iterable[str]] = None, accounts: Optional[List[str]] = None
    ) -> Dict[str, List[dict]]:
        """Stored entries over the built-in ones. Each carries its ``id`` and ``version``.

        ``accounts`` hides entries about any other account. Files have a ``size`` in place of their text.
        """
        with self._cursor() as cur:
            cur.execute(
                """SELECT collection, item_id, version, CASE WHEN collection = 'files'
                          THEN (body - 'text') || jsonb_build_object('size', octet_length(body ->> 'text'))
                          ELSE body END AS body
                   FROM workspace_items
                   WHERE owner IN ('', %s) AND (%s::text[] IS NULL OR collection = ANY(%s))
                     AND (%s::text[] IS NULL OR account = '' OR account = ANY(%s))
                   ORDER BY updated_at DESC, item_id""",
                (owner, *([list(collections) if collections else None] * 2), accounts, accounts),
            )
            rows = cur.fetchall()
        found: Dict[str, List[dict]] = {}
        for row in rows:
            entry = {**row["body"], "id": row["item_id"], "version": row["version"]}
            found.setdefault(row["collection"], []).append(entry)
        for collection, defaults in BUILT_IN.items():
            stored = {row["id"]: row for row in found.get(collection, [])}
            found[collection] = [
                {**body, "id": key, "version": 0, **stored.pop(key, {})} for key, body in defaults.items()
            ] + list(stored.values())
        return found

    def file_text(self, item_id: str, accounts: Optional[List[str]]) -> Optional[str]:
        with self._cursor() as cur:
            cur.execute(
                """SELECT body ->> 'text' AS text FROM workspace_items
                   WHERE collection = 'files' AND item_id = %s
                     AND (%s::text[] IS NULL OR account = '' OR account = ANY(%s))""",
                (item_id, accounts, accounts),
            )
            row = cur.fetchone()
        return row["text"] if row else None

    def settings(self, owner: str = "") -> dict:
        rows = {row["id"]: row for row in self.items(owner, ["settings"]).get("settings", [])}
        merged = {**DEFAULT_SETTINGS, **rows.get("shared", {}), **(rows.get("personal", {}) if owner else {})}
        return {name: value for name, value in merged.items() if name not in ("id", "version")}

    def save(
        self,
        collection: str,
        item_id: str,
        body: dict,
        version: int,
        actor: str,
        *,
        account: str = "",
        accounts: Optional[List[str]] = None,
    ) -> int:
        """Store one entry if it is still at ``version``. Zero means it was never stored.

        ``account`` is what a new entry is about. ``accounts`` limits which entries may be replaced.
        """
        owner = actor if collection in PRIVATE else ""
        with self._cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"workspace:{collection}:{owner}",))
            cur.execute(
                """SELECT COUNT(*) AS total, COALESCE(SUM(octet_length(body::text)), 0) AS bytes
                   FROM workspace_items
                   WHERE collection = %s AND owner = %s AND item_id <> %s""",
                (collection, owner, item_id),
            )
            used = cur.fetchone()
            limit = MAX_ITEMS.get(collection, _DEFAULT_MAX_ITEMS)
            size = MAX_BYTES.get(collection, _DEFAULT_MAX_BYTES)
            if used["total"] >= limit or used["bytes"] + len(json.dumps(body)) > size:
                raise Conflict("storage_full")
            if version:
                cur.execute(
                    """UPDATE workspace_items SET body = %s, version = version + 1, updated_by = %s,
                              updated_at = clock_timestamp()
                       WHERE collection = %s AND owner = %s AND item_id = %s AND version = %s
                         AND (%s::text[] IS NULL OR account = '' OR account = ANY(%s)) RETURNING version""",
                    (json.dumps(body), actor, collection, owner, item_id, version, accounts, accounts),
                )
            else:
                cur.execute(
                    """INSERT INTO workspace_items (collection, owner, item_id, body, updated_by, account)
                       VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING RETURNING version""",
                    (collection, owner, item_id, json.dumps(body), actor, account),
                )
            row = cur.fetchone()
            if row is None:
                raise Conflict("changed")
            if not owner:
                self._record(cur, "change", actor, {"action": "saved", "collection": collection, "item": item_id})
            return row["version"]

    def delete(
        self, collection: str, item_id: str, version: int, actor: str, accounts: Optional[List[str]] = None
    ) -> None:
        owner = actor if collection in PRIVATE else ""
        with self._cursor() as cur:
            cur.execute(
                """DELETE FROM workspace_items
                   WHERE collection = %s AND owner = %s AND item_id = %s AND version = %s
                     AND (%s::text[] IS NULL OR account = '' OR account = ANY(%s))""",
                (collection, owner, item_id, version, accounts, accounts),
            )
            if not cur.rowcount:
                raise Conflict("changed")
            if not owner:
                self._record(cur, "change", actor, {"action": "removed", "collection": collection, "item": item_id})

    def change_settings(self, patch: dict, actor: str, *, personal: bool) -> None:
        """Merge ``patch``, so two people changing different settings both succeed."""
        key, owner = ("personal", actor) if personal else ("shared", "")
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO workspace_items (collection, owner, item_id, body, updated_by)
                   VALUES ('settings', %s, %s, %s, %s)
                   ON CONFLICT (collection, owner, item_id) DO UPDATE
                   SET body = workspace_items.body || EXCLUDED.body, version = workspace_items.version + 1,
                       updated_by = EXCLUDED.updated_by, updated_at = clock_timestamp()""",
                (owner, key, json.dumps(patch), actor),
            )
            if not personal:
                self._record(cur, "change", actor, {"action": "changed", "collection": "settings", "item": list(patch)})

    @staticmethod
    def _record(cur: Any, kind: str, actor: str, body: dict, account: str = "") -> str:
        record_id = str(uuid.uuid4())
        cur.execute(
            "INSERT INTO workspace_records (record_id, kind, account, actor, body) VALUES (%s, %s, %s, %s, %s)",
            (record_id, kind, account, actor, json.dumps(body, default=str)),
        )
        return record_id

    def record(self, kind: str, actor: str, body: dict, account: str = "") -> str:
        with self._cursor() as cur:
            return self._record(cur, kind, actor, body, account)

    def records(self, kind: str, accounts: Optional[List[str]], limit: int = 200) -> List[dict]:
        """Newest first. A caller limited to some accounts sees records of those accounts, and of the server itself."""
        with self._cursor() as cur:
            cur.execute(
                """SELECT record_id, account, actor, created_at, body FROM workspace_records
                   WHERE kind = %s AND (%s::text[] IS NULL OR account = ANY(%s) OR account = '')
                   ORDER BY created_at DESC LIMIT %s""",
                (kind, accounts, accounts, limit),
            )
            return [
                {
                    **row["body"],
                    "id": str(row["record_id"]),
                    "account": row["account"],
                    "actor": row["actor"],
                    "time": row["created_at"].isoformat(),
                }
                for row in cur.fetchall()
            ]

    # Deliveries

    def due_deliveries(self, limit: int = 50) -> List[List[dict]]:
        """Pending messages that are due, oldest first. A channel's digest is one group."""
        with self._cursor() as cur:
            cur.execute(
                """SELECT record_id, account, body FROM workspace_records
                   WHERE kind = 'delivery' AND body ->> 'status' = 'Pending'
                     AND (body ->> 'due')::timestamptz <= clock_timestamp()
                   ORDER BY created_at LIMIT %s""",
                (limit,),
            )
            rows = [{**row["body"], "id": str(row["record_id"])} for row in cur.fetchall()]
        groups: Dict[str, List[dict]] = {}
        for row in rows:
            groups.setdefault(row["channel_id"] if row.get("digest") else row["id"], []).append(row)
        return list(groups.values())

    def finish_deliveries(self, group: List[dict], status: str, error: str, retry_seconds: Optional[int]) -> None:
        with self._cursor() as cur:
            cur.execute(
                """UPDATE workspace_records
                   SET body = body || jsonb_build_object(
                       'status', %s::text, 'error', %s::text, 'attempts', (body ->> 'attempts')::int + 1,
                       'finished', clock_timestamp(),
                       'due', clock_timestamp() + make_interval(secs => %s))
                   WHERE record_id = ANY(%s::uuid[])""",
                (status, error, retry_seconds or 0, [row["id"] for row in group]),
            )

    def sent_last_minute(self, channel_id: str) -> int:
        with self._cursor() as cur:
            cur.execute(
                """SELECT COUNT(DISTINCT body ->> 'finished') AS total FROM workspace_records
                   WHERE kind = 'delivery' AND body ->> 'channel_id' = %s AND body ->> 'status' = 'Sent'
                     AND (body ->> 'finished')::timestamptz > clock_timestamp() - interval '1 minute'""",
                (channel_id,),
            )
            return cur.fetchone()["total"]

    # Worker progress. Its owner cannot be a signed-in user's view.

    def get_state(self, key: str) -> dict:
        with self._cursor() as cur:
            cur.execute(
                "SELECT body FROM workspace_items WHERE collection = 'state' AND owner = '~worker' AND item_id = %s",
                (key,),
            )
            row = cur.fetchone()
        return row["body"] if row else {}

    def set_state(self, key: str, body: dict) -> None:
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO workspace_items (collection, owner, item_id, body, updated_by)
                   VALUES ('state', '~worker', %s, %s, 'worker')
                   ON CONFLICT (collection, owner, item_id) DO UPDATE
                   SET body = EXCLUDED.body, updated_at = clock_timestamp()""",
                (key, json.dumps(body, default=str)),
            )

    def prune(self) -> int:
        """Drop old records. The history of configuration changes is kept."""
        with self._cursor() as cur:
            cur.execute(
                """DELETE FROM workspace_records WHERE kind <> 'change' AND (
                       created_at < clock_timestamp() - make_interval(days => %s)
                       OR record_id IN (
                           SELECT record_id FROM (
                               SELECT record_id, row_number() OVER (PARTITION BY kind ORDER BY created_at DESC) AS place
                               FROM workspace_records WHERE kind <> 'change'
                           ) AS ranked WHERE place > %s))""",
                (KEEP_DAYS, KEEP_ROWS),
            )
            return cur.rowcount
