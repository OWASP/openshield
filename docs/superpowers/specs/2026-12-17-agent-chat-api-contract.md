# Agent Chat API Contract (MVP)

This is the contract between the backend (Claude) and the clients (Codex: website chat page and `openshield chat` terminal). Clients build against this. Backend implements it exactly. Any change goes through the owner of this file and is noted in the Changelog at the bottom.

Auth: every request carries `Authorization: Bearer <token>`, same as existing `/api/*` routes. Provider keys and model are server-side (env). Clients never send an AI key in the MVP.

## 1. Send a message (streaming)

`POST /api/agent/chat`
`Content-Type: application/json`, response `text/event-stream`.

Request body:
```json
{
  "conversation_id": "uuid, optional (omit to start a new conversation)",
  "message": "string, required, max 4000 chars",
  "account": { "cloud": "azure", "id": "<subscription uuid>" }
}
```
`account` is optional; the server falls back to its configured default. MVP supports `cloud: "azure"` only. Always send the object form so AWS and GCP can be added later without a contract change.

Errors that happen **before** streaming starts are plain JSON with a normal status code: 400 invalid body, 401 not authenticated, 403 account not allowed or no tenant, 409 conversation already has an active reply, 429 rate limited (with `Retry-After`), 503 AI provider not configured. Body: `{"error": "message"}`.

Errors **during** streaming arrive as an `error` event, then the stream closes.

### Events

SSE frames: `event: <name>` then `data: <one-line JSON>`, blank line between frames. A comment frame `: keepalive` is sent whenever the model provider sends a ping (every few seconds while it works; the `azure_openai` and `openai` backends never ping); clients ignore it.

| event | data | notes |
|---|---|---|
| `conversation` | `{"conversation_id": "uuid", "title": "string or null"}` | first event, always |
| `text` | `{"delta": "string"}` | append to the current assistant message |
| `tool_start` | `{"id": "string", "name": "string", "args": {}}` | render a step line, for example "Checking findings..." |
| `tool_result` | `{"id": "string", "name": "string", "ok": true, "summary": "string", "duration_ms": 123}` | `summary` is short human text (for example "12 findings"), never the raw payload |
| `approval_required` | `{"id": "string", "kind": "command" or "edit" or "scan", "preview": "string"}` | **reserved, not sent in the MVP.** Clients may ignore it |
| `error` | `{"code": "string", "message": "string"}` | codes: `provider_error`, `rate_limited`, `refused`, `internal` |
| `done` | `{"message_id": "uuid or null", "usage": {"input_tokens": 0, "output_tokens": 0}, "tools_used": ["name"], "confidence": "HIGH" or "LOW"}` | last event on success |

Order: `conversation`, then any mix of `text`, `tool_start`, `tool_result`, then `done` (or `error`). A single assistant turn can include several tool calls, and a `tool_start` with a given `id` is always followed by its `tool_result`.

Stopping: the client closes the connection. The server aborts the model call and saves what was produced so far (streaming and abort apply to the `anthropic` backend; `azure_openai` and `openai` deliver one text delta per step).

Clients use `fetch` with a `ReadableStream` reader (not `EventSource`, which cannot POST). The terminal client uses `requests` with `stream=True` and `iter_lines()`.

## 2. Conversations

`GET /api/agent/conversations` returns `[{"id","title","updated_at"}]`, newest first, only the caller's own (scoped by tenant and user), max 100.

`GET /api/agent/conversations/<id>` returns:
```json
{
  "id": "uuid", "title": "string", "updated_at": "iso8601",
  "messages": [
    {
      "id": "uuid", "role": "user" or "assistant", "content": "string",
      "tool_steps": [ { "id": "string", "name": "string", "ok": true, "summary": "string" } ],
      "created_at": "iso8601"
    }
  ]
}
```
`DELETE /api/agent/conversations/<id>` returns 204. Unknown or not-yours returns 404 (never 403, so ids do not leak).

## 3. Config probe

`GET /api/agent/config` returns `{"configured": true, "provider": "anthropic", "model": "string", "clouds": ["azure"]}`. Clients use it to show "AI not configured" and the model name. It never returns keys.

## 4. Fake mode for client development

When the server runs with both `OPENSHIELD_CHAT_FAKE=1` and `OPENSHIELD_ENV=development`, `POST /api/agent/chat` replays a scripted conversation (text deltas, two tool calls, done) with no AI key and no real data. Conversations endpoints work against the real database. Codex develops and demos against this. Until the backend lands, clients can also use the fixture `docs/superpowers/specs/fixtures/chat_stream_sample.txt` (raw SSE, in the main checkout at `C:\Users\tamim\Documents\openshield`) for unit tests.

## 5. Ownership (to avoid merge conflicts)

| Area | Owner | Files |
|---|---|---|
| Backend | Claude (branch `feat/agent-chat-backend`) | `api/agent/**`, `api/routes/agent.py`, `api/services/ai_provider.py`, `alembic/versions/*`, `api/models/*`, backend tests |
| Website chat page | Codex (branch `feat/agent-chat-ui`) | `frontend/src/pages/**`, `frontend/src/components/ai/**`, `frontend/src/utils/aiApi.js`, `frontend/src/**` routing and nav, frontend tests |
| Terminal client | Codex (same branch) | `openshield/cli.py` (new `chat` command), `openshield/chat/**` (new), CLI tests, `docs/cli.md` |
| This contract and the design doc | Claude | `docs/superpowers/specs/2026-12-17-*` |

Rules: do not edit files you do not own; if you need a change, add a note under "Requests" below and the owner does it. Each branch is merged by pull request into `feat/agent-chat-mvp`, never pushed straight to `dev`. Commits use `git commit --signoff` and carry no AI attribution trailers.

## Requests

(none yet)

## Changelog

- 2026-12-17: first version.
- 2026-12-17 (backend impl): `keepalive` comment frames are sent whenever the model provider sends a ping (about every few seconds while it is working), not on a fixed 15 second timer. `done.message_id` is `null` if saving the reply failed (the answer was still streamed). `get_attack_paths` takes optional `scan_id` and `limit`. Extra tools available to the agent: `get_cves`, `get_score`, `list_scans`. Fake mode is ignored when `OPENSHIELD_ENV=production`.
