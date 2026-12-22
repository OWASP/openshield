# Console integration checklist

Tracks what each console page reads and writes. Tracking issue: #448.

- **Live**: stored on the server and scoped to the caller's accounts.
- **Tab**: kept in this browser tab only. The page says so.
- **Unavailable**: OpenShield has no service for it. The page says so.

Everything under `/preview` is sample data and sends no API request.

| Page or action | State | Source | Permission | Persistence | Verified |
| --- | --- | --- | --- | --- | --- |
| Sign in, return to the requested page | Live | Verified token, `GET /api/accounts` | Any role | Token in memory, cleared by refresh (#294) | Browser |
| Environment selector | Live | `GET /api/accounts` | Any role | Session storage; the server checks every request | Browser, API |
| Dashboard | Live | Scans, findings, resources, reviews, activity | Any role | Database | Browser |
| Tasks: list and detail | Live | `GET /api/scans`, `GET /api/scans/<id>` | Any role | Database | Browser, API |
| Tasks: request scan | Live, Azure only | `POST /api/scans/trigger` | Operator, admin | Database, retried with one `Idempotency-Key` | Browser with a stub scanner |
| Worker availability | Live | `GET /api/worker` | Any role | Worker heartbeat | Browser, API |
| Findings: list, detail, playbook | Live | `GET /api/findings`, `/<id>`, `/<id>/playbook` | Any role | Database | Browser, API |
| Findings: export | Live rows | Rows already loaded for the caller | Any role | Downloaded file | API scope |
| Submit finding for review | Live | `POST /api/findings/<id>/reviews` | Operator, admin | Database with audit row | Browser, API |
| Approve or reject | Live | `POST /api/reviews/<id>/decision` | Admin | Database with audit row | Browser, API |
| Assets | Live | `GET /api/resources` | Any role | Latest completed scan per account | Browser |
| Asset sync | Live status | `GET /api/accounts` | Any role | Azure from scans, Contabo from its collector | Browser with fixture |
| Monitoring, Compliance | Live, one Azure account | `/api/score`, `/api/compliance/<framework>` | Any role | Database | Browser, API |
| Discovery, Prioritization, Detailed Scan, Drift | Live | `/api/resources`, `/api/prioritization`, `/api/findings`, `/api/drift` | Any role | Database | Browser, API |
| AI Layer | Live | `/api/ai/*` with the user's own provider key | Operator, admin | Answers are not stored | Page load only, no provider call |
| Tasks: investigate a container | Live, Azure only | `/api/investigations` | Operator, admin | Database: steps, evidence, proposals, events | Browser and API with a fake container |
| Approve and apply a change, "fix it" in Chat | Live, off by default | `/api/proposals/*` | Admin | Database, applied by the worker | Browser and API with a fake container |
| Chat | Live answer, Tab history | `POST /api/agent/query` | Any role | Tab | Page load only, no model call |
| Logs, dashboard activity | Live and Tab | `GET /api/activity` plus events from this tab | Any role | Scan and review events in the database | Browser, API |
| Traffic, Tool Execution, LLM Recording | Tab | This tab's requests and answers | Any role | Tab | Page wording |
| Workspace files | Tab | Uploaded text files | Any role | Tab, by design | Existing behaviour |
| LLM profiles, Agents, MCP, Skills, Tools | Tab drafts | None | Any role | Tab | Page wording |
| Notifications, Chat bot, Interception rules | Tab drafts | None | Any role | Tab | Page wording |
| System settings | Tab | Display and polling preferences | Any role | Tab | Page wording |
| Shared browser | Unavailable | None | None | None | Page wording |

## Not verified

- A scan against a real Azure subscription. The browser run used the real API,
  queue, worker and database with a stub in place of `ScanEngine`.
- Reading or changing a real Azure container, and any real model provider. See
  [Investigations](investigations.md#not-verified).
- A real Contabo collection. Validation used
  `tests/fixtures/contabo_collection.json`, which is illustrative and was not
  captured from Contabo.

## Services that do not exist yet

| Need | Pages |
| --- | --- |
| Stored chat history and model usage | Chat, LLM Recording, Tool Execution, token usage |
| Editing model profiles in the console, server-side agents, MCP servers and skills | LLM, Agent, MCP, Skill |
| Notification and chat delivery with delivery history | Notifications, Chat bot |
| Policy enforcement | Interception rules |
| Shared browser sessions | Browser |

## Contract for collectors

A collector outside the scan worker sends one document per run to
`POST /api/collections`. The contract is `contracts/collection.v1.json` and
`openshield/collection.py` validates it.

- Check a document without a server: `parse_collection(document)` raises
  `CollectionError` with the reason.
- Example: `tests/fixtures/contabo_collection.json`. Contract test:
  `tests/test_collection_contract.py`.
- Send failed runs too, with `status: "failed"` and a non-secret reason in
  `errors`. The account then shows the failure and keeps its earlier results.
- Reuse the same `scan_id` when retrying a delivery.
- Accounts are `<provider>:<account id>`. A bare ID means Azure, so existing
  Azure identifiers and links keep working.

The contract adds `contabo` only. AWS and GCP are not accepted.
