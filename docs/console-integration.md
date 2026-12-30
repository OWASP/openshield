# Console integration checklist

Tracks what each console page reads and writes. Tracking issue: #448.

- **Live**: stored on the server and scoped to the caller's accounts.
- **Tab**: kept in this browser tab only. The page says so.

Services outside OpenShield are described in [Connect the console to your services](console-services.md).

Everything under `/preview` is sample data and sends no API request.

| Page or action | State | Source | Permission | Persistence | Verified |
| --- | --- | --- | --- | --- | --- |
| Sign in, return to the requested page | Live | Verified token, `GET /api/accounts` | Any role | Token in memory, cleared by refresh (#294) | Browser |
| Environment selector | Live | `GET /api/accounts` | Any role | Session storage; the server checks every request | Browser, API |
| Dashboard | Live | Scans, findings, resources, reviews, activity | Any role | Database | Browser |
| Tasks: list and detail | Live | `GET /api/scans`, `GET /api/scans/<id>` | Any role | Database | Browser, API |
| Tasks: request scan | Azure, AWS, pinned Contabo and Google Cloud | `POST /api/scans/trigger` | Operator, admin | Database, retried with one `Idempotency-Key` | Browser with a stub scanner |
| Worker availability | Live | `GET /api/worker` | Any role | Worker heartbeat | Browser, API |
| Findings: list, detail, playbook | Live | `GET /api/findings`, `/<id>`, `/<id>/playbook` | Any role | Database | Browser, API |
| Findings: export | Live rows | Rows already loaded for the caller | Any role | Downloaded file | API scope |
| Submit finding for review | Live | `POST /api/findings/<id>/reviews` | Operator, admin | Database with audit row | Browser, API |
| Approve or reject | Live | `POST /api/reviews/<id>/decision` | Admin | Database with audit row | Browser, API |
| Assets | Live | `GET /api/resources` | Any role | Latest completed scan per account | Browser |
| Client report in Tasks | Latest evidence for selected accounts | `POST /api/scans/report` | Any signed-in role | Read-only aggregation without a findings page limit | API and browser with synthetic cloud data |
| Asset sync | Live status | `GET /api/accounts` | Any role | Azure, AWS, pinned Contabo and Google Cloud from scans, others from their collector | Browser with fixture |
| Monitoring, Compliance | Live, one Azure account | `/api/score`, `/api/compliance/<framework>` | Any role | Database | Browser, API |
| Discovery, Prioritization, Detailed Scan, Drift | Live | `/api/resources`, `/api/prioritization`, `/api/findings`, `/api/drift` | Any role | Database | Browser, API |
| AI Layer | Live | `/api/ai/*` with the user's own provider key | Operator, admin | Answers are not stored | Page load only, no provider call |
| Tasks: investigate a container | Live, Azure only | `/api/investigations` | Operator, admin | Database: steps, evidence, proposals, events | Browser and API with a fake container |
| Approve a change, "fix it" in Chat | Live, records the decision only | `/api/proposals/*` | Admin | Database, checked by the worker | Browser and API with a fake container |
| Chat | Live | `POST /api/agent/query`, `/api/console/conversations` | Any role | Database, private to each user | Browser and API with a fake model |
| Logs, dashboard activity | Live and Tab | `GET /api/activity` and configuration changes, plus events from this tab | Any role | Database | Browser, API |
| Tool Execution, LLM Recording | Live | `GET /api/console` | Any role | Database, metadata only | Browser, API |
| Traffic | Live | `GET /api/console` | Administrators; others see this tab's requests | Database while capture is on | Browser, API |
| Workspace files | Live | `/api/console/files` | Any role reads; operator, admin write | Database | Browser, API |
| LLM profiles, Agents, MCP, Skills, Tools | Live | `/api/console/*`, `GET /api/console-servers` | Any role reads; admin writes | Database | Browser and API with local stand-ins |
| Notifications, Chat bot | Live | `/api/console/channels`, `/api/console-bot/test` | Any role reads; admin writes | Database, delivered by the worker | Browser and API with local stand-ins |
| Interception rules, Asset interception | Live | `/api/console/policies`, `/exclusions` | Any role reads; admin writes | Database, enforced by API and worker | Browser, API |
| System settings | Live | `/api/console-settings`, `/api/console-preferences` | Admin; own display preferences for any role | Database | Browser, API |
| Shared browser | Link | `OPENSHIELD_BROWSER_URL` | Operator, admin | Server configuration | Browser |

## Not verified

- A scan against a real Azure subscription. The browser run used the real API,
  queue, worker and database with a stub in place of `ScanEngine`.
- Reading or changing a real Azure container, and any real model provider. See
  [Investigations](investigations.md#not-verified).
- Real Slack, Teams, DingTalk, Telegram and MCP services. Tests use a local HTTP
  server that checks the format each one documents.
- A real AWS account, Google Cloud project or OCSF file. See
  [Connect your clouds](multicloud.md#not-verified).
- A live Contabo customer or collection. Native reads used simulated API responses. Import validation used
  `tests/fixtures/contabo_collection.json`, which is illustrative and was not
  captured from Contabo.

## Not provided

- A browser session run by OpenShield. The page links to one you operate.
- A code interpreter for agents, and a proxy setting. The console refuses both.
- Turning off remediation approval, or widening requests past the caller's
  accounts. The server always applies both protections.

## Contract for collectors

Use [native inventory mode](multicloud.md) for per-control coverage. The [CLI export](cli.md#optional-collection-export) writes a validated collection locally for a separate delivery step. An imported v1 document carries no assessment denominator. The client report keeps its findings and marks coverage unknown.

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

`provider` is any lowercase name of 2 to 32 letters, digits and hyphens, except
`azure`. AWS account IDs have 12 digits, and `gcp` takes a project ID. Results of
scanners that write OCSF can be sent without a collector: see
[Connect your clouds](multicloud.md#any-other-cloud).
