# Changelog

All notable changes to OpenShield are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
OpenShield uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Finding reviews in the API and console: operators submit, admins approve or reject with a note, and the decision commits with its audit row. Nothing executes a playbook.
- Investigations: a stored, restartable, read-only check of one Azure blob container for anonymous access, with a versioned proposal. An admin can approve the change. OpenShield records the decision and does not change cloud settings: a person runs the command, and a fresh check confirms it. See `docs/investigations.md`.
- Self-hosted install: `deploy/install.sh` runs the console, API, worker, database and HTTPS proxy on one host, and `python -m api.token` issues sign-in tokens. The image now includes the console. See `docs/deployment/self-hosted.md`.
- Attack test: an admin can have a scan check from the internet, without signing in or changing anything, whether exposed storage and ports can be reached. The scan page shows each route in, its cause and fix, and possible backdoors. See `docs/attack-test.md`.
- Investigations and approved fixes for public S3 and Google Cloud Storage buckets.
- Self-hosted installs without Azure keep finding history. It failed before because no tenant ID was set.
- `python -m openshield.check` tests the connection to every listed account. The install script runs it.
- The agent's `get_attack_paths` tool returns stored paths and attack test results instead of "not available".
- Multicloud: built-in read-only scanners for AWS (17 checks) and Google Cloud (11 checks), and `python -m openshield.ocsf` to send OCSF results of any other cloud. A scan page now lists the checks that could not run. See `docs/multicloud.md`.
- Every console page now has a backend. Agents, models, skills, tools, MCP servers, notification channels, interception rules, files, chat history and settings are stored on the server. The worker delivers notifications, runs triggered agents and answers a Telegram bot. Interception rules are enforced on reviews, approvals, agent tools and before every write. See `docs/console-services.md`.
- `GET /api/accounts`, `/api/worker` and `/api/activity`, and `POST /api/collections` with a versioned contract for collectors of any provider except Azure. Contabo has fixture validation only.
- The console requests scans, follows them to a finding, and reopens records by URL. The posture pages now open inside the console.

### Changed

- Every read, aggregate and write is limited to the caller's cloud accounts. `/api/findings`, `/api/resources`, `/api/prioritization` and `/api/drift` use the latest completed scan of each visible account.
- Migrations `a1b4c7d9e2f3` (scan provider), `c3e5f7a9b1d2` (review decisions), `d5e7f9a1b3c4` (investigations), `e6f8a0b2c4d5` (console workspace), `f7a9b1c3d5e6` (any provider), `a8b0c2d4e6f7` (attack tests) and `b9c1d3e5f7a8` (report account and refresh requester).
- Shared console settings need an administrator of every account.
- `/api/score` reports `INCOMPLETE` with no score when checks in the latest scan could not run.
- Migrate the Function App, Private Endpoint and Backup rules `AZ-FUNC-001`
  to `AZ-FUNC-005`, `AZ-PE-001` to `AZ-PE-006`, and `AZ-BAK-001`, `AZ-BAK-002`,
  `AZ-BAK-004` and `AZ-BAK-006` to the `evaluate()` coverage contract for
  issue #379. Each rule now reports PASS, FAIL, UNKNOWN, ERROR or
  NOT_APPLICABLE for every inspected resource, records the inspected values
  as evidence, reports a failed posture inventory as
  `ERROR / INVENTORY_UNAVAILABLE`, an empty inventory (or, for the Private
  Endpoint rules, a posture with no records for that service) as
  `NOT_APPLICABLE / NO_RESOURCES_FOUND`, and a missing or unrecognized
  inspected value as `UNKNOWN / MISSING_PROPERTIES` instead of silently
  skipping the resource. Findings are unchanged, except that a resource
  returned without an ID is now `UNKNOWN / MISSING_PROPERTIES` instead of a
  finding with an empty `resource_id`, and a non-numeric soft-delete
  retention in `AZ-BAK-001` is UNKNOWN instead of an error. `AZ-PE-006`
  reports an approved connection as PASS when the posture includes one; the
  current collector only returns pending, rejected and disconnected
  connections, so a subscription with only approved connections reports
  NOT_APPLICABLE rather than PASS.

### Fixed

- `/api/compliance/<framework>` returned `500` for completed scans.
- Playbooks with non-ASCII text were garbled on hosts whose default encoding is not UTF-8.
- Follow all Microsoft Graph role-definition, role-assignment and PIM eligibility pages in AZ-IDN-004/005. Privileged guests on later pages are detected and later-page PIM eligibility no longer produces false missing-PIM findings. Failed or malformed collection pages now mark the rule failed instead of silently returning no findings; unsafe or repeated continuation links are rejected.

## [0.4.0]

### Added

- Standalone Azure scanner CLI distributed as `owasp-openshield` for Python 3.11+. The `openshield scan` command reports findings in text or JSON and flags incomplete runs. The wheel and source distribution include the rule manifest and reference playbooks.
- PyPI Trusted Publishing from a signed release tag, with isolated artifact validation and package provenance.
- Hosted evidence graph inventory, edge population, and attack-path API endpoints (#352–#354).
- AI agent and MCP server in the repository deployment (#397). The Python distribution contains the scanner CLI and its Azure scanning dependencies.

- Add shared failure-injection scenarios for the evaluate() contract for issue #389: `tests/test_failure_injection.py` runs every migrated rule through `ScanEngine` and the compliance report for failed collection, permission denial, timeout, exhausted throttling, malformed output, empty inventory and partial inventory, and `docs/failure-scenario-matrix.md` documents the failure-to-status matrix.
- Add the evaluate() contract foundation for issue #369: `AzureClient.list_storage_accounts()` and `list_key_vaults()` return `None` when the list call fails, shared `inventory_unavailable()`, `no_resources_found()` and `fail_findings()` helpers with standard reason codes in `scanner/evaluation.py`, and `tests/test_rule_evaluation_contract.py`, which every rule exposing `evaluate()` must pass.
- Add the remediation approval, idempotency, audit and rescan gate (`api/models/remediation.py`, `docs/remediation-gate.md`) for issue #266: approved-only, allowlisted, at-most-once execution grants with an append-only audit trail and rescan-based verification. Proposal-only; nothing executes a playbook.
- Add all ten evidence-rich enterprise network and perimeter controls `AZ-NET-018` through `AZ-NET-027` for issue #253, preserving API failures and incomplete data as indeterminate.
- Branch protection declared as versioned GitHub rulesets for `dev` and `main`, with a scheduled drift audit that retains evidence (#298)
- CI and CodeQL post-merge runs on `dev` and `main` (#298)
- Fifteen enterprise AKS and Kubernetes workload rules covering API restrictions, network policy, Defender, secrets, workload isolation, RBAC, and image trust
- OIDC bearer-token verification (`OPENSHIELD_AUTH_MODE=oidc`) with JWKS signature, issuer, audience, tenant and IdP app-role enforcement (#294)
- Azure Network Layer Assurance API with 20-domain coverage, network-rule classification, and authoritative IP forwarding and direct Internet route checks
- Azure Resource Graph inventory snapshots as the first OpenShield Evidence Graph foundation
- Azure Data Link Layer Assurance API with LLC and MAC coverage plus ExpressRoute Direct MACsec checks
- Azure public-cloud Physical Layer Assurance API with complete OSI and IEEE PHY domain, sublayer, and provider-evidence coverage
- Semgrep SAST integrated into GitHub Actions CI as an open-source, account-free complement to CodeQL
- OpenSSF Best Practices Passing Badge achieved with 100% of applicable Passing-level criteria completed
- CBOM endpoints with per-asset quantum risk scoring and migration guidance
- NCSC UK and ENISA post-quantum compliance framework mappings
- Harvest Now Decrypt Later exposure window calculation per cryptographic asset
- Deterministic Render deployment workflow for separate API and worker services
- Terraform configuration for Render, Vercel, and GitHub OIDC
- Database connection pool utilization and exhaustion telemetry (`openshield_db_pool_connections_*`) on `/metrics`

### Changed

- Migrate the security operations rules `AZ-SECOPS-001` to `010` and the supply chain rules `AZ-SC-001` to `008` to the `evaluate()` coverage contract for issue #375. Each rule now reports PASS, FAIL, UNKNOWN, ERROR or NOT_APPLICABLE with the inspected values as evidence, instead of returning no findings for anything that is not a violation. An unset or invalid security-operations policy is `UNKNOWN / POLICY_NOT_CONFIGURED`, Azure DevOps that is not configured is `NOT_APPLICABLE / INTEGRATION_NOT_CONFIGURED`, and a failed collection is `ERROR / INVENTORY_UNAVAILABLE`, so neither opt-out marks a scan incomplete while an outage does. The collector is now reached through `AzureClient.get_security_operations_collector()` and DevOps connections through `AzureClient.list_devops_service_endpoints()`. Findings are unchanged except that `AZ-SECOPS-007` reports one finding per affected resource (the oldest overdue recommendation, listing the others under `metadata.overdue_recommendations`) instead of one per recommendation, and a recommendation, registry, storage account or service connection returned without an ID is now `UNKNOWN / MISSING_PROPERTIES` instead of a finding with an empty or truncated `resource_id`.
- Migrate the ten storage rules `AZ-STOR-001` to `AZ-STOR-010` to the `evaluate()` coverage contract for issue #370. Each rule now reports PASS, FAIL, UNKNOWN, ERROR or NOT_APPLICABLE for every storage account (per sub-service for `AZ-STOR-004`, per blob container for `AZ-STOR-009`), records the inspected value as evidence, and reports a failed storage inventory as ERROR. Findings are unchanged, except that a storage account returned without an ID is now reported as `UNKNOWN / MISSING_PROPERTIES` instead of producing a finding with an empty `resource_id` (previously possible in `AZ-STOR-001`, `002`, `006`, `007`, `008` and `010`).
- The scan engine runs a rule that exposes `evaluate()` through `evaluate()` only and takes its findings from the FAIL evaluations, instead of also calling `scan()`. A rule whose `evaluate()` crashes, returns malformed data, or reports at least one `ERROR` evaluation (such as `INVENTORY_UNAVAILABLE`) is listed in `failed_rule_ids`; a per-resource gap is `UNKNOWN` and does not list the rule. Items that are not `RuleEvaluation` objects are dropped individually, keeping the rule's valid evaluations and findings, and recorded as one `MALFORMED_EVALUATION` error (#369).
- Migrate the ISO 27001 mapping pack from ISO/IEC 27001:2013 to ISO/IEC 27001:2022 Annex A (mapping pack 2.0.0) and each rule's own `ISO27001` value, for issue #358. Rules about monitoring coverage use the new A.8.16 and Kubernetes policy governance uses A.8.9. All entries stay `pending_review`. Scans saved with a mapping snapshot keep reporting against the 2013 controls.

### Fixed

- `AZ-KV-006` reports `ERROR` (`INVENTORY_UNAVAILABLE`) when the Key Vault list call fails, instead of `NOT_APPLICABLE` as if the subscription had no vaults (#369).
- Learn page statistics are computed at site build time, and the post-merge stats workflow no longer pushes to the protected `dev` branch (it failed on every merge); README count drift is now reported as a warning
- High-severity CodeQL findings in Python and JavaScript code
- Security findings identified during Semgrep analysis
- Sensitive identity metadata removed from scanner debug logging
- `/ready` and `/metrics` rate-limited per source IP so the unauthenticated probe/scrape surface can no longer be used to exhaust the database connection pool

### Security

- AI endpoints read findings from a completed scan instead of the request body, fence untrusted finding text against prompt injection, and validate JSON output against the scan evidence instead of returning raw model text (#357)
- Dashboard no longer embeds a build-time bearer token or a `dev-local-token` fallback, keeps tokens in memory only, and purges legacy `localStorage` tokens; CI fails if a JWT-shaped value reaches the public bundle (#294)
- Upgraded cryptography to 50.0.0 to address CVE-2026-69247
- AI provider errors no longer expose upstream response details
- Request body limits, AI rate limiting, and playbook path validation added
- GitHub Actions dependencies pinned to immutable commit SHAs
- JWTs must now carry an `exp` claim and a recognized `role`; a `viewer` token can no longer perform any write operation (scan trigger, AI endpoints), and `POST /api/scans/trigger` now checks `subscription_id` against an optional `OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS` allowlist

## [0.3.0] - 2026-07-08

### Added

- Async scan execution with a background worker and PostgreSQL-backed job queue
- Scan state persistence and Render restart recovery with retry logic
- Structured JSON logging with request correlation via `X-Request-ID`
- Prometheus metrics for HTTP, scan, NVD, and LLM latency
- Separate `/health` liveness and `/ready` readiness probes
- Optional Sentry integration configured through `SENTRY_DSN`
- AZ-IDN-005 to AZ-IDN-009 Entra ID identity scanner rules
- AZ-PQC-001 to AZ-PQC-003 post-quantum cryptography scanner rules
- MockAzureClient offline rule regression test harness
- Azure scanner validation documentation framework
- CODEOWNERS with domain-based reviewer assignment
- Issue templates for bugs, features, and scanner rules
- Docker and Docker Compose support for self-hosted deployment
- Stale issue and pull request management workflow
- Dependency review workflow for high-severity vulnerabilities
- Release workflow triggered by version tags
- Docker image publishing to GHCR on release tags

### Fixed

- Duplicate CIS benchmark mappings across rules that shared control IDs
- TLS version comparison changed from lexicographic to numeric comparison
- Microsoft Graph pagination now follows `nextLink`
- Render automatic deployment replaced with a manual workflow dispatch

### Security

- Unsafe HTML rendering removed from website content updates
- Clear-text logging removed from identity scanner rules
- Vulnerable dependencies upgraded, including cryptography and wheel

## [0.2.3] - 2026-06-28

### Added

- CVE enrichment decoupled from the scan lifecycle into an on-demand endpoint
- OpenShield Learn portal updated with current architecture and rule coverage
- React Router dependency updated to 7.18.0

## [0.2.2] - 2026-06-15

### Added

- Live data wiring between the frontend and backend API
- Seven-page React dashboard for monitoring, discovery, prioritization, scanning, compliance, drift, and AI
- Project website at `openshield-website.vercel.app`
- JWT authentication production hardening

### Fixed

- Mock and demonstration data removed from the frontend
- Dashboard updated to serve persisted scan data end to end

## [0.2.0] - 2026-05-20

### Added

- RAG pipeline with ChromaDB and Azure security knowledge skills
- AI executive summary, prioritization, question answering, and remediation endpoints
- CVE correlation through NVD with CVSS scoring and CISA KEV exploit signals
- AZ-NET-012 to AZ-NET-016 network scanner rules
- AZ-IDN-004 privileged identity management scanner rule
- PostgreSQL-backed asynchronous scan persistence

## [0.1.0] - 2026-05-09

### Added

- Initial OpenShield release
- 20 Azure scanner rules across Storage, Network, Identity, Database, Compute, and Key Vault
- CIS Azure Benchmark, NIST CSF, ISO 27001, and SOC 2 mappings
- Flask REST API with JWT authentication
- CLI remediation playbooks for scanner rules
- Microsoft Sentinel integration with Log Analytics ingestion and KQL rules
- GitHub Actions continuous integration pipeline
- SBOM generation with Syft

[Unreleased]: https://github.com/OWASP/openshield/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/OWASP/openshield/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/OWASP/openshield/releases/tag/v0.3.0
[0.2.3]: https://github.com/OWASP/openshield/commit/3d6d7cc
[0.2.2]: https://github.com/OWASP/openshield/commit/9575a33
[0.2.0]: https://github.com/OWASP/openshield/commit/484eb9b
[0.1.0]: https://github.com/OWASP/openshield/releases/tag/v0.1.0
