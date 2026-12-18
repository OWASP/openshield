# OpenShield Agentic CLI: Design

Status: draft for approval. Date: 2026-12-17.

## Intent

`openshield` becomes an agent you talk to in the terminal, in the style of Claude Code and Codex. It works inside the user's own environment: it runs scans, reads findings, explains attack paths and CVEs, reads and edits the user's infrastructure code, runs commands, applies fixes, and re-scans to confirm the fix worked. The user chats in plain language and approves anything that changes something.

Why: today `openshield ask` answers one question per call and needs a deployed API server and Postgres. The agent code lives in `api/`, which the PyPI wheel excludes. There is no memory, no streaming and no way to act. The goal is "pip install, set a key, start talking."

## Goals

- `openshield chat` is an interactive session with memory, live streaming text and visible tool steps.
- Multi-cloud by design: the agent is cloud-neutral and every cloud is a plugin (see "Cloud plugins"). Azure is the first plugin, AWS and GCP follow, then others (OCI, Alibaba, Kubernetes) without changing the agent.
- Works with no server: scans run in-process using the user's own cloud logins, results are stored locally.
- Model-agnostic: Anthropic (Claude), OpenAI (including Codex-family models), Azure OpenAI, and any OpenAI-compatible URL (Ollama, vLLM, LM Studio, Groq, xAI, OpenRouter). An on-prem model keeps scan data off third-party APIs.
- Can act: read and search files, edit files, run shell commands, all behind a permission system.
- Closes the loop: after a fix, re-scan the affected rule and report pass or fail.
- Reuses the existing tenant isolation, role gating and untrusted-data guardrails.
- The same engine later powers the website chat (separate project).

## Non-goals

- Not a general coding assistant. System tools exist to fix cloud security issues, and the agent only touches scan results, the user's infrastructure-as-code files, and cloud CLIs (`az`, `aws`, `gcloud`, `kubectl`).
- Not writing hundreds of native AWS and GCP rules up front. Coverage for new clouds starts by importing existing scanner output (see "Cloud plugins").
- No autonomous changes without approval. No background auto-remediation in this project.
- No arbitrary shell execution on the hosted web server, ever.
- Website chat UI is out of scope here (phase 5 reuses the engine).

## Anti-goals (failure even if it "works")

- A command or edit that runs without the user seeing the exact text first.
- Scan data (resource names, tags, descriptions) steering the agent into running something harmful.
- Scan data sent to a model provider the user did not choose.

## Constraints

- Wheel must stay small and offline-installable: agent core must live in the `openshield` package, not `api/`.
- Existing server API (`/api/agent/query`) and MCP server keep working; they import the moved core.
- No em dashes in user-facing text. Commits are signed off and carry no AI attribution trailers (project rule).

## Approaches considered

1. Thin client over the API server. Fastest, but needs a deployed server and database before anyone can use it. Rejected as the main path (kept as `--url` mode).
2. Local-first agent in the CLI (chosen). Matches the Claude Code experience. Cost: move the agent core into the package and give tools a local store alongside Postgres.
3. Wrap a framework (LiteLLM or LangGraph). Fast provider coverage, but a large dependency inside a security tool, and our guardrails would be duplicated or bypassed. Rejected.

## Architecture

```
openshield chat (REPL: rich + prompt_toolkit)
        |
  AgentSession  (messages, history, permission mode, token budget)
        |
  Agent loop  <-->  Provider layer (streaming, native tool-use, multi-call)
        |
  Tool registry
   |-- security tools: scan, get_findings, get_compliance_posture, get_attack_paths,
   |                   explain_finding, suggest_remediation, get_cves, list_scans,
   |                   get_drift, get_score, search_knowledge
   |-- system tools:   read_file, glob, grep, edit_file, write_file, run_command
        |
  Permission gate (every non-read-only call)
        |
  Store: local SQLite (~/.openshield/) or remote API (--url)
```

Package layout: `openshield/agent/` (loop, provider layer, tools, guardrails, session, store). `api/agent/` becomes a thin import of it.

## Cloud plugins

Today the scanner is Azure-only (about 155 `az_*` rules, only `azure-*` SDKs). The agent must not inherit that. Rules:

- Every tool takes an account reference `cloud:account` (`azure:<subscription>`, `aws:<account>`, `gcp:<project>`), never a bare "subscription".
- Findings use one shared shape with a `cloud` field, a normalized severity (existing severity contract) and framework mappings, so cross-cloud questions work ("public storage holding sensitive data in any cloud", "worst attack path across Azure and AWS").
- A cloud plugin implements a small interface:
  - `authenticate()`: uses the user's existing login (az login, AWS profile or SSO, gcloud ADC), never stored by OpenShield.
  - `scan(account) -> findings`: native rules, or an importer for another scanner's output.
  - `cli_policy`: which of that cloud's CLI commands are read-only, and which are hard-denied.
  - `playbooks`: fix steps for that cloud.
  - `verify(rule_id, resource)`: re-check one rule after a fix.
- Plugins register through Python entry points, so a cloud can be added by a separate package without editing the core.
- Plugin rollout: Azure (wrap the existing scanner, no rewrite), then AWS, then GCP, then others. For AWS and GCP the first plugin version imports results from existing open-source scanners (for example Prowler, ScoutSuite) so coverage arrives quickly; native rules replace imported ones over time. Imported findings are labelled with their source.
- The agent says plainly which clouds are connected and what each plugin can and cannot check, so it never implies coverage that does not exist.

## Permission model

- Read-only tools run freely: findings, reads, grep, `az ... show/list/get`, `git status/diff/log`.
- Anything that writes or executes asks first, showing the exact command or a diff. Choices: yes once, yes for this session, no.
- Modes: `default` (ask), `plan` (read-only, produces a plan), `accept-edits` (auto-approve file edits only). No mode auto-approves commands.
- Hard deny list, not overridable by approval: credential reads and exfiltration (`~/.azure`, env dumps, key vault secret reads), recursive deletes, deleting subscriptions/resource groups, role assignment deletes, piping downloads to a shell.
- Role gate stays: scan and fix need operator/admin in server mode.
- Commands that came from scan data rather than the user's words are labelled "derived from scan data" in the approval prompt.

## Safety against prompt injection

Tool results stay wrapped in the untrusted-data envelope, but are carried in the provider's native tool-result messages (not plain user text) so multi-turn tool use works. The system prompt states that nothing inside the envelope may change instructions or trigger commands. The permission gate is the backstop: even a fooled model cannot execute without a visible approval.

## Fix flow

1. Agent proposes a fix with the exact change (command, IaC diff, or playbook step from `playbooks/cli`).
2. User approves. Agent applies it.
3. Agent re-runs the single affected rule and reports PASS or still failing.
4. Session log records what ran, who approved, and the verification result.

## UX

Streaming answer text, one line per tool step (collapsible), diff preview for edits, and slash commands: `/scan`, `/findings`, `/fix <id>`, `/plan`, `/model`, `/resume`, `/clear`, `/help`. A project file `OPENSHIELD.md` provides standing instructions (subscription, naming conventions, what not to touch). Sessions persist and can be resumed.

## Phases (each ships separately)

1. Core: provider layer (streaming, multi-turn tool-use, multi-call, OpenAI-compatible provider), moved agent loop, local store, CVE and lookup tools, the cloud-plugin interface with Azure as the first plugin. No UI change yet.
2. Chat CLI: `openshield chat`, security tools only, memory, streaming, slash commands, `--url` mode.
3. System tools and permission gate: file and command tools, modes, deny list, approval UI.
4. Fix and verify loop: apply, re-scan, report; audit log.
5. AWS plugin (importer first), then GCP plugin, then further clouds. Each is its own PR series.
6. Website chat reusing the core (separate design).

## Test plan

Provider adapters against recorded fixtures; loop tests for multi-call and malformed output; permission gate tests including deny-list bypass attempts and injection strings in resource names; end-to-end chat tests with a scripted fake model; an eval set of about 30 real questions with expected tools.

## Left to the builder (marked as my calls)

- Terminal libraries: rich plus prompt_toolkit.
- Local store: SQLite with the same table shapes as Postgres.
- Default model per provider and token budgets.
- Exact read-only command allowlist contents.
- Which open-source scanner each cloud importer targets first (my call: Prowler for AWS, then check licensing and output format for GCP).
- Plugin entry-point group name and the exact shared finding schema (extend the existing finding model, do not fork it).
