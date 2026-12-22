# Investigations

An investigation is a stored, read-only check of one Azure blob container, S3
bucket or Google Cloud Storage bucket for anonymous access. If the check fails,
OpenShield proposes one change that closes it. An admin can approve or reject
that exact proposal.

Plan: `docs/cspm-agent-remediation-plan.md` in #449. Tracking issue: #448.

OpenShield does not change cloud settings. Approval records the decision. A
person runs the command shown with the proposal, then selects **Check again**,
and OpenShield reads the resource and reruns the check. This keeps to
[Remediation Gate](remediation-gate.md). Letting a worker apply approved changes
needs a maintainer decision and belongs in a later pull request.

## How a run works

The worker claims a run, does one step, stores the result and releases the
claim. A restarted worker continues from the last stored step. A claim held by
a dead worker expires after 3 minutes.

| Step | If it cannot finish |
| --- | --- |
| Storage account settings | Recorded as missing, the run continues |
| Container settings | The run stops with a reason |
| Read logging | Recorded as missing, the run continues |
| Anonymous access check | Uses stored evidence only |
| Proposal | Uses stored evidence only |
| Model analysis | Recorded as missing, the checks stay complete |

Rate limits and outages are retried with increasing waits, up to the run's
attempt limit. A permission error is not retried. Each run has limits for time,
attempts per step and model calls. Model spend is limited by the number of
calls, not by price.

The evidence is configuration only. OpenShield does not send an anonymous
request, so it never claims that a container is reachable.

## Deciding and checking

1. An admin approves by button, or types "fix it" in Chat. "Fix it" approves only
   a proposal that the conversation already shows. If several are shown, it asks
   which one.
2. A person runs the command.
3. They select **Check again**. OpenShield reads the resource and reruns the check.

| State | Meaning | Issue |
| --- | --- | --- |
| `approved` | Decision recorded, not checked yet | Open |
| `verification_pending` | No conclusive check yet | Open |
| `verified` | A fresh check passes | Closed |
| `failed` | A fresh check still fails | Open |
| `rejected` | Rejected by a reviewer | Open |

"Closed" is the state of the investigation. A scan finding for the same storage
account changes only when a later scan runs.

The person who requested or refreshed the run cannot approve its proposal unless
`OPENSHIELD_ALLOW_SELF_APPROVAL=true`. The reviewer's role and accounts are
checked when they decide.

Restoring anonymous access is not supported.

## Configuration

Give the API and the worker the same values.

| Variable | Use |
| --- | --- |
| `OPENSHIELD_MODEL_PROFILES` | JSON list of model profiles. Fields: `id`, `name`, `provider`, `model`, `base_url`, `deployment`, `api_key_env`. Providers: `azure_openai`, `openai`, `anthropic`, `openai_compatible` |

Minimum Azure actions:

- Scanner: `Microsoft.Storage/storageAccounts/read`,
  `Microsoft.Storage/storageAccounts/blobServices/containers/read`,
  `Microsoft.Insights/diagnosticSettings/read`.

A model receives the stored evidence and three read tools limited to the
container under review. It cannot write, approve or change the result.

## API

| Route | Role |
| --- | --- |
| `POST /api/investigations` with `resource_id`, `goal`, `account` for buckets, optional `finding_id`, `model_profile`, `limits`. Accepts `Idempotency-Key` | Operator, admin |
| `GET /api/investigations`, `GET /api/investigations/<id>` | Any |
| `POST /api/investigations/<id>/pause`, `/resume`, `/cancel`, `/refresh` | Operator, admin |
| `GET /api/proposals`, `GET /api/model-profiles` | Any |
| `POST /api/proposals/<id>/decision` with `decision`, `note`, `content_sha256` | Admin |
| `POST /api/proposals/fix` with `message`, `displayed` | Admin |
| `POST /api/proposals/<id>/check`: read and check again | Operator, admin |

Refusals return `409` with a `code`. Records in other accounts return `404`.

## Other providers

| Provider | Proposed change |
| --- | --- |
| AWS | Turn on all four Block Public Access settings of the bucket |
| Google Cloud | Enforce public access prevention on the bucket |

Start one from the bucket's finding with **Investigate bucket**. Reading uses the
scanning identity. Every S3 request names the expected owner, and a Google bucket
must appear in the project's own list, so a bucket of another account is refused.

`CONNECTORS` in `scanner/container_connector.py` lists each provider's reader. Other providers have none. For Contabo, Ritik and the maintainers need to agree, per
resource: which settings can be read, which check decides the result, and how to
confirm a change afterwards. Until then, give manual guidance only.

## Not verified

Tests and browser runs used a fake container and a disposable PostgreSQL
database. No cloud or model provider was called. Before relying on a result, run
one investigation on a container or bucket that its owner has authorized.
