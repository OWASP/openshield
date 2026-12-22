# Investigations

An investigation is a stored, read-only check of one Azure blob container, S3
bucket or Google Cloud Storage bucket for anonymous access. If the check fails,
OpenShield proposes one change that closes it. An admin can approve that exact
proposal. The worker then applies it once and reruns the check.

Plan: `docs/cspm-agent-remediation-plan.md` in #449. Tracking issue: #448.

## Needs a maintainer decision

This path does **not** go through `RemediationGate`.
[Remediation Gate](remediation-gate.md) says no execution path may be merged
that bypasses it, so a maintainer must accept or change that before applying is
merged. The gate models a playbook script attached to a finding. This path has
one typed connector operation and may have no finding.

| Rule | Remediation gate | Investigations |
| --- | --- | --- |
| Human approval | Required | Required, bound to the proposal's SHA-256 |
| Allowlist in code | `EXECUTION_ALLOWLIST`, empty | `APPLY_ALLOWLIST`, one operation per provider |
| After a crash | Never retried, a human decides | The container is read first. The write is repeated only if the setting and `etag` are unchanged, at most 3 times |
| Closing | A later scan passes | A fresh read passes the same check |
| Audit | Append-only table | Append-only events, evidence and proposals |

Applying is off by default. With it off, investigations still produce evidence,
a proposal and a command to run by hand.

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

## Applying a change

1. An admin approves by button, or types "fix it" in Chat. "Fix it" approves only
   a proposal that the conversation already shows. If several are shown, it asks
   which one.
2. The worker checks the proposal hash, allowlist, expiry (24 hours), deployment
   setting and authorized account, and reads the container again.
3. If the setting or `etag` changed since the proposal, nothing is written.
4. The attempt is stored before Azure is called.
5. The worker reads the container again and reruns the check.

| State | Meaning | Issue |
| --- | --- | --- |
| `approved`, `applying` | Waiting, or sent and not confirmed | Open |
| `applied` | Azure accepted the change, not checked yet | Open |
| `verification_pending` | No conclusive check yet | Open |
| `verified` | A fresh check passes | Closed |
| `failed` | A fresh check still fails | Open |
| `blocked` | Not applied, or the outcome is unknown. See the reason | Open |

"Closed" is the state of the investigation. A scan finding for the same storage
account changes only when a later scan runs.

The person who requested the run cannot approve its change unless
`OPENSHIELD_ALLOW_SELF_APPROVAL=true`. The reviewer's role and accounts are
checked when they decide. The worker cannot check later whether that person has
since lost access.

Azure documents no `If-Match` condition for this update, so a change made
between the last read and the write is not detected. The update sends only the
anonymous access property.

Restoring anonymous access is not supported.

## Configuration

Give the API and the worker the same values.

| Variable | Use |
| --- | --- |
| `OPENSHIELD_MODEL_PROFILES` | JSON list of model profiles. Fields: `id`, `name`, `provider`, `model`, `base_url`, `deployment`, `api_key_env`. Providers: `azure_openai`, `openai`, `anthropic`, `openai_compatible` |
| `OPENSHIELD_APPLY_CHANGES` | `true` allows approved changes |
| `OPENSHIELD_REMEDIATION_CLIENT_ID` | Azure identity used for changes. Required to apply there. The scanner's identity is never used |
| `OPENSHIELD_AWS_REMEDIATION_ROLE_NAME` | Role assumed in the AWS account for changes. Required to apply there |
| `OPENSHIELD_GCP_REMEDIATION_CREDENTIALS` | Service account key JSON on one line for changes. Required to apply on Google Cloud |
| `OPENSHIELD_REMEDIATION_CLIENT_SECRET` | With `AZURE_TENANT_ID`. Leave empty to use a managed identity |

Minimum Azure actions:

- Scanner: `Microsoft.Storage/storageAccounts/read`,
  `Microsoft.Storage/storageAccounts/blobServices/containers/read`,
  `Microsoft.Insights/diagnosticSettings/read`.
- Change identity: `Microsoft.Storage/storageAccounts/blobServices/containers/write`
  on the chosen storage accounts only.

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
| `POST /api/proposals/<id>/check`: read and check again, never writes | Operator, admin |

Refusals return `409` with a `code`. Records in other accounts return `404`.

## Other providers

| Provider | Change | Access the change identity needs |
| --- | --- | --- |
| AWS | Turns on all four Block Public Access settings of the bucket | `s3:PutBucketPublicAccessBlock` and `s3:GetBucketLocation` on the chosen buckets |
| Google Cloud | Enforces public access prevention on the bucket | `storage.buckets.update` on the chosen buckets |

Start one from the bucket's finding with **Investigate bucket**. Reading uses the
scanning identity. Every S3 request names the expected owner, and a Google bucket
must appear in the project's own list, so a bucket of another account is refused.

`CONNECTORS` in `scanner/container_connector.py` lists each provider's reader and
writer. Other providers have none. For Contabo, Ritik and the maintainers need to agree, per
resource: which settings can be read, which check decides the result, whether a
change can be made conditional, and how to confirm it afterwards. Until an
operation has a tested connector, give manual guidance only.

## Not verified

Tests and browser runs used a fake container and a disposable PostgreSQL
database. No cloud or model provider was called. Before enabling
`OPENSHIELD_APPLY_CHANGES`, run one investigation and one change on a disposable
container or bucket that its owner has authorized, and confirm both role assignments.
