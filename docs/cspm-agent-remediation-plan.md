# Addendum to the active OpenShield backend goal

Claude, continue the existing goal in issue #448. Add the following milestone to the same delivery. Keep completed work and the approved UI design. This document adds requirements for persistent CSPM investigations and approved remediation. The plan belongs to PR #449. If you already have an integration branch or PR, keep your implementation there and link it to #449.

## Operator outcome

An operator assigns a read-only cloud posture goal, closes the tab, and returns to evidence, coverage gaps and a proposed fix. An authorized reviewer can approve a specific change by saying “fix it” in the context of one displayed proposal. OpenShield applies that change once, reads the resource back, and reruns the original check. Make this workflow work with one Azure finding before expanding coverage.

## Delivery sequence

1. **Persist the run.** Reuse the existing worker and database where their guarantees fit. Persist the principal, provider, account, authorized scope, goal, model profile, budgets, step states, evidence references and timestamps. Claim work with a lease and checkpoint each completed step. Test recovery after worker restart, pause, resume and cancellation. Show progress through the existing Tasks and Sessions views.
2. **Investigate with read-only connectors.** Start with an Azure Blob container configured for anonymous access. Record the container and account settings, policy result, collection time, and limits of the evidence. Do not claim actual public reachability from a configuration flag alone. Record denied, unavailable and unsupported checks as coverage gaps. Retry transient errors with backoff. Stop at completion, cancellation, permission boundaries or the configured time, attempt and cost limits.
3. **Support selectable models.** Give the model structured evidence and a catalog of permitted read operations. Keep credentials server-side. Validate proposed tool inputs and enforce scope on each call. Test supported provider adapters individually, including any self-hosted adapter. If the model is unavailable, finish deterministic checks and preserve the evidence report. The model cannot grant permissions or authorize a write.
4. **Produce an actionable proposal.** For the Azure pilot, propose setting anonymous access to private on one identified container. Show the observed setting, intended setting, exact target, likely impact on anonymous readers, and how to review recovery options. Store an immutable proposal version with a precondition and expiry. If dependencies or ownership are unknown, say so.
5. **Apply only the approved operation.** Resolve “fix it” to one displayed, unexpired proposal. Ask which proposal if the reference is ambiguous. Validate the reviewer’s current authority for that account and operation. Bind approval to the proposal version. Re-read the target before execution and use conditional writes where supported. Use a narrowly privileged connector action. Persist the execution attempt and reconcile uncertain outcomes before retrying. A worker restart or duplicate click must not repeat a successful write.
6. **Verify independently.** Read the cloud setting again and run the original check with fresh evidence. Track applied, verification pending, verified fixed, failed and blocked outcomes distinctly. Preserve the actor, decision, timestamps and before/after evidence. Any rollback that would restore public access requires a separate explicit approval.
7. **Extend by provider capability.** Coordinate with Ritik on Contabo's per-resource inventory, evidence, remediation and verification capabilities. Offer an apply action only for a tested connector operation. For unsupported changes, provide manual guidance and record what can be verified.

## Acceptance tests

- Start a run, close the browser, restart the worker, reopen the URL, and recover the same run and evidence.
- Disconnect the model mid-run. Supported read-only checks complete, and the report identifies missing AI analysis and collection gaps.
- Simulate missing permissions, a rate limit and exhausted retry budgets. Confirm bounded retries and an actionable terminal state.
- Use two accounts and separate viewer and reviewer roles. Reject cross-account access, unauthorized approval, expired proposals and stale preconditions.
- Exercise duplicate approvals and a worker crash immediately after the provider accepts a write. Reconcile observed state before any retry.
- Verify both outcomes: a fresh successful check closes the finding, and an inconclusive or failed check leaves it open.
- Use isolated fixtures and a disposable database first. Exercise live writes only on an explicitly authorized disposable cloud resource. Record which checks used fixtures and which used live services.

## First reviewable increment

Deliver a durable, restartable read-only investigation and a versioned remediation proposal for one Azure container. Then wire the approved connector operation and verification. Report the migrations, test commands, branch or PR, and remaining live validation alongside the original backend milestones.
