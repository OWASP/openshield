// Run with: node frontend/src/console/live.test.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const source = readFileSync(new URL('./live.js', import.meta.url), 'utf8')
  .replace("import { api } from '../utils/api';", 'const api = {};');
const live = await import('data:text/javascript,' + encodeURIComponent(source));

const scan = { scan_id: '12345678-aaaa', provider: 'contabo', subscription_id: 'C-1', total_findings: 0 };
assert.equal(live.liveTask({ ...scan, status: 'pending' }).status, 'Queued');
assert.equal(live.liveTask({ ...scan, status: 'failed' }).total, null, 'a failed scan has no finding count');
assert.equal(live.liveTask({ ...scan, status: 'completed' }).total, 0, 'an empty scan reports zero');
assert.equal(live.liveTask(scan).account, 'contabo:c-1');
assert.deepEqual(live.liveTask(scan).failedRules, []);
assert.equal(live.liveTask(scan).attack, null);
assert.deepEqual(live.liveTask({ ...scan, attack_report: { routes: [] } }).attack, { routes: [] });
const partial = { ...scan, provider: 'aws', compliance_mapping_snapshot: { _scan_rule_outcomes: { failed_rule_ids: ['AWS-S3-001'] } } };
assert.deepEqual(live.liveTask(partial).failedRules, ['AWS-S3-001']);
assert.equal(live.liveTask(partial).description, 'AWS account assessment');
assert.equal(live.providerName('oracle'), 'oracle');

const finding = live.liveFinding({ id: 7, provider: 'azure', subscriptionId: 'S' });
const review = live.liveReview({ action_id: 'r', finding_id: 7, scan_id: 's', status: 'APPROVED', created_at: '2026-01-02' });
assert.equal(review.finding, finding.id);
assert.equal(live.withReview(finding, review).status, 'Accepted');
assert.equal(live.withReview(finding, undefined).status, 'Detected');

const older = { ...review, id: 'q', time: '2026-01-01' };
const merged = live.mergeReviews([{ ...review, status: 'Rejected' }])({ approvals: [older, review] }).approvals;
assert.deepEqual(merged.map(row => [row.id, row.status]), [['r', 'Rejected'], ['q', 'Approved']]);

const account = (id, synced, capabilities = ['compliance']) => ({ id, synced, capabilities });
const accounts = [account('a', '2026-01-01'), account('b', '2026-01-03'), account('c', '2026-01-09', []), account('d', null)];
assert.equal(live.assessedAccount(accounts, '').id, 'b');
assert.equal(live.assessedAccount(accounts, 'c').id, 'c');
assert.equal(live.assessedAccount([account('d', null)], ''), null);

assert.match(live.errorText({ status: 409, reason: 'self_approval' }), /another reviewer/);
assert.match(live.errorText({ code: 'TIMEOUT' }), /did not answer/);

const run = {
  run_id: 'r1', resource_id: '/subscriptions/s/blobServices/default/containers/app-logs', provider: 'azure',
  subscription_id: 'S', status: 'completed', issue: 'open', current_proposal_id: 'p1', steps_finished: 6, steps_total: 6,
};
assert.equal(live.liveRun(run).name, 'Investigate app-logs');
assert.equal(live.liveRun(run).waiting, true);
assert.equal(live.liveRun({ ...run, action_status: 'applied' }).outcome, 'Open issue', 'applied is not fixed');
assert.equal(live.liveRun({ ...run, action_status: 'applied' }).waiting, false);
assert.equal(live.liveRun({ ...run, issue: 'closed', action_status: 'verified' }).outcome, 'Verified fixed');
assert.equal(live.liveRun({ ...run, status: 'running', steps_finished: 2 }).total, '2 of 6 steps');
assert.match(live.actionText({ action_status: 'applied' })[1], /still open/);
assert.match(live.actionText({ action_status: 'blocked', reason: 'outcome_unknown' })[1], /may have been made/);
assert.equal(live.actionText({ expired: true, current: true })[0], 'Expired');

for (const text of ['fix it', 'Fix it!', 'Yes, please fix it.', 'apply this fix', 'okay fix this please']) assert.ok(live.isFixRequest(text), text);
for (const text of ['do not fix it', 'how do I fix it?', 'should we fix it', 'fix it tomorrow', 'fix', '']) assert.ok(!live.isFixRequest(text), text);
console.log('live workspace mapping passed');
