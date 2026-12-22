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
console.log('live workspace mapping passed');
