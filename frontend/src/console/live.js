import { api } from '../utils/api';

const providers = { azure: 'Azure', contabo: 'Contabo' };
const scanStates = { pending: 'Queued', running: 'Running', completed: 'Completed', failed: 'Failed' };
const reviewStates = { PROPOSED: 'Pending', APPROVED: 'Approved', REJECTED: 'Rejected' };
const findingStates = { Pending: 'Submitted', Approved: 'Accepted', Rejected: 'Rejected' };
const conflicts = {
  already_decided: 'Another reviewer already decided this request. The recorded decision is shown.',
  self_approval: 'You submitted this request, so another reviewer must approve it.',
  stale_finding: 'The latest completed scan no longer reports this finding.',
  playbook_changed: 'The playbook changed after submission. Reject this request and submit the finding again.',
  no_playbook: 'This finding has no remediation playbook to review.',
};

// `label` is used in messages; `core` sources are readable without a session on a public demo.
export const sources = [
  { key: 'scans', label: 'Scans', path: '/api/scans', core: true, read: options => api.getScans(options) },
  { key: 'findings', label: 'Findings', path: '/api/findings', core: true, read: options => api.getFindingsPage({}, options) },
  { key: 'resources', label: 'Assets', path: '/api/resources', core: true, read: options => api.getResources(options) },
  { key: 'accounts', label: 'Accounts', path: '/api/accounts', read: options => api.getAccounts({ ...options, account: '' }) },
  { key: 'worker', label: 'Worker status', path: '/api/worker', read: options => api.getWorker({ ...options, account: '' }) },
  { key: 'reviews', label: 'Approvals', path: '/api/reviews', read: options => api.getReviews({}, options) },
  { key: 'activity', label: 'Activity', path: '/api/activity', read: options => api.getActivity(options) },
];

export function errorText(error) {
  if (conflicts[error.reason]) return conflicts[error.reason];
  switch (error.status) {
    case 401: return 'Sign in with an OpenShield access token to read this workspace.';
    case 403: return 'The current account cannot access this operation.';
    case 404: return 'This record does not exist or is outside your accounts.';
    case 429: return 'Request limit reached. Try again later.';
    case 503: return 'Service unavailable. Check the server configuration.';
    case 400: return 'Check the subscription and required fields.';
    default:
      if (error.status) return 'Request failed (HTTP ' + error.status + ').';
      return error.code === 'TIMEOUT' ? 'The OpenShield API did not answer in time.' : 'Unable to reach the OpenShield API.';
  }
}

export const accountRef = (provider, id) => id ? ((provider || 'azure') + ':' + id).toLowerCase() : '';
export const providerName = provider => providers[provider] || provider;
export const isActive = task => ['Queued', 'Running'].includes(task.status);

export function liveTask(scan) {
  const id = String(scan.scan_id);
  const provider = providerName(scan.provider || 'azure');
  return {
    id, name: 'Scan ' + id.slice(0, 8), started: scan.started_at, account: accountRef(scan.provider, scan.subscription_id),
    status: scanStates[scan.status] || 'Unknown', category: 'Cloud scan',
    description: provider + (provider === 'Azure' ? ' subscription assessment' : ' collection'), goals: [],
    total: scan.status === 'completed' ? scan.total_findings : null,
    completed: scan.completed_at, error: scan.error_message,
  };
}

export function liveFinding(row) {
  return {
    ...row, id: String(row.id), scanId: row.scanId ? String(row.scanId) : '',
    account: accountRef(row.provider, row.subscriptionId), status: row.status || 'Detected',
    verification: 'Unverified', report: 'Available',
  };
}

export function liveReview(row) {
  return {
    id: String(row.action_id), finding: String(row.finding_id), task: String(row.scan_id),
    account: accountRef(row.provider, row.subscription_id), title: row.rule_name || row.rule_id,
    resource: row.resource_name, severity: row.severity, playbook: row.playbook,
    status: reviewStates[row.status] || row.status, source: 'Operator',
    requester: row.proposed_by, requestNote: row.request_note, time: row.created_at,
    actor: row.decided_by || 'Unassigned', decision: row.decision, note: row.decision_note, decided: row.decided_at,
  };
}

export function mergeReviews(rows) {
  const ids = new Set(rows.map(row => row.id));
  return current => ({
    ...current,
    approvals: [...rows, ...current.approvals.filter(row => !ids.has(row.id))]
      .sort((a, b) => Date.parse(b.time) - Date.parse(a.time)),
  });
}

export const withReview = (finding, review) => review
  ? { ...finding, status: findingStates[review.status] || finding.status } : finding;

function liveAccount(row) {
  return {
    id: row.ref, name: row.account_id, provider: providerName(row.provider), accountId: row.account_id,
    capabilities: row.capabilities, status: scanStates[row.latest_status] || 'Not assessed',
    scanId: row.latest_scan_id, error: row.latest_error, synced: row.last_completed_at,
  };
}

function liveEvent(row) {
  const subject = row.type === 'Scan' ? 'Scan ' + row.scan_id.slice(0, 8) : 'Review of finding ' + row.finding_id;
  return {
    id: row.id, time: row.time, type: row.type, task: row.scan_id, review: row.action_id,
    account: accountRef(row.provider, row.subscription_id), level: row.event === 'failed' ? 'Error' : 'Info',
    message: subject + ' ' + row.event.replaceAll('_', ' ') + (row.actor ? ' by ' + row.actor : ''),
  };
}

// Turn one successful response into the part of the workspace it describes.
export function snapshot(key, value) {
  switch (key) {
    case 'scans': return { tasks: value.scans.map(liveTask) };
    case 'findings': return { findings: value.findings.map(liveFinding), truncated: value.truncated };
    case 'resources': return {
      assets: value.resources.map(asset => ({ ...asset, account: accountRef(asset.provider, asset.subscription) })),
    };
    case 'accounts': return { accounts: value.accounts.map(liveAccount), session: { role: value.role, subject: value.subject } };
    case 'worker': return { worker: value };
    case 'reviews': return { approvals: value.reviews.map(liveReview), selfApproval: value.self_approval_allowed };
    case 'activity': return { events: value.map(liveEvent) };
    default: return {};
  }
}

// A public demo does not list accounts, so take them from the rows it returned.
export function accountsFrom({ tasks, findings, assets }) {
  const ids = new Set([...tasks, ...findings, ...assets].map(row => row.account).filter(Boolean));
  return [...ids].map(id => {
    const [provider, name] = id.split(':');
    return { id, name, provider: providerName(provider), accountId: name, capabilities: [], status: 'Unknown' };
  });
}

// Scores and compliance describe one scan. Without a selected environment, use
// the most recently assessed one and let the page say which it is.
export function assessedAccount(accounts, scope) {
  if (scope) return accounts.find(account => account.id === scope) || null;
  return accounts.filter(account => account.synced && account.capabilities.includes('compliance'))
    .sort((a, b) => Date.parse(b.synced) - Date.parse(a.synced))[0] || null;
}
