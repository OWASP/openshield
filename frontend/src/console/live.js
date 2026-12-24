import { api } from '../utils/api';

const providers = { azure: 'Azure', aws: 'AWS', gcp: 'GCP', contabo: 'Contabo' };
const scanStates = { pending: 'Queued', running: 'Running', completed: 'Completed', incomplete: 'Incomplete', failed: 'Failed' };
const reviewStates = { PROPOSED: 'Pending', APPROVED: 'Approved', REJECTED: 'Rejected' };
const findingStates = { Pending: 'Submitted', Approved: 'Accepted', Rejected: 'Rejected' };
// Shared by refused requests and by changes the worker stopped.
const rules = {
  asset_blocked: 'An asset rule on the Asset Interception page blocks changes to this resource.',
  model_review_blocked: 'The model review did not support this change. Reject it, or change the rule.',
  model_review_unavailable: 'A rule requires a model review, and it could not be completed.',
  policy_blocked: 'A rule on the Interception Rules page blocks this action.',
  read_only: 'System settings limit this deployment to read-only assessment.',
  region_unknown: 'A region rule applies, and OpenShield does not know the region of this resource.',
};
const conflicts = {
  ...rules,
  already_decided: 'Another reviewer already decided this request. The recorded decision is shown.',
  self_approval: 'You made or refreshed this request, so another reviewer must approve it.',
  stale_finding: 'The latest completed scan no longer reports this finding.',
  playbook_changed: 'The playbook changed after submission. Reject this request and submit the finding again.',
  no_playbook: 'This finding has no remediation playbook to review.',
  ambiguous: 'More than one proposal is shown. Choose the one you mean.',
  agent_disabled: 'This agent is disabled. Enable it on the Agent page or choose another.',
  changed: 'Someone else changed this first. The current version is shown.',
  model_not_configured: 'No model is configured. Add one on the LLM page and its credentials on the server.',
  not_provided: 'This deployment does not provide that option, or always applies this protection.',
  bot_unavailable: 'Telegram did not accept the connection. Check the token on the server.',
  notifications_off: 'Turn on this channel and the push master switch first.',
  storage_full: 'The workspace storage limit was reached. Remove something first.',
  unknown_agent: 'That agent no longer exists.',
  change_in_progress: 'An approved change is still in progress. Wait for it to finish.',
  none_displayed: 'None of the proposals shown can be approved any more.',
  not_available_in_this_state: 'The state changed, so this action is no longer available.',
  not_understood: 'That message does not approve a change. Say “fix it” to approve the proposal shown.',
  proposal_expired: 'This proposal expired. Collect the evidence again to get a new one.',
  proposal_mismatch: 'The proposal differs from the one shown. Reload and review it again.',
  proposal_replaced: 'A newer investigation result replaced this proposal.',
  request_key_reused: 'This request was already used for a different investigation.',
};

// `label` is used in messages; `core` sources are readable without a session on a public demo.
export const sources = [
  { key: 'scans', label: 'Scans', path: '/api/scans', core: true, read: options => api.getScans(options) },
  { key: 'findings', label: 'Findings', path: '/api/findings', core: true, read: options => api.getFindingsPage({}, options) },
  { key: 'resources', label: 'Assets', path: '/api/resources', core: true, read: options => api.getResources(options) },
  { key: 'accounts', label: 'Accounts', path: '/api/accounts', read: options => api.getAccounts({ ...options, account: '' }) },
  { key: 'worker', label: 'Worker status', path: '/api/worker', read: options => api.getWorker({ ...options, account: '' }) },
  { key: 'reviews', label: 'Approvals', path: '/api/reviews', read: options => api.getReviews({}, options) },
  { key: 'investigations', label: 'Investigations', path: '/api/investigations', read: options => api.getInvestigations(options) },
  { key: 'console', label: 'Workspace', path: '/api/console', read: options => api.getConsole({ ...options, account: '' }) },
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
    case 400: return 'Check the account and required fields.';
    default:
      if (error.status) return 'Request failed (HTTP ' + error.status + ').';
      return error.code === 'TIMEOUT' ? 'The OpenShield API did not answer in time.' : 'Unable to reach the OpenShield API.';
  }
}

export const accountRef = (provider, id) => id ? ((provider || 'azure') + ':' + id).toLowerCase() : '';
export const providerName = provider => providers[provider] || provider;
export const isActive = task => ['Queued', 'Running'].includes(task.status);

export function inventoryTarget(account, accounts) {
  const ref = account.trim().toLowerCase();
  return ref.startsWith('contabo:') || accounts.some(a => a.id === ref && a.inventoryMode);
}

export function coverageFacts(coverage) {
  if (!coverage) return [];
  const { servers, regions, excluded_regions: excluded, gaps } = coverage;
  const noInventory = coverage.inventory_status === 'unavailable' ? 'Inventory unavailable' : 'No inventory records';
  const facts = [
    ['Assets with a pass or fail', coverage.inventory ? coverage.directly_assessed + ' of ' + coverage.inventory : noInventory],
    ['Inventory only', coverage.inventory_only],
    ['Controls with a pass or fail', coverage.controls_with_decisions + ' of ' + coverage.controls_selected],
  ];
  if (coverage.server_inventory_incomplete) facts.push(['Server inventory', 'Incomplete']);
  if (servers?.discovered) {
    facts.push(['Servers with findings', servers.with_findings + ' of ' + servers.discovered]);
    if (servers.patch_evidence) facts.push(['Servers with patch evidence', (servers.patch_evidence.reported || 0) + ' of ' + servers.discovered]);
  }
  if (regions) facts.push(['Scanned regions', regions.join(', ') || 'None verified']);
  if (excluded?.length) facts.push(['Excluded regions', excluded.join(', ')]);
  if (coverage.read_time) facts.push(['Inventory timestamp', coverage.read_time]);
  if (coverage.max_snapshot_age_days) facts.push(['Maximum snapshot age in days', coverage.max_snapshot_age_days]);
  if (coverage.min_snapshot_valid_days) facts.push(['Minimum remaining snapshot life in days', coverage.min_snapshot_valid_days]);
  for (const [reason, count] of Object.entries(gaps || {})) {
    facts.push(['Gap · ' + reason.toLowerCase().replaceAll('_', ' '), count]);
  }
  if (coverage.score_withheld) facts.push(['Score', 'Withheld due to missing evidence or inventory-only assets']);
  return facts;
}

export function liveTask(scan) {
  const id = String(scan.scan_id);
  const provider = providerName(scan.provider || 'azure');
  const outcomes = scan.compliance_mapping_snapshot?._scan_rule_outcomes;
  return {
    id, name: 'Scan ' + id.slice(0, 8), started: scan.started_at, account: accountRef(scan.provider, scan.subscription_id),
    status: scanStates[scan.status] || 'Unknown', category: 'Cloud scan',
    description: provider + (outcomes?.coverage ? ' inventory assessment'
      : { Azure: ' subscription assessment', AWS: ' account assessment', GCP: ' project assessment' }[provider] || ' collection'), goals: [],
    total: ['completed', 'incomplete'].includes(scan.status) ? scan.total_findings : null,
    completed: scan.completed_at, error: scan.error_message,
    attack: scan.attack_report || null,
    failedRules: outcomes?.failed_rule_ids || [],
    coverage: outcomes?.coverage,
  };
}

const runStates = {
  queued: 'Queued', running: 'Running', paused: 'Paused', completed: 'Completed', stopped: 'Stopped', cancelled: 'Cancelled',
};
const issues = { open: 'Open issue', closed: 'Verified fixed', none: 'No issue found', unknown: 'Not determined' };

export function liveRun(row) {
  const container = row.resource_id.split(/[/:]/).at(-1);
  const waiting = row.status === 'completed' && Boolean(row.current_proposal_id) && !row.action_status;
  return {
    id: String(row.run_id), name: 'Investigate ' + container, started: row.created_at,
    account: accountRef(row.provider, row.subscription_id), status: runStates[row.status] || 'Unknown',
    tone: { stopped: 'failed', cancelled: 'low' }[row.status], category: 'Investigation', description: row.goal,
    link: '/function/tasks/detail?run=' + encodeURIComponent(row.run_id), waiting,
    outcome: issues[row.issue] || issues.unknown,
    total: ['Queued', 'Running', 'Paused'].includes(runStates[row.status])
      ? row.steps_finished + ' of ' + row.steps_total + ' steps' : (issues[row.issue] || issues.unknown) + (waiting ? ', proposal ready' : ''),
  };
}

// The server applies the same rule. Anything else goes to the agent as a question.
export const isFixRequest = text => /^((yes|ok|okay|please) ){0,2}(fix it|fix this|apply it|apply this|apply the fix|apply this fix)( please)?$/
  .test(text.toLowerCase().replace(/[^\p{L}\p{N}_\s]/gu, ' ').trim().replace(/\s+/g, ' '));

const codes = {
  ...rules,
  account_not_authorized: 'This deployment is no longer authorized for the account.',
  scan_in_progress: 'A scan without an attack test is already running for this account. Wait until it finishes.',
  inconclusive: 'The provider did not report a recognised access level.',
  internal_error: 'The step failed on the server. See the worker log.',
  model_call_limit: 'The model used all its calls without an answer. The checks are complete.',
  model_no_answer: 'The model returned no answer. The checks are complete.',
  model_not_configured: 'The model profile is no longer configured. The checks are complete.',
  model_unavailable: 'The model could not be reached. The checks are complete.',
  no_model_selected: 'No model was selected.',
  not_found: 'This container, bucket or account does not exist.',
  nothing_to_change: 'The check found nothing to fix.',
  permission_denied: 'The provider refused access. Give the OpenShield identity the required role, then try again.',
  proposal_expired: 'The proposal expired before it was applied. Collect the evidence again.',
  proposal_mismatch: 'The stored proposal does not match what was approved.',
  provider_unavailable: 'The provider did not respond after repeated attempts. Try again later.',
  rate_limited: 'The provider limited the request rate. Try again later.',
  retry_limit: 'The step used all its attempts.',
  still_public: 'A fresh check still shows anonymous access. The issue stays open.',
  time_limit: 'The time limit was reached.',
  unsupported: 'This provider or resource does not support the check.',
};
export const codeText = code => code ? codes[code] || code.replaceAll('_', ' ') : '';

const steps = {
  storage_account: 'Storage account settings', container: 'Container settings', access_logging: 'Read logging',
  check: 'Anonymous access check', proposal: 'Proposal', analysis: 'Model analysis',
  read_storage_account: 'Storage account settings', read_container: 'Container settings', read_blob_access_logging: 'Read logging',
};
export const stepText = step => steps[step] || step;

const actions = {
  approved: ['Approved', 'Run the command, then check the result here. The issue stays open until then.'],
  verification_pending: ['Verification pending', 'The original check has no conclusive result yet. The issue stays open.'],
  verified: ['Verified fixed', 'A fresh read shows the container is private, and the original check passes.'],
  failed: ['Not fixed', ''], blocked: ['Blocked', ''], rejected: ['Rejected', ''],
};

// A short state and what it means for the person reading it.
export function actionText(proposal) {
  if (!proposal.action_status) {
    return proposal.expired && proposal.current ? ['Expired', codes.proposal_expired] : [proposal.current ? 'Waiting for a decision' : 'Replaced', ''];
  }
  const [label, text] = actions[proposal.action_status];
  return [label, [text, codeText(proposal.reason)].filter(Boolean).join(' ')];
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
    inventoryMode: Boolean(row.inventory_mode),
    scanId: row.latest_scan_id, error: row.latest_error, synced: row.last_completed_at,
  };
}

function liveEvent(row) {
  const subject = row.type === 'Scan' ? 'Scan ' + row.scan_id.slice(0, 8)
    : row.type === 'Investigation' ? 'Investigation ' + row.run_id.slice(0, 8) : 'Review of finding ' + row.finding_id;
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
    case 'investigations': return { runs: value.map(liveRun) };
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
