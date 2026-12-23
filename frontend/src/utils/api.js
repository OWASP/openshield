// ─────────────────────────────────────────────────────────────────────────────
// OpenShield API Service Layer
//
// All data comes from the Flask backend. No mock fallbacks.
// The backend always has data — either seeded or from a real scan.
// ─────────────────────────────────────────────────────────────────────────────

import { normalizeRisk, normalizeSeverity } from './severity.js';

const configuredBase = import.meta.env.VITE_API_URL
  || (import.meta.env.DEV ? 'http://localhost:5000' : 'https://openshield-api.onrender.com');
// "same-origin" is the self-hosted build: the API serves this page.
export const API_BASE = configuredBase === 'same-origin' ? window.location.origin : configuredBase;

// Bearer tokens live in memory only, for the life of the page (issue #294).
// They are never baked into the bundle as a Vite build-time variable and never
// persisted to localStorage, where any script on the page or a later user of a
// shared browser could recover them. A sign-in flow supplies the token through
// api.setToken; without one, requests are sent unauthenticated.
const LEGACY_TOKEN_KEY = 'jwt_token';
let sessionToken = null;
try {
  // Purge a bearer token persisted by earlier dashboard builds.
  localStorage.removeItem(LEGACY_TOKEN_KEY);
} catch {
  // Storage can be unavailable (privacy mode, sandboxed frames); nothing to purge.
}

export const getToken = () => sessionToken;
const setToken = (tok) => { sessionToken = typeof tok === 'string' && tok ? tok : null; };
const clearToken = () => { sessionToken = null; };

// ── Core fetch ─────────────────────────────────────────────────────────────
export const DEFAULT_REQUEST_TIMEOUT_MS = 30000;

export class ApiRequestError extends Error {
  constructor(message, { code, cause } = {}) {
    super(message, cause === undefined ? undefined : { cause });
    this.name = 'ApiRequestError';
    this.code = code;
  }
}

export class ApiTimeoutError extends ApiRequestError {
  constructor(timeoutMs, cause) {
    super(`API request timed out after ${timeoutMs}ms`, { code: 'TIMEOUT', cause });
    this.name = 'ApiTimeoutError';
    this.timeoutMs = timeoutMs;
  }
}

export class ApiCancellationError extends ApiRequestError {
  constructor(cause) {
    super('API request was cancelled', { code: 'CANCELLED', cause });
    this.name = 'ApiCancellationError';
  }
}

export class ApiHttpError extends ApiRequestError {
  constructor(response, body = null) {
    super(`API ${response.status} ${response.statusText}`, { code: 'HTTP_ERROR' });
    this.name = 'ApiHttpError';
    this.status = response.status;
    this.statusText = response.statusText;
    // Conflict responses say which rule refused the request.
    this.reason = body?.code ?? null;
  }
}

export class ApiNetworkError extends ApiRequestError {
  constructor(cause) {
    super('API request failed due to a network error', { code: 'NETWORK_ERROR', cause });
    this.name = 'ApiNetworkError';
  }
}

function isOptionalDataError(err) {
  return err instanceof ApiHttpError
    || err instanceof ApiNetworkError
    || err instanceof ApiTimeoutError;
}

// An `account` option ("azure:<id>") limits a read to one cloud account.
export async function apiFetch(path, options = {}) {
  const {
    account,
    timeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
    signal: callerSignal,
    headers,
    ...fetchOptions
  } = options;
  const controller = new AbortController();
  let abortSource = null;
  let responseReceived = false;
  let timeoutId;

  const abortFromCaller = () => {
    if (abortSource === null) abortSource = 'caller';
    if (!controller.signal.aborted) controller.abort();
  };

  if (callerSignal?.aborted) {
    abortFromCaller();
  } else {
    callerSignal?.addEventListener('abort', abortFromCaller, { once: true });
  }

  if (timeoutMs != null) {
    if (!Number.isFinite(timeoutMs) || timeoutMs < 0) {
      callerSignal?.removeEventListener('abort', abortFromCaller);
      throw new TypeError('timeoutMs must be a non-negative finite number or null');
    }
    timeoutId = setTimeout(() => {
      if (abortSource === null) abortSource = 'timeout';
      if (!controller.signal.aborted) controller.abort();
    }, timeoutMs);
  }

  try {
    const token = getToken();
    const query = account ? `${path.includes('?') ? '&' : '?'}account=${encodeURIComponent(account)}` : '';
    const res = await fetch(`${API_BASE}/api${path}${query}`, {
      ...fetchOptions,
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(headers || {}),
      },
    });
    responseReceived = true;
    if (!res.ok) throw new ApiHttpError(res, await res.json().catch(() => null));
    return await res.json();
  } catch (err) {
    if (abortSource === 'timeout') throw new ApiTimeoutError(timeoutMs, err);
    if (abortSource === 'caller') throw new ApiCancellationError(err);
    if (err instanceof ApiRequestError) throw err;
    if (!responseReceived) throw new ApiNetworkError(err);
    throw err;
  } finally {
    if (timeoutId !== undefined) clearTimeout(timeoutId);
    callerSignal?.removeEventListener('abort', abortFromCaller);
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// Normalisers — map backend snake_case → component props
// ─────────────────────────────────────────────────────────────────────────────

function normalizeScore(raw) {
  // score stays null (never coerced to 0) when the backend reports
  // NO_SCAN_DATA - a missing score and a genuinely evaluated 0 are different
  // facts, and collapsing them would render "no evidence yet" as "confirmed
  // worst possible posture", the same false-negative gap fixed on the
  // backend for get_score()/get_compliance_score() (issue #302).
  if (typeof raw === 'number') return { status: 'OK', score: raw, max_score: 100 };
  return {
    status:    raw.status ?? 'OK',
    score:     raw.score ?? null,
    max_score: raw.max_score ?? 100,
  };
}

function normalizeFinding(f) {
  return {
    id:               f.id,
    provider:         f.provider || 'azure',
    subscriptionId:   f.subscription_id ?? f.subscriptionId ?? (f.resource_id || f.resourceId)?.split('/')?.[2],
    scanId:           f.scan_id ?? f.scanId,
    status:           f.state ?? f.status,
    ruleId:           f.rule_id          || f.ruleId,
    ruleName:         f.rule_name        || f.ruleName,
    severity:         normalizeSeverity(f.severity),
    category:         f.category,
    resourceName:     f.resource_name    || f.resourceName,
    resourceGroup:    (f.resource_id || f.resourceId)?.split('/')?.[4] ?? f.resourceGroup ?? '',
    resourceId:       f.resource_id      || f.resourceId,
    resourceType:     f.resource_type    || f.resourceType,
    description:      f.description,
    remediation:      f.remediation,
    detectedAt:       f.detected_at      || f.detectedAt,
    cveReferences:    f.cve_references   || f.cveReferences   || [],
    cvssScore:        f.cvss_score       ?? f.cvssScore        ?? null,
    exploitAvailable: f.exploit_available ?? f.exploitAvailable ?? false,
    frameworks:       f.frameworks       || {},
    // Playbook steps fetched separately via getPlaybook(id)
    portalSteps:      [],
    cliCommands:      [],
    validationSteps:  [],
    references:       [],
  };
}

function normalizeResource(r) {
  return {
    id:            r.id,
    name:          r.name,
    type:          r.type,
    category:      r.category,
    resourceGroup: r.resource_group  || r.resourceGroup,
    provider:      r.provider || 'azure',
    subscription:  r.subscription_id || r.subscription,
    location:      r.location,
    risk:          normalizeRisk(r.risk_level || r.risk),
    findingCount:  r.finding_count   || r.findingCount || 0,
    discoveredAt:  r.discovered_at   || r.discoveredAt,
    config:        r.config          || {},
  };
}

function normalizeResourcesResponse(data) {
  const s = data.summary || {};
  const byRiskLevel = {};
  Object.entries(s.by_risk_level || s.byRiskLevel || {}).forEach(([risk, count]) => {
    const canonical = normalizeRisk(risk);
    byRiskLevel[canonical] = (byRiskLevel[canonical] || 0) + count;
  });
  return {
    summary: {
      total:       s.total,
      byCategory:  s.by_category   || s.byCategory  || {},
      byRiskLevel,
      lastScanAt:  s.last_scan_at   || s.lastScanAt,
    },
    resources: (data.resources || []).map(normalizeResource),
  };
}

function normalizeScans(data) {
  const scans = Array.isArray(data) ? data : (data.scans || []);
  return { count: scans.length, scans };
}

function normalizePrioritizationResponse(data) {
  return {
    matrix: (data.matrix || []).map((m) => ({
      id:                m.id,
      ruleId:            m.rule_id            || m.ruleId,
      name:              m.name,
      risk:              m.risk,
      effort:            m.effort,
      category:          m.category,
      severity:          normalizeSeverity(m.severity),
      affectedResources: m.affected_resources || m.affectedResources,
      resource:          m.resource,
    })),
    rankings: (data.rankings || []).map((r) => ({
      rank:     r.rank,
      ruleId:   r.rule_id   || r.ruleId,
      name:     r.name,
      score:    r.score,
      severity: normalizeSeverity(r.severity),
      category: r.category,
      effort:   r.effort,
      impact:   r.impact,
      resource: r.resource,
    })),
    actionItems: (data.action_items || data.actionItems || []).map((a) => ({
      id:       a.id,
      action:   a.action,
      impact:   a.impact,
      effort:   a.effort,
      eta:      a.eta,
      ruleId:   a.rule_id || a.ruleId,
      resource: a.resource,
    })),
    summary: data.summary,
  };
}

function normalizeDriftEvent(e) {
  return {
    id:            e.id,
    findingId:     e.finding_id    ?? e.findingId,
    type:          e.type,
    severity:      normalizeSeverity(e.severity),
    ruleId:        e.rule_id       || e.ruleId,
    ruleName:      e.rule_name     || e.ruleName,
    resourceName:  e.resource_name || e.resourceName,
    resourceType:  e.resource_type || e.resourceType,
    resourceGroup: e.resource_group || e.resourceGroup,
    field:         e.field,
    oldValue:      e.old_value     ?? e.oldValue,
    newValue:      e.new_value     ?? e.newValue,
    changedBy:     e.changed_by    || e.changedBy,
    changedAt:     e.changed_at    || e.changedAt,
    detectedAt:    e.detected_at   || e.detectedAt,
    ruleViolated:  e.rule_violated ?? e.ruleViolated,
  };
}

function normalizeDriftResponse(data) {
  const s = data.summary || {};
  return {
    summary: {
      total:       s.total,
      added:       s.added,
      removed:     s.removed,
      modified:    s.modified,
      lastChecked: s.last_checked || s.lastChecked,
    },
    events: (data.events || []).map(normalizeDriftEvent),
  };
}

function normalizePlaybook(p) {
  return {
    portalSteps:     p.portal_steps     || p.portalSteps     || [],
    cliCommands:     p.cli_commands     || p.cliCommands     || [],
    validationSteps: p.validation_steps || p.validationSteps || [],
    references:      p.references       || [],
  };
}

function normalizeComplianceFramework(data, id, color) {
  return {
    id,
    name:    data.framework,
    version: data.version,
    // status distinguishes why score can be null: NO_SCAN_DATA (no
    // completed scan exists yet - no evidence at all) vs
    // NO_IN_SCOPE_CONTROLS (a scan exists, but every mapped control is
    // excluded from the denominator, so there's nothing to score) vs OK
    // (a genuinely evaluated percentage). Never coerced to 0 - that would
    // render "no evidence" as a confirmed 0% failing score.
    status:        data.status ?? 'OK',
    score:         data.score_percent ?? null,
    totalControls: data.total_controls,
    passing:       data.passed,
    failing:       data.failed,
    reviewedControls: data.reviewed_controls,
    unreviewedControls: data.unreviewed_controls,
    excludedControls: data.excluded_controls,
    notApplicable: data.not_applicable ?? ((data.total_controls || 0) - (data.passed || 0) - (data.failed || 0)),
    organizationalControls: data.organizational,
    lastAssessed:  new Date().toISOString(),
    color,
  };
}

function normalizeComplianceControl(c, frameworkName) {
  return {
    id:        c.control_id,
    framework: frameworkName,
    name:      c.control_name,
    status:    c.status,
    reviewStatus: c.review_status,
    ruleId:    c.rule_id,
    severity:  normalizeSeverity(c.severity, { nullable: true }),
    category:  c.category  || 'General',
    resources: c.resources || 0,
  };
}

function buildComplianceFromFrameworks(cis, nist, iso, soc2) {
  const frameworks = [
    normalizeComplianceFramework(cis,  'cis',      '#3b82f6'),
    normalizeComplianceFramework(nist, 'nist',     '#8b5cf6'),
    normalizeComplianceFramework(iso,  'iso27001', '#10b981'),
    normalizeComplianceFramework(soc2, 'soc2',     '#f59e0b'),
  ];

  return {
    frameworks,
    controls: [
      ...(cis.controls  || []).map((c) => normalizeComplianceControl(c, cis.framework)),
      ...(nist.controls || []).map((c) => normalizeComplianceControl(c, nist.framework)),
      ...(iso.controls  || []).map((c) => normalizeComplianceControl(c, iso.framework)),
      ...(soc2.controls || []).map((c) => normalizeComplianceControl(c, soc2.framework)),
    ],
    // The API provides current assessments, not measured historical scores.
    trend: [],
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// Public API
// ─────────────────────────────────────────────────────────────────────────────
export const api = {

  getApiBase: () => API_BASE,

  // ── Connection test ────────────────────────────────────────────────────────
  testConnection: async () => {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 5000);
    try {
      const res = await fetch(`${API_BASE}/health`, { signal: ctrl.signal });
      clearTimeout(t); return res.ok;
    } catch { clearTimeout(t); return false; }
  },

  // ── Health ─────────────────────────────────────────────────────────────────
  health: async () => {
    try { const r = await fetch(`${API_BASE}/health`); return r.ok ? r.json() : null; }
    catch { return null; }
  },

  // ── Score  GET /api/score ──────────────────────────────────────────────────
  getScore: async (options = {}) => normalizeScore(await apiFetch('/score', options)),

  // ── CVE Summary  GET /api/score/cve-summary ───────────────────────────────
  getCVESummary: async (options = {}) => {
    try { return await apiFetch('/score/cve-summary', options); }
    catch (err) {
      if (isOptionalDataError(err)) return null;
      throw err;
    }
  },

  // ── Findings  GET /api/findings ────────────────────────────────────────────
  getFindings: async (filters = {}, options = {}) => (await api.getFindingsPage(filters, options)).findings,

  // `truncated` is true when the server left out findings beyond its page limit.
  getFindingsPage: async (filters = {}, options = {}) => {
    const params = new URLSearchParams(Object.entries(filters).filter(([, v]) => v != null && v !== ''));
    const data = await apiFetch(`/findings${params.toString() ? '?' + params : ''}`, options);
    return { findings: (data.findings || data).map(normalizeFinding), truncated: Boolean(data.truncated) };
  },

  // ── Single finding  GET /api/findings/:id ─────────────────────────────────
  getFinding: async (id, options = {}) => normalizeFinding(await apiFetch(`/findings/${id}`, options)),

  // ── Playbook  GET /api/findings/:id/playbook ───────────────────────────────
  getPlaybook: async (id, options = {}) => {
    try { return normalizePlaybook(await apiFetch(`/findings/${id}/playbook`, options)); }
    catch (err) {
      if (isOptionalDataError(err)) {
        return { portalSteps: [], cliCommands: [], validationSteps: [], references: [] };
      }
      throw err;
    }
  },

  // ── Resources (Discovery)  GET /api/resources ─────────────────────────────
  getResources: async (options = {}) => normalizeResourcesResponse(await apiFetch('/resources', options)),
  getResourceSummary: async (options = {}) => { const d = await api.getResources(options); return d.summary; },

  // ── Prioritization  GET /api/prioritization ────────────────────────────────
  getPrioritization: async (options = {}) => normalizePrioritizationResponse(await apiFetch('/prioritization', options)),
  getPriorityMatrix: async (options = {}) => { const d = await api.getPrioritization(options); return d.matrix; },
  getRiskRankings:   async (options = {}) => { const d = await api.getPrioritization(options); return d.rankings; },

  // ── Drift  GET /api/drift ──────────────────────────────────────────────────
  getDrift: async (options = {}) => normalizeDriftResponse(await apiFetch('/drift', options)),
  getDriftEvents: async (options = {}) => { const d = await api.getDrift(options); return d.events; },

  // ── Scans  GET /api/scans ──────────────────────────────────────────────────
  getScans: async (options = {}) => normalizeScans(await apiFetch('/scans', options)),
  clientReport: (plan, options = {}) => apiFetch('/scans/report', {
    ...options, account: '', method: 'POST', body: JSON.stringify(plan),
  }),

  // ── Trigger scan  POST /api/scans/trigger ─────────────────────────────────
  triggerScan: async (account, { attackTest = false, ...options } = {}) => apiFetch('/scans/trigger', {
    ...options,
    method: 'POST',
    body: JSON.stringify({
      ...(!account ? {} : account.includes(':') ? { account } : { subscription_id: account }),
      ...(attackTest ? { attack_test: true } : {}),
    }),
  }),

  // ── Single scan  GET /api/scans/:id (falls back to list) ──────────────────
  getScan: async (scanId, options = {}) => {
    try { return await apiFetch(`/scans/${scanId}`, options); }
    catch (err) {
      if (!(err instanceof ApiHttpError)) throw err;
      const data = await apiFetch('/scans', options);
      return normalizeScans(data).scans.find((s) => s.scan_id === scanId) ?? null;
    }
  },

  // ── Compliance  GET /api/compliance/<framework> ────────────────────────────
  getComplianceCIS:      async (options = {}) => apiFetch('/compliance/cis', options),
  getComplianceNIST:     async (options = {}) => apiFetch('/compliance/nist', options),
  getComplianceISO27001: async (options = {}) => apiFetch('/compliance/iso27001', options),
  getComplianceSOC2:     async (options = {}) => apiFetch('/compliance/soc2', options),

  getCompliance: async (options = {}) => {
    const [cis, nist, iso, soc2] = await Promise.all([
      apiFetch('/compliance/cis', options),
      apiFetch('/compliance/nist', options),
      apiFetch('/compliance/iso27001', options),
      apiFetch('/compliance/soc2', options),
    ]);
    return buildComplianceFromFrameworks(cis, nist, iso, soc2);
  },
  getFrameworks: async (options = {}) => { const d = await api.getCompliance(options); return d.frameworks; },

  // ── Accounts, worker and stored activity (sign-in required) ────────────────
  getAccounts: async (options = {}) => apiFetch('/accounts', options),
  getWorker:   async (options = {}) => apiFetch('/worker', options),
  getActivity: async (options = {}) => (await apiFetch('/activity', options)).events,

  // ── Console workspace ──────────────────────────────────────────────────────
  getConsole: async ({ revision, ...options } = {}) =>
    apiFetch('/console' + (revision ? '?revision=' + encodeURIComponent(revision) : ''), options),
  getConsoleFile: async id => (await apiFetch('/console/files/' + encodeURIComponent(id))).text,
  saveConsoleItem: async (collection, id, item, version) => (await apiFetch(
    '/console/' + collection + '/' + encodeURIComponent(id), { method: 'PUT', body: JSON.stringify({ item, version }) })).version,
  deleteConsoleItem: async (collection, id, version) =>
    apiFetch('/console/' + collection + '/' + encodeURIComponent(id) + '?version=' + version, { method: 'DELETE' }),
  saveConsolePreferences: async patch => apiFetch('/console-preferences', { method: 'PATCH', body: JSON.stringify(patch) }),
  getConsoleServers: async (fresh, options) => (await apiFetch('/console-servers' + (fresh ? '?fresh=1' : ''), options)).servers,
  testConsoleChannel: async id => apiFetch('/console-channels/' + encodeURIComponent(id) + '/test', { method: 'POST' }),
  testConsoleBot: async () => (await apiFetch('/console-bot/test', { method: 'POST' })).name,
  saveConsoleSettings: async patch => apiFetch('/console-settings', { method: 'PATCH', body: JSON.stringify(patch) }),

  // ── Finding reviews ────────────────────────────────────────────────────────
  getReviews: async (filters = {}, options = {}) => {
    const params = new URLSearchParams(Object.entries(filters).filter(([, v]) => v != null && v !== ''));
    return apiFetch(`/reviews${params.toString() ? '?' + params : ''}`, options);
  },
  getReview: async (id, options = {}) => apiFetch(`/reviews/${encodeURIComponent(id)}`, options),
  submitReview: async (findingId, note, options = {}) => apiFetch(`/findings/${findingId}/reviews`, {
    ...options, method: 'POST', body: JSON.stringify(note ? { note } : {}),
  }),
  decideReview: async (id, decision, note, options = {}) => apiFetch(`/reviews/${encodeURIComponent(id)}/decision`, {
    ...options, method: 'POST', body: JSON.stringify({ decision, note }),
  }),

  // ── Investigations and change proposals ────────────────────────────────────
  getModelProfiles: async (options = {}) => (await apiFetch('/model-profiles', options)).profiles,
  getInvestigations: async (options = {}) => (await apiFetch('/investigations', options)).investigations,
  getInvestigation: async (id, options = {}) => apiFetch(`/investigations/${encodeURIComponent(id)}`, options),
  createInvestigation: async (body, options = {}) => apiFetch('/investigations', {
    ...options, method: 'POST', body: JSON.stringify(body),
  }),
  controlInvestigation: async (id, command, options = {}) => apiFetch(`/investigations/${encodeURIComponent(id)}/${command}`, {
    ...options, method: 'POST', body: '{}',
  }),
  getOpenProposals: async (options = {}) => (await apiFetch('/proposals', options)).proposals,
  // The hash ties the decision to the version that was on screen.
  decideProposal: async (proposal, decision, note, options = {}) => apiFetch(`/proposals/${proposal.proposal_id}/decision`, {
    ...options, method: 'POST', body: JSON.stringify({ decision, note, content_sha256: proposal.content_sha256 }),
  }),
  fixDisplayed: async (message, proposals, options = {}) => apiFetch('/proposals/fix', {
    ...options, method: 'POST', body: JSON.stringify({
      message, displayed: proposals.map(({ proposal_id, content_sha256 }) => ({ proposal_id, content_sha256 })),
    }),
  }),
  checkProposal: async (id, options = {}) => apiFetch(`/proposals/${id}/check`, { ...options, method: 'POST', body: '{}' }),

  // ── In-memory bearer token helpers ─────────────────────────────────────────
  setToken,
  getToken,
  clearToken,
};

export default api;
