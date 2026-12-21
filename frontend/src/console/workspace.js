import { createContext, useContext, useEffect, useState } from 'react';
import { api } from '../utils/api';
import { emptyWorkspace, tools } from './catalog';
import { createPreview } from './preview';

export const WorkspaceContext = createContext(null);
export const useWorkspace = () => useContext(WorkspaceContext);

const sampleKey = 'openshield.console.preview.v1';

function initialData(preview) {
  if (!preview) {
    // The deployed agent schema exposes six operations. Other draft tools
    // belong only to the interactive sample workspace.
    return {
      ...emptyWorkspace(),
      agents: [],
      tools: tools.slice(0, 6).map(tool => ({
        ...tool, bindings: [], name: tool.id === 'scan' ? 'scan_subscription' : tool.name,
      })),
    };
  }
  try {
    const stored = JSON.parse(sessionStorage.getItem(sampleKey));
    if (stored && Array.isArray(stored.tasks)) return { ...createPreview(), ...stored };
  } catch {
    // A private browsing session may deny storage.
  }
  return createPreview();
}

export function errorText(error) {
  switch (error.status) {
    case 401: return 'Sign in with an OpenShield access token to read this workspace.';
    case 403: return 'The current account cannot access this operation.';
    case 429: return 'Request limit reached. Try again later.';
    case 503: return 'Service unavailable. Check the server configuration.';
    case 400: return 'Check the subscription and required fields.';
    default: return error.status ? 'Request failed (HTTP ' + error.status + ').' : 'Unable to reach the OpenShield API.';
  }
}

function liveTask(scan) {
  const id = String(scan.scan_id);
  const state = scan.status || 'unknown';
  return {
    id, name: 'Scan ' + id.slice(0, 8), started: scan.started_at, account: scan.subscription_id,
    status: state.charAt(0).toUpperCase() + state.slice(1), category: 'Cloud scan',
    description: 'Azure subscription assessment', goals: [], total: scan.total_findings,
    completed: scan.completed_at,
  };
}

export function liveFinding(row) {
  return {
    ...row, id: String(row.id), scanId: row.scanId ? String(row.scanId) : '',
    account: row.resourceId?.split('/')[2], status: row.status || 'Detected',
    verification: 'Unverified', report: 'Available',
  };
}

function fromApi({ scans }, findings, { resources }) {
  const tasks = scans.map(liveTask);
  const assets = resources.map(asset => ({ ...asset, account: asset.subscription }));
  const records = findings.map(liveFinding);
  const ids = new Set([...tasks, ...assets, ...records].map(row => row.account).filter(Boolean));
  const accounts = [...ids].map(id => ({ id, name: id, provider: 'Azure' }));
  return { tasks, assets, findings: records, accounts };
}

function scoped(data, account) {
  if (!account) return data;
  const selected = { ...data };
  for (const key of ['tasks', 'findings', 'assets', 'calls', 'traffic', 'activity', 'usage', 'approvals', 'recordings', 'conversations']) {
    selected[key] = data[key].filter(row => row.account === account);
  }
  return selected;
}

export function useConsoleData(preview) {
  const [data, setData] = useState(() => initialData(preview));
  const [scope, setScope] = useState('');
  const [refreshId, setRefreshId] = useState(0);
  const [status, setStatus] = useState(preview ? 'Preview' : 'Connecting');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const [storageError, setStorageError] = useState(false);
  const [lastUpdate, setLastUpdate] = useState(null);

  useEffect(() => {
    if (!notice) return;
    const timer = setTimeout(() => setNotice(''), 3200);
    return () => clearTimeout(timer);
  }, [notice]);

  useEffect(() => {
    if (!preview) return;
    try {
      // User-supplied messages and uploaded text only live in this tab's memory.
      const snapshot = { ...data };
      delete snapshot.conversations;
      delete snapshot.files;
      sessionStorage.setItem(sampleKey, JSON.stringify(snapshot));
    } catch {
      queueMicrotask(() => setStorageError(true));
    }
  }, [data, preview]);

  const interval = data.settings.interval;
  useEffect(() => {
    if (preview) return;
    const controller = new AbortController();
    const options = { signal: controller.signal, timeoutMs: 12000 };
    let timer;
    async function load() {
      const started = performance.now();
      const requests = [
        ['/api/scans', api.getScans(options)],
        ['/api/findings', api.getFindings({}, options)],
        ['/api/resources', api.getResources(options)],
      ];
      const results = await Promise.allSettled(requests.map(([, request]) => request));
      if (controller.signal.aborted) return;
      const time = new Date().toISOString();
      const events = results.map((result, index) => ({
        id: crypto.randomUUID(), time, method: 'GET', path: requests[index][0],
        duration: Math.round(performance.now() - started),
        code: result.status === 'fulfilled' ? 200 : result.reason.status || 'Offline',
        status: result.status === 'fulfilled' ? 'Success' : 'Failed',
      }));
      const failure = results.find(result => result.status === 'rejected');
      const snapshot = failure ? null : fromApi(...results.map(result => result.value));
      const unauthorized = [401, 403].includes(failure?.reason.status);
      setData(previous => {
        const current = unauthorized ? initialData(false) : previous;
        const activity = events.map(event => ({
          ...event, message: event.method + ' ' + event.path + ' · ' + event.code,
          type: 'API', level: event.status === 'Success' ? 'Info' : 'Error',
        }));
        return {
          ...current, ...snapshot,
          activity: [...activity, ...current.activity].slice(0, 500),
          traffic: current.settings.capture ? [...events, ...current.traffic].slice(0, 500) : current.traffic,
        };
      });
      setStatus(failure ? (unauthorized ? 'Access required' : 'Offline') : 'Connected');
      setError(failure ? errorText(failure.reason) : '');
      if (!failure || unauthorized) setLastUpdate(failure ? null : time);
      if (interval && !unauthorized) timer = setTimeout(load, interval * 1000);
    }
    load();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [preview, interval, refreshId]);

  function refresh() {
    if (preview) {
      setNotice('Sample workspace refreshed');
      setLastUpdate(new Date().toISOString());
    } else {
      setStatus('Connecting');
      setRefreshId(value => value + 1);
    }
  }

  function changeSession(token) {
    api.setToken(token);
    setScope('');
    setData(initialData(false));
    setLastUpdate(null);
    setError('');
    refresh();
  }

  function update(change, message, task) {
    const event = message && {
      id: crypto.randomUUID(), time: new Date().toISOString(), type: 'Console', level: 'Info',
      account: task?.account || scope, task: task?.id, message,
    };
    setData(current => {
      const next = change(current);
      if (!event) return next;
      return { ...next, activity: [event, ...next.activity].slice(0, 500) };
    });
    if (message) setNotice(message);
  }

  function save(collection, item, message) {
    const value = { ...item, id: item.id || crypto.randomUUID() };
    update(current => {
      const rows = current[collection];
      const exists = rows.some(row => row.id === value.id);
      return { ...current, [collection]: exists ? rows.map(row => row.id === value.id ? value : row) : [value, ...rows] };
    }, message, collection === 'tasks' ? value : null);
    return value.id;
  }

  function settings(patch, message) {
    update(current => ({ ...current, settings: { ...current.settings, ...patch } }), message);
  }

  return {
    data: scoped(data, scope), scope, setScope, preview, status, error, lastUpdate,
    notice, notify: setNotice, storageError, changeSession, refresh, update, save, settings,
  };
}
