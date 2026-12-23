import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../utils/api';
import { emptyWorkspace, tools } from './catalog';
import { accountsFrom, assessedAccount, errorText, isActive, snapshot, sources, withReview } from './live';
import { createPreview } from './preview';
import { changes, readConsole } from './sync';

export const WorkspaceContext = createContext(null);
export const useWorkspace = () => useContext(WorkspaceContext);

const sampleKey = 'openshield.console.preview.v1';
const scopeKey = 'openshield.console.scope';

function savedScope(preview) {
  try {
    return (!preview && sessionStorage.getItem(scopeKey)) || '';
  } catch {
    return '';
  }
}

function initialData(preview) {
  if (!preview) {
    // The deployed agent schema exposes six operations. Other draft tools
    // belong only to the interactive sample workspace.
    return {
      ...emptyWorkspace(),
      agents: [], events: [], runs: [], session: null, worker: null, connected: {}, selfApproval: false, truncated: false,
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

function liveView(data) {
  const reviews = new Map();
  for (const review of data.approvals) if (!reviews.has(review.finding)) reviews.set(review.finding, review);
  return {
    ...data,
    accounts: data.session ? data.accounts : accountsFrom(data),
    findings: data.findings.map(finding => withReview(finding, reviews.get(finding.id))),
    traffic: data.serverTraffic?.length ? data.serverTraffic : data.traffic,
    activity: [...data.events, ...(data.edits || []), ...data.activity].sort((a, b) => Date.parse(b.time) - Date.parse(a.time)),
  };
}

function scoped(data, account) {
  if (!account) return data;
  const selected = { ...data };
  for (const key of ['tasks', 'runs', 'findings', 'assets', 'calls', 'traffic', 'activity', 'usage', 'approvals', 'recordings', 'conversations']) {
    // A request to the server itself belongs to no environment.
    if (data[key]) selected[key] = data[key].filter(row => row.account === account || (key === 'traffic' && !row.account));
  }
  return selected;
}

export function useConsoleData(preview) {
  const [data, showData] = useState(() => initialData(preview));
  // The newest state, readable outside a render so a change can be compared with what it replaced.
  const latest = useRef(data);
  const setData = useCallback(change => {
    latest.current = typeof change === 'function' ? change(latest.current) : change;
    showData(latest.current);
  }, []);
  const stored = useRef({ revision: '', versions: new Map(), queue: Promise.resolve(), writes: 0, session: 0 });
  const [scope, chooseScope] = useState(() => savedScope(preview));
  const [sessionId, setSessionId] = useState(0);
  const [updated, setUpdated] = useState({});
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

  const setScope = useCallback(account => {
    chooseScope(account);
    if (preview) return;
    try {
      sessionStorage.setItem(scopeKey, account);
    } catch {
      // The choice still applies until the page reloads.
    }
  }, [preview]);

  const interval = data.settings.interval;
  useEffect(() => {
    if (preview) return;
    const controller = new AbortController();
    const server = stored.current;
    const options = { signal: controller.signal, timeoutMs: 12000, account: scope };
    let timer;
    async function request(source) {
      const started = performance.now();
      const result = await source.read(options).then(value => ({ value }), failure => ({ failure }));
      return { ...source, ...result, duration: Math.round(performance.now() - started) };
    }
    async function load() {
      const signedIn = Boolean(api.getToken());
      await server.queue;
      const { writes } = server;
      options.revision = server.revision;
      // Without a session, one refused request answers for all of them.
      const first = signedIn ? null : await request(sources[0]);
      const refused = first?.failure?.status === 401;
      const results = refused ? sources.map(source => ({ ...first, ...source }))
        : await Promise.all(sources.map((source, index) => (index === 0 && first) || request(source)));
      if (controller.signal.aborted) return;
      const time = new Date().toISOString();
      const done = results.filter(result => !result.failure);
      const accounts = done.find(result => result.key === 'accounts')?.value.accounts;
      if (scope && accounts && !accounts.some(account => account.ref === scope)) {
        setScope('');
        setNotice('The saved environment is not available to this account. Showing all environments.');
        return;
      }
      // Anonymous readers of a public demo have no account, worker, review or activity records.
      const failed = results.filter(result => result.failure && (signedIn || result.core || result.failure.status !== 401));
      const core = failed.filter(result => result.core);
      const denied = core.length === sources.filter(source => source.core).length
        && core.every(result => [401, 403].includes(result.failure.status));
      const expired = signedIn && failed.some(result => result.failure.status === 401);
      const blocked = denied || expired;
      if (expired) api.clearToken();

      const traffic = (refused ? [first] : results).map(({ path, failure, duration }) => ({
        id: crypto.randomUUID(), time, method: 'GET', path, duration, account: scope,
        code: failure ? failure.status || 'Offline' : 200, status: failure ? 'Failed' : 'Success',
      }));
      const log = (message, level) => ({ id: crypto.randomUUID(), time, type: 'API', level, message, account: scope });
      const events = failed.length
        ? failed.map(({ label, failure }) => log(label + ' refresh failed. ' + errorText(failure), 'Error'))
        : [log('Workspace refreshed', 'Info')];
      const consoleResult = done.find(result => result.key === 'console');
      let saved = {};
      // A change made while this request was running is newer than its answer.
      if (consoleResult && !blocked && writes === server.writes) {
        const { state, versions } = readConsole(consoleResult.value);
        saved = state;
        if (versions) server.versions = versions;
        server.revision = consoleResult.value.revision;
      }
      if (blocked) server.revision = '';
      setData(previous => {
        const current = blocked ? initialData(false) : previous;
        return {
          ...current, ...(blocked ? {} : Object.assign({}, ...done.map(({ key, value }) => snapshot(key, value)), saved)),
          activity: [...events, ...current.activity].slice(0, 500),
          traffic: current.settings.capture ? [...traffic, ...current.traffic].slice(0, 500) : current.traffic,
        };
      });
      setUpdated(previous => blocked ? {} : { ...previous, ...Object.fromEntries(done.map(({ key }) => [key, time])) });
      if (blocked) setLastUpdate(null);
      else if (core.length < 3) setLastUpdate(time);

      if (expired) {
        setStatus('Session expired');
        setError('Your session expired or its token is no longer valid. Sign in again to continue.');
      } else if (failed.length) {
        setStatus(denied ? 'Access required' : core.length === 3 ? 'Offline' : 'Partial data');
        const names = failed.map(result => result.label).join(', ');
        setError(denied || core.length === 3 ? errorText(core[0].failure)
          : names + ' could not be refreshed. ' + errorText(failed[0].failure) + ' Other records are current.');
      } else {
        setStatus('Connected');
        setError('');
      }
      const scans = done.find(result => result.key === 'scans');
      const runs = done.find(result => result.key === 'investigations');
      const active = (scans && snapshot('scans', scans.value).tasks.some(isActive))
        || (runs && snapshot('investigations', runs.value).runs.some(isActive));
      if (interval && !blocked) timer = setTimeout(load, (active ? Math.min(interval, 10) : interval) * 1000);
    }
    load();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [preview, interval, refreshId, scope, setScope, setData]);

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
    // Changes queued for the previous session must not be sent as the new one.
    stored.current = { revision: '', versions: new Map(), queue: Promise.resolve(), writes: 0, session: stored.current.session + 1 };
    if (!token) setScope('');
    setData(initialData(false));
    setUpdated({});
    setLastUpdate(null);
    setError('');
    setSessionId(value => value + 1);
    refresh();
  }

  function persist(list) {
    const server = stored.current;
    if (!list.length) return;
    server.writes += 1;
    server.queue = server.queue.then(async () => {
      for (const { collection, id, item, preferences, settings: patch } of list) {
        if (stored.current !== server) return;
        const key = collection + '/' + id;
        if (preferences) await api.saveConsolePreferences(preferences);
        else if (patch) await api.saveConsoleSettings(patch);
        else if (item) server.versions.set(key, await api.saveConsoleItem(collection, id, item, server.versions.get(key) || 0));
        else {
          await api.deleteConsoleItem(collection, id, server.versions.get(key) || 0);
          server.versions.delete(key);
        }
      }
    }).catch(failure => {
      if (stored.current !== server) return;
      // Show what is stored, not the change that was refused.
      server.revision = '';
      setNotice('Not saved. ' + errorText(failure));
      setRefreshId(value => value + 1);
    });
  }

  function update(change, message, task) {
    const event = message && {
      id: crypto.randomUUID(), time: new Date().toISOString(), type: 'Console', level: 'Info',
      account: task?.account || scope, task: task?.id, message,
    };
    const before = latest.current;
    const next = change(before);
    setData(event ? { ...next, activity: [event, ...next.activity].slice(0, 500) } : next);
    if (!preview && api.getToken()) persist(changes(before, next));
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

  const view = useMemo(() => scoped(preview ? data : liveView(data), scope), [data, preview, scope]);
  return {
    data: view, known: key => preview || Boolean(updated[key]), sessionId,
    assessed: preview ? null : assessedAccount(view.accounts, scope), scope, setScope, preview, status, error, lastUpdate,
    notice, notify: setNotice, storageError, changeSession, refresh, update, save, settings,
  };
}
