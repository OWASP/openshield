// What the server stores for the console, and how one change to the workspace
// becomes requests. Pages keep changing plain state; `update` calls `changes`.
export const collections = [
  'agents', 'profiles', 'servers', 'skills', 'tools', 'policies', 'exclusions', 'channels', 'files', 'conversations',
];

// Each person has their own copy of these. Every other setting is shared.
const personal = ['interval', 'pageSize', 'sendKey'];

const same = (a, b) => a === b || JSON.stringify(a) === JSON.stringify(b);

export function changes(before, after) {
  const list = [];
  for (const collection of collections) {
    if (before[collection] === after[collection]) continue;
    const old = new Map(before[collection].map(row => [row.id, row]));
    for (const { id, ...item } of after[collection]) {
      const previous = old.get(id);
      old.delete(id);
      if (!previous || !same(previous, { id, ...item })) list.push({ collection, id, item });
    }
    for (const id of old.keys()) list.push({ collection, id, item: null });
  }
  const settings = Object.fromEntries(Object.entries(after.settings).filter(([key, value]) => !same(value, before.settings[key])));
  // Failover follows the order on the page, which no single profile records.
  const order = after.profiles.map(row => row.id);
  const kept = before.profiles.map(row => row.id).filter(id => order.includes(id));
  if (!same(kept, order.filter(id => kept.includes(id)))) settings.poolOrder = order;
  const own = Object.fromEntries(Object.entries(settings).filter(([key]) => personal.includes(key)));
  for (const key of personal) delete settings[key];
  if (Object.keys(own).length) list.push({ preferences: own });
  if (Object.keys(settings).length) list.push({ settings });
  return list;
}

const labels = { settings: 'Settings', servers: 'MCP servers', exclusions: 'Asset rules', policies: 'Interception rules' };

// Turn the server's copy into workspace state, and keep versions apart from it.
export function readConsole(value) {
  const { calls, recordings, deliveries, traffic, changes: edits } = value.records;
  const state = {
    calls, recordings, deliveries, serverTraffic: traffic,
    edits: edits.map(row => ({
      id: row.id, time: row.time, type: 'Configuration', level: 'Info', account: '',
      message: (labels[row.collection] || row.collection[0].toUpperCase() + row.collection.slice(1)) + ' ' + row.action
        + ' by ' + row.actor + ' · ' + [row.item].flat().join(', '),
    })),
  };
  if (!value.items) return { state, versions: null };
  const versions = new Map();
  for (const collection of collections) {
    state[collection] = value.items[collection].map(({ version, ...row }) => {
      versions.set(collection + '/' + row.id, version);
      return row;
    });
  }
  const order = value.settings.poolOrder || [];
  const place = id => order.includes(id) ? order.indexOf(id) : order.length;
  state.profiles.sort((a, b) => place(a.id) - place(b.id));
  return { state: { ...state, settings: value.settings, connected: value.status || {} }, versions };
}
