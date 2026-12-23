// Run with: node frontend/src/console/sync.test.mjs
import assert from 'node:assert/strict';
import { changes, collections, readConsole } from './sync.js';

const empty = { ...Object.fromEntries(collections.map(name => [name, []])), settings: { retries: 2 } };
const at = patch => ({ ...empty, ...patch });

assert.deepEqual(changes(empty, { ...empty, tasks: [1] }), [], 'other state is not stored');
assert.deepEqual(changes(empty, at({ policies: [{ id: 'r', name: 'A' }] })), [{ collection: 'policies', id: 'r', item: { name: 'A' } }]);

const before = at({ policies: [{ id: 'r', name: 'A' }, { id: 's', name: 'B' }] });
assert.deepEqual(changes(before, at({ policies: [{ id: 's', name: 'B' }] })), [{ collection: 'policies', id: 'r', item: null }]);
assert.deepEqual(changes(before, at({ policies: before.policies.map(row => ({ ...row })) })), [], 'equal copies are not sent');

assert.deepEqual(changes(empty, at({ settings: { retries: 3, sendKey: 'Enter' } })), [{ preferences: { sendKey: 'Enter' } }, { settings: { retries: 3 } }]);

const [a, b] = [{ id: 'a' }, { id: 'b' }];
assert.deepEqual(changes(at({ profiles: [a, b] }), at({ profiles: [b, a] })), [{ settings: { poolOrder: ['b', 'a'] } }]);
assert.deepEqual(changes(at({ profiles: [a, b] }), at({ profiles: [b] })), [{ collection: 'profiles', id: 'a', item: null }]);

const records = { calls: [], recordings: [], deliveries: [], traffic: [],
  changes: [{ id: '1', time: 't', collection: 'policies', action: 'saved', item: 'r', actor: 'ada' }] };
const items = { ...Object.fromEntries(collections.map(name => [name, []])), profiles: [{ ...a, version: 3 }, { ...b, version: 1 }] };
const { state, versions } = readConsole({ records, items, settings: { poolOrder: ['b', 'a'] } });
assert.deepEqual(state.profiles, [b, a], 'saved order, without the version');
assert.equal(versions.get('profiles/a'), 3);
assert.equal(state.edits[0].message, 'Interception rules saved by ada · r');
assert.equal(readConsole({ records }).versions, null, 'an unchanged revision keeps the current items');
console.log('console sync passed');
