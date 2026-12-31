// The scenario the WASM module must pass, with web APIs only (crypto.subtle, atob): run by tests/wasm/node.mjs in Node
// and by tests/wasm/browser.html in headless Firefox. `w` is the wasm-bindgen module, `say` prints a line.
// Two accounts' devices, each a ChatClient over its own encrypted ChatStore whose device secret is a NON-EXTRACTABLE
// WebCrypto HMAC key, talking through the relay stub (the M1 contract): register, publish identities, upload key
// packages, create, join, send and receive both ways, a reply and a name, then a page reload (the store from its
// IndexedDB records, unlocked with the passcode and the device key) and one more message. Checks: the canary reaches
// the clients and is in none of the relay's bytes nor in the stores' records.

import { createRelay } from '../relay-stub/relay.mjs';

export async function run(w, say) {
const subtle = globalThis.crypto.subtle;
const relay = createRelay();
let failures = 0;
const check = (cond, what) => { say(`${cond ? 'ok' : 'NOT OK'} - ${what}`); if (!cond) failures++; };
const CANARY = `HEARTH-PLAINTEXT-CANARY-wasm-${Date.now()}`;
const api = (who, dev, method, p, body) => {
  const h = { authorization: `Bearer ${who}` };
  if (dev) h['x-hearth-device'] = dev;
  const r = relay.handle(method, p, h, body ? JSON.parse(JSON.stringify(body)) : {});
  if (r.status !== 200) throw new Error(`${method} ${p}: ${r.status} ${r.body.error}`);
  return r.body;
};
const now = () => Date.now();
const BOOT = 'node-test-boot-1';

// a device: a non-extractable HMAC key (the WebCrypto device secret), a store, a client
async function device(address, passcode) {
  const key = await subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  check(key.extractable === false, `${address}: the device key is not extractable`);
  const mix = async (challenge) => new Uint8Array(await subtle.sign('HMAC', key, challenge));
  const store = w.ChatStore.load('[]');
  // 0.1.2: the device key's answer to the counter challenge keys the lock counters' MAC (once per page load)
  const counterKey = await mix(w.counter_challenge());
  store.set_counter_key(counterKey, now(), BOOT);
  const ch = store.begin_create('animals', passcode, 'every-open', 0);
  store.finish_create(await mix(ch), now(), BOOT);
  const { device_id } = api(address, null, 'POST', '/chat/devices', { label: 'node', kind: 'web' });
  const client = new w.ChatClient(address, device_id);
  api(address, device_id, 'PUT', '/chat/identity', JSON.parse(client.create_identity('web', 'node', now())));
  api(address, device_id, 'POST', '/chat/keypackages', JSON.parse(client.key_packages_body(5)));
  const idb = new Map(); // what the page writes to IndexedDB
  const persist = () => {
    store.save_client(client);
    const { cleared, changes } = JSON.parse(store.take_changes());
    if (cleared) idb.clear();
    for (const [n, v] of changes) { if (v === null) idb.delete(n); else idb.set(n, v); }
  };
  persist();
  return { address, device_id, client, store, mix, counterKey, idb, persist, passcode, read: [] };
}

function trust(d, addresses) {
  for (const a of addresses) d.client.trust_identity(a, JSON.stringify(api(d.address, d.device_id, 'GET', `/chat/identity/${a}`)), now());
}

function sync(d) {
  const page = api(d.address, d.device_id, 'GET', `/chat/changes?since=${d.cursor || ''}`);
  const r = JSON.parse(d.client.ingest(JSON.stringify(page)));
  if (r.lists_needed.length) trust(d, r.lists_needed);
  for (const e of r.events) {
    if (e.type === 'message' && e.text) { d.read.push(e.text); d.store.index(e.id, e.text); }
  }
  d.cursor = page.cursor;
  if (page.items.length) api(d.address, d.device_id, 'POST', '/chat/ack', { cursor: page.cursor });
  d.persist();
  return r;
}

const t0 = Date.now();
check(w.self_test() === 'ok', `the module's self test (core ${w.core_version()})`);
const ann = await device('ann@example.com', 'dog cat gerbil hamster monkey elephant giraffe penguin badger');
const bob = await device('bob@example.com', 'lion snake butterfly ant grasshopper scorpion raccoon marmot turkey');

// ann starts a conversation with bob
trust(ann, ['bob@example.com', 'ann@example.com']);
const claim = api(ann.address, ann.device_id, 'POST', '/chat/keypackages/claim', { addresses: ['bob@example.com', 'ann@example.com'] });
const create = JSON.parse(ann.client.create_conversation(JSON.stringify(claim)));
const gid = create.group_id;
api(ann.address, ann.device_id, 'POST', '/chat/conversations', create);
ann.persist();
let r = sync(bob);
check(r.events[0]?.type === 'joined' && r.events[0].request === true, 'bob joined; a first chat from a stranger is a message request');
check(JSON.parse(bob.client.check_group(gid)).length === 0, 'every member is on its account\'s signed device list');
bob.client.accept(gid);

// both ways, a reply, a name
const s1 = JSON.parse(ann.client.send_text(gid, `hello bob ${CANARY}`, undefined, now()));
api(ann.address, ann.device_id, 'POST', `/chat/conversations/${gid}/messages`, s1);
sync(bob);
check(bob.read.includes(`hello bob ${CANARY}`), 'bob read ann\'s message');
const s2 = JSON.parse(bob.client.send_text(gid, 'hello ann', s1.id, now()));
api(bob.address, bob.device_id, 'POST', `/chat/conversations/${gid}/messages`, s2);
const s3 = JSON.parse(bob.client.rename(gid, 'Lunch crew', now()));
api(bob.address, bob.device_id, 'POST', `/chat/conversations/${gid}/messages`, s3);
r = sync(ann);
check(ann.read.includes('hello ann') && r.events.some((e) => e.type === 'message' && e.to === s1.id), 'ann read bob\'s reply');
check(JSON.parse(ann.client.conversations())[0].name === 'Lunch crew', 'the conversation\'s name reached ann');
check(ann.client.safety_number('bob@example.com') === bob.client.safety_number('ann@example.com'), 'both see the same safety number');
check(JSON.parse(bob.store.search('hello')).length === 1, 'bob\'s search index finds the message (on the device)');

// a page reload for bob: the store from IndexedDB's records, locked; the passcode and the device key open it
const records = JSON.stringify([...bob.idb]);
const store2 = w.ChatStore.load(records);
check(store2.is_locked(), 'reloaded: the store is locked');
store2.set_counter_key(bob.counterKey, now(), BOOT);
check(JSON.parse(store2.status(now(), BOOT)).counters_verified === true, 'the lock counters are checked against their MAC (0.1.2)');
let threw = false;
try { const ch = store2.begin_unlock('animals', 'dog cat gerbil hamster monkey elephant giraffe penguin badger', now(), BOOT); store2.finish_unlock(await bob.mix(ch), now(), BOOT); } catch { threw = true; }
check(threw, 'a wrong passcode does not open it');
const ch = store2.begin_unlock('animals', bob.passcode, now(), BOOT);
store2.finish_unlock(await bob.mix(ch), now(), BOOT);
const bob2 = { ...bob, client: store2.load_client(), store: store2 };
check(bob2.client.device_id() === bob.device_id, 'the device came back from the encrypted store');
const s4 = JSON.parse(ann.client.send_text(gid, 'after the reload', undefined, now()));
api(ann.address, ann.device_id, 'POST', `/chat/conversations/${gid}/messages`, s4);
sync(bob2);
check(bob2.read.includes('after the reload'), 'bob reads after the reload');
store2.lock();
check(store2.is_locked(), 'locked again');

// verified: kept in the client's own state (no side store)
bob2.client.set_verified('ann@example.com', true);
store2.finish_unlock(await bob.mix(store2.begin_unlock('animals', bob.passcode, now(), BOOT)), now(), BOOT);
store2.save_client(bob2.client);
check(store2.load_client().is_verified('ann@example.com') && JSON.parse(bob2.client.trust_info('ann@example.com')).verified === true,
  'the verified mark is kept in the client state');

// leave, then added back, then messages (a Welcome into a conversation this device was removed from)
for (const p of JSON.parse(bob2.client.leave(gid))) api(bob.address, bob.device_id, 'POST', `/chat/conversations/${gid}/proposals`, p);
r = sync(ann);
const lc = JSON.parse(ann.client.commit_pending(gid));
check(lc && lc.removed_devices.includes(bob.device_id), 'ann commits bob\'s leave');
api(ann.address, ann.device_id, 'POST', `/chat/conversations/${gid}/commits`, lc);
ann.client.commit_accepted(gid);
r = sync(bob2);
check(r.events.some((e) => e.type === 'commit' && e.removed_me), 'bob learns he is out');
api(bob.address, bob.device_id, 'POST', '/chat/keypackages', JSON.parse(bob2.client.key_packages_body(2)));
const claim2 = api(ann.address, ann.device_id, 'POST', '/chat/keypackages/claim', { addresses: ['bob@example.com'] });
const ac = JSON.parse(ann.client.add(gid, JSON.stringify(claim2)));
api(ann.address, ann.device_id, 'POST', `/chat/conversations/${gid}/commits`, ac);
ann.client.commit_accepted(gid);
r = sync(bob2);
check(r.errors.length === 0 && r.events.some((e) => e.type === 'joined' && e.group_id === gid && e.replaced?.needs_confirmation === false),
  'bob is welcomed back into the same conversation (his state was inactive: replaced at once)');
const s5 = JSON.parse(ann.client.send_text(gid, 'welcome back', undefined, now()));
api(ann.address, ann.device_id, 'POST', `/chat/conversations/${gid}/messages`, s5);
const s6 = JSON.parse(bob2.client.send_text(gid, 'glad to be back', undefined, now()));
api(bob.address, bob.device_id, 'POST', `/chat/conversations/${gid}/messages`, s6);
sync(bob2); sync(ann);
check(bob2.read.includes('welcome back') && ann.read.includes('glad to be back'), 'messages flow both ways after the re-add');

// the passcode changed in place (three calls around the two device-key signatures), the window, lock_hard
const c1 = store2.begin_change_passcode('animals', bob.passcode, 'pin', '40291733', now(), BOOT);
const c2 = store2.continue_change_passcode(await bob.mix(c1), now(), BOOT);
store2.finish_change_passcode(await bob.mix(c2));
store2.set_policy('daily', 0);
store2.lock();
let refused = false;
try { store2.finish_unlock(await bob.mix(store2.begin_unlock('animals', bob.passcode, now(), BOOT)), now(), BOOT); } catch { refused = true; }
check(refused, 'the old passcode no longer opens the store');
store2.finish_unlock(await bob.mix(store2.begin_unlock('pin', '40291733', now(), BOOT)), now(), BOOT);
store2.cache_unlock(await bob.mix(store2.session_challenge(now(), BOOT)), now(), BOOT);
check(store2.load_client().device_id() === bob.device_id, 'the new passcode opens it, the data kept');
store2.lock();
check(JSON.parse(store2.status(now(), BOOT)).resumable === true, 'daily: a reopen in this session may resume');
// 0.1.2 (fable-1 F1): a reload resumes only with the session secret the page kept in sessionStorage; the IndexedDB
// records and the device key alone do not (they are what a copy of the browser profile holds)
const sessionSecret = store2.session_secret();
const persisted = JSON.parse(store2.take_changes());
for (const [n, v] of persisted.changes) { if (v === null) bob.idb.delete(n); else bob.idb.set(n, v); }
const b64s = btoa(String.fromCharCode(...sessionSecret));
check(![...bob.idb].some(([, v]) => v === b64s || atob(v).includes(atob(b64s))), 'the session secret is in none of the IndexedDB records');
const store3 = w.ChatStore.load(JSON.stringify([...bob.idb]));
store3.set_counter_key(bob.counterKey, now(), BOOT);
check(JSON.parse(store3.status(now(), BOOT)).resumable === false, 'reloaded without the session secret: nothing to resume');
let noResume = false;
try { store3.finish_resume(await bob.mix(store3.resume_challenge(now(), BOOT)), now(), BOOT); } catch { noResume = true; }
check(noResume, 'the records and the device key alone do not open it inside the window');
const store4 = w.ChatStore.load(JSON.stringify([...bob.idb]));
store4.set_counter_key(bob.counterKey, now(), BOOT);
store4.set_session_secret(sessionSecret);
store4.finish_resume(await bob.mix(store4.resume_challenge(now(), BOOT)), now(), BOOT);
check(!store4.is_locked() && store4.load_client().device_id() === bob.device_id, 'with the page\'s session secret the reload resumes');
store2.lock_hard();
check(JSON.parse(store2.status(now(), BOOT)).resumable === false, 'lock_hard: a reload needs the passcode again');

// a device of ann's account the relay holds but her signed list does not name (left over from an earlier setup):
// a new chat with ann skips it; ann's client finds it among the relay's devices and removes it
const oldAnn = api(ann.address, null, 'POST', '/chat/devices', { label: 'old', kind: 'web' }).device_id;
const oldClient = new w.ChatClient(ann.address, oldAnn);
api(ann.address, oldAnn, 'POST', '/chat/keypackages', JSON.parse(oldClient.key_packages_body(1)));
const dan = await device('dan@example.com', 'owl frog octopus turkey marmot raccoon scorpion grasshopper ant');
trust(dan, ['ann@example.com']);
const claim3 = api(dan.address, dan.device_id, 'POST', '/chat/keypackages/claim', { addresses: ['ann@example.com'] });
const c3 = JSON.parse(dan.client.create_conversation(JSON.stringify(claim3)));
check(c3.skipped_devices.length === 1 && c3.skipped_devices[0] === oldAnn && c3.devices.includes(ann.device_id),
  'a new chat skips the account\'s unlisted device and reaches its listed one');
api(dan.address, dan.device_id, 'POST', '/chat/conversations', c3);
const stale = JSON.parse(ann.client.stale_own_devices(JSON.stringify(api(ann.address, ann.device_id, 'GET', '/chat/devices'))));
check(stale.length === 1 && stale[0] === oldAnn, 'ann\'s client names her unlisted device the relay still holds');
for (const d of stale) api(ann.address, ann.device_id, 'DELETE', `/chat/devices/${d}`);
const again = JSON.parse(ann.client.stale_own_devices(JSON.stringify(api(ann.address, ann.device_id, 'GET', '/chat/devices'))));
check(again.length === 0, 'a removed (revoked) device is not named again: the relay keeps it with revoked_at');
const after = api(dan.address, dan.device_id, 'POST', '/chat/keypackages/claim', { addresses: ['ann@example.com'] });
check(after.key_packages.every((k) => k.device_id !== oldAnn), 'removed: the relay hands out nothing of it any more');
const conv = JSON.parse(dan.client.conversations()).find((c) => c.group_id === c3.group_id);
check(Array.isArray(conv.stale_devices) && Array.isArray(conv.all_members) && conv.members.length === 2, 'the conversation view carries members, all_members, stale_devices');

// nothing in clear: not on the relay, not in the stores' records
const relayBytes = relay.dump();
check(!relayBytes.includes(CANARY), 'the canary is in none of the relay\'s bytes');
for (const d of [ann, bob]) {
  const all = [...d.idb].map(([n, v]) => n + atob(v)).join('');
  check(!all.includes(CANARY) && !all.includes('Lunch crew') && !all.includes('hello'), `${d.address}: nothing in clear in the IndexedDB records`);
}
return failures;
}
