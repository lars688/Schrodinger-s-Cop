// Encryption at rest (SEC-07): what extension/shared/storage.js writes to IndexedDB.
// Every row of a recording is AES-256-GCM encrypted, under the device key or, while
// passphrase protection is on, under the key derived from the passphrase. Node has no
// IndexedDB, so the module runs against the one in test/helpers/fake-indexeddb.mjs.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createIndexedDB } from '../helpers/fake-indexeddb.mjs';
import { deriveKey, encryptJson, makeVerifier, randomSalt } from '../../extension/shared/crypto.js';

const DB = 'schrodingers-cop';
const RECORD_STORES = ['recordings', 'resources', 'certs', 'steps', 'events', 'blobs'];
const PASSPHRASE = 'a long test passphrase';

/** chrome.storage as the module uses it, with the change event of the real one. */
function fakeChrome() {
  const listeners = [];
  const area = (areaName) => {
    const data = {};
    const tell = (changes) => { if (Object.keys(changes).length) for (const listener of listeners) listener(changes, areaName); };
    return {
      data,
      get: async (key) => (key === null || key === undefined ? structuredClone(data) : Object.hasOwn(data, key) ? { [key]: structuredClone(data[key]) } : {}),
      set: async (items) => {
        const changes = {};
        for (const [key, value] of Object.entries(items)) {
          changes[key] = { oldValue: data[key], newValue: value };
          data[key] = structuredClone(value);
        }
        tell(changes);
      },
      remove: async (key) => {
        const changes = {};
        for (const name of [].concat(key)) {
          if (!Object.hasOwn(data, name)) continue;
          changes[name] = { oldValue: data[name] };
          delete data[name];
        }
        tell(changes);
      },
      clear: async () => {
        const changes = {};
        for (const name of Object.keys(data)) {
          changes[name] = { oldValue: data[name] };
          delete data[name];
        }
        tell(changes);
      },
    };
  };
  return { storage: { onChanged: { addListener: (listener) => listeners.push(listener) }, local: area('local'), session: area('session') } };
}

let instance = 0;
/** A start of the extension: the storage module is loaded anew, as after a worker restart. */
const start = () => import(`../../extension/shared/storage.js?start=${instance += 1}`);

/** One browser profile for one test: an empty IndexedDB and an empty chrome.storage. */
async function withProfile(run) {
  const { indexedDB, IDBKeyRange } = createIndexedDB();
  const chrome = fakeChrome();
  Object.assign(globalThis, { indexedDB, IDBKeyRange, chrome });
  try {
    await run({
      idb: indexedDB,
      chrome,
      rows: (store) => indexedDB.rows(DB, store),
      // every row of a recording, the device key not among them
      allRows: () => RECORD_STORES.flatMap((store) => indexedDB.rows(DB, store)),
      deviceKeyRow: () => indexedDB.rows(DB, 'keys').find((row) => row.id === 'device') ?? null,
    });
  } finally {
    delete globalThis.indexedDB;
    delete globalThis.IDBKeyRange;
    delete globalThis.chrome;
  }
}

const marksOf = (rows) => [...new Set(rows.map((row) => ['d', 'e', 'p'].filter((mark) => Object.hasOwn(row, mark)).join('+') || 'none'))].sort();

async function decryptBox(key, box) {
  const bytes = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
  return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes(box.iv) }, key, bytes(box.ct))));
}

/** A small recording with a row in every store. Its strings must not be readable at rest. */
function sample(id, { resources = 3, startedAtMs = 1_800_000_000_000, extra = {} } = {}) {
  return {
    meta: { id, startedAtMs, status: 'stopped', tabId: 7, tabTarget: 'TARGET-7', targetDomain: 'acme-shop.test', name: 'Checkout journey', notes: 'a note', ...extra },
    batch: {
      resources: Array.from({ length: resources }, (_, i) => ({ id: `r${String(i).padStart(5, '0')}`, url: `https://cdn.fastcdn.test/app-${i}.js`, host: 'cdn.fastcdn.test', tls: { keyExchangeGroup: 'X25519MLKEM768' } })),
      certs: [{ key: 'cert-1', subject: 'cdn.fastcdn.test', issuer: 'Test Issuing CA' }],
      steps: [{ scc: { seq: 1 }, type: 'click', label: 'Pay now' }, { scc: { seq: 2 }, type: 'navigate', url: 'https://acme-shop.test/done' }],
      events: [{ seq: 1, kind: 'page', url: 'https://acme-shop.test/' }],
      blobs: { pointerTrace: [[1, 2, 3]], state: null },
    },
  };
}

async function save(store, recording) {
  await store.putMeta(recording.meta);
  await store.putBatch(recording.meta.id, recording.batch);
}

const expectLoaded = (loaded, recording) => {
  assert.deepEqual(loaded.meta, recording.meta);
  assert.deepEqual(loaded.resources, recording.batch.resources);
  assert.deepEqual(loaded.certs, recording.batch.certs);
  assert.deepEqual(loaded.steps, recording.batch.steps);
  assert.deepEqual(loaded.events, recording.batch.events);
  assert.deepEqual(loaded.pointerTrace, recording.batch.blobs.pointerTrace);
};

const READABLE = ['acme-shop', 'fastcdn', 'X25519MLKEM768', 'Checkout journey', 'Pay now', 'Test Issuing CA', 'a note'];
const expectNothingReadable = (rows) => {
  const text = JSON.stringify(rows);
  for (const word of READABLE) assert.ok(!text.includes(word), `“${word}” is readable in the stored rows`);
};

/**
 * Write rows straight into the database, past the storage module: as the version before
 * the device key wrote them, in clear under `p`, unless `seal` says otherwise. A
 * recording marked `stray` gets no row in `recordings`, as when it was deleted while a
 * write for it was still waiting.
 * @param {{asVersion1?: boolean, seal?: (value: any) => Promise<object>}} [options]
 *   asVersion1: create the database as version 1, without the store of the device key
 */
async function seedRows(idb, recordings, { asVersion1 = false, seal = async (value) => ({ p: value }) } = {}) {
  const db = await new Promise((resolve, reject) => {
    const request = asVersion1 ? idb.open(DB, 1) : idb.open(DB);
    request.onupgradeneeded = () => {
      const made = request.result;
      made.createObjectStore('recordings', { keyPath: 'id' });
      made.createObjectStore('resources', { keyPath: ['rec', 'id'] });
      made.createObjectStore('certs', { keyPath: ['rec', 'key'] });
      made.createObjectStore('steps', { keyPath: ['rec', 'seq'] });
      made.createObjectStore('events', { keyPath: ['rec', 'seq'] });
      made.createObjectStore('blobs', { keyPath: ['rec', 'name'] });
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  const rows = [];
  for (const { meta, batch, stray } of recordings) {
    const rec = meta.id;
    if (!stray) rows.push(['recordings', { id: rec, startedAtMs: meta.startedAtMs, importedAtMs: meta.importedAtMs ?? null, status: meta.status, tabId: meta.tabId ?? null, tabTarget: meta.tabTarget ?? null, ...(await seal(meta)) }]);
    for (const r of batch.resources) rows.push(['resources', { rec, id: r.id, ...(await seal(r)) }]);
    for (const c of batch.certs) rows.push(['certs', { rec, key: c.key, ...(await seal(c)) }]);
    for (const s of batch.steps) rows.push(['steps', { rec, seq: s.scc.seq, ...(await seal(s)) }]);
    for (const e of batch.events) rows.push(['events', { rec, seq: e.seq, ...(await seal(e)) }]);
    for (const [name, value] of Object.entries(batch.blobs)) rows.push(['blobs', { rec, name, ...(await seal(value)) }]);
  }
  const tx = db.transaction(RECORD_STORES, 'readwrite');
  for (const [store, row] of rows) tx.objectStore(store).put(row);
  await new Promise((resolve, reject) => { tx.oncomplete = resolve; tx.onabort = () => reject(tx.error); });
  db.close();
}

/** The database as the version before the device key left it: version 1, no key store. */
const seedVersion1 = (idb, recordings, seal) => seedRows(idb, recordings, { asVersion1: true, seal });

// ---- a new recording ------------------------------------------------------------------

test('a new recording is AES-256-GCM encrypted at rest without a passphrase, under a device key that cannot be exported', async () => {
  await withProfile(async ({ idb, chrome, rows, allRows, deviceKeyRow }) => {
    const store = await start();
    assert.deepEqual(await store.protectionState(), { enabled: false, locked: false });
    assert.equal(deviceKeyRow(), null, 'no key is made before something is stored');

    const recording = sample('rec-1');
    await save(store, recording);

    const stored = allRows();
    assert.equal(stored.length, 1 + 3 + 1 + 2 + 1 + 2, 'one row per record');
    assert.deepEqual(marksOf(stored), ['d'], 'every row lies under the device key, none is plain');
    expectNothingReadable(stored);
    for (const row of stored) assert.deepEqual(Object.keys(row.d).sort(), ['ct', 'iv']);
    assert.equal(new Set(stored.map((row) => row.d.iv)).size, stored.length, 'a nonce of its own per row');

    // Only the fields that retention and the clean-up after a crash need stay readable.
    assert.deepEqual(Object.keys(rows('recordings')[0]).sort(), ['d', 'id', 'importedAtMs', 'startedAtMs', 'status', 'tabId', 'tabTarget']);
    assert.deepEqual(await store.listMetaRows(), [{ id: 'rec-1', startedAtMs: recording.meta.startedAtMs, importedAtMs: null, status: 'stopped', tabId: 7, tabTarget: 'TARGET-7', pendingStop: null }]);
    assert.deepEqual(Object.keys(rows('resources')[0]).sort(), ['d', 'id', 'rec']);

    // The key: AES-256-GCM, generated by WebCrypto, stored as a CryptoKey, not extractable.
    const { key, id } = deviceKeyRow();
    assert.equal(id, 'device');
    assert.ok(key instanceof CryptoKey);
    assert.equal(key.extractable, false);
    assert.deepEqual([key.type, key.algorithm.name, key.algorithm.length], ['secret', 'AES-GCM', 256]);
    assert.deepEqual([...key.usages].sort(), ['decrypt', 'encrypt']);
    await assert.rejects(crypto.subtle.exportKey('raw', key));
    await assert.rejects(crypto.subtle.exportKey('jwk', key));
    assert.deepEqual(await decryptBox(key, rows('resources')[0].d), recording.batch.resources[0], 'the row is that record, encrypted under that key');
    const other = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    await assert.rejects(decryptBox(other, rows('resources')[0].d), 'and under no other');

    // Nothing of the key is in chrome.storage, and no passphrase data was made.
    assert.deepEqual(Object.keys(chrome.storage.local.data), []);
    assert.deepEqual(Object.keys(chrome.storage.session.data), []);

    expectLoaded(await store.loadRecording('rec-1'), recording);
    assert.deepEqual(await store.getBlob('rec-1', 'state'), null);
    assert.deepEqual((await store.listMetas()).map((m) => m.name), ['Checkout journey']);

    // After a restart the same key is found, not a new one made.
    const restarted = await start();
    expectLoaded(await restarted.loadRecording('rec-1'), recording);
    await save(restarted, sample('rec-2', { startedAtMs: recording.meta.startedAtMs + 1 }));
    assert.equal(idb.rows(DB, 'keys').length, 1);
    assert.equal((await decryptBox(key, rows('recordings')[1].d)).id, 'rec-2', 'the key from before the restart opens what was stored after it');
    assert.deepEqual(marksOf(allRows()), ['d']);
    assert.deepEqual((await restarted.listMetas()).map((m) => m.id), ['rec-2', 'rec-1']);
  });
});

// ---- rows of the version before -----------------------------------------------------------

test('plain rows of the version before still open, and are encrypted at the first start after the update', async () => {
  await withProfile(async ({ idb, rows, allRows, deviceKeyRow }) => {
    const first = sample('old-1', { resources: 1203 }); // more than two chunks of the rewrite
    const importedAtMs = first.meta.startedAtMs + 30 * 86_400_000;
    const second = sample('old-2', { startedAtMs: 1_800_000_100_000, extra: { importedAtMs, imported: true, tabId: null, tabTarget: null } });
    await seedVersion1(idb, [first, second]);
    assert.equal(idb.versionOf(DB), 1);
    assert.deepEqual(marksOf(allRows()), ['p']);
    const before = allRows().length;

    const store = await start();
    // The old layout opens as it is, before anything was rewritten.
    expectLoaded(await store.loadRecording('old-1'), first);
    expectLoaded(await store.loadRecording('old-2'), second);
    assert.deepEqual(marksOf(allRows()), ['p']);
    assert.equal(idb.versionOf(DB), 2);
    assert.deepEqual(idb.storeNames(DB), ['blobs', 'certs', 'events', 'keys', 'recordings', 'resources', 'steps']);

    // What the worker does at its start.
    assert.deepEqual(await store.encryptStoredRows(), { rewritten: 2, failed: 0 });
    const stored = allRows();
    assert.equal(stored.length, before, 'no row was lost or added');
    assert.deepEqual(marksOf(stored), ['d'], 'no plain row is left');
    expectNothingReadable(stored);
    assert.equal(deviceKeyRow().key.extractable, false);
    expectLoaded(await store.loadRecording('old-1'), first);
    expectLoaded(await store.loadRecording('old-2'), second);
    assert.deepEqual(await store.listMetaRows(), [
      { id: 'old-1', startedAtMs: first.meta.startedAtMs, importedAtMs: null, status: 'stopped', tabId: 7, tabTarget: 'TARGET-7', pendingStop: null },
      { id: 'old-2', startedAtMs: second.meta.startedAtMs, importedAtMs, status: 'stopped', tabId: null, tabTarget: null, pendingStop: null },
    ]);

    // The next start finds nothing to do and writes nothing.
    const again = await start();
    assert.deepEqual(await again.encryptStoredRows(), { rewritten: 0, failed: 0 });
    assert.deepEqual(allRows(), stored);

    // Retention still works on the readable fields.
    assert.equal(await again.pruneOld(90, first.meta.startedAtMs + 91 * 86_400_000), 1, 'old-1 is past the period; old-2 counts from its import');
    assert.deepEqual(rows('recordings').map((r) => r.id), ['old-2']);
    assert.equal(rows('resources').some((r) => r.rec === 'old-1'), false);
  });
});

test('a rewrite that was cut off is finished by the next start, and a change made meanwhile is not lost', async () => {
  await withProfile(async ({ idb, rows, allRows }) => {
    const first = sample('old-1');
    const second = sample('old-2', { startedAtMs: 1_800_000_100_000 });
    await seedVersion1(idb, [first, second]);
    const store = await start();

    // The disk fills up while the steps of a recording are rewritten.
    idb.failWrites = (name) => name === 'steps';
    assert.deepEqual(await store.encryptStoredRows(), { rewritten: 0, failed: 2 });
    assert.deepEqual(marksOf(rows('resources')), ['d'], 'what was written stays');
    assert.deepEqual(marksOf(rows('steps')), ['p']);
    assert.deepEqual(marksOf(rows('recordings')), ['p'], 'the row of the recording goes last, so the next run finds it');
    expectLoaded(await store.loadRecording('old-1'), first); // a recording in both layouts opens
    const done = rows('resources');

    idb.failWrites = null;
    const restarted = await start();
    // A rename arrives while the rewrite runs: it waits, and it is the one that stays.
    const renamed = { ...second.meta, name: 'Renamed meanwhile' };
    const [result] = await Promise.all([restarted.encryptStoredRows(), restarted.putMeta(renamed)]);
    assert.deepEqual(result, { rewritten: 2, failed: 0 });
    assert.deepEqual(marksOf(allRows()), ['d']);
    assert.deepEqual(rows('resources'), done, 'rows that were encrypted already are not written again');
    assert.equal((await restarted.getMeta('old-2')).name, 'Renamed meanwhile');
    expectLoaded(await restarted.loadRecording('old-1'), first);
  });
});

test('nothing is written for a recording that is gone, so no row is left that belongs to none', async () => {
  await withProfile(async ({ rows, allRows }) => {
    const store = await start();
    const recording = sample('rec-1');
    await save(store, recording);
    const stored = allRows().length;

    // The capture of a tab can hand over a last step while the recording is stopping, so
    // that write is queued after the stop, and the recording can be deleted first.
    await store.deleteRecording('rec-1');
    assert.equal(allRows().length, 0);
    assert.equal(await store.putBatch('rec-1', { steps: [{ scc: { seq: 3 }, type: 'click', label: 'Pay now' }], events: [{ seq: 4, kind: 'page' }] }), false);
    assert.deepEqual(allRows(), [], 'the late batch wrote nothing');
    assert.equal(await store.putBatch('rec-1', { blobs: { state: { frames: [] } } }), false, 'nor does the state of a recording that is gone');
    assert.deepEqual(allRows(), []);

    // While the recording is there the same batch is written, as it always was.
    await store.putMeta(recording.meta);
    assert.equal(await store.putBatch('rec-1', recording.batch), true);
    assert.equal(allRows().length, stored);
    expectLoaded(await store.loadRecording('rec-1'), recording);
    assert.equal(await store.putBatch('rec-1', {}), true, 'an empty batch is not a failure');

    // Deleting every recording leaves nothing behind either.
    await store.deleteAllRecordings();
    assert.equal(await store.putBatch('rec-1', recording.batch), false);
    assert.deepEqual(allRows(), []);
    assert.deepEqual(rows('keys').length, 1, 'the device key stays');
  });
});

test('rows that an earlier build left without a recording are deleted at the next start, locked or not', async () => {
  await withProfile(async ({ idb, rows, allRows, deviceKeyRow }) => {
    const kept = sample('old-1');
    const ghost = { ...sample('ghost', { resources: 7 }), stray: true };
    await seedVersion1(idb, [kept, ghost]);
    const all = allRows().length;
    const mine = all - (7 + 1 + 2 + 1 + 2);
    assert.deepEqual(rows('recordings').map((r) => r.id), ['old-1']);
    assert.ok(rows('resources').some((r) => r.rec === 'ghost'));

    // What the worker does at its start, before it encrypts anything.
    const store = await start();
    assert.deepEqual(await store.removeOrphanRows(), { removed: all - mine });
    assert.equal(allRows().length, mine, 'only the rows of the recording that is there are left');
    assert.equal(rows('resources').some((r) => r.rec === 'ghost'), false);
    assert.deepEqual(await store.removeOrphanRows(), { removed: 0 }, 'and there is nothing left to do');

    // It needs no key, so it also runs while passphrase protection is locked.
    assert.deepEqual(await store.encryptStoredRows(), { rewritten: 1, failed: 0 });
    await store.enableProtection(PASSPHRASE);
    await store.putBatch('ghost-2', sample('ghost-2').batch); // refused: that recording was never stored
    assert.deepEqual(marksOf(allRows()), ['e']);
    await store.lock();
    await seedRows(idb, [{ ...sample('ghost-3'), stray: true }]); // as a build before this one left them
    assert.ok(allRows().length > mine);
    assert.deepEqual(await store.removeOrphanRows(), { removed: 9 });
    assert.equal(allRows().length, mine);
    assert.equal(await store.unlock(PASSPHRASE), true);
    expectLoaded(await store.loadRecording('old-1'), kept);
    assert.equal(deviceKeyRow().key.extractable, false);
  });
});

test('a row that cannot be deleted is encrypted all the same', async () => {
  await withProfile(async ({ idb, rows, allRows }) => {
    await seedVersion1(idb, [{ ...sample('ghost'), stray: true }]);
    const store = await start();
    // The deletion fails, so the plain rows of the earlier build are still there.
    idb.failWrites = (name) => name === 'events';
    await assert.rejects(store.removeOrphanRows());
    idb.failWrites = null;
    assert.ok(rows('events').length > 0);
    assert.deepEqual(marksOf(allRows()), ['p']);

    // The encryption pass takes them, so nothing is left unencrypted on disk.
    assert.deepEqual(await store.encryptStoredRows(), { rewritten: 0, failed: 0 });
    assert.deepEqual(marksOf(allRows()), ['d'], 'no plain row is left, with or without a recording');
    expectNothingReadable(allRows());

    // And the next start removes them after all.
    const { removed } = await store.removeOrphanRows();
    assert.equal(removed, allRows().length + removed);
    assert.deepEqual(allRows(), []);
  });
});

test('rows that the version before stored under a passphrase stay under it', async () => {
  await withProfile(async ({ idb, chrome, allRows, deviceKeyRow }) => {
    const salt = randomSalt();
    const key = await deriveKey(PASSPHRASE, salt);
    const recording = sample('old-locked');
    await seedVersion1(idb, [recording], async (value) => ({ e: await encryptJson(key, value) }));
    await chrome.storage.local.set({ vault: { version: 1, salt, verifier: await makeVerifier(key), kdf: 'PBKDF2-SHA-256', iterations: 600000, cipher: 'AES-256-GCM' } });
    const stored = allRows();

    const store = await start(); // a browser start: protection is on and locked
    assert.deepEqual(await store.protectionState(), { enabled: true, locked: true });
    assert.deepEqual(await store.encryptStoredRows(), { rewritten: 0, failed: 0, locked: true });
    assert.equal(await store.unlock(PASSPHRASE), true);
    assert.deepEqual(await store.encryptStoredRows(), { rewritten: 0, failed: 0 });
    assert.deepEqual(allRows(), stored, 'nothing was rewritten');
    assert.equal(deviceKeyRow(), null, 'and no device key was needed');
    expectLoaded(await store.loadRecording('old-locked'), recording);
  });
});

// ---- passphrase protection ------------------------------------------------------------------

test('switching the passphrase on and off re-encrypts between the device key and the passphrase key, never to plain rows', async () => {
  await withProfile(async ({ chrome, rows, allRows, deviceKeyRow }) => {
    const store = await start();
    const recording = sample('rec-1');
    await save(store, recording);
    const deviceKey = deviceKeyRow().key;
    const underDevice = rows('resources')[0].d;

    // On: every row moves to the key derived from the passphrase.
    await assert.rejects(store.enableProtection('short'), /at least 8 characters/);
    assert.deepEqual(marksOf(allRows()), ['d']);
    await store.enableProtection(PASSPHRASE);
    assert.deepEqual(await store.protectionState(), { enabled: true, locked: false });
    assert.deepEqual(marksOf(allRows()), ['e'], 'no row is left under the device key');
    expectNothingReadable(allRows());
    await assert.rejects(decryptBox(deviceKey, rows('resources')[0].e), 'the device key does not open a passphrase row');
    assert.deepEqual(Object.keys(chrome.storage.local.data), ['vault']);
    assert.deepEqual(Object.keys(chrome.storage.local.data.vault).sort(), ['cipher', 'iterations', 'kdf', 'salt', 'verifier', 'version'], 'the passphrase and its key are not stored');
    await assert.rejects(store.enableProtection(PASSPHRASE), /already on/);
    expectLoaded(await store.loadRecording('rec-1'), recording);
    await save(store, sample('rec-2', { startedAtMs: recording.meta.startedAtMs + 1 }));
    assert.deepEqual(marksOf(allRows()), ['e'], 'a new recording goes under the passphrase key too');

    // Locked: nothing opens and nothing is written, but retention still sees its fields.
    await store.lock();
    assert.deepEqual(await store.protectionState(), { enabled: true, locked: true });
    await assert.rejects(store.getMeta('rec-1'), (error) => error.code === 'locked');
    await assert.rejects(store.listMetas(), (error) => error.code === 'locked');
    await assert.rejects(store.putMeta(recording.meta), (error) => error.code === 'locked');
    await assert.rejects(store.putBatch('rec-1', recording.batch), (error) => error.code === 'locked');
    assert.deepEqual((await store.listMetaRows()).map((r) => r.id), ['rec-1', 'rec-2']);
    assert.deepEqual(marksOf(allRows()), ['e']);

    // A restart of the worker in the same browser session keeps the unlocked key; a browser start does not.
    assert.equal(await store.unlock('not the passphrase'), false);
    assert.equal(await store.unlock(PASSPHRASE), true);
    const restarted = await start();
    assert.deepEqual(await restarted.protectionState(), { enabled: true, locked: false });
    expectLoaded(await restarted.loadRecording('rec-1'), recording);

    // Off: back to the device key. Not to plain rows.
    await assert.rejects(restarted.disableProtection('not the passphrase'), /not correct/);
    assert.deepEqual(marksOf(allRows()), ['e']);
    await restarted.disableProtection(PASSPHRASE);
    assert.deepEqual(await restarted.protectionState(), { enabled: false, locked: false });
    assert.deepEqual(marksOf(allRows()), ['d'], 'every row is encrypted under the device key again');
    expectNothingReadable(allRows());
    assert.deepEqual(Object.keys(chrome.storage.local.data), [], 'the passphrase parameters are gone');
    assert.deepEqual(Object.keys(chrome.storage.session.data), []);
    assert.deepEqual(await decryptBox(deviceKey, rows('resources')[0].d), recording.batch.resources[0], 'the same device key as before');
    assert.notDeepEqual(rows('resources')[0].d, underDevice, 'encrypted anew, with a new nonce');
    expectLoaded(await restarted.loadRecording('rec-1'), recording);
    assert.equal((await restarted.listMetas()).length, 2);
  });
});

test('a switch of passphrase protection that was cut off loses nothing and is finished at the next unlock', async () => {
  await withProfile(async ({ idb, rows, allRows }) => {
    const store = await start();
    const first = sample('rec-1');
    const second = sample('rec-2', { startedAtMs: first.meta.startedAtMs + 1 });
    await save(store, first);
    await save(store, second);

    // Switching on fails half-way. The salt is stored first, so protection is on and
    // every row opens: with the passphrase key or, for what is left, with the device key.
    idb.failWrites = (name) => name === 'events';
    await assert.rejects(store.enableProtection(PASSPHRASE), /Passphrase protection is on, but 2 recordings could not be re-encrypted/);
    idb.failWrites = null;
    assert.deepEqual(await store.protectionState(), { enabled: true, locked: false });
    assert.deepEqual(marksOf(rows('resources')), ['e']);
    assert.deepEqual(marksOf(rows('recordings')), ['d']);
    expectLoaded(await store.loadRecording('rec-1'), first);
    expectLoaded(await store.loadRecording('rec-2'), second);

    // The next unlock, here after a browser start, moves the rest.
    await store.lock();
    const afterBrowserStart = await start();
    assert.deepEqual(await afterBrowserStart.encryptStoredRows(), { rewritten: 0, failed: 0, locked: true });
    assert.equal(await afterBrowserStart.unlock(PASSPHRASE), true);
    assert.deepEqual(marksOf(allRows()), ['e']);
    expectLoaded(await afterBrowserStart.loadRecording('rec-2'), second);

    // Switching off fails half-way: protection stays on, so the passphrase still opens everything.
    idb.failWrites = (name) => name === 'events';
    await assert.rejects(afterBrowserStart.disableProtection(PASSPHRASE), /2 recordings could not be re-encrypted, so passphrase protection stays on/);
    idb.failWrites = null;
    assert.deepEqual(await afterBrowserStart.protectionState(), { enabled: true, locked: false });
    assert.deepEqual(marksOf(allRows()), ['d', 'e']);
    expectLoaded(await afterBrowserStart.loadRecording('rec-1'), first);
    await afterBrowserStart.disableProtection(PASSPHRASE);
    assert.deepEqual(await afterBrowserStart.protectionState(), { enabled: false, locked: false });
    assert.deepEqual(marksOf(allRows()), ['d']);
    expectLoaded(await afterBrowserStart.loadRecording('rec-1'), first);
    expectLoaded(await afterBrowserStart.loadRecording('rec-2'), second);
  });
});

test('a recording cut off while locked keeps its reason readable and stays encrypted', async () => {
  await withProfile(async ({ rows }) => {
    const store = await start();
    const running = sample('rec-1', { extra: { status: 'recording' } });
    await save(store, running);
    await store.enableProtection(PASSPHRASE);
    await store.lock();
    await store.markInterrupted('rec-1', { reason: 'browser-closed', detail: 'The browser closed during the recording.' });
    const [row] = rows('recordings');
    assert.deepEqual(Object.keys(row).sort(), ['e', 'id', 'importedAtMs', 'pendingStop', 'startedAtMs', 'status', 'tabId', 'tabTarget']);
    assert.deepEqual([row.status, row.tabId, row.tabTarget, row.pendingStop], ['interrupted', null, null, { reason: 'browser-closed', detail: 'The browser closed during the recording.' }]);
    assert.equal(await store.unlock(PASSPHRASE), true);
    await store.disableProtection(PASSPHRASE);
    assert.deepEqual(rows('recordings')[0].pendingStop, row.pendingStop, 'the reason survives the switch');
    assert.deepEqual(marksOf(rows('recordings')), ['d']);
  });
});

// ---- deleting ---------------------------------------------------------------------------------

test('delete all recordings keeps the device key; delete all data removes it, with or without a passphrase', async () => {
  await withProfile(async ({ idb, chrome, rows, allRows, deviceKeyRow }) => {
    const store = await start();
    const recording = sample('rec-1');
    await save(store, recording);
    await store.setSettings({ retentionDays: 30 });
    await store.setConsent({ accepted: true });
    const firstKey = deviceKeyRow();
    const oldBox = rows('resources')[0].d;

    // History › Delete all recordings: the recordings go, the key and the settings stay.
    await store.deleteAllRecordings();
    assert.equal(allRows().length, 0);
    assert.equal(deviceKeyRow().createdAtMs, firstKey.createdAtMs);
    assert.deepEqual(Object.keys(chrome.storage.local.data).sort(), ['consent', 'settings']);
    await save(store, recording);
    assert.deepEqual(await decryptBox(firstKey.key, rows('resources')[0].d), recording.batch.resources[0], 'the next recording uses the key that is there');

    // Settings › Delete all data: everything goes, the device key included.
    await store.eraseEverything();
    assert.equal(allRows().length, 0);
    assert.deepEqual(idb.rows(DB, 'keys'), [], 'the device key is deleted');
    assert.deepEqual(Object.keys(chrome.storage.local.data), []);
    assert.deepEqual(await store.protectionState(), { enabled: false, locked: false });
    assert.equal(await store.getMeta('rec-1'), null);

    // A recording after that gets a new key; the old one opens nothing any more.
    await save(store, recording);
    const secondKey = deviceKeyRow();
    assert.equal(secondKey.key.extractable, false);
    await assert.rejects(decryptBox(secondKey.key, oldBox), 'a new key, not the deleted one');
    expectLoaded(await store.loadRecording('rec-1'), recording);

    // With passphrase protection on and locked, delete all data needs no passphrase and
    // removes the device key as well.
    await store.enableProtection(PASSPHRASE);
    await store.lock();
    await store.eraseEverything();
    assert.equal(allRows().length, 0);
    assert.deepEqual(idb.rows(DB, 'keys'), []);
    assert.deepEqual(Object.keys(chrome.storage.local.data), []);
    assert.deepEqual(Object.keys(chrome.storage.session.data), []);
    assert.deepEqual(await store.protectionState(), { enabled: false, locked: false });
    await save(store, recording);
    assert.deepEqual(marksOf(allRows()), ['d'], 'back to the state after installation: encrypted under a new device key');
  });
});
