// Local store (section 5.5, PRV-01). Everything lives on the device:
//   IndexedDB            recordings and their records, and the device key
//   chrome.storage.local settings, labels, first-run consent, passphrase parameters
//   chrome.storage.session the unlocked passphrase key, for the browser session only
//
// Records are written as they arrive (PER-03). Every record body is encrypted with
// AES-256-GCM before it is stored: under the key derived from the passphrase when
// passphrase protection is on (SEC-07), under the device key otherwise.
//
// The device key lies in the same browser profile as the rows it encrypts. It keeps a
// recording from being read out of the profile files in passing. It does not keep out
// someone who can run code as the user: only the passphrase does that.

import { checkVerifier, decryptJson, deriveKey, encryptJson, exportKeyJwk, generateDeviceKey, makeVerifier, randomSalt } from './crypto.js';
import { DEFAULT_POLICY_PROFILE, DEFAULT_PROJECTION_DATE, normaliseProjectionDate, policyProfiles } from '../core/crypto-policy.js';
import { DEFAULT_TRUSTED_INTERCEPTION, INTERCEPTION_PRODUCTS } from '../core/data/tls-names.js';

const DB_NAME = 'schrodingers-cop';
const DB_VERSION = 2;
const STORES = ['recordings', 'resources', 'certs', 'steps', 'events', 'blobs'];
// Version 2 adds the store of the device key. It is not one of STORES: deleting
// recordings keeps the key, deleting all data removes it.
const KEY_STORE = 'keys';
const DEVICE_KEY_ID = 'device';

export const DEFAULT_SETTINGS = Object.freeze({
  preflightEnabled: true,
  preflightEndpoint: 'https://cloudflare.com/cdn-cgi/trace',
  retentionDays: 90,
  maxRequests: 25000,
  maxSteps: 2000,
  csvDelimiter: ',',
  foldHashedNames: true,
  recordPointerTrace: true,
  disableCacheWhileRecording: true,
  // From how many query parameters a request counts as data tier “low” (improvement
  // brief, section 3.2): on fetch, XHR, beacon, ping and WebSocket, and on every other
  // request. 0 switches the rule off for that group.
  tierLowQueryParamsData: 1,
  tierLowQueryParamsOther: 3,
  // Priority of an EXPOSURE-HNDL finding per shelf life of a recording, P1 to P3, and
  // whether data tier “high” raises it one step (improvement brief, work package 4).
  priorityShelfNotSet: 'P2',
  priorityShelfUnder1: 'P3',
  priorityShelf1to5: 'P2',
  priorityShelf5to10: 'P1',
  priorityShelfOver10: 'P1',
  priorityHighTierRaises: true,
  // Days before the end of a certificate from which R-CERT-EXPIRING is flagged (work
  // package 5, decision D4). A flag of the agility lens: it never changes a colour.
  certExpiringDays: 7,
  riskPatterns: ['delete', 'remove', 'pay now', 'place order', 'purchase', 'buy now', 'transfer', 'unsubscribe', 'cancel subscription'],
  cbomSpecVersion: '1.7',
  // Status under a profile of the policy pack at a projection date (WP10). A status never
  // changes a colour. projectionDate is the date chosen in a recording view; empty means
  // projectionDateDefault, which is the one set in Settings.
  policyProfile: DEFAULT_POLICY_PROFILE,
  projectionDateDefault: DEFAULT_PROJECTION_DATE,
  projectionDate: '',
  // The panel shows a summary first and folds the details away (summary-first redesign).
  // On: the details and the advanced actions of a recording start open.
  alwaysShowDetails: false,
  // Interception products whose handshakes are judged like any other (Settings › Advanced).
  // Behind any other product, or a private issuer across unrelated sites, endpoints are
  // Intercepted: yellow, to investigate. Issuers are parts of certificate issuer names the
  // user trusts as well, such as a company or test certificate authority.
  trustedInterceptionProducts: DEFAULT_TRUSTED_INTERCEPTION,
  trustedInterceptionIssuers: [],
});

let dbPromise = null;

function open() {
  if (!dbPromise) {
    dbPromise = new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, DB_VERSION);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains('recordings')) db.createObjectStore('recordings', { keyPath: 'id' });
        if (!db.objectStoreNames.contains('resources')) db.createObjectStore('resources', { keyPath: ['rec', 'id'] });
        if (!db.objectStoreNames.contains('certs')) db.createObjectStore('certs', { keyPath: ['rec', 'key'] });
        if (!db.objectStoreNames.contains('steps')) db.createObjectStore('steps', { keyPath: ['rec', 'seq'] });
        if (!db.objectStoreNames.contains('events')) db.createObjectStore('events', { keyPath: ['rec', 'seq'] });
        if (!db.objectStoreNames.contains('blobs')) db.createObjectStore('blobs', { keyPath: ['rec', 'name'] });
        if (!db.objectStoreNames.contains(KEY_STORE)) db.createObjectStore(KEY_STORE, { keyPath: 'id' });
      };
      request.onsuccess = () => {
        request.result.onversionchange = () => { request.result.close(); dbPromise = null; };
        resolve(request.result);
      };
      request.onerror = () => { dbPromise = null; reject(request.error); };
      request.onblocked = () => { dbPromise = null; reject(new Error('The local database is blocked by another open page of this extension.')); };
    });
  }
  return dbPromise;
}

function done(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error ?? new Error('The storage transaction was aborted.'));
  });
}

function request(req) {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

const rangeOf = (rec) => IDBKeyRange.bound([rec], [rec, []]);

// ---- encryption state ----------------------------------------------------------

let cachedKey; // undefined: not looked up yet; null: no key

/** The key derived from the passphrase, while protection is unlocked in this browser session. */
async function activeKey() {
  if (cachedKey !== undefined) return cachedKey;
  const { vaultKey } = await chrome.storage.session.get('vaultKey');
  cachedKey = vaultKey ? await crypto.subtle.importKey('jwk', vaultKey, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']) : null;
  return cachedKey;
}

export function forgetKeyCache() {
  cachedKey = undefined;
  cachedVault = undefined;
}

export class LockedError extends Error {
  constructor() {
    super('Stored recordings are protected by a passphrase. Unlock them first.');
    this.name = 'LockedError';
    this.code = 'locked';
  }
}

let cachedVault; // undefined: not looked up yet; null: protection is off

async function vaultState() {
  if (cachedVault === undefined) {
    const { vault } = await chrome.storage.local.get('vault');
    cachedVault = vault ?? null;
  }
  return cachedVault;
}

// The panel and the background worker each load this module. A change made in one
// reaches the other through the storage change event.
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && changes.vault) cachedVault = undefined;
  if (area === 'session' && changes.vaultKey) cachedKey = undefined;
});

/** @returns {Promise<{enabled: boolean, locked: boolean}>} */
export async function protectionState() {
  const vault = await vaultState();
  if (!vault) return { enabled: false, locked: false };
  return { enabled: true, locked: !(await activeKey()) };
}

/**
 * The device key: a random AES-256-GCM key that is generated here once and kept in
 * this database as a CryptoKey that cannot be exported. It is read from the database
 * for every operation and not kept in a variable between them, so that a deletion in
 * one page of the extension holds for the others at once.
 * @param {{create?: boolean}} [options] create: make the key when there is none
 * @returns {Promise<CryptoKey|null>}
 */
async function deviceKey({ create = false } = {}) {
  const db = await open();
  const stored = await request(db.transaction(KEY_STORE).objectStore(KEY_STORE).get(DEVICE_KEY_ID));
  if (stored?.key || !create) return stored?.key ?? null;
  const fresh = await generateDeviceKey();
  // Looked up again inside the writing transaction: another page of the extension may
  // have made the key meanwhile. Written to disk before a row is encrypted under it.
  const tx = db.transaction(KEY_STORE, 'readwrite', { durability: 'strict' });
  const keys = tx.objectStore(KEY_STORE);
  const existing = await request(keys.get(DEVICE_KEY_ID));
  if (!existing?.key) keys.put({ id: DEVICE_KEY_ID, key: fresh, createdAtMs: Date.now() });
  await done(tx);
  return existing?.key ?? fresh;
}

/**
 * How a stored row holds its body:
 *   d  encrypted under the device key
 *   e  encrypted under the key derived from the passphrase
 *   p  not encrypted: the layout before the device key. Never written any more; such a
 *      row is still read, and encryptStoredRows() rewrites it at the next start.
 */
const bodyMark = (row) => (Object.hasOwn(row, 'd') ? 'd' : Object.hasOwn(row, 'e') ? 'e' : 'p');

/**
 * The key that rows are written under now, looked up once for one operation.
 * @returns {Promise<(value: any) => Promise<{d: object}|{e: object}>>}
 */
async function sealer() {
  if (await vaultState()) {
    const key = await activeKey();
    if (!key) throw new LockedError();
    return async (value) => ({ e: await encryptJson(key, value) });
  }
  const key = await deviceKey({ create: true });
  return async (value) => ({ d: await encryptJson(key, value) });
}

/**
 * Reads the rows of one operation, whichever key each lies under. A key is looked up
 * when the first row needs it.
 * @param {CryptoKey} [passphraseKey] the key to read passphrase rows with, when it is not the unlocked one
 * @returns {(stored: object|null|undefined) => Promise<any>}
 */
function opener(passphraseKey) {
  let device;
  let pass = passphraseKey;
  return async (stored) => {
    if (!stored) return null;
    const mark = bodyMark(stored);
    if (mark === 'p') return stored.p;
    if (mark === 'd') {
      const key = await (device ??= deviceKey());
      if (!key) throw new Error('This recording cannot be read: the device key it was stored under is no longer on this device.');
      return decryptJson(key, stored.d);
    }
    const key = await (pass ??= activeKey());
    if (!key) throw new LockedError();
    return decryptJson(key, stored.e);
  };
}

// Changes to the recordings run one after another, and never while rows are being
// re-encrypted: a re-encryption reads rows and writes them back.
let lastChange = Promise.resolve();
function exclusive(work) {
  const run = lastChange.then(work);
  lastChange = run.catch(() => {});
  return run;
}

// ---- recordings ----------------------------------------------------------------

/** Fields kept in clear so the history list and clean-up work while locked. */
function metaRow(meta, body) {
  return { id: meta.id, startedAtMs: meta.startedAtMs, importedAtMs: meta.importedAtMs ?? null, status: meta.status, tabId: meta.tabId ?? null, tabTarget: meta.tabTarget ?? null, ...body };
}

export function putMeta(meta) {
  return exclusive(async () => {
    const db = await open();
    const seal = await sealer();
    const row = metaRow(meta, await seal(meta));
    const tx = db.transaction('recordings', 'readwrite');
    tx.objectStore('recordings').put(row);
    await done(tx);
  });
}

async function readMeta(db, id, unseal) {
  if (typeof id !== 'string' || !id) return null;
  const row = await request(db.transaction('recordings').objectStore('recordings').get(id));
  return row ? unseal(row) : null;
}

export async function getMeta(id) {
  return readMeta(await open(), id, opener());
}

/** All recordings, newest first. */
export async function listMetas() {
  const db = await open();
  const rows = await request(db.transaction('recordings').objectStore('recordings').getAll());
  const unseal = opener();
  const metas = [];
  for (const row of rows) metas.push(await unseal(row));
  return metas.sort((a, b) => b.startedAtMs - a.startedAtMs);
}

/** Clear-text rows only, usable while locked: id, start time, status, tab. */
export async function listMetaRows() {
  const db = await open();
  const rows = await request(db.transaction('recordings').objectStore('recordings').getAll());
  return rows.map((r) => ({ id: r.id, startedAtMs: r.startedAtMs, importedAtMs: r.importedAtMs ?? null, status: r.status, tabId: r.tabId, tabTarget: r.tabTarget ?? null, pendingStop: r.pendingStop ?? null }));
}

/**
 * Note in clear text that a recording was cut off and how it has to be closed, for
 * the case that it cannot be closed now because storage is locked (REL-01). The row
 * leaves the state "recording", so nothing treats it as running any more.
 */
export function markInterrupted(id, { reason, detail }) {
  if (typeof id !== 'string' || !id) return Promise.resolve();
  return exclusive(async () => {
    const db = await open();
    const tx = db.transaction('recordings', 'readwrite');
    const row = await request(tx.objectStore('recordings').get(id));
    if (row && row.status === 'recording') {
      tx.objectStore('recordings').put({ ...row, status: 'interrupted', tabId: null, tabTarget: null, pendingStop: { reason: String(reason).slice(0, 40), detail: String(detail ?? '').slice(0, 300) } });
    }
    await done(tx);
  });
}

/**
 * Write a batch of records of one recording in one transaction.
 *
 * Nothing is written once the recording is gone. A batch can still be on its way when the
 * recording is deleted: the capture of a tab can hand over a last step or event while the
 * recording is stopping, and that write is queued after the stop. Such rows would belong
 * to no recording, and nothing would ever show them or remove them again, because the
 * history and retention both walk the `recordings` store.
 *
 * @param {string} rec recording id
 * @param {{resources?: object[], certs?: object[], steps?: object[], events?: object[], blobs?: Record<string, any>}} batch
 * @returns {Promise<boolean>} false when the recording is no longer stored
 */
export function putBatch(rec, batch) {
  const items = [];
  for (const r of batch.resources ?? []) items.push(['resources', { rec, id: r.id }, r]);
  for (const c of batch.certs ?? []) items.push(['certs', { rec, key: c.key }, c]);
  for (const s of batch.steps ?? []) items.push(['steps', { rec, seq: s.scc?.seq ?? 0 }, s]);
  for (const e of batch.events ?? []) items.push(['events', { rec, seq: e.seq }, e]);
  for (const [name, value] of Object.entries(batch.blobs ?? {})) items.push(['blobs', { rec, name }, value]);
  if (!items.length) return Promise.resolve(true);
  return exclusive(async () => {
    const db = await open();
    const seal = await sealer();
    const rows = [];
    for (const [store, keys, value] of items) rows.push([store, { ...keys, ...(await seal(value)) }]);
    // The look-up and the writes are one transaction, so a deletion cannot fall between them.
    const tx = db.transaction(['recordings', ...new Set(rows.map(([store]) => store))], 'readwrite');
    const there = Boolean(await request(tx.objectStore('recordings').get(rec)));
    if (there) for (const [store, row] of rows) tx.objectStore(store).put(row);
    await done(tx);
    return there;
  });
}

/** Remove single certificate rows of a recording. */
export function deleteCerts(rec, keys) {
  if (!keys?.length) return Promise.resolve();
  return exclusive(async () => {
    const db = await open();
    const tx = db.transaction('certs', 'readwrite');
    for (const key of keys) tx.objectStore('certs').delete([rec, key]);
    await done(tx);
  });
}

/** Remove single resource rows of a recording. */
export function deleteResources(rec, ids) {
  if (!ids?.length) return Promise.resolve();
  return exclusive(async () => {
    const db = await open();
    const tx = db.transaction('resources', 'readwrite');
    for (const id of ids) tx.objectStore('resources').delete([rec, id]);
    await done(tx);
  });
}

async function readAll(db, store, rec, unseal) {
  const rows = await request(db.transaction(store).objectStore(store).getAll(rangeOf(rec)));
  const out = [];
  for (const row of rows) out.push(await unseal(row));
  return out;
}

async function readBlob(db, rec, name, unseal) {
  const row = await request(db.transaction('blobs').objectStore('blobs').get([rec, name]));
  return row ? unseal(row) : null;
}

export async function getBlob(rec, name) {
  return readBlob(await open(), rec, name, opener());
}

/** Everything stored for one recording. */
export async function loadRecording(id) {
  const db = await open();
  const unseal = opener();
  const meta = await readMeta(db, id, unseal);
  if (!meta) return null;
  const [resources, certs, steps, events] = await Promise.all([
    readAll(db, 'resources', id, unseal), readAll(db, 'certs', id, unseal), readAll(db, 'steps', id, unseal), readAll(db, 'events', id, unseal),
  ]);
  const pointerTrace = (await readBlob(db, id, 'pointerTrace', unseal)) ?? [];
  return { meta, resources, certs, steps, events, pointerTrace };
}

export function deleteRecording(id) {
  if (typeof id !== 'string' || !id) return Promise.resolve();
  return exclusive(async () => {
    const db = await open();
    const tx = db.transaction(STORES, 'readwrite');
    tx.objectStore('recordings').delete(id);
    for (const store of STORES.slice(1)) tx.objectStore(store).delete(rangeOf(id));
    await done(tx);
  });
}

async function clearStores(names) {
  const db = await open();
  const tx = db.transaction(names, 'readwrite');
  for (const store of names) tx.objectStore(store).clear();
  await done(tx);
}

/** Delete every recording (HIS-06). Settings, labels and the device key are kept. */
export function deleteAllRecordings() {
  return exclusive(() => clearStores(STORES));
}

/** The recordings that have rows in a store, read from its keys alone: one look-up per recording. */
async function recordingsIn(db, store) {
  const rows = db.transaction(store).objectStore(store);
  const ids = [];
  let range;
  for (;;) {
    const [key] = await request(rows.getAllKeys(range, 1));
    if (!key) return ids;
    ids.push(key[0]);
    range = IDBKeyRange.lowerBound([key[0], []], true);
  }
}

/**
 * Delete rows that belong to no recording (HIS-06). `putBatch` leaves none; a build
 * before it could, when a batch was still on its way as the recording was deleted.
 * Nothing shows such a row and retention never reaches it, so it is removed here, at
 * every start of the worker. Reads keys and deletes only, so it needs no key and also
 * runs while passphrase protection is locked.
 * @returns {Promise<{removed: number}>} rows deleted
 */
export function removeOrphanRows() {
  return exclusive(async () => {
    const db = await open();
    const known = new Set(await request(db.transaction('recordings').objectStore('recordings').getAllKeys()));
    let removed = 0;
    for (const store of STORES.slice(1)) {
      const strays = (await recordingsIn(db, store)).filter((rec) => !known.has(rec));
      if (!strays.length) continue;
      const tx = db.transaction(store, 'readwrite');
      for (const rec of strays) {
        removed += await request(tx.objectStore(store).count(rangeOf(rec)));
        tx.objectStore(store).delete(rangeOf(rec));
      }
      await done(tx);
    }
    return { removed };
  });
}

/**
 * Delete everything this extension stored on the device (HIS-06, PRV-04): recordings,
 * the device key, labels, settings, the first-run confirmation and the passphrase
 * protection. The extension is then as it was after installation. Needs no passphrase,
 * so it is also the way out for someone who has forgotten theirs.
 */
export function eraseEverything() {
  return exclusive(async () => {
    await clearStores([...STORES, KEY_STORE]);
    await chrome.storage.local.clear();
    await chrome.storage.session.remove('vaultKey');
    cachedKey = null;
    cachedVault = null;
  });
}

/** Bytes used by this extension's local data, as the browser estimates it. */
export async function storageUsage() {
  try {
    const estimate = await navigator.storage.estimate();
    return { usage: estimate.usage ?? null, quota: estimate.quota ?? null };
  } catch {
    return { usage: null, quota: null };
  }
}

/**
 * Remove recordings older than the retention period (HIS-07).
 * The period counts from the start of a recording, or from the moment it was imported
 * when that is later, so a colleague's older file is not removed right after import.
 * Works on clear-text rows, so it also runs while storage is locked.
 * @returns {Promise<number>} number of recordings removed
 */
export async function pruneOld(retentionDays, now = Date.now()) {
  if (!retentionDays || retentionDays <= 0) return 0;
  const cutoff = now - retentionDays * 86_400_000;
  let removed = 0;
  for (const row of await listMetaRows()) {
    if (row.status === 'recording' || !(Math.max(row.startedAtMs, row.importedAtMs ?? 0) < cutoff)) continue;
    await deleteRecording(row.id);
    removed += 1;
  }
  return removed;
}

// ---- encryption at rest: the device key and passphrase protection (SEC-07) --------

function keyFields(store, row) {
  if (store === 'recordings') return { id: row.id, startedAtMs: row.startedAtMs, importedAtMs: row.importedAtMs ?? null, status: row.status, tabId: row.tabId ?? null, tabTarget: row.tabTarget ?? null, ...(row.pendingStop ? { pendingStop: row.pendingStop } : {}) };
  if (store === 'resources') return { rec: row.rec, id: row.id };
  if (store === 'certs') return { rec: row.rec, key: row.key };
  if (store === 'blobs') return { rec: row.rec, name: row.name };
  return { rec: row.rec, seq: row.seq };
}

const LAST_KEY_PART = { resources: 'id', certs: 'key', steps: 'seq', events: 'seq', blobs: 'name' };
const REKEY_CHUNK = 500;

/**
 * Write every row that does not lie under the key in force again under that key.
 *
 * Recordings go one by one, and the row in `recordings` is written last. So a recording
 * whose row there lies under the key in force is complete and is not read again, and a
 * run that was cut off is found and finished by the next one.
 *
 * Rows of a recording that has no row in `recordings` are covered as well.
 * `removeOrphanRows` deletes those at the start of the worker, so normally there are
 * none; this is here so that a row a deletion could not remove is encrypted all the same.
 *
 * Call inside exclusive().
 * @param {'d'|'e'} mark how rows are held under the key in force
 * @param {() => Promise<CryptoKey>} keyInForce asked once, when the first row needs it
 * @param {CryptoKey} [passphraseKey] reads passphrase rows when protection is not unlocked
 * @returns {Promise<{rewritten: number, failed: number}>} recordings written again, and
 *   recordings left as they were because a row could not be read or written
 */
async function rekey(mark, keyInForce, passphraseKey) {
  const db = await open();
  const metas = await request(db.transaction('recordings').objectStore('recordings').getAll());
  const unseal = opener(passphraseKey);
  let key;
  const moved = async (store, row) => ({ ...keyFields(store, row), [mark]: await encryptJson(await (key ??= keyInForce()), await unseal(row)) });
  const write = async (store, rows) => {
    if (!rows.length) return;
    const tx = db.transaction(store, 'readwrite');
    for (const row of rows) tx.objectStore(store).put(row);
    await done(tx);
  };
  /** The rows of one recording in one store, a chunk at a time. */
  const moveRows = async (store, rec) => {
    let range = rangeOf(rec);
    for (;;) {
      const rows = await request(db.transaction(store).objectStore(store).getAll(range, REKEY_CHUNK));
      const next = [];
      for (const row of rows) if (bodyMark(row) !== mark) next.push(await moved(store, row));
      await write(store, next);
      if (rows.length < REKEY_CHUNK) return;
      range = IDBKeyRange.bound([rec, rows.at(-1)[LAST_KEY_PART[store]]], [rec, []], true);
    }
  };
  const result = { rewritten: 0, failed: 0 };
  for (const meta of metas) {
    if (bodyMark(meta) === mark) continue;
    try {
      for (const store of STORES.slice(1)) await moveRows(store, meta.id);
      await write('recordings', [await moved('recordings', meta)]);
      result.rewritten += 1;
    } catch {
      result.failed += 1;
    }
  }
  const known = new Set(metas.map((meta) => meta.id));
  const present = await Promise.all(STORES.slice(1).map((store) => recordingsIn(db, store)));
  for (const [at, store] of STORES.slice(1).entries()) {
    for (const rec of present[at]) {
      if (known.has(rec)) continue;
      try { await moveRows(store, rec); } catch { result.failed += 1; }
    }
  }
  return result;
}

/**
 * Bring what is stored under the key in force. Runs at every start of the worker and
 * after an unlock. It encrypts the plain rows that a version before the device key
 * wrote, and it finishes a switch of passphrase protection that was cut off. While
 * protection is on and locked nothing can be written; the unlock runs it again.
 * With nothing to do it reads the rows of `recordings` and, per store, one key per
 * recording.
 * @returns {Promise<{rewritten: number, failed: number, locked?: boolean}>}
 */
export function encryptStoredRows() {
  return exclusive(async () => {
    if (!(await vaultState())) return rekey('d', () => deviceKey({ create: true }));
    const key = await activeKey();
    if (!key) return { rewritten: 0, failed: 0, locked: true };
    return rekey('e', async () => key);
  });
}

/** Switch passphrase protection on and move what is stored from the device key to the passphrase key. */
export async function enableProtection(passphrase) {
  if (typeof passphrase !== 'string' || passphrase.length < 8) throw new Error('Choose a passphrase of at least 8 characters.');
  return exclusive(async () => {
    if (await vaultState()) throw new Error('Passphrase protection is already on.');
    const salt = randomSalt();
    const key = await deriveKey(passphrase, salt);
    // The salt is stored before a row is written under the new key, so no row can end up
    // under a key that cannot be derived again. Cut off after this, protection is on and
    // the next unlock moves the rows that are left.
    await chrome.storage.local.set({ vault: { version: 1, salt, verifier: await makeVerifier(key), kdf: 'PBKDF2-SHA-256', iterations: 600000, cipher: 'AES-256-GCM' } });
    await chrome.storage.session.set({ vaultKey: await exportKeyJwk(key) });
    cachedKey = key;
    cachedVault = undefined;
    const { failed } = await rekey('e', async () => key);
    if (failed) throw new Error(`Passphrase protection is on, but ${failed} ${failed === 1 ? 'recording' : 'recordings'} could not be re-encrypted and still lie under the device key.`);
  });
}

/** Unlock for this browser session. @returns {Promise<boolean>} false when the passphrase is wrong */
export async function unlock(passphrase) {
  const vault = await vaultState();
  if (!vault) return true;
  const key = await deriveKey(String(passphrase ?? ''), vault.salt);
  if (!(await checkVerifier(key, vault.verifier))) return false;
  await chrome.storage.session.set({ vaultKey: await exportKeyJwk(key) });
  cachedKey = key;
  // Rows that a cut-off switch left under the device key move to the passphrase key now.
  await encryptStoredRows().catch(() => {});
  return true;
}

export async function lock() {
  await chrome.storage.session.remove('vaultKey');
  cachedKey = null;
}

/**
 * Switch passphrase protection off and move what is stored back to the device key.
 * Nothing is stored unencrypted. Needs the passphrase.
 */
export function disableProtection(passphrase) {
  return exclusive(async () => {
    const vault = await vaultState();
    if (!vault) return;
    const key = await deriveKey(String(passphrase ?? ''), vault.salt);
    if (!(await checkVerifier(key, vault.verifier))) throw new Error('The passphrase is not correct.');
    // The passphrase parameters go last: until every row lies under the device key, the
    // passphrase can still open the rest.
    const { failed } = await rekey('d', () => deviceKey({ create: true }), key);
    if (failed) throw new Error(`${failed} ${failed === 1 ? 'recording' : 'recordings'} could not be re-encrypted, so passphrase protection stays on.`);
    await chrome.storage.local.remove('vault');
    await chrome.storage.session.remove('vaultKey');
    cachedKey = null;
    cachedVault = null;
  });
}

// ---- settings, labels, consent ---------------------------------------------------

export async function getSettings() {
  const { settings } = await chrome.storage.local.get('settings');
  return { ...DEFAULT_SETTINGS, ...(settings ?? {}) };
}

export async function setSettings(patch) {
  const current = await getSettings();
  const next = { ...current };
  for (const [key, value] of Object.entries(patch ?? {})) {
    if (!Object.hasOwn(DEFAULT_SETTINGS, key)) continue;
    const kind = typeof DEFAULT_SETTINGS[key];
    if (Array.isArray(DEFAULT_SETTINGS[key])) {
      if (Array.isArray(value)) next[key] = value.filter((v) => typeof v === 'string' && v.trim()).map((v) => v.trim().slice(0, 200)).slice(0, 50);
    } else if (kind === 'number') {
      const n = Number(value);
      if (Number.isFinite(n) && n >= 0) next[key] = Math.round(n);
    } else if (kind === 'boolean') next[key] = Boolean(value);
    else if (kind === 'string' && typeof value === 'string') next[key] = value.trim().slice(0, 500);
  }
  if (next.csvDelimiter !== ';') next.csvDelimiter = ',';
  // Only products this build recognises can be trusted by name.
  next.trustedInterceptionProducts = next.trustedInterceptionProducts.filter((p) => INTERCEPTION_PRODUCTS.some((k) => k.product === p));
  next.maxRequests = Math.min(200000, Math.max(100, next.maxRequests));
  next.maxSteps = Math.min(20000, Math.max(10, next.maxSteps));
  next.tierLowQueryParamsData = Math.min(1000, next.tierLowQueryParamsData);
  next.tierLowQueryParamsOther = Math.min(1000, next.tierLowQueryParamsOther);
  next.certExpiringDays = Math.min(365, next.certExpiringDays);
  for (const key of ['priorityShelfNotSet', 'priorityShelfUnder1', 'priorityShelf1to5', 'priorityShelf5to10', 'priorityShelfOver10']) {
    if (!['P1', 'P2', 'P3'].includes(next[key])) next[key] = ['P1', 'P2', 'P3'].includes(current[key]) ? current[key] : DEFAULT_SETTINGS[key];
  }
  // Policy profile and projection dates: a value that is not one keeps the current one.
  if (!policyProfiles().some((p) => p.id === next.policyProfile)) {
    next.policyProfile = policyProfiles().some((p) => p.id === current.policyProfile) ? current.policyProfile : DEFAULT_SETTINGS.policyProfile;
  }
  next.projectionDateDefault = normaliseProjectionDate(next.projectionDateDefault)
    ?? normaliseProjectionDate(current.projectionDateDefault) ?? DEFAULT_SETTINGS.projectionDateDefault;
  if (next.projectionDate !== '') {
    next.projectionDate = normaliseProjectionDate(next.projectionDate)
      ?? (current.projectionDate === '' ? '' : normaliseProjectionDate(current.projectionDate) ?? '');
  }
  try {
    const u = new URL(next.preflightEndpoint);
    if (u.protocol !== 'https:') throw new Error('not https');
  } catch {
    next.preflightEndpoint = current.preflightEndpoint;
  }
  await chrome.storage.local.set({ settings: next });
  return next;
}

/** Labels per endpoint key; they persist across recordings (ATT-06). */
export async function getLabels() {
  const { labels } = await chrome.storage.local.get('labels');
  return labels ?? {};
}

export async function setLabel(endpointKey, label) {
  const labels = await getLabels();
  const clean = {};
  for (const field of ['vendor', 'category', 'contact', 'note']) {
    const value = typeof label?.[field] === 'string' ? label[field].trim().slice(0, 300) : '';
    if (value) clean[field] = value;
  }
  if (Object.keys(clean).length) labels[String(endpointKey).slice(0, 300)] = clean;
  else delete labels[endpointKey];
  await chrome.storage.local.set({ labels });
  return labels;
}

export async function getConsent() {
  const { consent } = await chrome.storage.local.get('consent');
  return consent ?? null;
}

export async function setConsent(consent) {
  await chrome.storage.local.set({ consent });
}
