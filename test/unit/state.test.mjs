// Request accounting and evidence states (improvement brief, work package 1).
// Every request is in exactly one state, every endpoint is in exactly one state,
// and the buckets add up to the totals.

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  CaptureController, CaptureSession, DEFAULT_TRUSTED_INTERCEPTION, ENDPOINT_CSV_HEADER, ENDPOINT_STATES, EVIDENCE_QUALITY, FLAG, NATIVE_FORMAT_VERSION,
  RECORDING_SCHEMA, REQUEST_STATES, RESOURCE_CSV_HEADER, RULESET, SENSITIVITY_NOTICE, STATE, STATE_RULE, STATE_RULES,
  assembleRecording, cbomJson, createMeta, endpointDetail, endpointRows, endpointStateOf, evidenceQualityOf, exportNative,
  importNative, keyExchangeMix, requestState, resourceRows, schemaOf, siteResources, stateColour, summaryOf, toPlaywright,
  RECORDING_OUTCOME, outcomeOf, unknownReasonOf,
} from '../../extension/core/index.js';
import { CLASSICAL, Page, TLS12, sampleSite, scriptInitiator } from '../helpers/cdp-fixtures.mjs';
import { cbomErrors } from '../helpers/cbom-schema.mjs';
import { looksLikeIdentifier, redactFixtureUrl, redactRecordingFile } from '../../scripts/make-fixture.mjs';

const sum = (object, keys) => keys.reduce((n, key) => n + (object[key] ?? 0), 0);
const endpoint = (inventory, host) => inventory.endpoints.find((e) => e.host === host);
const QUIC = { protocol: 'QUIC' };
const OTHER_EXTENSION = `chrome-extension://${'abcdefghijklmnop'.repeat(2)}`;

/** A page with one request of every kind the accounting has to place. */
function everyKind() {
  const page = new Page();
  const doc = 'https://www.example.com/';
  page.document(doc, { cookies: true });
  page.request('https://green.example.net/a.js', { type: 'Script' });
  page.request('https://classical.example.net/a.js', { type: 'Script', tls: CLASSICAL });
  page.request('https://old.example.net/a.css', { type: 'Stylesheet', tls: TLS12 });
  page.request('http://plain.example.net/a.png', { type: 'Image' });
  page.request('https://cached.example.net/a.png', { type: 'Image', fromDiskCache: true });
  page.request('https://worker.example.net/a.json', { type: 'Fetch', fromServiceWorker: true });
  page.request('https://prefetched.example.net/next', { type: 'Document', fromPrefetchCache: true, frameId: 'FRAME-2' });
  page.request('https://blocked.example.net/t.js', { type: 'Script', tls: null, fail: { errorText: 'net::ERR_BLOCKED_BY_CLIENT', blockedReason: 'inspector' } });
  page.request('https://cancelled.example.net/t.js', { type: 'Script', tls: null, fail: { errorText: 'net::ERR_ABORTED', canceled: true } });
  page.request('https://failed.example.net/t.js', { type: 'Script', tls: null, fail: { errorText: 'net::ERR_CONNECTION_RESET' } });
  page.request('https://opaque.example.net/t', { type: 'Fetch', tls: null });
  page.request('https://slow.example.net/t', { type: 'Fetch', pending: true });
  page.request('data:image/png;base64,AAAA', { type: 'Image' });
  page.request('blob:https://www.example.com/1c0b', { type: 'Other' });
  page.request('https://sync.helper.example/v1', { type: 'Fetch', tls: CLASSICAL, initiator: scriptInitiator(`${OTHER_EXTENSION}/content.js`) });
  return page;
}

test('every request is in exactly one state and the buckets add up to the request total', () => {
  const rec = everyKind().recording();
  const { counts, resourceInfo } = rec.inventory;
  const requests = counts.requests;

  assert.equal(sum(requests, REQUEST_STATES), requests.total, 'request buckets add up');
  assert.equal(requests.total, siteResources(rec).length, 'the total is every request of the site');
  assert.equal(requests.total, rec.resources.length - 1, 'the request of the other extension is outside the total');
  assert.equal(counts.extensions.requests, 1, 'and is counted apart');

  assert.deepEqual(requests, { 'red': 3, 'green': 2, 'intercepted': 0, 'not-observed': 3, 'unknown': 5, 'not-network': 2, 'total': 15 });
  assert.deepEqual(counts.notObserved, { 'cache': 1, 'service-worker': 1, 'prefetch': 1 });
  assert.deepEqual(counts.unknownReasons, { blocked: 1, cancelled: 1, failed: 1, opaque: 1, unfinished: 1 });

  // Each site request carries its state; no request has two and none has none.
  for (const r of siteResources(rec)) assert.ok(REQUEST_STATES.includes(resourceInfo[r.id].s), `${r.url} has a state`);
  assert.ok(!REQUEST_STATES.includes(STATE.INCONSISTENT), 'a single request is never inconsistent');

  // The same numbers folded into three colours, in the shape earlier builds stored.
  assert.deepEqual(counts.resources, { red: 3, green: 2, unknown: 8, excluded: 2, total: 15 });
  assert.equal(counts.resources.red + counts.resources.green + counts.resources.unknown + counts.resources.excluded, counts.resources.total);
});

test('every endpoint is in exactly one state and the states add up to the endpoint total', () => {
  const { counts, endpoints } = everyKind().recording().inventory;
  assert.equal(sum(counts.states, ENDPOINT_STATES), counts.states.total);
  assert.equal(counts.states.total, endpoints.length);
  assert.deepEqual(counts.states, { 'total': 13, 'red': 3, 'inconsistent': 0, 'intercepted': 0, 'not-observed': 3, 'unknown': 5, 'green': 2 });
  assert.deepEqual(counts.endpoints, { red: 3, green: 2, unknown: 8, total: 13 });
  for (const e of endpoints) {
    assert.ok(ENDPOINT_STATES.includes(e.state));
    assert.equal(e.verdict, stateColour(e.state), 'the colour follows from the state');
    assert.equal(sum(e.stateCounts, ['red', 'green', 'intercepted', 'not-observed', 'unknown']), e.requestCount, `${e.host}: its requests add up`);
  }
});

test('a request answered from a cache, by a service worker or from a prefetch is Not observed (R-NOT-OBSERVED)', () => {
  const rec = everyKind().recording();
  for (const host of ['cached.example.net', 'worker.example.net', 'prefetched.example.net']) {
    const ep = endpoint(rec.inventory, host);
    assert.equal(ep.state, STATE.NOT_OBSERVED, host);
    assert.equal(ep.verdict, 'unknown', 'not observed is grey, never red or green');
    assert.deepEqual(ep.ruleIds, [STATE_RULE.NOT_OBSERVED]);
    assert.deepEqual(ep.observedRuleIds, ['R-NOEVIDENCE'], 'the stored rule ID keeps its meaning');
  }
  // The stored record is untouched: the state is derived, not written back.
  const cached = rec.resources.find((r) => r.host === 'cached.example.net');
  assert.equal(cached.ruleId, 'R-NOEVIDENCE');
  assert.equal(cached.verdict, 'unknown');
  assert.equal(rec.inventory.evidenceQuality, EVIDENCE_QUALITY.CACHE);
  assert.equal(rec.meta.evidenceQuality, EVIDENCE_QUALITY.CACHE, 'stored with the recording when it stops');
});

test('Unknown carries a reason code: blocked, failed, cancelled, opaque or unfinished', () => {
  const rec = everyKind().recording();
  const reason = (host) => requestState(rec.resources.find((r) => r.host === host)).reason;
  assert.equal(reason('blocked.example.net'), 'blocked');
  assert.equal(reason('cancelled.example.net'), 'cancelled');
  assert.equal(reason('failed.example.net'), 'failed');
  assert.equal(reason('opaque.example.net'), 'opaque');
  assert.equal(reason('slow.example.net'), 'unfinished');
  assert.equal(unknownReasonOf('websocket-tls-not-exposed'), 'opaque');
  for (const host of ['blocked.example.net', 'opaque.example.net']) {
    const ep = endpoint(rec.inventory, host);
    assert.equal(ep.state, STATE.UNKNOWN);
    assert.deepEqual(ep.ruleIds, ['R-NOEVIDENCE']);
  }
});

test('an endpoint that negotiated classical and PQ groups in one recording is Inconsistent (R-KEX-MIXED)', () => {
  const page = new Page();
  page.document('https://www.example.com/');
  const host = 'https://cdn.design.example.net';
  for (let i = 0; i < 3; i++) page.request(`${host}/h3-${i}.js`, { type: 'Script', tls: QUIC, httpProtocol: 'h3', connectionId: 501, remoteIp: '203.0.113.20' });
  page.request(`${host}/h3-other.js`, { type: 'Script', tls: QUIC, httpProtocol: 'h3', connectionId: 502, remoteIp: '203.0.113.21' });
  for (let i = 0; i < 2; i++) page.request(`${host}/h2-${i}.css`, { type: 'Stylesheet', tls: CLASSICAL, httpProtocol: 'h2', connectionId: 503, remoteIp: '203.0.113.20' });
  const rec = page.recording();
  const ep = endpoint(rec.inventory, 'cdn.design.example.net');

  assert.equal(ep.state, STATE.INCONSISTENT);
  assert.equal(ep.verdict, 'red', 'inconsistent counts as red');
  assert.deepEqual(ep.ruleIds, [STATE_RULE.MIXED, 'R-PQ-KEX', 'R-KEX-CLASSICAL']);
  assert.deepEqual(ep.stateCounts, { 'red': 2, 'green': 4, 'intercepted': 0, 'not-observed': 0, 'unknown': 0 }, 'each request stays red or green');

  // Counts per group and per protocol, the classical side first.
  assert.deepEqual(ep.mix, [
    { group: 'X25519', tlsProtocol: 'TLS 1.3', httpProtocol: 'h2', verdict: 'red', requests: 2, connections: 1 },
    { group: 'X25519MLKEM768', tlsProtocol: 'QUIC', httpProtocol: 'h3', verdict: 'green', requests: 4, connections: 2 },
  ]);
  assert.deepEqual(summaryOf(rec.inventory).endpoints.find((e) => e.host === 'cdn.design.example.net').mix, ep.mix, 'the row in the panel gets the same counts');

  const { counts } = rec.inventory;
  assert.equal(counts.states.inconsistent, 1);
  assert.equal(counts.states.red, 0);
  assert.equal(counts.endpoints.red, 1, 'and is part of the red colour count');
  assert.equal(rec.inventory.verdict, 'red');
  assert.equal(rec.inventory.endpoints[0].host, 'cdn.design.example.net', 'listed with the reds, before green');

  // TLS 1.2 beside a PQ group is the same finding.
  const old = new Page();
  old.document('https://www.example.com/');
  old.request('https://edge.example.net/a', { tls: TLS12, connectionId: 601 });
  old.request('https://edge.example.net/b', { connectionId: 602 });
  assert.equal(endpoint(old.recording().inventory, 'edge.example.net').state, STATE.INCONSISTENT);

  // A rejected certificate beside a PQ group is red, not a mix of key exchange.
  const cert = new Page();
  cert.document('https://www.example.com/');
  cert.request('https://shop.example.net/a');
  cert.request('https://shop.example.net/b', { tls: null, fail: { errorText: 'net::ERR_CERT_DATE_INVALID' } });
  assert.equal(endpoint(cert.recording().inventory, 'shop.example.net').state, STATE.RED);

  // One classical and one green endpoint do not make either inconsistent.
  const two = sampleSite().recording().inventory;
  assert.equal(two.counts.states.inconsistent, 0);
});

test('endpoints behind an interception product that is not trusted are Intercepted (yellow) and leave the red and green counts (R-INTERCEPTED)', () => {
  const issuer = 'Bitdefender Personal CA.Net-Defender';
  const behind = { issuer, certificateTransparencyCompliance: 'unknown' };
  const untrusted = { products: [], issuers: [] };
  const page = new Page();
  page.document('https://www.example.com/', { tls: { ...behind, ...CLASSICAL }, cookies: true });
  page.request('https://cdn.vendor-a.net/x.js', { type: 'Script', tls: { ...behind, ...CLASSICAL, subjectName: 'cdn.vendor-a.net' } });
  page.request('https://api.vendor-b.net/v1', { type: 'Fetch', tls: { ...behind, subjectName: 'api.vendor-b.net' } });
  page.request('https://direct.vendor-c.net/x.js', { type: 'Script', tls: { ...CLASSICAL, subjectName: 'direct.vendor-c.net' } });
  page.request('http://plain.vendor-d.net/x.png', { type: 'Image' });
  const rec = page.recording('example.com', {}, { trustedInterception: untrusted });
  const { counts, endpoints, warnings } = rec.inventory;

  for (const host of ['www.example.com', 'cdn.vendor-a.net', 'api.vendor-b.net']) {
    const ep = endpoint(rec.inventory, host);
    assert.equal(ep.state, STATE.INTERCEPTED, host);
    assert.equal(ep.verdict, 'unknown', 'neither red nor green');
    assert.deepEqual(ep.ruleIds, [STATE_RULE.INTERCEPTED]);
    assert.deepEqual(ep.interception, { issuer, product: 'Bitdefender', trusted: false });
    assert.equal(ep.dataCarrying, false, 'not a data-carrying red either');
    assert.ok(ep.flags.includes(FLAG.INTERCEPTION));
    assert.ok(ep.connections.every((c) => c.intercepted && c.trustedVia === null));
  }
  // What the browser negotiated with the product is still on record.
  assert.deepEqual(endpoint(rec.inventory, 'cdn.vendor-a.net').observedRuleIds, ['R-KEX-CLASSICAL']);
  assert.equal(rec.resources.find((r) => r.host === 'cdn.vendor-a.net').verdict, 'red', 'the stored verdict is not rewritten');
  assert.equal(rec.resources.find((r) => r.host === 'api.vendor-b.net').verdict, 'green');

  // An endpoint the product did not touch keeps its own verdict.
  assert.equal(endpoint(rec.inventory, 'direct.vendor-c.net').state, STATE.RED);
  assert.equal(endpoint(rec.inventory, 'plain.vendor-d.net').state, STATE.RED);

  assert.deepEqual(counts.states, { 'total': 5, 'red': 2, 'inconsistent': 0, 'intercepted': 3, 'not-observed': 0, 'unknown': 0, 'green': 0 });
  assert.deepEqual(counts.endpoints, { red: 2, green: 0, unknown: 3, total: 5 });
  assert.equal(counts.requests.intercepted, 3);
  assert.equal(counts.requests.red, 2);
  assert.equal(counts.requests.green, 0, 'a green handshake with the product is not a green endpoint');
  assert.equal(sum(counts.requests, REQUEST_STATES), counts.requests.total);
  assert.equal(rec.inventory.evidenceQuality, EVIDENCE_QUALITY.INTERCEPTION);
  assert.equal(endpoints.findIndex((e) => e.state === STATE.INTERCEPTED) > endpoints.findIndex((e) => e.state === STATE.RED), true, 'listed after the reds');
  const warning = warnings.find((w) => w.code === FLAG.INTERCEPTION);
  assert.equal(warning.state, STATE.INTERCEPTED);
  assert.equal(warning.trusted, false);
  assert.match(warning.message, /not on your list of trusted interception products.*Intercepted in yellow/);

  // With every endpoint intercepted the recording is incomplete, not red, and needs investigation.
  const all = new Page();
  all.document('https://www.example.com/', { tls: { ...behind, ...CLASSICAL } });
  const allRec = all.recording('example.com', {}, { trustedInterception: untrusted });
  assert.equal(allRec.inventory.verdict, 'incomplete');
  assert.equal(allRec.meta.verdict, 'incomplete');
  assert.equal(outcomeOf(allRec.inventory.counts.states).outcome, RECORDING_OUTCOME.INVESTIGATE);

  // Interception outranks the cache in the evidence quality, trusted or not.
  assert.equal(evidenceQualityOf({ 'intercepted': 1, 'not-observed': 4 }), EVIDENCE_QUALITY.INTERCEPTION);
  assert.equal(evidenceQualityOf({ 'intercepted': 0, 'not-observed': 4 }, 2), EVIDENCE_QUALITY.INTERCEPTION);
  assert.equal(evidenceQualityOf({ 'intercepted': 0, 'not-observed': 4 }), EVIDENCE_QUALITY.CACHE);
  assert.equal(evidenceQualityOf({ 'intercepted': 0, 'not-observed': 0 }), EVIDENCE_QUALITY.CLEAN);
});

test('behind a trusted interception product (the default list holds antivirus and security gateways) endpoints are judged by the handshake', () => {
  const issuer = 'Bitdefender Personal CA.Net-Defender';
  const behind = { issuer, certificateTransparencyCompliance: 'unknown' };
  const page = new Page();
  page.document('https://www.example.com/', { tls: { ...behind, ...CLASSICAL } });
  page.request('https://api.vendor-b.net/v1', { type: 'Fetch', tls: { ...behind, subjectName: 'api.vendor-b.net' } });
  const rec = page.recording();
  assert.ok(DEFAULT_TRUSTED_INTERCEPTION.includes('Bitdefender'));
  assert.equal(endpoint(rec.inventory, 'www.example.com').state, STATE.RED, 'a classical handshake with the product is red');
  const api = endpoint(rec.inventory, 'api.vendor-b.net');
  assert.equal(api.state, STATE.GREEN, 'a PQ handshake with the product is green');
  assert.deepEqual(api.interception, { issuer, product: 'Bitdefender', trusted: true });
  assert.ok(api.flags.includes(FLAG.INTERCEPTION), 'the interception is still flagged');
  assert.ok(api.connections.every((c) => !c.intercepted && c.trustedVia === 'Bitdefender'));
  assert.equal(api.agility.status, 'intercepted', 'certificate details are still not valid behind interception');
  assert.equal(rec.inventory.counts.states.intercepted, 0);
  assert.equal(rec.inventory.evidenceQuality, EVIDENCE_QUALITY.INTERCEPTION);
  const warning = rec.inventory.warnings.find((w) => w.code === FLAG.INTERCEPTION);
  assert.equal(warning.state, null);
  assert.equal(warning.trusted, true);
  assert.match(warning.message, /judged by the handshake the browser made with it\. What it negotiated with each endpoint is not seen/);
  assert.equal(outcomeOf(rec.inventory.counts.states).outcome, RECORDING_OUTCOME.FAILED);

  // Debugging proxies, caching proxies and content filters are not trusted by default.
  for (const name of ['mitmproxy', 'Fiddler', 'Squid', 'AdGuard']) assert.ok(!DEFAULT_TRUSTED_INTERCEPTION.includes(name), name);
  for (const name of ['Zscaler', 'Netskope', 'Kaspersky', 'BitSight']) assert.ok(DEFAULT_TRUSTED_INTERCEPTION.includes(name), name);
  const mitm = new Page();
  mitm.document('https://www.example.com/', { tls: { issuer: 'mitmproxy', certificateTransparencyCompliance: 'unknown' } });
  assert.equal(endpoint(mitm.recording().inventory, 'www.example.com').state, STATE.INTERCEPTED);
  // An issuer the user lists trusts a product that is not on the product list.
  const listed = mitm.recording('example.com', {}, { trustedInterception: { products: [], issuers: ['MITMPROXY'] } });
  assert.equal(endpoint(listed.inventory, 'www.example.com').state, STATE.GREEN);
});

test('one private issuer across unrelated sites is a suspected proxy: Intercepted (yellow), unless the user trusts the issuer', () => {
  const corp = { issuer: 'Contoso Internal Inspection CA', certificateTransparencyCompliance: 'unknown' };
  const page = new Page();
  page.document('https://www.example.com/', { tls: corp });
  page.request('https://a.vendor-one.net/x', { tls: { ...corp, ...CLASSICAL, subjectName: 'a.vendor-one.net' } });
  page.request('https://b.vendor-two.org/x', { tls: { ...corp, subjectName: 'b.vendor-two.org' } });
  const { inventory } = page.recording();
  const warning = inventory.warnings.find((w) => w.code === FLAG.INTERCEPTION);
  assert.equal(warning.state, STATE.INTERCEPTED);
  assert.equal(warning.product, null);
  assert.match(warning.message, /add it to the trusted issuers under Settings › Advanced/);
  assert.ok(inventory.endpoints.every((e) => e.flags.includes(FLAG.INTERCEPTION)));
  assert.ok(inventory.endpoints.every((e) => e.state === STATE.INTERCEPTED));
  assert.equal(inventory.counts.states.intercepted, 3);
  assert.equal(outcomeOf(inventory.counts.states).outcome, RECORDING_OUTCOME.INVESTIGATE);

  const trusted = page.recording('example.com', {}, { trustedInterception: { issuers: ['contoso internal'] } }).inventory;
  assert.equal(endpoint(trusted, 'a.vendor-one.net').state, STATE.RED);
  assert.equal(endpoint(trusted, 'b.vendor-two.org').state, STATE.GREEN);
  assert.equal(trusted.counts.states.intercepted, 0);
  assert.equal(trusted.evidenceQuality, EVIDENCE_QUALITY.CLEAN, 'an issuer the user trusts that is no known product is their own CA');
  assert.equal(trusted.warnings.find((w) => w.code === FLAG.INTERCEPTION).trusted, true);
});

test('a clean recording says so, and no state turns anything green that the rule engine did not', () => {
  const rec = sampleSite().recording();
  assert.equal(rec.inventory.evidenceQuality, EVIDENCE_QUALITY.CLEAN);
  assert.equal(rec.inventory.counts.states.intercepted + rec.inventory.counts.states['not-observed'] + rec.inventory.counts.states.inconsistent, 0);

  const zero = { 'red': 0, 'green': 0, 'intercepted': 0, 'not-observed': 0, 'unknown': 0 };
  assert.equal(endpointStateOf({ ...zero }), STATE.UNKNOWN);
  assert.equal(endpointStateOf({ ...zero, 'not-observed': 2, 'unknown': 1 }), STATE.NOT_OBSERVED);
  assert.equal(endpointStateOf({ ...zero, 'green': 1, 'not-observed': 5, 'unknown': 5 }), STATE.GREEN);
  assert.equal(endpointStateOf({ ...zero, 'green': 9, 'red': 1 }, 0), STATE.RED);
  assert.equal(endpointStateOf({ ...zero, 'green': 9, 'red': 1 }, 1), STATE.INCONSISTENT);
  assert.equal(endpointStateOf({ ...zero, 'green': 9, 'intercepted': 1 }), STATE.INTERCEPTED);
  // Green needs a green request: nothing else leads there.
  for (const counts of [{ ...zero }, { ...zero, 'intercepted': 3 }, { ...zero, 'not-observed': 3 }, { ...zero, 'unknown': 3 }, { ...zero, 'red': 1 }]) {
    assert.notEqual(stateColour(endpointStateOf(counts, 0)), 'green');
  }
  assert.deepEqual(STATE_RULES.map((r) => r.id), ['R-KEX-MIXED', 'R-INTERCEPTED', 'R-NOT-OBSERVED']);
  const ruleSetIds = new Set([...RULESET.rules.map((r) => r.id), RULESET.fallback?.id]);
  for (const rule of STATE_RULES) assert.ok(!ruleSetIds.has(rule.id), `${rule.id} is a new ID, not one the rule set already uses`);
  for (const id of ['R-PQ-KEX', 'R-KEX-CLASSICAL', 'R-TLS-OLD', 'R-NOEVIDENCE']) assert.ok(ruleSetIds.has(id), `${id} is still a rule of the rule set`);
  assert.deepEqual(keyExchangeMix([{ tlsProtocol: null, count: 4 }]), [], 'cleartext has no key exchange to mix');
});

test('the expanded endpoint gives each request its state', () => {
  const rec = everyKind().recording();
  const detail = endpointDetail(rec.inventory, rec.resources, 'https://cached.example.net:443');
  assert.deepEqual(detail.resources.map((r) => r.state), ['not-observed']);
  assert.equal(endpointDetail(rec.inventory, rec.resources, 'https://classical.example.net:443').resources[0].state, 'red');
});

// ---- the cache setting ------------------------------------------------------------------

test('“Disable cache while recording” is a setting, on by default, and the recording says how it was made', async () => {
  const sentBy = async (options) => {
    const sent = [];
    const capture = new CaptureSession({ startedAt: 0 });
    const controller = new CaptureController({ capture, send: async (method, params) => { sent.push([method, params]); return null; }, ...options });
    await controller.start();
    controller.handleEvent('', 'Target.attachedToTarget', { sessionId: 'S1', targetInfo: { type: 'iframe', url: 'https://frame.example.net/', targetId: 'T1' }, waitingForDebugger: false });
    await new Promise((done) => setTimeout(done, 20));
    return sent.filter(([method]) => method === 'Network.setCacheDisabled').map(([, params]) => params);
  };
  const byDefault = await sentBy({});
  assert.ok(byDefault.length >= 1, 'on by default');
  assert.ok(byDefault.every((params) => params.cacheDisabled === true));
  assert.deepEqual(await sentBy({ disableCache: false }), [], 'left alone when the setting is off');

  assert.deepEqual(createMeta({ targetDomain: 'example.com' }).capture, { cacheDisabled: true, sri: false, csp: false });
  assert.deepEqual(createMeta({ targetDomain: 'example.com', cacheDisabled: false }).capture, { cacheDisabled: false, sri: false, csp: false });

  // The stored setting: default on, kept when switched off, and nothing else slips in.
  const local = {};
  globalThis.chrome = {
    storage: {
      onChanged: { addListener() {} },
      local: { get: async (key) => ({ [key]: local[key] }), set: async (items) => { Object.assign(local, items); } },
      session: { get: async () => ({}), set: async () => {}, remove: async () => {} },
    },
  };
  try {
    const store = await import('../../extension/shared/storage.js');
    assert.equal(store.DEFAULT_SETTINGS.disableCacheWhileRecording, true);
    assert.equal((await store.getSettings()).disableCacheWhileRecording, true);
    const next = await store.setSettings({ disableCacheWhileRecording: false });
    assert.equal(next.disableCacheWhileRecording, false);
    assert.equal((await store.getSettings()).disableCacheWhileRecording, false);
  } finally {
    delete globalThis.chrome;
  }
});

// ---- schema number and older recordings -------------------------------------------------

test('a recording carries its schema number; an older one is read without rewriting what it stored', () => {
  assert.equal(RECORDING_SCHEMA, 4);
  assert.equal(createMeta({ targetDomain: 'example.com' }).schema, RECORDING_SCHEMA);
  assert.equal(schemaOf({}), 1, 'a recording without a number is schema 1');
  assert.equal(schemaOf({ schema: 2 }), 2);
  assert.equal(schemaOf({ schema: 3 }), 3);
  assert.equal(schemaOf(null), 1);

  // A schema 1 recording as an earlier build stored it: no schema, no capture facts,
  // and the verdict and counts of that build.
  const made = everyKind().recording();
  const { schema, capture, evidenceQuality, ...oldMeta } = made.meta;
  oldMeta.verdict = 'red';
  oldMeta.counts = { endpoints: { red: 3, green: 2, unknown: 8, total: 13 }, resources: { red: 3, green: 2, unknown: 8, excluded: 2, total: 15 }, dataCarryingRed: 0, firstParty: 1, thirdParty: 12 };
  const stored = { meta: oldMeta, resources: structuredClone(made.resources), certs: structuredClone(made.certs), steps: [], events: [] };
  const before = JSON.stringify(stored);
  const opened = assembleRecording(stored);
  assert.equal(JSON.stringify(stored), before, 'opening changes nothing that is stored');
  assert.equal(schemaOf(opened.meta), 1);
  assert.equal(opened.meta.verdict, 'red', 'the verdict as recorded is still there to show');
  assert.equal(opened.meta.capture, undefined, 'what schema 1 did not capture is absent, to be shown as “not recorded”');
  // The states follow from the stored evidence alone, so the accounting holds for it too.
  assert.equal(sum(opened.inventory.counts.requests, REQUEST_STATES), opened.inventory.counts.requests.total);
  assert.equal(opened.inventory.counts.requests.total, oldMeta.counts.resources.total);
  assert.equal(endpoint(opened.inventory, 'cached.example.net').state, STATE.NOT_OBSERVED);
});

test('the recording file is version 4, and files of version 1 to 3 are still imported as recordings of their schema', () => {
  const rec = everyKind().recording();
  const file = JSON.parse(JSON.stringify(exportNative(rec)));
  assert.equal(NATIVE_FORMAT_VERSION, 4);
  assert.equal(file.formatVersion, 4);
  assert.equal(file.notice, SENSITIVITY_NOTICE);

  const back = importNative(file);
  assert.equal(back.meta.schema, 4);
  assert.deepEqual(back.meta.capture, { cacheDisabled: true, sri: false, csp: false });
  assert.equal(back.meta.sourceVerdict, 'red', 'what the file said is kept as information');
  const again = assembleRecording(back);
  assert.deepEqual(again.inventory.counts.requests, rec.inventory.counts.requests, 'the states survive the round trip');

  const { schema, capture, tiers, ...v1Meta } = file.meta;
  const v1 = importNative({ ...file, formatVersion: 1, meta: v1Meta });
  assert.equal(v1.meta.schema, 1);
  assert.equal(schemaOf(v1.meta), 1);
  assert.equal(v1.meta.capture, undefined, 'a version 1 file says nothing about how it was captured');
  assert.equal(v1.meta.tiers, undefined);

  const v2 = importNative({ ...file, formatVersion: 2, meta: { ...v1Meta, schema: 2, capture: { cacheDisabled: false } } });
  assert.equal(v2.meta.schema, 2);
  assert.deepEqual(v2.meta.capture, { cacheDisabled: false, sri: false, csp: false });
  assert.ok(v2.resources.every((r) => !('facts' in r) && !('frame' in r) && !('sri' in r)), 'a schema 2 file brings no role facts, whatever its records hold');

  assert.equal(importNative({ ...file, meta: { ...file.meta, schema: 99 } }).meta.schema, RECORDING_SCHEMA, 'a file cannot claim a schema this build does not know');
  assert.equal(importNative({ ...file, meta: { ...file.meta, verdict: 'green<script>' } }).meta.sourceVerdict, null);
  assert.throws(() => importNative({ ...file, formatVersion: 5 }));
});

// ---- exports ----------------------------------------------------------------------------

test('exports carry the state and the notice that a recording is sensitive', () => {
  const page = new Page();
  page.document('https://www.example.com/');
  page.request('https://mixed.example.net/a', { tls: CLASSICAL, connectionId: 701 });
  page.request('https://mixed.example.net/b', { connectionId: 702 });
  page.request('https://cached.example.net/a.png', { type: 'Image', fromDiskCache: true });
  page.request('data:text/plain,hi');
  const rec = page.recording();

  for (const header of [RESOURCE_CSV_HEADER, ENDPOINT_CSV_HEADER]) {
    const notice = header.indexOf('notice');
    assert.deepEqual(header.slice(notice - 5, notice + 1), ['endpoint_state', 'rule_ids', 'key_exchange_mix', 'evidence_quality', 'schema', 'notice'], 'the columns of the state layer keep their place');
    assert.deepEqual(header.slice(notice + 1, notice + 4), ['page_roles', 'data_tier', 'sri'], 'newer columns are added after them');
    assert.equal(new Set(header).size, header.length, 'no column name is used twice');
  }
  assert.equal(RESOURCE_CSV_HEADER.at(RESOURCE_CSV_HEADER.indexOf('notice') - 6), 'request_state');

  const endpoints = endpointRows(rec);
  const column = (table, name) => table.header.indexOf(name);
  const mixed = endpoints.rows.find((row) => row[column(endpoints, 'host')] === 'mixed.example.net');
  assert.equal(mixed[column(endpoints, 'endpoint_state')], 'inconsistent');
  assert.match(String(mixed[column(endpoints, 'rule_ids')]), /^R-KEX-MIXED /);
  assert.match(String(mixed[column(endpoints, 'key_exchange_mix')]), /X25519 on TLS 1\.3 over \S+: 1 request on 1 connection; X25519MLKEM768 on TLS 1\.3 over \S+: 1 request on 1 connection/);
  for (const row of endpoints.rows) {
    assert.equal(row.length, endpoints.header.length);
    assert.equal(row[column(endpoints, 'notice')], SENSITIVITY_NOTICE);
    assert.equal(row[column(endpoints, 'evidence_quality')], 'partial-cache');
    assert.equal(String(row[column(endpoints, 'schema')]), '4');
  }

  const resources = resourceRows(rec);
  const states = resources.rows.map((row) => row[column(resources, 'request_state')]).sort();
  assert.deepEqual(states, ['green', 'green', 'not-network', 'not-observed', 'red']);
  for (const row of resources.rows) {
    assert.equal(row.length, resources.header.length);
    assert.equal(row[column(resources, 'notice')], SENSITIVITY_NOTICE);
  }
  const cachedRow = resources.rows.find((row) => row[column(resources, 'request_state')] === 'not-observed');
  assert.equal(cachedRow[column(resources, 'rule_id')], 'R-NOEVIDENCE', 'the request keeps the rule ID it was stored with');
  assert.equal(cachedRow[column(resources, 'rule_ids')], 'R-NOT-OBSERVED');

  const bom = JSON.parse(cbomJson(rec));
  assert.deepEqual(cbomErrors(bom), [], 'still valid CycloneDX 1.7');
  const property = (list, name) => list.find((p) => p.name === `schrodingers-cop:${name}`)?.value;
  assert.equal(property(bom.metadata.properties, 'notice'), SENSITIVITY_NOTICE);
  assert.equal(property(bom.metadata.properties, 'schema'), '4');
  assert.equal(property(bom.metadata.component.properties, 'evidence-quality'), 'partial-cache');
  assert.match(property(bom.metadata.component.properties, 'request-states'), /not-network/);
  const service = bom.services.find((s) => s.name.startsWith('mixed.example.net'));
  assert.equal(property(service.properties, 'state'), 'inconsistent');
  assert.match(property(service.properties, 'key-exchange-mix'), /X25519MLKEM768/);

  const script = toPlaywright(rec, {}).files.map((f) => f.text).join('\n');
  assert.ok(script.includes(SENSITIVITY_NOTICE));
});

// ---- the fixture builder ----------------------------------------------------------------

test('the fixture script keeps hosts and TLS facts and removes the journey, names, identifiers and addresses', () => {
  assert.ok(looksLikeIdentifier('20261205'));
  assert.ok(looksLikeIdentifier('550e8400-e29b-41d4-a716-446655440000'));
  assert.ok(looksLikeIdentifier('jane.doe%40example.com'));
  assert.ok(!looksLikeIdentifier('products'));
  assert.ok(!looksLikeIdentifier('app.3f9a1c2b7d.js'));
  assert.equal(redactFixtureUrl('https://www.example.com/account/483920/orders?token=SECRET#top'), 'https://www.example.com/account/[id]/orders');

  const page = sampleSite();
  page.request('https://www.example.com/account/483920/profile', { type: 'Fetch', cookies: true, remoteIp: '10.20.30.40' });
  const rec = page.recording('example.com', { name: 'Private walk-through', notes: 'Customer 483920' }, {
    steps: [{ type: 'click', selectors: [['text/Pay now']], scc: { seq: 1, t: 10 } }],
    events: [{ seq: 1, type: 'navigated', t: 5, host: 'www.example.com', url: 'https://www.example.com/account/483920' }],
  });
  const fixture = redactRecordingFile(JSON.parse(JSON.stringify(exportNative(rec))));
  const text = JSON.stringify(fixture);

  for (const gone of ['Private walk-through', 'Customer 483920', '483920', 'Pay now', '10.20.30.40']) assert.ok(!text.includes(gone), `${gone} is removed`);
  assert.ok(!text.includes(rec.meta.id), 'the recording ID is replaced');
  for (const r of rec.resources) if (r.remoteIp) assert.ok(!text.includes(`"${r.remoteIp}"`), `the remote address ${r.remoteIp} is replaced`);
  assert.deepEqual(fixture.steps, []);
  assert.deepEqual(fixture.events, []);
  assert.equal(fixture.meta.startUrl, 'https://www.example.com/');
  assert.equal(fixture.recorded.verdict, rec.meta.verdict, 'the verdict its author saw is kept as a fact');
  assert.equal(fixture.recorded.counts.resources.total, rec.meta.counts.resources.total);

  // It still imports, and judges the same.
  const back = assembleRecording(importNative(fixture));
  assert.equal(back.inventory.verdict, rec.inventory.verdict);
  assert.deepEqual(back.inventory.counts.states, rec.inventory.counts.states);
  assert.deepEqual(back.inventory.counts.requests, rec.inventory.counts.requests);
  assert.deepEqual(back.inventory.endpoints.map((e) => [e.key, e.state]), rec.inventory.endpoints.map((e) => [e.key, e.state]));
});

// ---- policy profile and projection date (WP10) --------------------------------------------

test('the policy profile and the projection dates are settings: pack defaults, and a value that is not one keeps the current one', async () => {
  const local = {};
  globalThis.chrome = {
    storage: {
      onChanged: { addListener() {} },
      local: { get: async (key) => ({ [key]: local[key] }), set: async (items) => { Object.assign(local, items); } },
      session: { get: async () => ({}), set: async () => {}, remove: async () => {} },
    },
  };
  try {
    const store = await import('../../extension/shared/storage.js');
    const policy = await import('../../extension/core/crypto-policy.js');
    // A fresh install reads the pack's defaults: NIST IR 8547 on 2031-01-01.
    const fresh = await store.getSettings();
    assert.equal(fresh.policyProfile, policy.DEFAULT_POLICY_PROFILE);
    assert.equal(fresh.policyProfile, 'nist-ir-8547');
    assert.equal(fresh.projectionDateDefault, policy.DEFAULT_PROJECTION_DATE);
    assert.equal(fresh.projectionDateDefault, '2031-01-01');
    assert.equal(fresh.projectionDate, '', 'empty means the default date');

    let next = await store.setSettings({ policyProfile: 'eu-roadmap', projectionDate: '2030-06-30', projectionDateDefault: '2035-01-01' });
    assert.deepEqual([next.policyProfile, next.projectionDate, next.projectionDateDefault], ['eu-roadmap', '2030-06-30', '2035-01-01']);
    assert.equal((await store.getSettings()).projectionDate, '2030-06-30', 'stored');

    // Not a profile of the pack, not a date, a date that does not exist: the current value stays.
    next = await store.setSettings({ policyProfile: 'made-up', projectionDate: '2030-02-30', projectionDateDefault: 'next year' });
    assert.deepEqual([next.policyProfile, next.projectionDate, next.projectionDateDefault], ['eu-roadmap', '2030-06-30', '2035-01-01']);
    next = await store.setSettings({ projectionDate: 20300101, projectionDateDefault: '' });
    assert.deepEqual([next.projectionDate, next.projectionDateDefault], ['2030-06-30', '2035-01-01'], 'a number is no date, and the default date cannot be emptied');

    // An empty projection date goes back to the default.
    next = await store.setSettings({ projectionDate: '' });
    assert.equal(next.projectionDate, '');
    // A stored value from elsewhere that is no longer valid is repaired on the next save.
    local.settings = { ...local.settings, policyProfile: 'gone', projectionDateDefault: 'bad' };
    next = await store.setSettings({});
    assert.deepEqual([next.policyProfile, next.projectionDateDefault], [policy.DEFAULT_POLICY_PROFILE, policy.DEFAULT_PROJECTION_DATE]);
  } finally {
    delete globalThis.chrome;
  }
});
