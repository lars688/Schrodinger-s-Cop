// End-to-end tests of the extension in Chromium, against the local fixture shop.
// They follow the acceptance checks of the specification (section 13.2).

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startFixture } from '../helpers/fixture-site.mjs';
import { launchExtension, sleep, until } from '../helpers/browser.mjs';
import { browseJourney, checkoutJourney, ensureIdle, record, startRecording } from '../helpers/journeys.mjs';
import { cbomErrors } from '../helpers/cbom-schema.mjs';

let fx;
let ext;
const made = {};

before(async () => {
  fx = await startFixture();
  ext = await launchExtension({ args: fx.browserArgs });
});

after(async () => {
  await ext?.close();
  await fx?.close();
});

const endpointOf = (view, host, scheme = null) => view.summary.endpoints.find((e) => e.host === host && (!scheme || e.scheme === scheme));

/** True when this extension holds a debugger session on the tab. Playwright's own session does not count. */
async function extensionAttached(tabId) {
  return ext.relay.evaluate((id) => chrome.debugger.sendCommand({ tabId: id }, 'Target.getTargetInfo').then(() => true, () => false), tabId);
}

async function rawStorage() {
  return ext.relay.evaluate(async () => {
    const local = await chrome.storage.local.get(null);
    const names = (await indexedDB.databases()).map((d) => d.name);
    const counts = {};
    if (names.includes('schrodingers-cop')) {
      const db = await new Promise((resolve, reject) => { const r = indexedDB.open('schrodingers-cop'); r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error); });
      for (const name of db.objectStoreNames) {
        counts[name] = await new Promise((resolve) => { const r = db.transaction(name).objectStore(name).count(); r.onsuccess = () => resolve(r.result); });
      }
      db.close();
    }
    for (const name of ['recordings', 'resources', 'certs', 'steps', 'events', 'blobs', 'keys']) counts[name] ??= 0; // no database yet holds nothing either
    return { localKeys: Object.keys(local).sort(), counts };
  });
}

/**
 * How the rows of the extension's database hold their bodies (d: under the device key,
 * e: under the passphrase key, p: not encrypted), which of the given words can be read in
 * them, and what the device key is. Read straight from IndexedDB, not through the extension.
 */
async function storedRows(target, words = []) {
  return target.relay.evaluate(async (list) => {
    const db = await new Promise((resolve, reject) => { const r = indexedDB.open('schrodingers-cop'); r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error); });
    const all = (name) => new Promise((resolve) => { const r = db.transaction(name).objectStore(name).getAll(); r.onsuccess = () => resolve(r.result); });
    const rows = [];
    for (const name of ['recordings', 'resources', 'certs', 'steps', 'events', 'blobs']) rows.push(...await all(name));
    const keys = db.objectStoreNames.contains('keys') ? await all('keys') : [];
    db.close();
    const text = JSON.stringify(rows);
    const key = keys.find((row) => row.id === 'device')?.key;
    const recordings = new Set(rows.filter((row) => !('rec' in row)).map((row) => row.id));
    return {
      version: db.version,
      count: rows.length,
      strays: rows.filter((row) => 'rec' in row && !recordings.has(row.rec)).length, // rows of a recording that has no row of its own
      strayKinds: [...new Set(rows.filter((row) => 'rec' in row && !recordings.has(row.rec)).map((row) => `${row.rec.slice(0, 8)}:${'name' in row ? `blob ${row.name}` : 'key' in row ? 'cert' : 'seq' in row ? 'step-or-event' : 'resource'}:${['d', 'e', 'p'].filter((mark) => Object.hasOwn(row, mark)).join('+')}`))],
      marks: [...new Set(rows.map((row) => ['d', 'e', 'p'].filter((mark) => Object.hasOwn(row, mark)).join('+')))].sort(),
      readable: list.filter((word) => text.includes(word)),
      keys: keys.filter((row) => row.id === 'device').length,
      key: key ? {
        isCryptoKey: key instanceof CryptoKey, extractable: key.extractable, algorithm: key.algorithm.name, length: key.algorithm.length,
        exports: await crypto.subtle.exportKey('raw', key).then(() => true, () => false),
      } : null,
    };
  }, words);
}
const DEVICE_KEY = { isCryptoKey: true, extractable: false, algorithm: 'AES-GCM', length: 256, exports: false };

test('off after install: no debugger attached and storage unchanged while browsing (LC-01)', async () => {
  const beforeBrowsing = await rawStorage();
  const page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/`);
  await page.click('#offers');
  await page.goto(`${fx.origins.www}/products`);
  await sleep(500);
  assert.equal(await extensionAttached(await ext.tabIdOf(page)), false, 'the extension has no debugger attached');
  assert.deepEqual(await rawStorage(), beforeBrowsing, 'nothing was stored');
  assert.equal((await ext.call('state')).active, null);
  assert.deepEqual(await ext.call('list'), []);
  await page.close();
});

test('a recording cannot start before the first-run notice is confirmed (LC-03)', async () => {
  const page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/plain`);
  await assert.rejects(ext.call('start', { tabId: await ext.tabIdOf(page) }), (e) => e.code === 'needs-consent');
  await page.close();
  await ext.acceptFirstRun({ preflightEnabled: true, preflightEndpoint: `${fx.origins.check}/cdn-cgi/trace` });
});

test('one recording of the shop: verdicts, evidence, attribution and capture coverage', async (t) => {
  const page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/`);
  const info = await startRecording(ext, page);
  const tabId = info.tabId;
  made.page = page;
  made.tabId = tabId;
  made.first = info.id;
  assert.equal(info.targetDomain, 'acme-shop.test', 'the target domain is the registrable domain of the tab');
  await sleep(1500);
  await browseJourney(page);
  const view = await ext.settledView(info.id);
  made.liveView = view;

  await t.test('a second recording cannot start while one runs (LC-10)', async () => {
    await assert.rejects(ext.call('start', { tabId }), (e) => e.code === 'busy');
  });

  await t.test('the persistent indicator data names the domain and start time (LC-05)', async () => {
    const state = await ext.call('state');
    assert.equal(state.active.targetDomain, 'acme-shop.test');
    assert.ok(state.active.startedAtMs <= Date.now());
    assert.match(state.active.startedAt, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}[+-]\d\d:\d\d$/, 'ISO 8601 with UTC offset');
  });

  await t.test('a site that negotiates X25519MLKEM768 is green, with the group as evidence', async () => {
    const www = endpointOf(view, fx.hosts.www);
    assert.equal(www.verdict, 'green');
    assert.deepEqual(www.ruleIds, ['R-PQ-KEX']);
    assert.deepEqual(www.groups, ['X25519MLKEM768']);
    assert.equal(www.party, 'first');
    const detail = await ext.call('detail', { id: info.id, endpointKey: www.key });
    assert.equal(detail.endpoint.connections[0].group, 'X25519MLKEM768');
    assert.equal(detail.endpoint.connections[0].tlsProtocol, 'TLS 1.3');
    assert.ok(detail.certs[0].issuer.includes('Fixture Issuing CA A'));
    assert.ok(detail.certs[0].sanList.includes(fx.hosts.www));
    assert.ok(detail.certs[0].chain?.length >= 1, 'the chain of the top-level document was retrieved (CAP-09)');
  });

  await t.test('a TLS 1.2-only endpoint is red under R-TLS-OLD, a cleartext image red under R-CLEARTEXT', async () => {
    const legacy = endpointOf(view, fx.hosts.legacy);
    assert.equal(legacy.verdict, 'red');
    assert.deepEqual(legacy.ruleIds, ['R-TLS-OLD']);
    assert.ok(legacy.flags.includes('tls-below-1.3'));
    const plain = endpointOf(view, fx.hosts.plain);
    assert.equal(plain.verdict, 'red');
    assert.deepEqual(plain.ruleIds, ['R-CLEARTEXT']);
    const detail = await ext.call('detail', { id: info.id, endpointKey: plain.key });
    assert.equal(detail.resources[0].type, 'Image');
    assert.ok(fx.hits.some((h) => h.cleartext && h.path === '/pixel.png'), 'the image really travelled in cleartext');
  });

  await t.test('classical TLS 1.3 is red under R-KEX-CLASSICAL; a rejected certificate under R-CERT', async () => {
    assert.deepEqual(endpointOf(view, fx.hosts.cdn).ruleIds, ['R-KEX-CLASSICAL']);
    assert.deepEqual(endpointOf(view, fx.hosts.cdn).groups, ['X25519']);
    const bad = endpointOf(view, fx.hosts.badcert);
    assert.equal(bad.verdict, 'red');
    assert.deepEqual(bad.ruleIds, ['R-CERT']);
    assert.ok(bad.flags.includes('certificate-error'));
  });

  await t.test('a script loaded by a tag manager shows chain depth 2 with both components named', async () => {
    const ga = endpointOf(view, fx.hosts.ga);
    const detail = await ext.call('detail', { id: info.id, endpointKey: ga.key });
    const script = detail.resources.find((r) => r.url.endsWith('/analytics.js'));
    assert.equal(script.depth, 2);
    assert.deepEqual(script.chain.map((c) => c.product), [null, 'Google Tag Manager', 'Google Analytics']);
    assert.equal(script.chain[0].party, 'first');
    assert.equal(ga.category, 'analytics');
    assert.equal(ga.organisation, 'Google');
    assert.ok(ga.flags.includes('tracker'));
    assert.equal(endpointOf(view, fx.hosts.gtm).category, 'tag-manager');
    assert.equal(endpointOf(view, fx.hosts.cdn).organisation, 'unattributed', 'an endpoint outside the catalogue is unattributed');
  });

  await t.test('a red endpoint that received a body is data-carrying (CLS-05)', async () => {
    const ga = endpointOf(view, fx.hosts.ga);
    assert.equal(ga.dataCarrying, true);
    assert.equal(ga.sens.body, true);
    assert.equal(endpointOf(view, fx.hosts.legacy).dataCarrying, false);
    // Data-carrying reds come first, then other reds, then unknown, then green (UI-02).
    const order = view.summary.endpoints.map((e) => (e.verdict === 'red' ? (e.dataCarrying ? 0 : 1) : e.verdict === 'unknown' ? 2 : 3));
    assert.deepEqual(order, [...order].sort((a, b) => a - b));
    assert.equal(view.summary.verdict, 'red');
    assert.equal(view.summary.counts.dataCarryingRed, 1);
  });

  await t.test('requests of frames, workers and every request kind are captured (CAP-01, CAP-02)', async () => {
    const all = [];
    for (const ep of view.summary.endpoints) {
      const d = await ext.call('detail', { id: info.id, endpointKey: ep.key, limit: 500 });
      all.push(...d.resources);
    }
    const find = (pred) => all.find(pred);
    assert.ok(find((r) => r.type === 'Document' && r.depth === 0), 'top-level document');
    assert.ok(find((r) => r.host === fx.hosts.chat && r.type === 'Document'), 'child frame document');
    const frameFetch = find((r) => r.host === fx.hosts.chat && r.url.endsWith('/config.json'));
    assert.equal(frameFetch?.session, 'iframe', 'request made inside a cross-site frame');
    const workerFetch = find((r) => r.url.endsWith('/worker-data'));
    assert.equal(workerFetch?.session, 'worker', 'request made by a dedicated worker');
    assert.equal(workerFetch.depth, 2);
    assert.ok(find((r) => r.type === 'WebSocket' && r.scheme === 'wss'), 'WebSocket handshake');
    assert.ok(find((r) => r.type === 'EventSource'), 'EventSource');
    assert.ok(find((r) => r.type === 'Ping' && r.method === 'POST'), 'beacon');
    assert.ok(find((r) => r.type === 'Preflight' && r.method === 'OPTIONS'), 'CORS preflight');
    assert.ok(find((r) => r.url.endsWith('/site.css')), 'preloaded stylesheet');
    assert.ok(find((r) => r.type === 'Fetch' && r.method === 'POST' && r.url.endsWith('/basket')), 'XHR/fetch with a body');
    const hop = find((r) => r.url.endsWith('/r/hero'));
    const target = find((r) => r.url.endsWith('/hero-redirected.png'));
    assert.equal(hop.status, 302);
    assert.equal(target.initiator.parent, hop.id, 'every redirect hop is its own resource');
    assert.equal(target.verdict, 'red', 'the redirected response is judged from its connection, not left unknown');
    const blocked = find((r) => r.url.endsWith('/blocked.png'));
    assert.equal(blocked.failure.blockedReason, 'mixed-content');
    assert.ok(blocked.flags.includes('mixed-content'));
    const doc = find((r) => r.type === 'Document' && r.depth === 0 && r.url.endsWith('/products'));
    assert.ok(doc, 'capture continued across the in-domain navigation (CAP-10)');
    const api = find((r) => r.url.endsWith('/session'));
    assert.equal(api.sens.cookies, true, 'cookies sent is recorded as a yes/no fact');
    assert.equal(api.remoteIp, '127.0.0.1');
    assert.equal(api.httpProtocol, 'http/1.1');
    assert.ok(Number.isInteger(api.connectionId));
    const ws = find((r) => r.type === 'WebSocket');
    assert.equal(ws.verdict, 'unknown');
    assert.equal(ws.evidenceReason, 'websocket-tls-not-exposed', 'no-evidence requests carry a reason code (CAP-08)');
  });

  await t.test('suspected TLS interception is flagged without changing colour (CLS-06)', async () => {
    const warning = view.summary.warnings.find((w) => w.code === 'tls-interception-suspected');
    assert.ok(warning, 'one private issuer for unrelated vendor sites is reported');
    assert.ok(endpointOf(view, fx.hosts.cdn).flags.includes('tls-interception-suspected'));
    assert.ok(!endpointOf(view, fx.hosts.www).flags.includes('tls-interception-suspected'));
    // The issuer is not a known interception product: a suspicion moves nothing to Intercepted.
    assert.equal(warning.state, null);
    assert.equal(endpointOf(view, fx.hosts.cdn).state, 'red');
    assert.equal(view.summary.counts.states.intercepted, 0);
  });

  await t.test('every request is in exactly one state and the buckets add up to the totals (improvement brief, WP1)', async () => {
    const { requests, states, resources } = view.summary.counts;
    const sum = (object, keys) => keys.reduce((n, key) => n + object[key], 0);
    const perEndpoint = ['red', 'green', 'intercepted', 'not-observed', 'unknown'];
    assert.equal(sum(requests, [...perEndpoint, 'not-network']), requests.total, 'request states add up');
    assert.equal(sum(states, ['red', 'inconsistent', 'intercepted', 'not-observed', 'unknown', 'green']), states.total, 'endpoint states add up');
    assert.equal(states.total, view.summary.endpoints.length);
    assert.equal(requests.total, resources.total, 'the total in the history is the total of the table');
    let inRows = 0;
    for (const ep of view.summary.endpoints) {
      assert.equal(sum(ep.stateCounts, perEndpoint), ep.requestCount, `${ep.host}: its requests add up`);
      inRows += ep.requestCount;
    }
    assert.equal(inRows, requests.total - requests['not-network'], 'every network request belongs to one endpoint row');
    assert.equal(endpointOf(view, fx.hosts.www).state, 'green');
    assert.equal(endpointOf(view, fx.hosts.legacy).state, 'red');
    assert.equal(view.summary.evidenceQuality, 'clean', 'the cache was off and nothing terminated TLS on the way');
    assert.equal(view.meta.schema, 4);
    assert.deepEqual(view.meta.capture, { cacheDisabled: true, sri: true, csp: true });
  });

  await t.test('the preflight result is stored with the recording (LC-12)', async () => {
    const meta = await until(async () => { const v = await ext.call('view', { id: info.id }); return v.meta.preflight?.status !== 'pending' && v.meta; }, { what: 'preflight result' });
    assert.equal(meta.preflight.status, 'pq-ok');
    assert.equal(meta.preflight.group, 'X25519MLKEM768');
  });

  await t.test('a new tab opened from the page is logged as an event with its host (LC-14)', async () => {
    const popup = ext.context.waitForEvent('page');
    await page.goto(`${fx.origins.www}/`);
    await page.click('#popup');
    await (await popup).close();
    const event = await until(async () => (await ext.call('view', { id: info.id })).events.find((e) => e.type === 'popup'), { what: 'popup event' });
    assert.equal(event.host, fx.hosts.elsewhere);
    assert.equal((await ext.call('state')).active.id, info.id, 'the recording keeps running');
  });
});

test('leaving the target domain stops the recording with the reason "left domain" (LC-07)', async () => {
  assert.equal(await extensionAttached(made.tabId), true, 'attached while recording');
  const live = await ext.settledView(made.first);
  await made.page.click('#leave');
  await until(async () => !(await ext.call('state')).active, { what: 'automatic stop' });
  const [meta] = await ext.call('list');
  assert.equal(meta.id, made.first);
  assert.equal(meta.status, 'stopped');
  assert.equal(meta.stopReason, 'left domain');
  assert.match(meta.stopDetail, /www\.elsewhere\.test/);
  assert.match(meta.stoppedAt, /[+-]\d\d:\d\d$/);
  assert.equal(meta.verdict, 'red');
  assert.deepEqual(meta.counts.endpoints, live.summary.counts.endpoints, 'the document of the other site is not part of the recording');
  for (const key of ['chrome', 'extension', 'ruleSet', 'catalogue', 'pqAllowlist']) assert.ok(meta.versions[key], `version of ${key} is stored (HIS-02)`);
  assert.equal(await extensionAttached(made.tabId), false, 'the debugger is detached');
  const stored = await ext.call('view', { id: made.first });
  assert.equal(endpointOf(stored, fx.hosts.elsewhere), undefined);
  assert.ok(stored.events.some((e) => e.type === 'recorder-removed'), 'the journey recorder was taken out of the page');
});

test('two activations give two history entries, and closing the tab is a stop reason (LC-09, LC-07)', async () => {
  await ensureIdle(ext);
  const page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/plain`);
  const info = await startRecording(ext, page);
  await sleep(300);
  await page.close();
  await until(async () => !(await ext.call('state')).active, { what: 'stop after the tab closed' });
  const list = await ext.call('list');
  assert.equal(list.length, 2);
  assert.notEqual(list[0].id, list[1].id);
  assert.equal(list.find((m) => m.id === info.id).stopReason, 'tab closed');
});

test('an excursion host does not stop the recording and is recorded as third party (LC-11)', async () => {
  await ensureIdle(ext);
  const page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/`);
  const info = await startRecording(ext, page, { excursionHosts: [fx.hosts.elsewhere] });
  await sleep(800);
  await page.click('#leave');
  await page.waitForURL(/elsewhere/);
  await sleep(600);
  assert.equal((await ext.call('state')).active?.id, info.id, 'still recording on the excursion host');
  const view = await ext.settledView(info.id);
  const elsewhere = endpointOf(view, fx.hosts.elsewhere);
  assert.equal(elsewhere.party, 'third');
  assert.equal(elsewhere.excursion, true);
  assert.ok(view.events.some((e) => e.type === 'excursion' && e.host === fx.hosts.elsewhere));
  const meta = await ext.call('stop');
  assert.equal(meta.stopReason, 'user');
  await ext.call('delete', { id: info.id });
  await page.close();
});

test('exports: CBOM validates, CSV is safe to open, and no token or typed data is in any file', async (t) => {
  await ensureIdle(ext);
  const page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/`);
  const { id } = await record(ext, page, checkoutJourney);
  made.checkout = id;
  made.checkoutPage = page;
  const files = {};
  for (const kind of ['cbom', 'resources-csv', 'endpoints-csv', 'native', 'recorder', 'playwright', 'gate-bundle']) {
    const result = await ext.call('export', { id, kind, options: {} });
    assert.ok(result.files.length >= 1, kind);
    assert.ok(result.limits.includes('One client, one network path, one moment'), 'the limits statement travels with the export');
    files[kind] = result.files;
  }

  await t.test('the CBOM validates against the CycloneDX 1.7 schema', () => {
    const bom = JSON.parse(files.cbom[0].text);
    assert.equal(bom.specVersion, '1.7');
    assert.deepEqual(cbomErrors(bom), []);
    assert.ok(bom.services.length >= 10);
    assert.match(files.cbom[0].name, /^acme-shop\.test_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}_cbom\.cdx\.json$/, 'named by target domain and local start time (EXP-10)');
  });

  await t.test('the CSV has a byte order mark and no cell a spreadsheet would run as a formula', () => {
    const text = files['resources-csv'][0].text;
    assert.equal(text.charCodeAt(0), 0xFEFF);
    const lines = text.slice(1).split('\r\n').filter(Boolean);
    assert.ok(lines.length > 20);
    for (const line of lines) for (const cell of line.split(',')) assert.ok(!/^"?[=+\-@]/.test(cell) || /^"?-?\d/.test(cell), `cell starts like a formula: ${cell.slice(0, 40)}`);
    const semicolon = files['endpoints-csv'][0].text;
    assert.equal(semicolon.charCodeAt(0), 0xFEFF);
    // Rows are sorted red first, green last (EXP-03).
    const verdictColumn = lines[0].split(',').indexOf('endpoint_verdict');
    const verdicts = lines.slice(1).map((l) => l.split(',')[verdictColumn]).filter((v) => ['red', 'unknown', 'green'].includes(v));
    const rank = { red: 0, unknown: 1, green: 2 };
    assert.deepEqual(verdicts.map((v) => rank[v]), verdicts.map((v) => rank[v]).sort((a, b) => a - b));
  });

  await t.test('a URL with a token in its query string appears without the token in every export', () => {
    for (const [kind, list] of Object.entries(files)) {
      for (const file of list) {
        for (const secret of ['secret-token-123', 'token=', 'cid=555', 'fixture-session', 'SECRET1', 'SECRET2', 'SECRET3', 'hunter2', 'Lovelace']) {
          assert.ok(!file.text.includes(secret), `${kind}/${file.name} contains ${secret}`);
        }
      }
    }
    assert.ok(files['resources-csv'][0].text.includes('/hero.png'), 'the path itself is there');
  });

  await t.test('full URLs are refused for a recording that holds none (EXP-04)', async () => {
    const result = await ext.call('export', { id, kind: 'resources-csv', options: { fullUrls: true } });
    assert.ok(!result.files[0].text.includes('secret-token-123'));
  });

  await t.test('the semicolon delimiter is available (EXP-06)', async () => {
    const result = await ext.call('export', { id, kind: 'endpoints-csv', options: { delimiter: ';' } });
    assert.ok(result.files[0].text.split('\r\n')[0].includes(';'));
  });

  await t.test('the Playwright script has placeholders for inputs and leaves the risk step out (PW-03, PW-04, PW-08)', async () => {
    const script = files.playwright.find((f) => f.name.endsWith('journey.ts')).text;
    assert.match(script, /SCC_INPUT_1_NAME/);
    assert.match(script, /Steps left out because they carry side-effect risk/);
    assert.ok(!/getByRole\([^)]*Place order/.test(script.split('export async function journey')[1]), 'the risky click is not in the script body');
    const withRisk = await ext.call('export', { id, kind: 'playwright', options: { includeRisk: true } });
    assert.ok(withRisk.files[0].text.includes('if (!options.skipRisk)'));
    assert.ok(withRisk.warnings.some((w) => /side-effect risk are included/.test(w)));
    const bundle = files['gate-bundle'].map((f) => f.name.split('/').slice(1).join('/')).sort();
    assert.deepEqual(bundle, ['README.md', 'baselines/production.baseline.json', 'journey.spec.ts', 'journey.ts', 'policy-pack.json', 'policy.json', 'ruleset.json']);
  });

  await t.test('a recording made with full URLs keeps them, and exports them only on request (PRV-02, EXP-04)', async () => {
    const p = await ext.context.newPage();
    await p.goto(`${fx.origins.www}/`);
    const full = await record(ext, p, null, { fullUrls: true });
    const byDefault = await ext.call('export', { id: full.id, kind: 'resources-csv', options: {} });
    assert.ok(!byDefault.files[0].text.includes('secret-token-123'));
    const onRequest = await ext.call('export', { id: full.id, kind: 'resources-csv', options: { fullUrls: true } });
    assert.ok(onRequest.files[0].text.includes('secret-token-123'));
    assert.ok(onRequest.warnings.some((w) => /Full URLs are included/.test(w)));
    await ext.call('delete', { id: full.id });
    await p.close();
  });

  await t.test('native export and import round-trip, also encrypted (EXP-08, SEC-07)', async () => {
    const before = await ext.call('view', { id });
    const plain = await ext.call('import', { text: files.native[0].text });
    assert.notEqual(plain.id, id, 'an import never replaces a stored recording');
    assert.equal(plain.imported, true);
    const after = await ext.call('view', { id: plain.id });
    assert.deepEqual(after.summary.counts, before.summary.counts);
    assert.deepEqual(after.summary.endpoints.map((e) => [e.key, e.verdict, e.ruleIds]), before.summary.endpoints.map((e) => [e.key, e.verdict, e.ruleIds]));
    assert.equal(after.journey.stats.steps, before.journey.stats.steps);
    await ext.call('delete', { id: plain.id });

    const sealed = await ext.call('export', { id, kind: 'native', options: { passphrase: 'correct horse battery' } });
    assert.ok(!sealed.files[0].text.includes('acme-shop'), 'the encrypted file shows no host name');
    await assert.rejects(ext.call('import', { text: sealed.files[0].text }), (e) => e.code === 'needs-passphrase');
    await assert.rejects(ext.call('import', { text: sealed.files[0].text, passphrase: 'wrong' }));
    const opened = await ext.call('import', { text: sealed.files[0].text, passphrase: 'correct horse battery' });
    assert.equal(opened.targetDomain, 'acme-shop.test');
    await ext.call('delete', { id: opened.id });
    await assert.rejects(ext.call('import', { text: '{"format":"something-else"}' }));
  });
});

test('the journey holds no typed characters, and input steps only say that a field was filled (REP-04)', async () => {
  const view = await ext.call('view', { id: made.checkout });
  const steps = view.journey.steps;
  assert.equal(view.journey.stats.inputs, 3);
  assert.equal(view.journey.stats.risky, 1);
  assert.ok(steps.length >= 10, 'a journey of at least ten steps');
  assert.ok(steps.some((s) => s.type === 'click' && /Load offers/.test(s.description)));
  assert.ok(steps.some((s) => s.type === 'scroll'));
  assert.ok(steps.some((s) => s.type === 'change' && /Password/.test(s.description)));
  const native = JSON.parse((await ext.call('export', { id: made.checkout, kind: 'native', options: {} })).files[0].text);
  for (const step of native.steps.filter((s) => s.type === 'change')) assert.equal(step.value, '', 'no value is stored for an input step');
  const click = native.steps.find((s) => s.type === 'click' && s.scc.element.name === 'Load offers');
  assert.ok(click.selectors.length >= 3, 'ARIA, CSS and text selectors (REP-02)');
  assert.ok(click.selectors.some((s) => s[0].startsWith('aria/')) && click.selectors.some((s) => s[0].startsWith('text/')));
  assert.ok(Number.isFinite(click.scc.pointer.x), 'pointer coordinates are kept');
  assert.equal(native.steps[0].type, 'setViewport');
  const recorder = JSON.parse((await ext.call('export', { id: made.checkout, kind: 'recorder', options: {} })).files[0].text);
  assert.ok(Array.isArray(recorder.steps) && recorder.steps[0].type === 'setViewport', 'Chrome DevTools Recorder format (REP-10)');
});

test('the journey keeps no text edited in place, one step per activation, and no step a script forged (REP-04, REP-08)', async () => {
  await ensureIdle(ext);
  const page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/notes`);
  const info = await startRecording(ext, page);
  await sleep(800);

  // Text typed into editing hosts, then clicks on them and on what holds them.
  await page.click('#note');
  await page.keyboard.type(' RICHSECRET1');
  await page.click('#inner');
  await page.keyboard.type(' RICHSECRET2');
  await page.click('#note');
  await page.click('#card', { position: { x: 4, y: 4 } });
  await page.click('#mirror');
  await page.click('#card-title');
  assert.match(await page.innerText('#note'), /RICHSECRET1/);
  assert.match(await page.innerText('#card'), /RICHSECRET2/);

  // Enter on a focused button: the key is the step; the click the browser makes from it is not a second one.
  await page.focus('#plain');
  await page.keyboard.press('Enter');
  await page.waitForFunction(() => document.getElementById('count').textContent === '1');

  // A label apart from its control: one click, not two. A submit event made by a script flags nothing.
  await page.click('#news-label');
  assert.equal(await page.isChecked('#news'), true);
  await page.evaluate(() => document.getElementById('search').dispatchEvent(new Event('submit', { cancelable: true, bubbles: true })));

  // A focus that a script sets without any input of the user is not a step.
  await sleep(1300);
  await page.evaluate(() => {
    const q = document.getElementById('q');
    for (let i = 0; i < 20; i++) { q.focus(); q.blur(); }
    q.focus();
  });
  await sleep(500);

  // Enter in a text field submits the form: one flagged key step, and no click on the default button.
  await page.keyboard.press('Enter');
  await page.waitForSelector('#done');
  await sleep(600);

  const view = await ext.settledView(info.id);
  await ext.call('stop');
  const text = (await ext.call('export', { id: info.id, kind: 'native', options: {} })).files[0].text;
  assert.ok(!text.includes('RICHSECRET'), 'no text typed into an editing host is stored');
  const steps = JSON.parse(text).steps;
  const clicks = steps.filter((s) => s.type === 'click');
  const flat = (s) => (s.selectors ?? []).flat().join(' ');

  const onNote = clicks.filter((s) => s.scc.element.name === 'Note');
  assert.equal(onNote.length, 2);
  for (const s of onNote) {
    assert.equal(s.scc.element.text, '');
    assert.ok(!flat(s).includes('text/'), 'no text selector for an editing host');
  }
  const onCard = clicks.find((s) => /#card$/.test(flat(s)) || flat(s).split(' ').includes('#card'));
  assert.ok(onCard, `the click on the element that holds an editing host is a step: ${clicks.map(flat).join(' | ')}`);
  assert.equal(onCard.scc.element.text, '');
  assert.equal(onCard.scc.element.name, '');
  assert.ok(clicks.some((s) => s.scc.element.text === 'Card title'), 'text of ordinary page content is still kept for selectors');

  const enters = steps.filter((s) => s.type === 'keyDown' && s.key === 'Enter');
  assert.equal(enters.length, 2);
  assert.match(flat(enters[0]), /Refresh list/);
  assert.equal(enters[0].scc.submit, undefined);
  assert.ok(!clicks.some((s) => s.scc.element.name === 'Refresh list'), 'the click made from the Enter key is not a second step');
  assert.equal(enters[1].scc.submit, true, 'Enter in a text field of a form is flagged as a submission');
  assert.equal(enters[1].assertedEvents?.[0]?.type, 'navigation');
  assert.ok(!clicks.some((s) => s.scc.element.name === 'Find notes'), 'the click on the default button is not a second step');

  const onLabel = clicks.filter((s) => s.scc.element.tag === 'label');
  assert.equal(onLabel.length, 1);
  assert.equal(onLabel[0].scc.element.name, 'Newsletter');
  assert.equal(onLabel[0].scc.submit, undefined, 'a submit event dispatched by a script flags no step');
  assert.ok(!clicks.some((s) => s.scc.element.inputType === 'checkbox'), 'the click passed on to the control is not a second step');

  assert.deepEqual(steps.filter((s) => s.type === 'customStep').map(flat), [], 'no focus step without input of the user');
  assert.equal(view.journey.stats.risky, 1);
  await ext.call('delete', { id: info.id });
  await page.close();
});

test('replaying the journey completes without typed data and reports fidelity (REP-05 to REP-11)', async () => {
  const page = made.checkoutPage;
  const tabId = await ext.tabIdOf(page);
  await assert.rejects(ext.call('replay.start', { id: made.checkout, tabId }), /confirm/, 'a replay needs an explicit confirmation');
  const ordersBefore = fx.hits.filter((h) => h.path === '/order').length;
  const started = await ext.call('replay.start', { id: made.checkout, tabId, confirmed: true });
  assert.equal(started.sourceRecordingId, made.checkout);
  const seen = new Set();
  const answered = new Set();
  let confirms = 0;
  const final = await until(async () => {
    const replay = (await ext.call('view', { id: started.id })).replay;
    seen.add(replay.state);
    const paused = ['input', 'confirm', 'missing', 'manual'].includes(replay.state);
    if (paused && answered.has(`${replay.state}:${replay.current.seq}`)) return false;
    if (paused) answered.add(`${replay.state}:${replay.current.seq}`);
    if (replay.state === 'input') {
      // The person at the keyboard types; the replay holds nothing to type.
      await page.keyboard.type(/\(email\)/.test(replay.current.description) ? 'replay@example.org' : 'typed during replay');
      await ext.call('replay.decide', { action: 'continue' });
    } else if (replay.state === 'confirm') {
      confirms += 1;
      assert.match(replay.current.reason, /submits a form/);
      await ext.call('replay.decide', { action: 'run' });
    } else if (replay.state === 'missing' || replay.state === 'manual') {
      await ext.call('replay.decide', { action: 'skip' });
    }
    return ['finished', 'aborted'].includes(replay.state) && replay;
  }, { timeout: 60_000, every: 120, what: 'the replay to finish' });
  assert.equal(final.state, 'finished');
  assert.ok(seen.has('input'), 'the replay paused at input steps');
  assert.equal(confirms, 1, 'the form-submitting step was confirmed first');
  assert.equal(fx.hits.filter((h) => h.path === '/order').length, ordersBefore + 1);
  assert.match(page.url(), /\/thanks$/);
  const meta = await ext.call('stop');
  assert.equal(meta.sourceRecordingId, made.checkout, 'the new recording is linked to its source');
  assert.equal(meta.replay.finished, true);
  assert.equal(meta.replay.total, final.total);
  assert.equal(meta.replay.manual, 3);
  assert.equal(meta.replay.skipped, 0);
  assert.equal(meta.replay.diverged, 0);
  assert.equal(meta.replay.completed + meta.replay.manual, meta.replay.total);
  made.replayed = meta.id;

  const diff = await ext.call('compare', { a: made.checkout, b: meta.id });
  assert.deepEqual([diff.endpoints.added, diff.endpoints.removed, diff.endpoints.changed], [[], [], []], 'the replay reached the same endpoints');
  assert.equal(diff.journey.same, true);
});

test('a journey that leaves the target domain is refused for replay (REP-09)', async () => {
  const native = JSON.parse((await ext.call('export', { id: made.checkout, kind: 'native', options: {} })).files[0].text);
  native.steps.push({ ...native.steps.find((s) => s.type === 'navigate'), url: 'https://www.elsewhere.test/', scc: { seq: 999, t: 1 } });
  const imported = await ext.call('import', { text: JSON.stringify(native) });
  const plan = await ext.call('replay.plan', { id: imported.id });
  assert.equal(plan.ok, false);
  assert.match(plan.reason, /outside the target domain/);
  await assert.rejects(ext.call('replay.start', { id: imported.id, tabId: made.tabId, confirmed: true }), /outside the target domain/);
  await ext.call('delete', { id: imported.id });

  // Nor does a replay start while the tab shows another site: nothing of that page is captured.
  const other = await ext.context.newPage();
  await other.goto(`${fx.origins.elsewhere}/`);
  const otherTab = await ext.tabIdOf(other);
  const before = (await ext.call('list')).length;
  await assert.rejects(ext.call('replay.start', { id: made.checkout, tabId: otherTab, confirmed: true }), (e) => e.code === 'wrong-tab');
  assert.equal((await ext.call('state')).active, null);
  assert.equal((await ext.call('list')).length, before, 'no recording was created');
  assert.equal(await extensionAttached(otherTab), false, 'no debugger was attached to that tab');
  await other.close();
});

test('comparing two recordings that differ in one endpoint reports exactly that endpoint (CMP-01 to CMP-07)', async () => {
  await ensureIdle(ext);
  const page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/`);
  const baseline = await record(ext, page, null);
  fx.variant.production.extraScript = true;
  fx.useAlternateVendorCertificate(false);
  let changed;
  try {
    await page.goto(`${fx.origins.www}/`);
    changed = await record(ext, page, null);
  } finally {
    fx.variant.production.extraScript = false;
  }
  const diff = await ext.call('compare', { a: baseline.id, b: changed.id });
  assert.deepEqual(diff.endpoints.added.map((e) => e.host), [fx.hosts.extra]);
  assert.equal(diff.endpoints.added[0].verdict, 'red');
  assert.deepEqual(diff.endpoints.removed, []);
  assert.deepEqual(diff.endpoints.changed, []);
  assert.ok(diff.components.added.some((c) => c.key.includes('/widget.js')), 'the new component is listed');
  assert.equal(diff.first.id, baseline.id, 'the earlier recording is the baseline');

  const csv = await ext.call('compare.export', { a: baseline.id, b: changed.id, format: 'csv' });
  assert.ok(csv.files[0].text.includes(fx.hosts.extra));
  const json = JSON.parse((await ext.call('compare.export', { a: baseline.id, b: changed.id, format: 'json' })).files[0].text);
  assert.equal(json.format, 'schrodingers-cop-comparison');

  // A certificate from another issuer on the vendor hosts shows as a change of issuer, not of verdict (CMP-03).
  fx.useAlternateVendorCertificate(true);
  let reissued;
  try {
    await page.goto(`${fx.origins.www}/`);
    reissued = await record(ext, page, null);
  } finally {
    fx.useAlternateVendorCertificate(false);
  }
  const issuerDiff = await ext.call('compare', { a: baseline.id, b: reissued.id });
  const cdn = issuerDiff.endpoints.changed.find((e) => e.host === fx.hosts.cdn);
  assert.ok(cdn, 'the CDN endpoint is reported as changed');
  assert.equal(cdn.verdictChange, null);
  assert.ok(cdn.changes.some((c) => c.field === 'certificateIssuer' && /Fixture Issuing CA B/.test(c.from) && /Other Root R9/.test(c.to)));

  await assert.rejects(ext.call('compare', { a: baseline.id, b: (await ext.call('list')).find((m) => m.targetDomain !== 'acme-shop.test')?.id ?? 'missing' }));
  for (const r of [baseline, changed, reissued]) await ext.call('delete', { id: r.id });
  await page.close();
});

test('labels persist per endpoint across recordings and never change a verdict (ATT-06)', async () => {
  const view = await ext.call('view', { id: made.checkout });
  const cdn = endpointOf(view, fx.hosts.cdn);
  await ext.call('labels.set', { endpointKey: cdn.key, label: { vendor: 'Fast CDN Ltd', category: 'cdn', contact: 'security@fastcdn.test' } });
  for (const id of [made.checkout, made.replayed]) {
    const labelled = endpointOf(await ext.call('view', { id }), fx.hosts.cdn);
    assert.equal(labelled.organisation, 'Fast CDN Ltd');
    assert.equal(labelled.category, 'cdn');
    assert.equal(labelled.contact, 'security@fastcdn.test');
    assert.equal(labelled.verdict, 'red');
  }
  const pack = await ext.call('contact', { id: made.checkout, endpointKey: cdn.key });
  assert.match(pack.text, /X25519MLKEM768/);
  assert.match(pack.text, /Fast CDN Ltd/);
  assert.equal(pack.contact, 'security@fastcdn.test');
  await ext.call('labels.set', { endpointKey: cdn.key, label: null });
  assert.equal(endpointOf(await ext.call('view', { id: made.checkout }), fx.hosts.cdn).organisation, 'unattributed');
});

test('the security.txt lookup asks the host of the endpoint, on request, and returns its contacts (UI-07, SEC-04)', async () => {
  const view = await ext.call('view', { id: made.checkout });
  const cdn = endpointOf(view, fx.hosts.cdn);
  const tabsBefore = ext.context.pages().length;
  const seen = fx.hits.length;
  const result = await ext.call('contact.lookup', { host: cdn.host, port: cdn.port });
  assert.equal(result.found, true);
  assert.deepEqual(result.contacts, ['mailto:security@fastcdn.test', 'https://fastcdn.test/report']);
  assert.equal(result.expired, false);
  assert.equal(result.source, `https://${fx.hosts.cdn}:${cdn.port}/.well-known/security.txt`);
  // One request of the extension, to that host. The browser may add its own request for
  // the icon of the tab before the tab is closed; nothing else is asked, and no other host.
  const asked = fx.hits.slice(seen).map((h) => [h.host, h.path]);
  assert.deepEqual(asked.filter(([, p]) => p !== '/favicon.ico'), [[fx.hosts.cdn, '/.well-known/security.txt']], 'one request, to that host');
  assert.ok(asked.every(([host]) => host === fx.hosts.cdn) && asked.length <= 2, JSON.stringify(asked));
  assert.equal(ext.context.pages().length, tabsBefore, 'the tab used for the lookup is closed again');
  assert.equal((await ext.call('state')).active, null, 'a lookup is not a recording');

  // A host whose certificate the browser rejects gives no contact and says why.
  const refused = await ext.call('contact.lookup', { host: fx.hosts.badcert, port: fx.ports.bad });
  assert.equal(refused.found, false);
  assert.deepEqual(refused.contacts, []);
  assert.ok(refused.error);
});

test('the cache setting: left on, a request answered from the cache is Not observed; switched on, it shows its handshake (improvement brief, WP1)', async () => {
  await ensureIdle(ext);
  const page = await ext.context.newPage();
  const walk = async () => {
    await page.goto(`${fx.origins.www}/plain`);
    await page.goto(`${fx.origins.www}/cache-test`);
    await page.waitForFunction(() => window.__cacheable === true);
  };
  const scriptOf = async (id) => {
    const view = await ext.settledView(id);
    const www = await ext.call('detail', { id, endpointKey: endpointOf(view, fx.hosts.www).key, limit: 200 });
    return { view, scripts: www.resources.filter((r) => r.url.endsWith('/cacheable.js')) };
  };
  await walk(); // the browser now holds the script
  const ids = [];
  try {
    await ext.call('settings.set', { patch: { disableCacheWhileRecording: false } });
    const left = await startRecording(ext, page);
    ids.push(left.id);
    await walk();
    const on = await scriptOf(left.id);
    assert.ok(on.scripts.length >= 1, 'the script is in the recording');
    assert.ok(on.scripts.some((r) => r.state === 'not-observed'), 'answered from the cache: no handshake to judge');
    assert.ok(on.view.summary.counts.notObserved.cache >= 1);
    assert.equal(on.view.summary.evidenceQuality, 'partial-cache');
    assert.deepEqual(on.view.meta.capture, { cacheDisabled: false, sri: true, csp: true }, 'the recording says how it was made');
    const leftMeta = await ext.call('stop');
    assert.equal(leftMeta.evidenceQuality, 'partial-cache', 'stored with the recording');
    assert.equal((await ext.call('list')).find((m) => m.id === left.id).evidenceQuality, 'partial-cache', 'and shown in the history');

    await ext.call('settings.set', { patch: { disableCacheWhileRecording: true } });
    const off = await startRecording(ext, page);
    ids.push(off.id);
    await walk();
    const fresh = await scriptOf(off.id);
    assert.ok(fresh.scripts.length >= 1);
    assert.ok(fresh.scripts.every((r) => r.state === 'green'), 'fetched again, so the handshake is seen');
    assert.equal(fresh.view.summary.counts.notObserved.cache ?? 0, 0);
    assert.equal(fresh.view.summary.evidenceQuality, 'clean');
    assert.deepEqual(fresh.view.meta.capture, { cacheDisabled: true, sri: true, csp: true });
    await ext.call('stop');
  } finally {
    await ext.call('settings.set', { patch: { disableCacheWhileRecording: true } });
    await ensureIdle(ext);
    for (const id of ids) await ext.call('delete', { id }).catch(() => {});
    await page.close();
  }
});

test('service worker and shared worker requests are captured (CAP-01)', async () => {
  await ensureIdle(ext);
  const page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/plain`);
  const info = await startRecording(ext, page);
  await page.goto(`${fx.origins.www}/sw-test`);
  await page.waitForFunction(() => document.getElementById('state')?.textContent === 'ready');
  await page.goto(`${fx.origins.www}/shared-test`);
  // A shared worker is not a child of the tab: it is found by polling and attached on its
  // own, so what it requests in its first moments is missed, and what follows is recorded.
  await until(async () => {
    const view = await ext.call('view', { id: info.id });
    const apiNow = endpointOf(view, fx.hosts.api);
    if (!apiNow) return false;
    const d = await ext.call('detail', { id: info.id, endpointKey: apiNow.key, limit: 200 });
    return d.resources.some((r) => r.url.endsWith('/shared-ping-late'));
  }, { timeout: 15_000, every: 300, what: 'a request of the shared worker' });
  const view = await ext.settledView(info.id);
  const api = endpointOf(view, fx.hosts.api);
  const detail = await ext.call('detail', { id: info.id, endpointKey: api.key, limit: 200 });
  const swPing = detail.resources.find((r) => r.url.endsWith('/sw-ping'));
  assert.equal(swPing?.session, 'service_worker', 'a request made by the service worker itself');
  const www = await ext.call('detail', { id: info.id, endpointKey: endpointOf(view, fx.hosts.www).key, limit: 200 });
  const probe = www.resources.find((r) => r.url.endsWith('/sw-probe'));
  assert.equal(probe.fromServiceWorker, true);
  assert.equal(probe.verdict, 'unknown');
  assert.equal(probe.evidenceReason, 'service-worker');
  // Answered by the service worker: no connection was made, so it is Not observed, and
  // the recording says that part of the evidence is missing. The endpoint keeps the
  // colour its observed requests gave it.
  assert.equal(probe.state, 'not-observed');
  assert.ok(view.summary.counts.notObserved['service-worker'] >= 1);
  assert.ok(view.summary.counts.requests['not-observed'] >= 1);
  assert.equal(view.summary.evidenceQuality, 'partial-cache');
  assert.equal(endpointOf(view, fx.hosts.www).state, 'green');
  const shared = detail.resources.find((r) => r.url.endsWith('/shared-ping-late'));
  assert.equal(shared.session, 'shared_worker', 'a request made by a shared worker');
  assert.equal(shared.verdict, 'green');
  if (!detail.resources.some((r) => r.url.endsWith('/shared-ping'))) t_note('the first request of the shared worker predates the attach (documented limit)');
  await ext.call('stop');
  await ext.call('delete', { id: info.id });
  await page.close();
});

function t_note(text) { console.log(`# note: ${text}`); }

test('a preflight that negotiates no PQ group is stored as such (LC-12)', async () => {
  await ext.call('settings.set', { patch: { preflightEndpoint: `${fx.origins.classicalCheck}/` } });
  const direct = await ext.call('preflight.run');
  assert.equal(direct.status, 'no-pq');
  assert.equal(direct.group, 'X25519');
  await ext.call('settings.set', { patch: { preflightEndpoint: `${fx.origins.check}/cdn-cgi/trace` } });
  assert.equal((await ext.call('preflight.run')).status, 'pq-ok');
});

test('the request ceiling stops the recording with "limit reached" and nothing is lost below it (REL-02, PER-02)', async () => {
  await ensureIdle(ext);
  const page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/plain`);
  await ext.call('settings.set', { patch: { maxRequests: 6000 } });
  const info = await startRecording(ext, page);
  // The panel is open on the recording while the requests arrive. A timer in it shows
  // how long its main thread was ever busy in one go.
  const panel = await ext.context.newPage();
  await panel.goto(`${ext.panelUrl}?tab=${info.tabId}`);
  await panel.locator('.ep').first().waitFor();
  await panel.evaluate(() => {
    window.__gap = 0;
    let last = performance.now();
    setInterval(() => { const now = performance.now(); window.__gap = Math.max(window.__gap, now - last - 50); last = now; }, 50);
  });
  const t0 = Date.now();
  await page.goto(`${fx.origins.www}/burst?n=5000`);
  await page.waitForFunction(() => document.getElementById('state')?.textContent.startsWith('done'), null, { timeout: 120_000 });
  const view = await ext.settledView(info.id, { timeout: 20_000 });
  const elapsed = Date.now() - t0;
  const shown = await until(async () => {
    const text = await panel.locator('.ep', { has: panel.locator('.ep-head', { hasText: fx.hosts.www }) }).first().innerText();
    return /5[ ,.\u00a0\u202f]?0\d\d/.test(text) ? text : null;
  }, { timeout: 15_000, what: 'the panel to show the 5,000 requests' });
  assert.ok(shown);
  const longestStall = Math.round(await panel.evaluate(() => window.__gap));
  assert.ok(longestStall < 1000, `the panel never stalled for a second (longest stall ${longestStall} ms)`);
  console.log(`# panel open during the burst: longest stall ${longestStall} ms`);
  await panel.close();
  const www = endpointOf(view, fx.hosts.www);
  assert.ok(www.requestCount >= 5002, `all 5,000 requests are in the recording (${www.requestCount})`);
  const answered = Date.now();
  await ext.call('detail', { id: info.id, endpointKey: www.key, limit: 50 });
  assert.ok(Date.now() - answered < 2000, 'the worker still answers the panel quickly');
  console.log(`# 5,000 requests recorded in ${elapsed} ms`);
  await ext.call('stop');
  const stored = await ext.call('view', { id: info.id });
  assert.equal(endpointOf(stored, fx.hosts.www).requestCount, www.requestCount, 'everything was persisted');
  await ext.call('delete', { id: info.id });

  await ext.call('settings.set', { patch: { maxRequests: 100 } });
  const limited = await ext.call('start', { tabId: await ext.tabIdOf(page) });
  await until(async () => !(await ext.call('state')).active, { timeout: 30_000, what: 'stop at the ceiling' });
  const meta = (await ext.call('list')).find((m) => m.id === limited.id);
  assert.equal(meta.stopReason, 'limit reached');
  assert.equal(meta.counts.resources.total, 100);
  await ext.call('delete', { id: limited.id });
  await ext.call('settings.set', { patch: { maxRequests: 25000 } });

  // The ceiling on journey steps (REL-02): a page cannot fill storage with steps either.
  await ext.call('settings.set', { patch: { maxSteps: 10 } });
  await page.goto(`${fx.origins.www}/plain`);
  const stepped = await startRecording(ext, page);
  for (let i = 0; i < 14 && (await ext.call('state')).active; i++) {
    await page.mouse.click(40 + i * 12, 60);
    await sleep(120);
  }
  await until(async () => !(await ext.call('state')).active, { timeout: 15_000, what: 'stop at the step ceiling' });
  const steppedMeta = (await ext.call('list')).find((m) => m.id === stepped.id);
  assert.equal(steppedMeta.stopReason, 'limit reached');
  assert.match(steppedMeta.stopDetail, /10 journey steps/);
  assert.equal(steppedMeta.journey.steps, 10);
  await ext.call('delete', { id: stepped.id });
  await ext.call('settings.set', { patch: { maxSteps: 2000 } });
  await page.close();
});

test('name, notes, delete and storage use (HIS-04 to HIS-06)', async () => {
  const renamed = await ext.call('rename', { id: made.checkout, name: 'Checkout, before the CDN change', notes: 'Recorded on the fixture.' });
  assert.equal(renamed.name, 'Checkout, before the CDN change');
  const list = await ext.call('list');
  assert.equal(list.find((m) => m.id === made.checkout).notes, 'Recorded on the fixture.');
  assert.deepEqual(list.map((m) => m.startedAtMs), list.map((m) => m.startedAtMs).sort((a, b) => b - a), 'newest first');
  const usage = await ext.call('usage');
  assert.ok(usage.usage > 0);
  const countBefore = list.length;
  await ext.call('delete', { id: made.replayed });
  assert.equal((await ext.call('list')).length, countBefore - 1);
  await assert.rejects(ext.call('view', { id: made.replayed }));
});

test('stored recordings are encrypted without a passphrase; passphrase protection re-encrypts them and locks them (SEC-07)', async () => {
  await ensureIdle(ext);
  const words = ['acme-shop', 'fastcdn', 'X25519'];
  // Without a passphrase every row lies under the device key: a key that Chrome made,
  // that is stored as a CryptoKey and that script cannot export.
  const atRest = await storedRows(ext, words);
  assert.ok(atRest.count > 50, 'the recordings made so far are stored');
  // A recording was deleted in an earlier test of this file, and a last step or event of
  // a stopping recording can be written after that. No row may be left over from it.
  assert.deepEqual([atRest.strays, atRest.strayKinds], [0, []], 'every stored row belongs to a recording that is there');
  assert.deepEqual(atRest.marks, ['d'], 'every row is encrypted under the device key');
  assert.deepEqual(atRest.readable, [], 'no host name or TLS detail is readable in the stored rows');
  assert.equal(atRest.keys, 1);
  assert.deepEqual(atRest.key, DEVICE_KEY);

  await assert.rejects(ext.call('protection.enable', { passphrase: 'short' }));
  await ext.call('protection.enable', { passphrase: 'a long test passphrase' });
  const sealed = await storedRows(ext, words);
  assert.equal(sealed.count, atRest.count);
  assert.deepEqual(sealed.marks, ['e'], 'every row moved to the key derived from the passphrase');
  assert.deepEqual(sealed.readable, [], 'no host name or TLS detail is readable in the stored rows');
  assert.equal((await ext.call('view', { id: made.checkout })).meta.targetDomain, 'acme-shop.test', 'still readable while unlocked');

  await ext.call('protection.lock');
  assert.deepEqual((await ext.call('state')).protection, { enabled: true, locked: true });
  await assert.rejects(ext.call('list'));
  const page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/plain`);
  await assert.rejects(ext.call('start', { tabId: await ext.tabIdOf(page) }), (e) => e.code === 'locked');
  await page.close();
  await assert.rejects(ext.call('protection.unlock', { passphrase: 'not the passphrase' }));
  await ext.call('protection.unlock', { passphrase: 'a long test passphrase' });
  assert.equal((await ext.call('list')).length >= 1, true);
  await assert.rejects(ext.call('protection.disable', { passphrase: 'not the passphrase' }));
  await ext.call('protection.disable', { passphrase: 'a long test passphrase' });
  assert.deepEqual((await ext.call('state')).protection, { enabled: false, locked: false });
  const back = await storedRows(ext, words);
  assert.equal(back.count, atRest.count);
  assert.deepEqual(back.marks, ['d'], 'switched off, every row is encrypted under the device key again and none is plain');
  assert.deepEqual(back.readable, []);
  assert.equal((await ext.call('view', { id: made.checkout })).summary.verdict, 'red');
});

test('delete all removes every recording (HIS-06, PRV-04)', async () => {
  await ensureIdle(ext);
  await ext.call('deleteAll');
  assert.deepEqual(await ext.call('list'), []);
  const raw = await rawStorage();
  for (const store of ['recordings', 'resources', 'certs', 'steps', 'events', 'blobs']) assert.equal(raw.counts[store], 0, store);
  assert.equal(raw.counts.keys, 1, 'the device key stays for the next recording');
  assert.ok(raw.localKeys.includes('consent'), 'settings, labels and the first-run confirmation stay');
});

test('delete all data returns the extension to its state after installation, without a passphrase (HIS-06, PRV-04)', async () => {
  await ensureIdle(ext);
  const page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/plain`);
  const rec = await record(ext, page, null);
  const cdnKey = `https://${fx.hosts.cdn}:${fx.ports.classical}`;
  await ext.call('labels.set', { endpointKey: cdnKey, label: { vendor: 'Fast CDN Ltd', category: 'cdn', contact: 'security@fastcdn.test' } });
  await ext.call('settings.set', { patch: { retentionDays: 30 } });
  await ext.call('protection.enable', { passphrase: 'a passphrase nobody remembers' });
  await ext.call('protection.lock');
  await assert.rejects(ext.call('view', { id: rec.id }), 'locked');
  assert.equal((await rawStorage()).counts.keys, 1, 'the device key is there, also while a passphrase is in use');

  await ext.call('eraseAll');
  const raw = await rawStorage();
  assert.deepEqual(raw.localKeys, [], 'no settings, labels, consent or protection data are left');
  for (const store of ['recordings', 'resources', 'certs', 'steps', 'events', 'blobs']) assert.equal(raw.counts[store], 0, store);
  assert.equal(raw.counts.keys, 0, 'the device key is deleted too');
  const state = await ext.call('state');
  assert.equal(state.consent, null);
  assert.deepEqual(state.protection, { enabled: false, locked: false });
  assert.equal(state.settings.retentionDays, 90);
  assert.deepEqual(await ext.call('labels.get'), {});
  assert.deepEqual(await ext.call('list'), []);
  await assert.rejects(ext.call('start', { tabId: await ext.tabIdOf(page) }), 'the first-run notice has to be confirmed again');

  await ext.acceptFirstRun();
  await page.close();
});

test('retention removes stopped recordings older than the period, counted from the import for an imported file (HIS-07)', async () => {
  await ensureIdle(ext);
  const page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/plain`);
  const old = await record(ext, page, null);
  const file = JSON.parse((await ext.call('export', { id: old.id, kind: 'native', options: {} })).files[0].text);
  const longAgo = Date.now() - 200 * 86_400_000;
  file.meta.startedAt = new Date(longAgo).toISOString();
  file.meta.stoppedAt = new Date(longAgo + 60_000).toISOString();
  const imported = await ext.call('import', { text: JSON.stringify(file) });
  assert.ok(imported.startedAtMs < Date.now() - 199 * 86_400_000, 'the imported recording keeps its own start time');
  const running = await startRecording(ext, page);

  // The storage module itself, loaded in an extension page, with the clock passed in.
  const prune = (days, now) => ext.relay.evaluate(async ([d, n]) => (await import('/shared/storage.js')).pruneOld(d, n), [days, now]);
  const ids = async () => (await ext.call('list')).map((m) => m.id).sort();
  const oldStart = (await ext.call('list')).find((m) => m.id === old.id).startedAtMs;

  assert.equal(await prune(90, Date.now()), 0, 'nothing is 90 days old, the imported file counts from its import');
  assert.equal(await prune(0, Date.now() + 1000 * 86_400_000), 0, '0 days keeps everything');
  assert.equal(await prune(1, oldStart + 86_400_000 + 1), 1, 'one day after its start, the first recording goes');
  assert.deepEqual(await ids(), [imported.id, running.id].sort());
  assert.equal(await prune(1, Date.now() + 2 * 86_400_000), 1, 'later the imported one goes; the running recording stays');
  assert.deepEqual(await ids(), [running.id]);

  const meta = await ext.call('stop');
  assert.equal(meta.stopReason, 'user');
  assert.ok((await ext.call('view', { id: running.id })).summary.counts.resources.total >= 1, 'the running recording was not touched');
  await ext.call('delete', { id: running.id });
  await page.close();
});

test('messages from a web page are not accepted by the background worker (SEC-06)', async () => {
  const page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/plain`);
  const result = await page.evaluate(async (id) => {
    try { return await chrome.runtime.sendMessage(id, { type: 'state' }); } catch (e) { return `refused: ${e.message}`; }
  }, ext.extensionId).catch((e) => `refused: ${e.message}`);
  assert.match(String(result), /refused/);
  await page.close();
});

test('a restart of the background worker loses neither the recording nor the events that woke it (REL-01, PER-03)', async () => {
  await ensureIdle(ext);
  const page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/`);
  const info = await startRecording(ext, page);
  await sleep(1200);
  const before = await ext.settledView(info.id);

  // What a restarted worker needs is stored while the recording runs: the kind of each
  // session and its address without the query string.
  const state = await until(async () => {
    const blob = await ext.relay.evaluate(async (id) => (await import('/shared/storage.js')).getBlob(id, 'state'), info.id);
    return blob?.sessions?.some(([, s]) => s.type === 'worker') && blob;
  }, { what: 'the stored session state' });
  assert.ok(state.sessions.some(([, s]) => s.type === 'worker' && s.url.endsWith('/worker.js')), JSON.stringify(state.sessions));
  assert.ok(!/TOKEN/.test(JSON.stringify(state)), 'no query string of a worker or frame address is stored');

  const session = await ext.context.newCDPSession(ext.relay);
  await session.send('ServiceWorker.enable');
  const stopped = new Promise((resolve) => {
    session.on('ServiceWorker.workerVersionUpdated', (e) => { if (e.versions.some((v) => v.runningStatus === 'stopped')) resolve(); });
  });
  await session.send('ServiceWorker.stopAllWorkers');
  await stopped;

  // The worker is gone. The next request of the page has to wake it and be recorded.
  await page.click('#offers');
  await page.waitForSelector('#offers-out li');
  const after = await until(async () => {
    const view = await ext.call('view', { id: info.id });
    return view.summary.counts.resources.total > before.summary.counts.resources.total && view;
  }, { what: 'the request made while the worker was stopped' });
  assert.equal((await ext.call('state')).active?.id, info.id, 'the recording is still running');
  assert.ok(after.events.some((e) => e.type === 'resumed'), 'the restart is in the event log');
  assert.equal(after.journey.stats.steps, before.journey.stats.steps + 1, 'the click that woke the worker is in the journey');
  assert.deepEqual(after.summary.endpoints.filter((e) => e.verdict !== 'unknown').map((e) => [e.key, e.verdict]),
    before.summary.endpoints.filter((e) => e.verdict !== 'unknown').map((e) => [e.key, e.verdict]), 'the evidence gathered before the restart is intact');

  await page.click('#nav-products');
  await page.waitForSelector('#add');
  const later = await ext.settledView(info.id);
  assert.ok(later.summary.counts.resources.total > after.summary.counts.resources.total, 'capture goes on after the restart');
  const meta = await ext.call('stop');
  assert.equal(meta.stopReason, 'user');
  await session.detach().catch(() => {});
  await ext.call('delete', { id: info.id });
  await page.close();
});

test('rows that an earlier build stored unencrypted still open, and are encrypted at the next start of the extension (SEC-07)', async () => {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'scc-upgrade-'));
  let first;
  let second;
  try {
    first = await launchExtension({ args: fx.browserArgs, userDataDir: profile });
    await first.acceptFirstRun();
    const page = await first.context.newPage();
    await page.goto(`${fx.origins.www}/`);
    const rec = await record(first, page, browseJourney);
    const before = await first.call('view', { id: rec.id });
    await page.close();

    // Put the database back as the build before the device key left it: version 1, no
    // key store, and every row with its body in clear under `p`.
    const seeded = await first.relay.evaluate(async (id) => {
      const store = await import('/shared/storage.js');
      const loaded = await store.loadRecording(id);
      const state = await store.getBlob(id, 'state');
      const asked = (r) => new Promise((resolve, reject) => { r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error); });
      await asked(indexedDB.deleteDatabase('schrodingers-cop')); // open connections close themselves: see open() in storage.js
      const opening = indexedDB.open('schrodingers-cop', 1);
      opening.onupgradeneeded = () => {
        const db = opening.result;
        db.createObjectStore('recordings', { keyPath: 'id' });
        db.createObjectStore('resources', { keyPath: ['rec', 'id'] });
        db.createObjectStore('certs', { keyPath: ['rec', 'key'] });
        db.createObjectStore('steps', { keyPath: ['rec', 'seq'] });
        db.createObjectStore('events', { keyPath: ['rec', 'seq'] });
        db.createObjectStore('blobs', { keyPath: ['rec', 'name'] });
      };
      const db = await asked(opening);
      const { meta } = loaded;
      const rows = [['recordings', { id, startedAtMs: meta.startedAtMs, importedAtMs: meta.importedAtMs ?? null, status: meta.status, tabId: meta.tabId ?? null, tabTarget: meta.tabTarget ?? null, p: meta }]];
      for (const r of loaded.resources) rows.push(['resources', { rec: id, id: r.id, p: r }]);
      for (const c of loaded.certs) rows.push(['certs', { rec: id, key: c.key, p: c }]);
      for (const s of loaded.steps) rows.push(['steps', { rec: id, seq: s.scc?.seq ?? 0, p: s }]);
      for (const e of loaded.events) rows.push(['events', { rec: id, seq: e.seq, p: e }]);
      if (loaded.pointerTrace.length) rows.push(['blobs', { rec: id, name: 'pointerTrace', p: loaded.pointerTrace }]);
      rows.push(['blobs', { rec: id, name: 'state', p: state }]);
      const tx = db.transaction(['recordings', 'resources', 'certs', 'steps', 'events', 'blobs'], 'readwrite');
      for (const [name, row] of rows) tx.objectStore(name).put(row);
      await new Promise((resolve, reject) => { tx.oncomplete = resolve; tx.onabort = () => reject(tx.error); });
      const version = db.version;
      db.close();
      return { version, rows: rows.length, resources: loaded.resources.length };
    }, rec.id);
    assert.equal(seeded.version, 1);
    assert.ok(seeded.resources > 10);
    const words = ['acme-shop', 'fastcdn', 'X25519'];

    // The old layout opens as it is: here through the storage module on an extension
    // page, which also takes the database to version 2.
    const opened = await first.relay.evaluate(async (id) => {
      const loaded = await (await import('/shared/storage.js')).loadRecording(id);
      return { domain: loaded.meta.targetDomain, resources: loaded.resources.length, steps: loaded.steps.length };
    }, rec.id);
    assert.deepEqual(opened, { domain: before.meta.targetDomain, resources: seeded.resources, steps: before.journey.stats.steps });
    const old = await storedRows(first, words);
    assert.deepEqual([old.version, old.count, old.marks, old.keys], [2, seeded.rows, ['p'], 0], 'reading rewrites nothing');
    assert.ok(old.readable.length > 0, 'the rows of the earlier build can be read in the profile');

    // The first start after the update: the worker encrypts what it finds.
    await first.close();
    second = await launchExtension({ args: fx.browserArgs, userDataDir: profile });
    await second.call('state'); // answers once the start of the worker is done
    const now = await storedRows(second, words);
    assert.equal(now.count, seeded.rows, 'no row was lost or added');
    assert.deepEqual(now.marks, ['d'], 'no plain row is left');
    assert.deepEqual(now.readable, []);
    assert.equal(now.keys, 1);
    assert.deepEqual(now.key, DEVICE_KEY);
    const after = await second.call('view', { id: rec.id });
    assert.equal(after.summary.verdict, before.summary.verdict);
    assert.deepEqual(after.summary.counts, before.summary.counts);
    assert.equal(after.journey.stats.steps, before.journey.stats.steps);
    assert.deepEqual((await second.call('list')).map((m) => [m.id, m.status]), [[rec.id, 'stopped']]);
    assert.equal(now.strays, 0);
  } finally {
    await first?.close();
    await second?.close();
    fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
});

test('a recording cut off by closing the browser is closed at the next start with "browser closed" (REL-01)', async () => {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'scc-restart-'));
  let first;
  let second;
  try {
    first = await launchExtension({ args: fx.browserArgs, userDataDir: profile });
    await first.acceptFirstRun();
    const page = await first.context.newPage();
    await page.goto(`${fx.origins.www}/`);
    const info = await startRecording(first, page);
    await sleep(1500);
    const live = await first.settledView(info.id);
    assert.ok(live.summary.counts.resources.total > 10);
    await first.close(); // no stop: the browser goes away under the recording
    first = null;

    second = await launchExtension({ args: fx.browserArgs, userDataDir: profile });
    const meta = await until(async () => {
      const list = await second.call('list');
      return list.find((m) => m.id === info.id && m.status === 'stopped');
    }, { what: 'the interrupted recording to be closed' });
    assert.equal(meta.stopReason, 'browser closed');
    assert.equal(meta.verdict, 'red');
    assert.equal(meta.counts.endpoints.total, live.summary.counts.endpoints.total, 'what was persisted as it arrived is all there (PER-03)');
    assert.equal((await second.call('state')).active, null, 'recording is off after a browser start (LC-01)');
    const view = await second.call('view', { id: info.id });
    assert.equal(endpointOf(view, fx.hosts.www).verdict, 'green');
    assert.match(view.meta.stoppedAt, /[+-]\d\d:\d\d$/);

    // The same when the browser dies without closing anything.
    const page2 = await second.context.newPage();
    await page2.goto(`${fx.origins.www}/`);
    const crashed = await startRecording(second, page2);
    await sleep(1200);
    const session = await second.context.newCDPSession(page2);
    await session.send('Browser.crash').catch(() => {});
    await second.close();
    second = await launchExtension({ args: fx.browserArgs, userDataDir: profile });
    const recovered = await until(async () => (await second.call('list')).find((m) => m.id === crashed.id && m.status === 'stopped'), { what: 'the recording of the crashed browser to be closed' });
    assert.equal(recovered.stopReason, 'browser closed', recovered.stopDetail);
    assert.ok(recovered.counts.resources.total > 10, 'requests were persisted as they arrived');

    // With passphrase protection the next start after a crash finds storage locked. The
    // recording is no longer treated as running, and it is closed as soon as the
    // passphrase is entered.
    await second.call('protection.enable', { passphrase: 'a long test passphrase' });
    const page3 = await second.context.newPage();
    await page3.goto(`${fx.origins.www}/`);
    const sealed = await startRecording(second, page3);
    await sleep(1200);
    await second.settledView(sealed.id);
    await (await second.context.newCDPSession(page3)).send('Browser.crash').catch(() => {});
    await second.close();
    second = await launchExtension({ args: fx.browserArgs, userDataDir: profile });
    await until(async () => (await second.call('state')).protection.locked === true, { what: 'the locked state after the restart' });
    assert.equal((await second.call('state')).active, null);
    const row = await until(async () => {
      const rows = await second.relay.evaluate(async () => (await import('/shared/storage.js')).listMetaRows());
      return rows.find((r) => r.id !== undefined && r.status === 'interrupted');
    }, { what: 'the cut-off recording to be marked while locked' });
    assert.equal(row.id, sealed.id);
    assert.equal(row.pendingStop.reason, 'browser closed');
    await second.call('protection.unlock', { passphrase: 'a long test passphrase' });
    const closed = (await second.call('list')).find((m) => m.id === sealed.id);
    assert.equal(closed.status, 'stopped');
    assert.equal(closed.stopReason, 'browser closed', closed.stopDetail);
    assert.ok(closed.counts.resources.total > 10);
    assert.equal((await second.call('view', { id: sealed.id })).summary.verdict, 'red');
    await second.call('protection.disable', { passphrase: 'a long test passphrase' });
  } finally {
    await first?.close();
    await second?.close();
    fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
});
