// End-to-end tests of work package 2 of the improvement brief: roles, data tiers and
// Subresource Integrity. The extension records the page /roles-test of the fixture in
// Chromium; the tests then look at what it derived, at what it stored, at every export
// and at the panel.
//
// Acceptance (brief, WP2): every endpoint shows at least one role; a host that serves a
// script and a host that only receives beacons get different roles; no header value,
// cookie value, body or full query string is persisted.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startFixture, integrityOf, ranScript, PINNED_CSS, ROLES_SECRETS } from '../helpers/fixture-site.mjs';
import { launchExtension, sleep, until } from '../helpers/browser.mjs';
import { ensureIdle } from '../helpers/journeys.mjs';
import { cbomErrors } from '../helpers/cbom-schema.mjs';

let fx;
let ext;
let page;
let panel;
let id;
let view;
/** What the extension held while the recording ran, as text. */
let storedWhileRecording;
const problems = [];
const ROLE_NAMES = ['executes', 'receives-data', 'frames', 'passive'];

/** Everything that must not be in storage or in an export: what the page sent, and the hashes of its integrity attributes. */
const secrets = () => [
  ...Object.values(ROLES_SECRETS),
  'fixture-session', // the value of the session cookie
  'e=view', 'uid=', 'q=', 'since=', 'visitor=', 'frame=', 'build=', // query strings
  integrityOf(ranScript('/ran/a.js')), integrityOf(ranScript('/ran/pinned.js'), 'sha256'), integrityOf(ranScript('/ran/late.js'), 'sha512'), integrityOf(PINNED_CSS),
  'sha384-', 'sha256-', 'sha512-',
];

const endpointOf = (host) => view.summary.endpoints.find((e) => e.host === host);
const detailOf = (host) => ext.call('detail', { id, endpointKey: endpointOf(host).key });
const endpointRow = (host) => panel.locator('.ep', { has: panel.locator('.ep-head', { hasText: host }) });
const visibleHosts = async () => (await panel.locator('.ep:visible .ep-host').allTextContents()).map((h) => h.replace(/:\d+$/, '').trim()).sort();

/** Walk the roles page while a recording runs: wait for the reload, then for everything the page does after load. */
async function walkRolesPage(recordingId) {
  await until(async () => (await ext.call('view', { id: recordingId })).events.some((e) => e.type === 'navigation'), { what: 'the reload after the start' });
  await page.waitForLoadState('load');
  await page.waitForFunction(() => document.getElementById('state')?.textContent === 'done');
  await sleep(1500);
  return ext.settledView(recordingId);
}

/**
 * All that the extension holds on this device, as text. The rows of a recording are
 * encrypted at rest under the device key, which lies in the same database. So each row is
 * given here as it reads with that key, its body under `p`: what must not be stored must
 * not be there under the encryption either. `atRest` says how the rows were held.
 */
function storedEverything() {
  return ext.relay.evaluate(async () => {
    const out = { local: await chrome.storage.local.get(null), session: await chrome.storage.session.get(null), db: {}, atRest: [] };
    const db = await new Promise((resolve, reject) => { const r = indexedDB.open('schrodingers-cop'); r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error); });
    for (const name of db.objectStoreNames) {
      out.db[name] = await new Promise((resolve) => { const r = db.transaction(name).objectStore(name).getAll(); r.onsuccess = () => resolve(r.result); });
    }
    db.close();
    const key = out.db.keys?.[0]?.key;
    delete out.db.keys;
    const bytes = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
    const marks = new Set();
    for (const rows of Object.values(out.db)) {
      for (const row of rows) {
        marks.add(['d', 'e', 'p'].filter((mark) => Object.hasOwn(row, mark)).join('+'));
        if (!row.d) continue;
        row.p = JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes(row.d.iv) }, key, bytes(row.d.ct))));
        delete row.d;
      }
    }
    out.atRest = [...marks].sort();
    return JSON.stringify(out);
  });
}

const LF = String.fromCharCode(10);
const CR = String.fromCharCode(13);

/** Rows of a CSV file as the extension writes it: quoted cells, doubled quotes, a byte order mark. */
function parseCsv(text) {
  const rows = [];
  let row = [];
  let cell = '';
  let quoted = false;
  const body = text.charCodeAt(0) === 0xFEFF ? text.slice(1) : text;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (quoted) {
      if (ch !== '"') cell += ch;
      else if (body[i + 1] === '"') { cell += '"'; i += 1; } else quoted = false;
    } else if (ch === '"') quoted = true;
    else if (ch === ',') { row.push(cell); cell = ''; }
    else if (ch === LF) { row.push(cell); rows.push(row); row = []; cell = ''; }
    else if (ch !== CR) cell += ch;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows;
}

/** Controls a keyboard or screen reader user would meet without a name. */
function unnamedControls() {
  return panel.evaluate(() => {
    const out = [];
    for (const el of document.querySelectorAll('button, a[href], input, select, textarea, summary, [role="tab"]')) {
      if (!el.checkVisibility?.() || el.type === 'hidden' || el.type === 'file') continue;
      const labelled = el.getAttribute('aria-labelledby')?.split(/\s+/).map((ref) => document.getElementById(ref)?.textContent ?? '').join(' ').trim();
      const name = el.getAttribute('aria-label') || labelled || [...(el.labels ?? [])].map((l) => l.textContent).join(' ').trim() || el.textContent.trim() || el.title || el.placeholder;
      if (!name) out.push(`${el.tagName.toLowerCase()}${el.name ? `[name=${el.name}]` : ''}`);
    }
    return out;
  });
}

before(async () => {
  fx = await startFixture();
  ext = await launchExtension({ args: fx.browserArgs });
  await ext.acceptFirstRun();
  page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/roles-test`);
  await page.waitForFunction(() => document.getElementById('state')?.textContent === 'done');
  panel = await ext.context.newPage();
  await panel.setViewportSize({ width: 460, height: 900 });
  panel.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') problems.push(`[${m.type()}] ${m.text()}`); });
  panel.on('pageerror', (e) => problems.push(`[pageerror] ${e.message}`));
  await panel.goto(`${ext.panelUrl}?tab=${await ext.tabIdOf(page)}`);
  await panel.waitForSelector('.idle');
});

after(async () => {
  await ext?.close();
  await fx?.close();
});

test('the roles page is recorded from the panel, and every script on it ran', async () => {
  await panel.getByRole('button', { name: 'Start recording this tab' }).click();
  await panel.locator('.recording-bar').waitFor({ state: 'visible' });
  id = (await ext.call('state')).active.id;
  view = await walkRolesPage(id);
  // The browser accepted every integrity attribute of the fixture: a wrong hash would have blocked the script.
  assert.deepEqual(await page.evaluate(() => window.__ran), ['/ran/a.js', '/ran/pinned.js', '/ran/open.js', '/ran/unpinned.js', '/ran/late.js', '/ran/late-open.js']);
  assert.ok(fx.hits.some((h) => h.host === fx.hosts.beacon && h.method === 'POST' && h.path === '/hit'), 'the beacon really left the page');

  await until(async () => JSON.parse(await storedEverything()).db.blobs.some((row) => row.name === 'state'), { what: 'the state of the running recording to be stored' });
  storedWhileRecording = await storedEverything();

  await panel.getByRole('button', { name: 'Stop', exact: true }).click();
  await panel.locator('.stop-reason').waitFor();
  view = await ext.call('view', { id });
  assert.equal(view.meta.schema, 4);
  assert.deepEqual(view.meta.capture, { cacheDisabled: true, sri: true, csp: true }, 'the recording says that integrity attributes were observed');
  assert.deepEqual(view.meta.tiers, { lowQueryParamsData: 1, lowQueryParamsOther: 3 }, 'and with which thresholds it was made');
});

test('acceptance: every endpoint shows at least one role, and a script host and a beacon-only host get different roles', async () => {
  const endpoints = view.summary.endpoints;
  assert.ok(endpoints.length >= 9, endpoints.map((e) => e.host).join(', '));
  for (const ep of endpoints) {
    assert.ok(Array.isArray(ep.pageRoles) && ep.pageRoles.length >= 1, `${ep.host} has a role`);
    assert.ok(ep.pageRoles.every((role) => ROLE_NAMES.includes(role)));
    assert.ok(['high', 'medium', 'low', 'none'].includes(ep.dataTier), `${ep.host} has a data tier`);
  }
  const roles = Object.fromEntries(endpoints.map((e) => [e.host, e.pageRoles]));
  assert.deepEqual(roles, {
    [fx.hosts.www]: ['executes', 'receives-data', 'frames'], // the page, its cookies, and its sandboxed frame
    [fx.hosts.api]: ['receives-data'],
    [fx.hosts.pinned]: ['executes'], // serves scripts
    [fx.hosts.mixed]: ['executes'],
    [fx.hosts.cdn]: ['executes'],
    [fx.hosts.beacon]: ['receives-data'], // only receives beacons
    [fx.hosts.images]: ['passive'],
    [fx.hosts.chat]: ['frames'], // a frame of another origin
    [fx.hosts.inner]: ['frames'], // a script inside a sandboxed frame
  });
  assert.notDeepEqual(roles[fx.hosts.pinned], roles[fx.hosts.beacon]);

  const tiers = Object.fromEntries(endpoints.map((e) => [e.host, e.dataTier]));
  assert.equal(tiers[fx.hosts.www], 'high', 'cookies to the first party');
  assert.equal(tiers[fx.hosts.api], 'high', 'the worker sent cookies');
  assert.equal(tiers[fx.hosts.beacon], 'medium', 'a body to a third party');
  for (const host of [fx.hosts.pinned, fx.hosts.mixed, fx.hosts.cdn, fx.hosts.images, fx.hosts.chat, fx.hosts.inner]) assert.equal(tiers[host], 'none', host);

  const c = view.summary.counts;
  assert.deepEqual(c.roles, { recorded: true, 'executes': 4, 'receives-data': 2, 'frames': 2, 'passive': 1, notRecorded: 0, total: 9 });
  assert.equal(ROLE_NAMES.reduce((n, role) => n + c.roles[role], 0), endpoints.length, 'each endpoint is counted once');
  assert.deepEqual(c.redRoles, { 'executes': 3, 'receives-data': 1, 'frames': 2, 'passive': 1, notRecorded: 0, total: 7 });
  // A role changes no colour: the hosts on the classical server are red, the first party is green.
  assert.equal(endpointOf(fx.hosts.images).verdict, 'red');
  assert.equal(endpointOf(fx.hosts.www).verdict, 'green');
});

test('each request has its role, its data facts and the place it was made in', async () => {
  const beacon = (await detailOf(fx.hosts.beacon)).resources;
  assert.equal(beacon.length, 1);
  assert.deepEqual(beacon[0].roles, ['receives-data']);
  assert.equal(beacon[0].tier, 'medium');
  assert.deepEqual(beacon[0].dataFacts, { hasBody: true, bodyBytes: ROLES_SECRETS.body.length, hasCookieHeader: false, hasAuthorizationHeader: false, queryParamCount: 2, method: 'POST', transport: 'beacon' });
  assert.equal(beacon[0].frame, 'top');
  assert.equal(beacon[0].url, `${fx.origins.beacon}/hit`);
  assert.equal(beacon[0].documentUrl, `${fx.origins.www}/roles-test`);

  const api = (await detailOf(fx.hosts.api)).resources;
  const search = api.find((r) => r.url.endsWith('/search') && r.method === 'GET');
  assert.deepEqual(search.roles, ['receives-data']);
  assert.equal(search.tier, 'low', 'one query parameter on a fetch');
  assert.equal(search.dataFacts.transport, 'fetch');
  assert.equal(search.dataFacts.queryParamCount, 1);
  const preflight = api.find((r) => r.method === 'OPTIONS');
  assert.ok(preflight, 'the custom header caused a preflight');
  assert.equal(preflight.dataFacts.transport, 'preflight');
  assert.deepEqual(preflight.roles, ['passive'], 'the preflight itself carries nothing');
  assert.equal(preflight.frame, 'top', 'it belongs where the request it clears was made');
  const fromWorker = api.find((r) => r.url.endsWith('/worker-data'));
  assert.equal(fromWorker.session, 'worker');
  assert.equal(fromWorker.frame, 'same-origin', 'a worker of the page');
  assert.equal(fromWorker.tier, 'high');
  assert.equal(fromWorker.dataFacts.hasCookieHeader, true);

  const www = (await detailOf(fx.hosts.www)).resources;
  const top = www.find((r) => r.url.endsWith('/roles-test'));
  assert.deepEqual(top.roles, ['executes', 'receives-data']);
  assert.equal(top.frame, 'top');
  assert.equal(top.dataFacts.transport, 'navigation');
  const sandboxed = www.find((r) => r.url.endsWith('/roles-sandboxed'));
  assert.equal(sandboxed.frame, 'cross-origin', 'a sandboxed frame is kept apart whatever its address says');
  assert.deepEqual(sandboxed.roles, ['frames']);
  const workerScript = www.find((r) => r.url.endsWith('/roles-worker.js'));
  assert.equal(workerScript.type, 'Script');
  assert.ok(workerScript.roles.includes('executes'), 'the script of a worker runs code');
  assert.equal(workerScript.dataFacts.queryParamCount, 1);

  const chat = (await detailOf(fx.hosts.chat)).resources;
  assert.ok(chat.length >= 2);
  for (const r of chat) {
    assert.equal(r.frame, 'cross-origin', r.url);
    assert.deepEqual(r.roles, ['frames']);
  }
  const inner = (await detailOf(fx.hosts.inner)).resources;
  assert.deepEqual(inner.map((r) => [r.type, r.frame, r.roles]), [['Script', 'cross-origin', ['frames']]]);
  assert.deepEqual((await detailOf(fx.hosts.images)).resources.map((r) => [r.type, r.frame, r.roles, r.tier]), [['Image', 'top', ['passive'], 'none']]);
});

test('integrity attributes are recorded per script and stylesheet, also for elements inserted after load', async () => {
  const status = Object.fromEntries(view.summary.endpoints.map((e) => [e.host, e.sri.status]));
  assert.equal(status[fx.hosts.pinned], 'all');
  assert.equal(status[fx.hosts.mixed], 'some');
  assert.equal(status[fx.hosts.cdn], 'none');
  assert.equal(status[fx.hosts.images], 'n/a');
  assert.equal(status[fx.hosts.beacon], 'n/a');
  assert.equal(status[fx.hosts.inner], 'none');
  assert.equal(status[fx.hosts.www], 'none', 'the script of a worker has no element, so it counts as not pinned');
  assert.deepEqual(endpointOf(fx.hosts.pinned).sri, { status: 'all', scripts: { pinned: 2, total: 2 }, stylesheets: { pinned: 1, total: 1 } });
  assert.deepEqual(endpointOf(fx.hosts.mixed).sri, { status: 'some', scripts: { pinned: 1, total: 2 }, stylesheets: { pinned: 0, total: 0 } });

  const pinned = Object.fromEntries((await detailOf(fx.hosts.pinned)).resources.map((r) => [new URL(r.url).pathname, [r.type, r.sri]]));
  assert.deepEqual(pinned, { '/pinned.css': ['Stylesheet', true], '/ran/a.js': ['Script', true], '/ran/late.js': ['Script', true] }, 'late.js was inserted by a script after load');
  const cdn = Object.fromEntries((await detailOf(fx.hosts.cdn)).resources.map((r) => [new URL(r.url).pathname, r.sri]));
  assert.deepEqual(cdn, { '/ran/unpinned.js': false, '/ran/late-open.js': false });
  const mixed = Object.fromEntries((await detailOf(fx.hosts.mixed)).resources.map((r) => [new URL(r.url).pathname, r.sri]));
  assert.deepEqual(mixed, { '/ran/pinned.js': true, '/ran/open.js': false });
  // Integrity changes no colour: the pinned host is as red as the open one.
  assert.equal(endpointOf(fx.hosts.pinned).verdict, 'red');
  assert.deepEqual(endpointOf(fx.hosts.pinned).ruleIds, endpointOf(fx.hosts.cdn).ruleIds);
});

test('acceptance: no header value, cookie value, body or full query string is in what the extension stored', async () => {
  // The page did send them.
  assert.ok(fx.hits.some((h) => h.host === fx.hosts.beacon && h.query.includes(ROLES_SECRETS.query)));
  assert.ok(fx.hits.some((h) => h.host === fx.hosts.api && h.path === '/search' && h.method === 'OPTIONS'));

  const text = await storedEverything();
  const stored = JSON.parse(text);
  assert.deepEqual(stored.atRest, ['d'], 'every row is encrypted at rest; what follows is what the rows hold under that encryption');
  assert.equal(stored.db.resources.length, view.summary.counts.resources.total, 'the rows of the recording are there');
  assert.ok(stored.db.resources.length >= 15);
  for (const secret of secrets()) assert.ok(!text.includes(secret), `storage holds ${secret}`);
  assert.ok(!text.includes('?'), 'no query string anywhere in storage');

  // The rows themselves: the new fields hold counts, sizes, yes or no, and one of three words.
  const rows = stored.db.resources.map((row) => row.p);
  for (const r of rows) {
    assert.deepEqual(Object.keys(r.facts).sort(), ['bodyBytes', 'queryParamCount'], r.url);
    assert.ok(r.facts.bodyBytes === null || Number.isInteger(r.facts.bodyBytes));
    assert.ok(Number.isInteger(r.facts.queryParamCount));
    assert.deepEqual(Object.keys(r.sens).sort(), ['auth', 'body', 'cookies']);
    for (const value of Object.values(r.sens)) assert.equal(typeof value, 'boolean');
    assert.ok(['top', 'same-origin', 'cross-origin'].includes(r.frame), `${r.url}: ${r.frame}`);
    assert.ok(r.sri === null || typeof r.sri === 'boolean');
    assert.ok(!r.documentUrl.includes('?') && !r.documentUrl.includes('#'));
    assert.equal('fullUrl' in r, false, 'full URLs are off unless chosen for a recording');
    for (const name of Object.keys(r.headers)) assert.ok(['server', 'via', 'alt-svc', 'x-cache', 'x-served-by'].includes(name), `the value of the response header ${name} is stored`);
  }
  const beacon = rows.find((r) => r.host === fx.hosts.beacon);
  assert.deepEqual(beacon.facts, { bodyBytes: ROLES_SECRETS.body.length, queryParamCount: 2 }, 'the size and the count are what is kept of the body and the query string');
  assert.deepEqual(beacon.sens, { cookies: false, auth: false, body: true });
  assert.ok(rows.some((r) => r.sens.cookies), 'that a cookie was sent is kept, as yes');

  // What is kept to survive a restart of the background worker: frames and sessions, without query strings.
  for (const secret of secrets()) assert.ok(!storedWhileRecording.includes(secret), 'storage held ' + secret + ' while the recording ran');
  assert.ok(!storedWhileRecording.includes('?'));
  const state = JSON.parse(storedWhileRecording).db.blobs.find((row) => row.name === 'state')?.p;
  assert.ok(state?.frames?.length >= 3, 'the frame list is stored');
  for (const [, frame] of state.frames) assert.deepEqual(Object.keys(frame).filter((key) => !['url', 'parentId', 'origin'].includes(key)), []);
  assert.ok(state.frames.some(([, frame]) => frame.origin === null), 'the sandboxed frame is stored with its opaque origin');
});

test('acceptance: nor is it in any export, and the exports carry role, data tier and integrity', async () => {
  const files = {};
  for (const kind of ['cbom', 'resources-csv', 'endpoints-csv', 'native', 'recorder', 'playwright', 'gate-bundle']) {
    const result = await ext.call('export', { id, kind, options: {} });
    assert.ok(result.files.length >= 1, kind);
    files[kind] = result.files;
    for (const file of result.files) {
      for (const secret of secrets()) assert.ok(!file.text.includes(secret), `${kind}/${file.name} contains ${secret}`);
    }
  }

  const csv = (text) => {
    const [header, ...rows] = parseCsv(text);
    for (const row of rows) assert.equal(row.length, header.length);
    return { header, rows, cell: (row, name) => row[header.indexOf(name)] };
  };
  const endpoints = csv(files['endpoints-csv'][0].text);
  const byHost = Object.fromEntries(endpoints.rows.map((row) => [endpoints.cell(row, 'host'), row]));
  assert.equal(endpoints.cell(byHost[fx.hosts.pinned], 'page_roles'), 'executes');
  assert.equal(endpoints.cell(byHost[fx.hosts.pinned], 'sri'), 'all');
  assert.equal(endpoints.cell(byHost[fx.hosts.beacon], 'page_roles'), 'receives-data');
  assert.equal(endpoints.cell(byHost[fx.hosts.beacon], 'data_tier'), 'medium');
  assert.equal(endpoints.cell(byHost[fx.hosts.beacon], 'sri'), 'n/a');
  assert.equal(endpoints.cell(byHost[fx.hosts.images], 'page_roles'), 'passive');
  assert.equal(endpoints.cell(byHost[fx.hosts.chat], 'page_roles'), 'frames');
  assert.equal(endpoints.cell(byHost[fx.hosts.mixed], 'sri'), 'some');
  for (const row of endpoints.rows) assert.ok(endpoints.cell(row, 'page_roles').length > 0, 'every endpoint row has a role');

  const resources = csv(files['resources-csv'][0].text);
  const beaconRow = resources.rows.find((row) => resources.cell(row, 'host') === fx.hosts.beacon);
  assert.equal(resources.cell(beaconRow, 'request_roles'), 'receives-data');
  assert.equal(resources.cell(beaconRow, 'transport'), 'beacon');
  assert.equal(resources.cell(beaconRow, 'has_body'), 'true');
  assert.equal(resources.cell(beaconRow, 'body_bytes'), String(ROLES_SECRETS.body.length));
  assert.equal(resources.cell(beaconRow, 'query_param_count'), '2');
  assert.equal(resources.cell(beaconRow, 'frame'), 'top');
  const lateRow = resources.rows.find((row) => resources.cell(row, 'url').endsWith('/ran/late.js'));
  assert.equal(resources.cell(lateRow, 'integrity'), 'pinned');
  const openRow = resources.rows.find((row) => resources.cell(row, 'url').endsWith('/ran/late-open.js'));
  assert.equal(resources.cell(openRow, 'integrity'), 'not pinned');

  const bom = JSON.parse(files.cbom[0].text);
  assert.deepEqual(cbomErrors(bom), [], 'still valid CycloneDX 1.7');
  const property = (host, name) => bom.services.find((s) => s.name.startsWith(host)).properties.find((p) => p.name === `schrodingers-cop:${name}`)?.value;
  assert.equal(property(fx.hosts.pinned, 'page-roles'), 'executes');
  assert.equal(property(fx.hosts.pinned, 'sri'), 'all');
  assert.equal(property(fx.hosts.beacon, 'page-roles'), 'receives-data');
  assert.equal(property(fx.hosts.beacon, 'data-tier'), 'medium');

  // The recording file brings all of it back.
  const imported = await ext.call('import', { text: files.native[0].text });
  try {
    const again = await ext.call('view', { id: imported.id });
    assert.deepEqual(again.summary.endpoints.map((e) => [e.host, e.pageRoles, e.dataTier, e.sri]), view.summary.endpoints.map((e) => [e.host, e.pageRoles, e.dataTier, e.sri]));
    assert.deepEqual(again.summary.counts.roles, view.summary.counts.roles);
    assert.deepEqual(again.meta.capture, view.meta.capture);
    assert.deepEqual(again.meta.tiers, view.meta.tiers);
  } finally {
    await ext.call('delete', { id: imported.id });
  }
});

test('the panel shows role chips and a data tier on every endpoint, in place of the “Data-carrying” chip', async () => {
  await panel.locator('.results .headline').waitFor();
  const rows = await panel.locator('.ep').evaluateAll((els) => els.map((el) => ({
    host: el.querySelector('.ep-host').textContent.replace(/:\d+$/, '').trim(),
    roles: [...el.querySelectorAll('.ep-head .tag-role')].map((tag) => tag.dataset.role),
    labels: [...el.querySelectorAll('.ep-head .tag-role')].map((tag) => tag.textContent.trim()),
    tier: el.querySelector('.ep-head .tag-tier')?.dataset.tier ?? null,
    sri: el.querySelector('.ep-head .tag-sri')?.dataset.sri ?? null,
    titled: [...el.querySelectorAll('.ep-head .tag-role, .ep-head .tag-tier, .ep-head .tag-sri')].every((tag) => tag.title.length > 20),
    head: el.querySelector('.ep-head').textContent,
  })));
  assert.equal(rows.length, view.summary.endpoints.length);
  for (const row of rows) {
    assert.ok(row.roles.length >= 1, `${row.host} shows a role`);
    assert.deepEqual(row.roles, endpointOf(row.host).pageRoles, row.host);
    assert.ok(row.titled, 'each chip explains itself');
    assert.ok(!row.head.includes('Data-carrying'), 'the old chip is gone');
    assert.ok(!row.head.includes('Role not recorded'));
  }
  const byHost = Object.fromEntries(rows.map((row) => [row.host, row]));
  assert.deepEqual(byHost[fx.hosts.pinned].labels, ['Runs code']);
  assert.deepEqual(byHost[fx.hosts.beacon].labels, ['Receives data']);
  assert.deepEqual(byHost[fx.hosts.images].labels, ['Passive']);
  assert.deepEqual(byHost[fx.hosts.chat].labels, ['Framed']);
  assert.deepEqual(byHost[fx.hosts.www].labels, ['Runs code', 'Receives data', 'Framed']);
  assert.equal(byHost[fx.hosts.beacon].tier, 'medium');
  assert.equal(byHost[fx.hosts.www].tier, 'high');
  assert.equal(byHost[fx.hosts.images].tier, null, 'no chip where no data was sent');
  assert.equal(byHost[fx.hosts.pinned].sri, 'all');
  assert.equal(byHost[fx.hosts.mixed].sri, 'some');
  assert.equal(byHost[fx.hosts.cdn].sri, 'none');
  assert.equal(byHost[fx.hosts.images].sri, null, 'no chip where there is nothing to pin');

  // The counts by role replace “red data-carrying”, and add up.
  const counts = (await panel.locator('.counts').innerText()).replace(/\s+/g, ' ');
  assert.match(counts, /Endpoints by role 4 run code, 2 receive data, 2 framed, 1 passive/);
  assert.match(counts, /Red endpoints by role 3 run code, 1 receives data, 2 framed, 1 passive/);
  assert.ok(!counts.includes('data-carrying'));

  // The legend explains every role and every tier.
  const legend = panel.locator('details', { has: panel.locator('summary', { hasText: 'What the page verdict, the roles and the data tiers mean' }) });
  assert.equal(await legend.count(), 1);
  await legend.locator('summary').click();
  const legendText = (await legend.innerText()).replace(/\s+/g, ' ');
  for (const word of ['Runs code', 'Receives data', 'Framed', 'Passive', 'Data: high', 'Data: medium', 'Data: low', 'SRI']) assert.ok(legendText.includes(word), `the legend explains ${word}`);
  assert.match(legendText, /A role never changes a colour/);
  for (const words of ['Red: Broken chain', 'Amber: Weak passive links', 'Grey: Evidence incomplete', 'Green: Chain holds', 'EXPOSURE-HNDL', 'INTEGRITY-FUTURE']) assert.ok(legendText.includes(words), `the legend explains ${words}`);
  await legend.locator('summary').click();
  assert.deepEqual(await unnamedControls(), []);
});

test('work package 3, acceptance: the page verdict names one endpoint with its role and rule, and a pinned script from a red host raises no INTEGRITY-FUTURE', async () => {
  const pv = view.summary.pageVerdict;
  assert.equal(pv.verdict, 'red');
  assert.equal(pv.title, 'Broken chain');
  // Three red hosts serve scripts under the same rule. The fully pinned one ranks after the
  // others; of the two left, which have as many requests, the order of the keys decides.
  assert.deepEqual([pv.weakest.host, pv.weakest.role, pv.weakest.rule], [fx.hosts.mixed, 'executes', 'R-KEX-CLASSICAL']);
  assert.equal(pv.text, `Weakest link: ${fx.hosts.mixed} runs code in the page with the classical key exchange group X25519 (R-KEX-CLASSICAL). Page data also leaves over connections without PQ key exchange to 1 other endpoint. Code also reaches the page from 2 other endpoints without PQ key exchange.`);
  assert.deepEqual(pv.counts, { links: 6, redLinks: 4, redOthers: 3, greyLinks: 0, red: 7, endpoints: 9 });
  assert.equal(view.meta.pageVerdict, 'red', 'the recording keeps its page verdict for the history');

  assert.deepEqual(view.summary.findings.map((f) => [f.id, f.host]), [
    ['INTEGRITY-FUTURE', fx.hosts.mixed],
    ['INTEGRITY-FUTURE', fx.hosts.cdn],
    ['EXPOSURE-HNDL', fx.hosts.beacon],
  ]);
  assert.deepEqual(view.summary.counts.findings, { 'EXPOSURE-HNDL': 1, 'INTEGRITY-FUTURE': 2 });
  assert.equal(endpointOf(fx.hosts.pinned).verdict, 'red', 'the pinned host is red');
  assert.deepEqual(endpointOf(fx.hosts.pinned).findings, [], 'and raises no INTEGRITY-FUTURE: every script from it is pinned');
  const text = (host) => view.summary.findings.find((f) => f.host === host).text;
  assert.ok(text(fx.hosts.mixed).includes('1 of 2 responses that run code from it is pinned with Subresource Integrity'), text(fx.hosts.mixed));
  assert.ok(text(fx.hosts.cdn).includes('nothing that runs code from it is pinned with Subresource Integrity'), text(fx.hosts.cdn));
  for (const host of [fx.hosts.mixed, fx.hosts.cdn]) assert.ok(text(host).endsWith('Pinning protects the script, not the document that holds the hash.'));
  assert.ok(text(fx.hosts.beacon).endsWith('What it receives can be recorded today and decrypted later.'));
  // A finding changes no colour.
  assert.deepEqual(view.summary.endpoints.map((e) => e.verdict).filter((v) => v === 'red').length, 7);

  // The panel: the page verdict leads, the count of red endpoints follows it.
  const results = panel.locator('.results');
  assert.equal(await results.locator('.headline').innerText(), 'Red: Broken chain');
  assert.equal(await results.locator('.headline').getAttribute('data-page-verdict'), 'red');
  assert.equal(await results.locator('.page-headline').innerText(), pv.text);
  assert.equal(await results.locator('.endpoint-verdict').innerText(), 'Endpoints Red: 7 endpoints without PQ key exchange');
  const findings = results.locator('details.findings');
  assert.equal(await findings.locator('summary').innerText(), 'Findings: 1 EXPOSURE-HNDL (P2), 2 INTEGRITY-FUTURE');
  assert.deepEqual(await findings.locator('.finding-list li').evaluateAll((els) => els.map((el) => el.dataset.finding)), ['INTEGRITY-FUTURE', 'INTEGRITY-FUTURE', 'EXPOSURE-HNDL']);
  assert.match(await findings.innerText(), /a finding or a priority never changes a colour/);

  assert.equal(await results.locator('.ep .tag-weakest').count(), 1, 'one endpoint is the weakest link');
  assert.equal(await endpointRow(fx.hosts.mixed).locator('.ep-head .tag-weakest').count(), 1);
  const chips = async (host) => endpointRow(host).locator('.ep-head .tag-finding').allTextContents();
  assert.deepEqual(await chips(fx.hosts.mixed), ['INTEGRITY-FUTURE']);
  assert.deepEqual(await chips(fx.hosts.cdn), ['INTEGRITY-FUTURE']);
  assert.deepEqual(await chips(fx.hosts.beacon), ['EXPOSURE-HNDL']);
  assert.deepEqual(await chips(fx.hosts.pinned), []);
  assert.deepEqual(await chips(fx.hosts.images), []);
  // The order of the list is still the order of UI-02, red and data-carrying first; the
  // weakest link is marked where it stands, not moved to the top.
  const order = (await results.locator('.ep .ep-host').allTextContents()).map((h) => h.replace(/:\d+$/, '').trim());
  assert.equal(order[0], fx.hosts.beacon);
  assert.notEqual(order[0], fx.hosts.mixed);
  assert.deepEqual(await unnamedControls(), []);
});

test('work package 3: an expanded endpoint shows its findings, the hosts it was loaded by and the initiator of each request', async () => {
  const cdn = endpointRow(fx.hosts.cdn);
  await cdn.locator('.ep-head').click();
  await cdn.locator('.resources').waitFor();
  const findings = await cdn.locator('.block-findings').innerText();
  assert.ok(findings.includes('INTEGRITY-FUTURE'));
  assert.ok(findings.includes(`${fx.hosts.cdn} runs code in the page`));
  assert.equal(await cdn.locator('.block-loaded-by h4').textContent(), 'Loaded by');
  assert.deepEqual(await cdn.locator('.loaded-by li').allInnerTexts(), [`${fx.hosts.www} → this endpoint · 2 requests`]);
  const parsed = cdn.locator('.res', { hasText: '/ran/unpinned.js' });
  await parsed.locator('summary').click();
  assert.ok((await parsed.innerText()).includes(`parser from ${fx.hosts.www}`), 'a script in the markup was loaded by the parser of the page');
  const inserted = cdn.locator('.res', { hasText: '/ran/late-open.js' });
  await inserted.locator('summary').click();
  assert.ok((await inserted.innerText()).includes(`script from ${fx.hosts.www}`), 'a script inserted after load was loaded by a script');
  await cdn.locator('.ep-head').click();

  const detail = await detailOf(fx.hosts.cdn);
  assert.deepEqual(detail.loadedBy, { paths: [{ hosts: [fx.hosts.www], requests: 2 }], distinct: 1 });
  assert.deepEqual(detail.resources.map((r) => r.initiatorHost), [fx.hosts.www, fx.hosts.www]);
  assert.deepEqual((await detailOf(fx.hosts.pinned)).findings, []);

  // The exports carry the page verdict, the findings and the way each endpoint was loaded.
  const csv = (await ext.call('export', { id, kind: 'endpoints-csv', options: {} })).files[0].text;
  const [header, ...rows] = parseCsv(csv);
  const cell = (host, name) => rows.find((row) => row[header.indexOf('host')] === host)[header.indexOf(name)];
  for (const row of rows) assert.equal(row[header.indexOf('page_verdict')], 'red');
  assert.equal(cell(fx.hosts.mixed, 'findings'), 'INTEGRITY-FUTURE');
  assert.equal(cell(fx.hosts.beacon, 'findings'), 'EXPOSURE-HNDL');
  assert.equal(cell(fx.hosts.pinned, 'findings'), '');
  assert.equal(cell(fx.hosts.cdn, 'loaded_by'), fx.hosts.www);
  const bom = JSON.parse((await ext.call('export', { id, kind: 'cbom', options: {} })).files[0].text);
  assert.deepEqual(cbomErrors(bom), []);
  const meta = Object.fromEntries(bom.metadata.component.properties.map((p) => [p.name.replace('schrodingers-cop:', ''), p.value]));
  assert.equal(meta['page-verdict'], 'red');
  assert.equal(meta['page-verdict-headline'], `Broken chain. ${view.summary.pageVerdict.text}`);
  assert.equal(meta['weakest-link'], `${fx.hosts.mixed} (executes, R-KEX-CLASSICAL)`);
  assert.equal(meta.findings, 'EXPOSURE-HNDL:1 INTEGRITY-FUTURE:2');
});

test('work package 4, acceptance: the shelf life of the recording changes the priority of EXPOSURE-HNDL, and no colour', async () => {
  const results = panel.locator('.results');
  const findings = results.locator('details.findings');
  const shelfLife = () => findings.locator('select.shelf-life');
  const beaconPriority = () => endpointRow(fx.hosts.beacon).locator('.ep-head .tag-priority');
  /** What the colours are made of: verdict, state, rules and findings of every endpoint. */
  const colours = (v) => v.summary.endpoints.map((e) => [e.host, e.verdict, e.state, e.ruleIds, e.findings]);
  const rowClasses = () => results.locator('.ep').evaluateAll((els) => els.map((el) => `${el.className} ${el.querySelector('.badge')?.className}`));

  assert.equal(await findings.locator('.field label').innerText(), 'How long must the data in this journey stay confidential?');
  assert.equal(await shelfLife().inputValue(), 'not-set');
  assert.deepEqual(await shelfLife().locator('option').allTextContents(), ['Not set', 'Under 1 year', '1 to 5 years', '5 to 10 years', 'Over 10 years']);
  assert.equal(await beaconPriority().innerText(), 'P2', 'not set gives P2');
  const before = await ext.call('view', { id });
  const classesBefore = await rowClasses();

  try {
    await shelfLife().selectOption('under-1');
    await until(async () => (await beaconPriority().textContent()) === 'P3', { what: 'the priority under a shelf life under 1 year' });
    const short = await ext.call('view', { id });
    assert.equal(short.meta.shelfLife, 'under-1', 'the shelf life is stored with the recording');
    assert.equal(short.summary.findings.find((f) => f.id === 'EXPOSURE-HNDL').priority, 'P3');
    assert.equal(await findings.locator('summary').innerText(), 'Findings: 1 EXPOSURE-HNDL (P3), 2 INTEGRITY-FUTURE');
    assert.ok((await findings.locator('li[data-finding="EXPOSURE-HNDL"]').innerText()).includes('Priority P3: shelf life under 1 year.'));

    await shelfLife().selectOption('5-to-10');
    await until(async () => (await beaconPriority().textContent()) === 'P1', { what: 'the priority under a shelf life of 5 to 10 years' });
    const long = await ext.call('view', { id });
    assert.equal(long.summary.findings.find((f) => f.id === 'EXPOSURE-HNDL').priority, 'P1');

    // Different priorities, identical colours: in the data and in the panel.
    assert.deepEqual(colours(short), colours(before));
    assert.deepEqual(colours(long), colours(before));
    assert.equal(long.summary.verdict, before.summary.verdict);
    assert.deepEqual(long.summary.pageVerdict, before.summary.pageVerdict);
    assert.deepEqual(long.summary.counts.states, before.summary.counts.states);
    assert.deepEqual(await rowClasses(), classesBefore, 'every row keeps its colour and badge');
    assert.equal(await results.locator('.headline').innerText(), 'Red: Broken chain');
    for (const fid of ['INTEGRITY-FUTURE']) assert.equal(await results.locator(`li[data-finding="${fid}"] .tag-priority`).count(), 0, 'INTEGRITY-FUTURE has no priority');
    assert.equal((await ext.call('list')).find((r) => r.id === id).shelfLife, '5-to-10');

    // The exports carry it.
    const [header, ...rows] = parseCsv((await ext.call('export', { id, kind: 'endpoints-csv', options: {} })).files[0].text);
    const beaconRow = rows.find((row) => row[header.indexOf('host')] === fx.hosts.beacon);
    assert.equal(beaconRow[header.indexOf('shelf_life')], '5-to-10');
    assert.equal(beaconRow[header.indexOf('priority')], 'P1');
    assert.equal(beaconRow[header.indexOf('endpoint_verdict')], 'red');

    // The mapping is a setting: 5 to 10 years as P3 turns the same finding into P3.
    await panel.getByRole('tab', { name: 'Settings' }).click();
    await panel.locator('.settings').waitFor();
    assert.match(await panel.locator('.settings').innerText(), /Priority/);
    await panel.getByLabel('Shelf life: 5 to 10 years').selectOption('P3');
    await until(async () => (await ext.call('state')).settings.priorityShelf5to10 === 'P3', { what: 'the mapping to be stored' });
    assert.deepEqual(await unnamedControls(), []);
    await panel.getByRole('tab', { name: 'Record' }).click();
    await until(async () => (await beaconPriority().textContent().catch(() => '')) === 'P3', { what: 'the priority under the changed mapping' });
    const remapped = await ext.call('view', { id });
    assert.deepEqual(colours(remapped), colours(before));
    const about = results.locator('details', { has: panel.locator('summary', { hasText: 'Versions and limits' }) });
    await about.locator('summary').click();
    const aboutText = (await about.innerText()).replace(/\s+/g, ' ');
    assert.match(aboutText, /Shelf life 5 to 10 years/);
    assert.match(aboutText, /Priority mapping not-set:P2 under-1:P3 1-to-5:P2 5-to-10:P3 over-10:P1 high-raises:yes/);
    await about.locator('summary').click();
  } finally {
    await ext.call('settings.set', { patch: { priorityShelf5to10: 'P1' } });
    await ext.call('shelfLife.set', { id, shelfLife: 'not-set' });
  }
  // Changed behind the panel's back: open the tab again to read the recording anew.
  await panel.getByRole('tab', { name: 'History' }).click();
  await panel.getByRole('tab', { name: 'Record' }).click();
  await until(async () => (await beaconPriority().textContent().catch(() => '')) === 'P2', { what: 'the priority back to P2' });
  assert.deepEqual(await unnamedControls(), []);
});

test('the Role filter narrows the list', async () => {
  const filters = panel.getByRole('form', { name: 'Filter endpoints' });
  const all = await visibleHosts();
  assert.equal(all.length, 9);
  const role = filters.getByLabel('Role');
  assert.deepEqual(await role.locator('option').allTextContents(), ['All', 'Runs code', 'Receives data', 'Framed', 'Passive']);
  await role.selectOption('receives-data');
  assert.deepEqual(await visibleHosts(), [fx.hosts.api, fx.hosts.beacon, fx.hosts.www].sort());
  await role.selectOption('executes');
  assert.deepEqual(await visibleHosts(), [fx.hosts.cdn, fx.hosts.mixed, fx.hosts.pinned, fx.hosts.www].sort());
  await role.selectOption('frames');
  assert.deepEqual(await visibleHosts(), [fx.hosts.chat, fx.hosts.inner, fx.hosts.www].sort());
  await role.selectOption('passive');
  assert.deepEqual(await visibleHosts(), [fx.hosts.images]);
  // Together with another filter.
  await role.selectOption('receives-data');
  await filters.getByLabel('Party').selectOption('third');
  assert.deepEqual(await visibleHosts(), [fx.hosts.beacon]);
  await filters.getByLabel('Party').selectOption('');
  await role.selectOption('');
  assert.deepEqual(await visibleHosts(), all);
});

test('an expanded endpoint says what its requests do, what they carried and how its scripts were loaded', async () => {
  const beacon = endpointRow(fx.hosts.beacon);
  await beacon.locator('.ep-head').click();
  await beacon.locator('.resources').waitFor();
  const block = (await beacon.locator('.block-roles').innerText()).replace(/\s+/g, ' ');
  assert.match(block, /Role and data/i);
  assert.match(block, /Receives data 1 request\./);
  assert.match(block, /Data: medium A request body, or cookies sent to a third party\./);
  assert.match(block, /Requests by tier: 1 medium\./);
  assert.match(block, /Seen on requests to this endpoint: a request body\./);
  assert.match(block, /SRI: not applicable/);
  await beacon.locator('.res summary').first().click();
  const request = (await beacon.locator('.res').first().innerText()).replace(/\s+/g, ' ');
  assert.match(request, /Role Receives data Data: medium/);
  assert.match(request, /Sent cookies: no, Authorization: no, body: yes \(18 B\), query parameters: 2/);
  assert.match(request, /Sent as beacon/);
  assert.match(request, /Made in the top-level document/);
  assert.ok(request.includes(`Document ${fx.origins.www}/roles-test`), request);
  for (const secret of secrets()) assert.ok(!request.includes(secret), `the panel shows ${secret}`);
  await beacon.locator('.ep-head').click();

  const pinned = endpointRow(fx.hosts.pinned);
  await pinned.locator('.ep-head').click();
  await pinned.locator('.resources').waitFor();
  const pinnedBlock = (await pinned.locator('.block-roles').innerText()).replace(/\s+/g, ' ');
  assert.match(pinnedBlock, /Runs code 2 requests\./);
  assert.match(pinnedBlock, /Passive 1 request\./, 'the stylesheet is listed as a passive request, while the endpoint is not passive');
  assert.match(pinnedBlock, /SRI: all pinned\./);
  assert.match(pinnedBlock, /Loaded with an integrity attribute: 2 of 2 scripts and 1 of 1 stylesheet\./);
  const script = pinned.locator('.res', { hasText: '/ran/late.js' });
  await script.locator('summary').click();
  assert.match((await script.innerText()).replace(/\s+/g, ' '), /Integrity attribute yes/);
  await pinned.locator('.ep-head').click();

  const cdn = endpointRow(fx.hosts.cdn);
  await cdn.locator('.ep-head').click();
  await cdn.locator('.resources').waitFor();
  assert.match((await cdn.locator('.block-roles').innerText()).replace(/\s+/g, ' '), /SRI: none pinned\..*Loaded with an integrity attribute: 0 of 2 scripts\./);
  const open = cdn.locator('.res', { hasText: '/ran/unpinned.js' });
  await open.locator('summary').click();
  assert.match((await open.innerText()).replace(/\s+/g, ' '), /Integrity attribute no/);
  await cdn.locator('.ep-head').click();

  const chat = endpointRow(fx.hosts.chat);
  await chat.locator('.ep-head').click();
  await chat.locator('.resources').waitFor();
  await chat.locator('.res summary').first().click();
  assert.match((await chat.locator('.res').first().innerText()).replace(/\s+/g, ' '), /Made in a frame of another origin, which the browser keeps apart from the page/);
  await chat.locator('.ep-head').click();

  // How the recording was made.
  const about = panel.locator('details', { has: panel.locator('summary', { hasText: 'Versions and limits' }) });
  await about.locator('summary').click();
  const aboutText = (await about.innerText()).replace(/\s+/g, ' ');
  assert.match(aboutText, /Schema 4 /);
  assert.match(aboutText, /Integrity attributes observed/);
  assert.match(aboutText, /Data tier thresholds query parameters count as data from 1 on fetch, XHR, beacon and ping, and from 3 on other requests/);
  await about.locator('summary').click();
});

test('the tier thresholds are settings, and a recording keeps the numbers it was made with', async () => {
  await panel.getByRole('tab', { name: 'Settings' }).click();
  await panel.locator('.settings').waitFor();
  assert.match(await panel.locator('.settings').innerText(), /Data tiers/);
  const data = panel.getByLabel('Query parameters from which a fetch, XHR, beacon or ping counts as data');
  const other = panel.getByLabel('Query parameters from which any other request counts as data');
  assert.equal(await data.inputValue(), '1');
  assert.equal(await other.inputValue(), '3');
  assert.deepEqual(await unnamedControls(), []);
  await data.fill('0');
  await data.blur();
  await until(async () => (await ext.call('state')).settings.tierLowQueryParamsData === 0, { what: 'the threshold to be stored' });
  await other.fill('1');
  await other.blur();
  await until(async () => (await ext.call('state')).settings.tierLowQueryParamsOther === 1, { what: 'the other threshold to be stored' });

  // A new recording is made with the new numbers; the earlier one is still read with its own.
  await panel.getByRole('tab', { name: 'Record' }).click();
  let second;
  try {
    await panel.getByRole('button', { name: 'Start recording this tab' }).click();
    await panel.locator('.recording-bar').waitFor({ state: 'visible' });
    second = (await ext.call('state')).active.id;
    await walkRolesPage(second);
    await ext.call('stop');
    const changed = await ext.call('view', { id: second });
    assert.deepEqual(changed.meta.tiers, { lowQueryParamsData: 0, lowQueryParamsOther: 1 });
    const api = (await ext.call('detail', { id: second, endpointKey: changed.summary.endpoints.find((e) => e.host === fx.hosts.api).key })).resources;
    assert.equal(api.find((r) => r.url.endsWith('/search') && r.method === 'GET').tier, 'none', 'one query parameter on a fetch no longer counts');
    const pinned = (await ext.call('detail', { id: second, endpointKey: changed.summary.endpoints.find((e) => e.host === fx.hosts.pinned).key })).resources;
    assert.equal(pinned.find((r) => r.url.endsWith('/ran/a.js')).tier, 'low', 'one query parameter on a script now does');
    assert.deepEqual(changed.summary.endpoints.find((e) => e.host === fx.hosts.pinned).pageRoles, ['executes', 'receives-data']);

    const first = await ext.call('view', { id });
    assert.deepEqual(first.meta.tiers, { lowQueryParamsData: 1, lowQueryParamsOther: 3 });
    assert.deepEqual(first.summary.endpoints.map((e) => [e.host, e.pageRoles, e.dataTier]), view.summary.endpoints.map((e) => [e.host, e.pageRoles, e.dataTier]), 'the first recording reads as it did');
  } finally {
    await ensureIdle(ext);
    await ext.call('settings.set', { patch: { tierLowQueryParamsData: 1, tierLowQueryParamsOther: 3 } });
    if (second) await ext.call('delete', { id: second });
  }
});

test('a file made before roles existed shows “not recorded” in the panel, and keeps the chip it had', async () => {
  // The recording as a build with schema 2 exported it: file version 2, no thresholds, no role facts.
  const file = JSON.parse((await ext.call('export', { id, kind: 'native', options: {} })).files[0].text);
  file.formatVersion = 2;
  file.meta.schema = 2;
  delete file.meta.tiers;
  file.meta.capture = { cacheDisabled: true };
  for (const r of file.resources) for (const key of ['frame', 'facts', 'sri', 'documentUrl', 'loaderId']) delete r[key];
  const imported = await ext.call('import', { text: JSON.stringify(file) });
  try {
    const old = await ext.call('view', { id: imported.id });
    assert.equal(old.meta.schema, 2);
    for (const ep of old.summary.endpoints) {
      assert.equal(ep.pageRoles, null, ep.host);
      assert.equal(ep.dataTier, null);
      assert.equal(ep.sri, null);
    }
    assert.equal(old.summary.counts.roles.recorded, false);
    assert.equal(old.summary.pageVerdict, null, 'no page verdict is made up for it');
    assert.deepEqual(old.summary.findings, []);
    assert.equal(old.meta.pageVerdict ?? null, null);
    assert.equal(old.summary.counts.roles.notRecorded, old.summary.endpoints.length);
    assert.deepEqual(old.summary.endpoints.map((e) => [e.host, e.verdict, e.dataCarrying]), view.summary.endpoints.map((e) => [e.host, e.verdict, e.dataCarrying]), 'what that schema did record is unchanged');

    await panel.getByRole('tab', { name: 'History' }).click();
    const back = panel.getByRole('button', { name: /All recordings/ });
    if (await back.isVisible()) await back.click();
    await panel.locator('.recordings').waitFor();
    const recRows = await panel.locator('.rec-row').allInnerTexts();
    assert.ok(recRows.some((row) => !row.includes('imported') && row.includes('Red: Broken chain')), `the history names the page verdict: ${recRows.join(' | ')}`);
    assert.ok(recRows.filter((row) => row.includes('imported')).every((row) => !row.includes('Broken chain')));
    await panel.locator('.rec-row', { hasText: 'imported' }).click();
    await panel.locator('.results .headline').waitFor();
    const results = panel.locator('.results');
    assert.match(await results.locator('.headline').innerText(), /^Red: \d+ endpoints without PQ key exchange$/, 'the headline of the endpoints, as before');
    assert.ok((await results.locator('.page-headline.not-recorded').innerText()).startsWith('Page verdict: not recorded.'));
    assert.equal(await results.locator('details.findings').isHidden(), true);
    assert.equal(await results.locator('.ep .tag-weakest, .ep .tag-finding').count(), 0);
    const notices = (await results.locator('.notice').allInnerTexts()).join(' | ');
    assert.match(notices, /made with schema 2/);
    assert.match(notices, /That schema did not capture roles, data tiers or integrity attributes/);
    assert.match(notices, /what that schema did not capture is shown as “not recorded”/);
    const heads = await results.locator('.ep-head').allInnerTexts();
    assert.equal(heads.length, old.summary.endpoints.length);
    for (const head of heads) assert.match(head, /Role not recorded/);
    assert.equal(await results.locator('.ep-head .tag-role').count(), 0, 'no role is made up for it');
    const beaconHead = heads.find((head) => head.includes(fx.hosts.beacon));
    assert.match(beaconHead, /Data-carrying/, 'the chip that schema had is still shown');
    assert.match((await results.locator('.counts').innerText()).replace(/\s+/g, ' '), /\d+ red data-carrying/);
    assert.equal(await results.locator('.legend-roles').count() === 0 || await results.locator('.legend-roles').isHidden(), true, 'no legend for roles that are not shown');
    assert.equal(await results.getByLabel('Role').count(), 0, 'and no filter');

    const row = results.locator('.ep', { has: panel.locator('.ep-head', { hasText: fx.hosts.beacon }) });
    await row.locator('.ep-head').click();
    await row.locator('.resources').waitFor();
    const block = (await row.locator('.block-roles').innerText()).replace(/\s+/g, ' ');
    assert.match(block, /Role, data tier and integrity attributes: not recorded/);
    assert.match(block, /Data-carrying: requests to this endpoint sent a request body/);
    await row.locator('.res summary').first().click();
    const request = (await row.locator('.res').first().innerText()).replace(/\s+/g, ' ');
    assert.match(request, /Role not recorded/);
    assert.match(request, /Made in not recorded/);
    await row.locator('.ep-head').click();

    const about = results.locator('details', { has: panel.locator('summary', { hasText: 'Versions and limits' }) });
    await about.locator('summary').click();
    const aboutText = (await about.innerText()).replace(/\s+/g, ' ');
    assert.match(aboutText, /Schema 2 /);
    assert.match(aboutText, /Integrity attributes not recorded/);
    assert.match(aboutText, /Data tier thresholds not recorded/);
  } finally {
    await ext.call('delete', { id: imported.id });
  }
});

test('work package 7, acceptance: every red finding has an owner type and a fix option, and the vendor ask list holds no payload', async () => {
  const current = await ext.call('view', { id });
  assert.ok(current.summary.findings.length > 0);
  for (const f of current.summary.findings) {
    assert.ok(['first-party', 'vendor', 'unattributed'].includes(f.owner?.type), `${f.id} ${f.host}`);
    assert.ok(f.fixes?.length >= 1, `${f.id} ${f.host}`);
  }
  for (const e of current.summary.endpoints.filter((x) => x.verdict === 'red')) assert.ok(e.fixes.length >= 1, e.host);

  // The endpoint detail names the owner and the options. Earlier tests made and deleted
  // other recordings, so the recording of this suite is opened from the history.
  await panel.getByRole('tab', { name: 'History' }).click();
  const backToList = panel.getByRole('button', { name: /All recordings/ });
  if (await backToList.isVisible()) await backToList.click();
  const ours = panel.locator('.rec-row', { hasText: 'Red: Broken chain' });
  await ours.first().waitFor();
  assert.equal(await ours.count(), 1, 'one recording of the roles page is left');
  await ours.click();
  await panel.locator('.results .headline').waitFor();
  const beacon = endpointRow(fx.hosts.beacon);
  await beacon.waitFor();
  assert.equal(await beacon.count(), 1, 'the beacon row is in the list');
  if ((await beacon.locator('.ep-head').getAttribute('aria-expanded')) !== 'true') await beacon.locator('.ep-head').click();
  const fixes = beacon.locator('.block-fixes');
  await fixes.waitFor();
  assert.deepEqual(await fixes.locator('li').evaluateAll((els) => els.map((el) => el.dataset.fix)), ['route-first-party', 'reduce-payload', 'ask-vendor', 'remove']);
  await beacon.locator('.ep-head').click();

  // The vendor ask list: hostnames, roles, rule IDs and counts.
  const result = await ext.call('export', { id, kind: 'vendor-asks', options: {} });
  const text = result.files[0].text;
  assert.match(result.files[0].name, /vendor-asks.*\.csv$/);
  assert.ok(text.includes(fx.hosts.beacon));
  assert.ok(text.includes('Confidential: a recording is sensitive data.'));
  for (const forbidden of ['://', '/hit', '/pinned', '.js', '.png', '?']) assert.ok(!text.includes(forbidden), `no “${forbidden}” in the vendor export`);

  // The history, by organisation.
  await panel.getByRole('tab', { name: 'History' }).click();
  const back = panel.getByRole('button', { name: /All recordings/ });
  if (await back.isVisible()) await back.click();
  const byOrg = panel.locator('details.by-organisation');
  await byOrg.waitFor();
  assert.match(await byOrg.locator('summary').innerText(), /^By organisation: \d+ organisations? with weak endpoints$/);
  await byOrg.locator('summary').click();
  const table = (await byOrg.locator('table').innerText()).replace(/\s+/g, ' ');
  assert.ok(table.includes(fx.hosts.beacon), table);
});

test('the panel logged no error or warning', () => {
  assert.deepEqual(problems, []);
});
