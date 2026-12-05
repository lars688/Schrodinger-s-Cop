// Unit tests of work package 3 of the improvement brief: the page verdict and the
// weakest link (section 3.4), the findings EXPOSURE-HNDL and INTEGRITY-FUTURE (section
// 3.5), and “Loaded by”: the hosts a request was loaded through.

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  ENDPOINT_CSV_HEADER, CHAIN_FINDING, PAGE_VERDICT, RESOURCE_CSV_HEADER, WEAK_RULE_ORDER, assembleRecording, cbomJson, compareLinks, contactPack,
  endpointDetail, endpointRows, exportNative, chainFindingsOf, importNative, pageVerdictOf, resourceRows, summaryOf, weakRuleOf,
} from '../../extension/core/index.js';
import { CLASSICAL, Page, TLS12, sampleSite, scriptInitiator } from '../helpers/cdp-fixtures.mjs';
import { cbomErrors } from '../helpers/cbom-schema.mjs';

const DOC = 'https://www.example.com/';
const PAY = 'https://pay.checkout.net/form';
const endpoint = (inventory, host) => inventory.endpoints.find((e) => e.host === host);
const column = (table, name) => table.header.indexOf(name);
const BLOCKED = { fail: { errorText: 'net::ERR_BLOCKED_BY_CLIENT', blockedReason: 'inspector' } };

/**
 * A page with one host per role, every connection with PQ key exchange unless `changes`
 * says otherwise for a host: request options such as `{ tls: CLASSICAL }` or `BLOCKED`.
 *   www.example.com      the document, with cookies: runs code, receives data (high)
 *   scripts.vendor.net   a script: runs code
 *   collect.metrics.net  a beacon with a body: receives data (medium)
 *   img.photos.net       an image: passive
 *   pay.checkout.net     a frame of another origin and its script: framed
 *   api.checkout.net     a payment request inside that frame: framed, data tier high
 */
function chainSite(changes = {}, options = {}) {
  const page = new Page(options);
  const o = (host) => changes[host] ?? {};
  page.document(DOC, { cookies: true, ...o('www.example.com') });
  page.parserScript('https://scripts.vendor.net/lib.js', DOC, o('scripts.vendor.net'));
  page.request('https://collect.metrics.net/hit', { type: 'Ping', method: 'POST', body: true, initiator: scriptInitiator('https://scripts.vendor.net/lib.js'), ...o('collect.metrics.net') });
  page.request('https://img.photos.net/a.png', { type: 'Image', initiator: { type: 'parser', url: DOC }, ...o('img.photos.net') });
  page.frame('FRAME-PAY', PAY, { request: o('pay.checkout.net') });
  page.request('https://pay.checkout.net/pay.js', { type: 'Script', frameId: 'FRAME-PAY', documentURL: PAY, initiator: { type: 'parser', url: PAY }, ...o('pay.checkout.net') });
  page.request('https://api.checkout.net/charge', { type: 'Fetch', method: 'POST', body: true, auth: true, frameId: 'FRAME-PAY', documentURL: PAY, ...o('api.checkout.net') });
  return page;
}

/** Hosts of the endpoints a text mentions. */
const hostsIn = (text, inventory) => inventory.endpoints.map((e) => e.host).filter((host) => text.includes(host));

// ---- acceptance -------------------------------------------------------------------------

test('acceptance: the headline names one endpoint with its role and rule', () => {
  // A script host on classical key exchange and a beacon host on TLS 1.2. TLS 1.2 is the
  // weaker rule, but the role ranks first: code in the page before data from it.
  const rec = chainSite({ 'scripts.vendor.net': { tls: CLASSICAL }, 'collect.metrics.net': { tls: TLS12 } }).recording();
  const pv = rec.inventory.pageVerdict;
  assert.equal(pv.verdict, PAGE_VERDICT.RED);
  assert.equal(pv.title, 'Broken chain');
  assert.deepEqual(pv.weakest, {
    key: 'https://scripts.vendor.net:443', host: 'scripts.vendor.net', role: 'executes', roles: ['executes'], tier: 'none', state: 'red', rule: 'R-KEX-CLASSICAL',
  });
  assert.equal(pv.text, 'Weakest link: scripts.vendor.net runs code in the page with the classical key exchange group X25519 (R-KEX-CLASSICAL). Page data also leaves over connections without PQ key exchange to 1 other endpoint.');
  assert.deepEqual(hostsIn(pv.text, rec.inventory), ['scripts.vendor.net'], 'one endpoint is named; the others are counted');
  assert.deepEqual(pv.counts, { links: 3, redLinks: 2, redOthers: 0, greyLinks: 0, red: 2, endpoints: 6 });

  // The same in the summary the panel reads and in the stored meta data.
  assert.deepEqual(summaryOf(rec.inventory).pageVerdict, pv);
  assert.equal(rec.meta.pageVerdict, 'red');

  // Rules name the weakness in words: TLS 1.2, cleartext, a certificate problem.
  const tls12 = chainSite({ 'scripts.vendor.net': { tls: TLS12 } }).recording().inventory.pageVerdict;
  assert.match(tls12.text, /^Weakest link: scripts\.vendor\.net runs code in the page over TLS 1\.2 \(R-TLS-OLD\)\.$/);
  const page = chainSite();
  page.parserScript('http://cdn.plain.net/old.js', DOC);
  const clear = page.recording().inventory.pageVerdict;
  assert.match(clear.text, /^Weakest link: cdn\.plain\.net runs code in the page without encryption \(R-CLEARTEXT\)\.$/);
  const first = chainSite({ 'www.example.com': { tls: CLASSICAL } }).recording().inventory.pageVerdict;
  assert.equal(first.text, 'Weakest link: www.example.com runs code in the page and receives page data (data tier high) with the classical key exchange group X25519 (R-KEX-CLASSICAL).');
});

test('acceptance: changing only a passive endpoint to red turns a page that holds Amber', () => {
  const green = chainSite().recording();
  assert.equal(green.inventory.pageVerdict.verdict, PAGE_VERDICT.GREEN);
  assert.equal(green.inventory.pageVerdict.title, 'Chain holds');
  assert.equal(green.inventory.pageVerdict.weakest, null);
  assert.match(green.inventory.pageVerdict.text, /This covers key exchange only, for one browser on one network path at one moment\.$/);

  const rec = chainSite({ 'img.photos.net': { tls: CLASSICAL } }).recording();
  const pv = rec.inventory.pageVerdict;
  assert.equal(pv.verdict, PAGE_VERDICT.AMBER);
  assert.equal(pv.title, 'Weak passive links');
  assert.equal(pv.weakest.host, 'img.photos.net');
  assert.equal(pv.weakest.role, 'passive');
  assert.equal(pv.weakest.rule, 'R-KEX-CLASSICAL');
  // Decision D2: the red count stands beside Amber, so that it is not read as “fine”.
  assert.equal(pv.text, 'No endpoint that runs code or receives data is red, but 1 endpoint is. Weakest link: img.photos.net serves passive content to the page with the classical key exchange group X25519 (R-KEX-CLASSICAL).');
  // Nothing else moved: the endpoint is red, and so is the verdict of the endpoints.
  assert.equal(endpoint(rec.inventory, 'img.photos.net').verdict, 'red');
  assert.equal(rec.inventory.verdict, 'red');
  assert.equal(rec.inventory.counts.endpoints.red, 1);
  assert.deepEqual(rec.inventory.findings, [], 'a passive endpoint raises no finding');
  for (const ep of rec.inventory.endpoints) {
    if (ep.host !== 'img.photos.net') assert.equal(ep.verdict, endpoint(green.inventory, ep.host).verdict, `${ep.host} keeps its colour`);
  }

  // A framed endpoint is kept apart by the browser and raises the page to Amber only
  // (decision D3), even when it takes a payment; its data tier is named.
  const framed = chainSite({ 'api.checkout.net': { tls: CLASSICAL } }).recording().inventory.pageVerdict;
  assert.equal(framed.verdict, PAGE_VERDICT.AMBER);
  assert.deepEqual([framed.weakest.host, framed.weakest.role, framed.weakest.tier], ['api.checkout.net', 'frames', 'high']);
  assert.match(framed.text, /api\.checkout\.net is framed in the page and receives data inside the frame \(data tier high\)/);

  // With a framed and a passive endpoint red, the framed one is the weakest link, even
  // though the passive one has the weaker rule.
  const both = chainSite({ 'img.photos.net': { tls: TLS12 }, 'pay.checkout.net': { tls: CLASSICAL } }).recording().inventory.pageVerdict;
  assert.equal(both.verdict, PAGE_VERDICT.AMBER);
  assert.equal(both.weakest.host, 'pay.checkout.net');
  assert.match(both.text, /but 2 endpoints are\./);
});

test('acceptance: an SRI-pinned script from a red host raises no INTEGRITY-FUTURE finding', () => {
  const pinnedPage = chainSite({ 'scripts.vendor.net': { tls: CLASSICAL } });
  pinnedPage.capture.noteIntegrity([{ element: 'script', url: 'https://scripts.vendor.net/lib.js', pinned: true }]);
  const pinned = pinnedPage.recording('example.com', { integrityObserved: true });
  const ep = endpoint(pinned.inventory, 'scripts.vendor.net');
  assert.equal(ep.verdict, 'red', 'Subresource Integrity changes no colour');
  assert.deepEqual(ep.codePinned, { pinned: 1, total: 1, documents: 0 });
  assert.deepEqual(pinned.inventory.findings, []);
  assert.deepEqual(ep.findings, []);
  assert.equal(pinned.inventory.pageVerdict.verdict, PAGE_VERDICT.RED, 'nor the page verdict');

  // The same script without the attribute raises the finding.
  const openPage = chainSite({ 'scripts.vendor.net': { tls: CLASSICAL } });
  openPage.capture.noteIntegrity([{ element: 'script', url: 'https://scripts.vendor.net/lib.js', pinned: false }]);
  const open = openPage.recording('example.com', { integrityObserved: true }).inventory;
  assert.deepEqual(open.findings.map((f) => [f.id, f.host, f.rule]), [[CHAIN_FINDING.INTEGRITY_FUTURE, 'scripts.vendor.net', 'R-KEX-CLASSICAL']]);
  assert.equal(open.findings[0].text, 'scripts.vendor.net runs code in the page with the classical key exchange group X25519 (R-KEX-CLASSICAL), and nothing that runs code from it is pinned with Subresource Integrity. Pinning protects the script, not the document that holds the hash.');
  assert.deepEqual(endpoint(open, 'scripts.vendor.net').findings, [CHAIN_FINDING.INTEGRITY_FUTURE]);

  // Every script has to be pinned: one of two is not enough.
  const somePage = chainSite({ 'scripts.vendor.net': { tls: CLASSICAL } });
  somePage.parserScript('https://scripts.vendor.net/other.js', DOC, { tls: CLASSICAL });
  somePage.capture.noteIntegrity([{ element: 'script', url: 'https://scripts.vendor.net/lib.js', pinned: true }, { element: 'script', url: 'https://scripts.vendor.net/other.js', pinned: false }]);
  const some = somePage.recording('example.com', { integrityObserved: true }).inventory;
  assert.equal(some.findings.length, 1);
  assert.match(some.findings[0].text, /and 1 of 2 responses that run code from it is pinned with Subresource Integrity\./);

  // Without the integrity observer nothing counts as pinned, and the finding says why.
  const unobserved = chainSite({ 'scripts.vendor.net': { tls: CLASSICAL } }).recording().inventory;
  assert.match(unobserved.findings[0].text, /integrity attributes were not recorded, so no script from it counts as pinned/);

  // A document runs code too and cannot be pinned: a red page host raises the finding
  // whatever its scripts carry.
  const docPage = chainSite({ 'www.example.com': { tls: CLASSICAL } });
  docPage.parserScript('https://www.example.com/app.js', DOC, { tls: CLASSICAL });
  docPage.capture.noteIntegrity([{ element: 'script', url: 'https://www.example.com/app.js', pinned: true }]);
  const doc = docPage.recording('example.com', { integrityObserved: true }).inventory;
  const docFinding = doc.findings.find((f) => f.id === CHAIN_FINDING.INTEGRITY_FUTURE);
  assert.deepEqual(docFinding.codePinned, { pinned: 1, total: 2, documents: 1 });
  assert.match(docFinding.text, /One of them is a document, which cannot be pinned\./);
});

// ---- the four page verdicts -------------------------------------------------------------

test('Red when an endpoint that receives data is red, with EXPOSURE-HNDL', () => {
  const rec = chainSite({ 'collect.metrics.net': { tls: CLASSICAL } }).recording();
  const pv = rec.inventory.pageVerdict;
  assert.equal(pv.verdict, PAGE_VERDICT.RED);
  assert.deepEqual([pv.weakest.host, pv.weakest.role, pv.weakest.tier], ['collect.metrics.net', 'receives-data', 'medium']);
  assert.equal(pv.text, 'Weakest link: collect.metrics.net receives page data (data tier medium) with the classical key exchange group X25519 (R-KEX-CLASSICAL).');
  assert.deepEqual(rec.inventory.findings.map((f) => [f.id, f.host, f.tier]), [[CHAIN_FINDING.EXPOSURE_HNDL, 'collect.metrics.net', 'medium']]);
  assert.equal(rec.inventory.findings[0].text, 'collect.metrics.net receives page data (data tier medium) with the classical key exchange group X25519 (R-KEX-CLASSICAL). What it receives can be recorded today and decrypted later.');
  assert.deepEqual(rec.inventory.counts.findings, { 'EXPOSURE-HNDL': 1, 'INTEGRITY-FUTURE': 0 });

  // An endpoint that runs code and receives data raises both findings: two threats, kept apart.
  const both = chainSite({ 'www.example.com': { tls: CLASSICAL } }).recording().inventory;
  assert.deepEqual(both.findings.map((f) => f.id), [CHAIN_FINDING.EXPOSURE_HNDL, CHAIN_FINDING.INTEGRITY_FUTURE]);
  assert.deepEqual(endpoint(both, 'www.example.com').findings, [CHAIN_FINDING.EXPOSURE_HNDL, CHAIN_FINDING.INTEGRITY_FUTURE]);
});

test('Grey when no endpoint is red and one that runs code or receives data could not be judged', () => {
  const blocked = chainSite({ 'scripts.vendor.net': BLOCKED }).recording().inventory.pageVerdict;
  assert.equal(blocked.verdict, PAGE_VERDICT.GREY);
  assert.equal(blocked.title, 'Evidence incomplete');
  assert.deepEqual([blocked.weakest.host, blocked.weakest.state, blocked.weakest.rule], ['scripts.vendor.net', 'unknown', 'R-NOEVIDENCE']);
  assert.equal(blocked.text, 'No endpoint is red, but 1 endpoint that runs code or receives data could not be judged. First: scripts.vendor.net runs code in the page; Unknown (R-NOEVIDENCE): blocked in the browser.');

  const cached = chainSite({ 'scripts.vendor.net': { fromDiskCache: true } }).recording().inventory.pageVerdict;
  assert.equal(cached.verdict, PAGE_VERDICT.GREY);
  assert.match(cached.text, /scripts\.vendor\.net runs code in the page; Not observed \(R-NOT-OBSERVED\)\.$/);

  // An endpoint behind an interception product is grey too.
  const intercepted = pageVerdictOf([
    { key: 'https://a.example.net:443', host: 'a.example.net', pageRoles: ['executes'], state: 'intercepted', ruleIds: ['R-INTERCEPTED'], dataTier: 'none', requestCount: 1 },
    { key: 'https://b.example.net:443', host: 'b.example.net', pageRoles: ['receives-data'], state: 'green', ruleIds: ['R-PQ-KEX'], dataTier: 'low', requestCount: 1 },
  ]);
  assert.equal(intercepted.verdict, PAGE_VERDICT.GREY);
  assert.match(intercepted.text, /a\.example\.net runs code in the page; Intercepted \(R-INTERCEPTED\)\.$/);

  // A grey passive endpoint does not stop a chain from holding.
  assert.equal(chainSite({ 'img.photos.net': BLOCKED }).recording().inventory.pageVerdict.verdict, PAGE_VERDICT.GREEN);

  // Nothing observed yet.
  const empty = pageVerdictOf([]);
  assert.equal(empty.verdict, PAGE_VERDICT.GREY);
  assert.equal(empty.text, 'Nothing that runs code in the page or receives data from it has been observed yet.');
});

test('the first line that applies decides: Red before Amber before Grey before Green', () => {
  const all = chainSite({ 'collect.metrics.net': { tls: CLASSICAL }, 'img.photos.net': { tls: CLASSICAL }, 'scripts.vendor.net': BLOCKED }).recording().inventory.pageVerdict;
  assert.equal(all.verdict, PAGE_VERDICT.RED);
  const amber = chainSite({ 'img.photos.net': { tls: CLASSICAL }, 'scripts.vendor.net': BLOCKED }).recording().inventory.pageVerdict;
  assert.equal(amber.verdict, PAGE_VERDICT.AMBER);
  assert.match(amber.text, / 1 endpoint that runs code or receives data could not be judged\.$/, 'Amber still says that evidence is missing');
});

// ---- ranking ----------------------------------------------------------------------------

test('the weakest link ranks by role, then data tier, then rule, then integrity, then request count', () => {
  const ep = (key, pageRoles, dataTier, weakRule, requestCount = 1, codePinned = null) => ({ key, host: key, pageRoles, dataTier, weakRule, requestCount, codePinned, state: 'red' });
  const expected = [
    ep('exec-tls-old', ['executes'], 'none', 'R-TLS-OLD'),
    ep('exec-kex-busy', ['executes'], 'none', 'R-KEX-CLASSICAL', 9),
    ep('exec-kex-quiet', ['executes'], 'none', 'R-KEX-CLASSICAL', 2),
    // All its code is pinned: after the unpinned hosts of the same rule, whatever its request count.
    ep('exec-kex-pinned', ['executes', 'passive'], 'none', 'R-KEX-CLASSICAL', 50, { pinned: 3, total: 3, documents: 0 }),
    ep('exec-mixed', ['executes', 'receives-data'], 'high', 'R-KEX-MIXED'),
    ep('data-high', ['receives-data'], 'high', 'R-KEX-MIXED'),
    ep('data-medium-clear', ['receives-data'], 'medium', 'R-CLEARTEXT'),
    ep('data-low', ['receives-data'], 'low', 'R-CERT'),
    ep('framed-high', ['frames'], 'high', 'R-KEX-CLASSICAL'),
    ep('framed-none', ['frames'], 'none', 'R-CLEARTEXT'),
    ep('passive-clear', ['passive'], 'none', 'R-CLEARTEXT'),
    ep('passive-kex', ['passive'], 'none', 'R-KEX-CLASSICAL'),
  ];
  const shuffled = [...expected].reverse().sort((a, b) => (a.key.length % 3) - (b.key.length % 3));
  assert.deepEqual(shuffled.sort(compareLinks).map((e) => e.key), expected.map((e) => e.key));
  assert.deepEqual(pageVerdictOf(shuffled).weakest.host, 'exec-tls-old');
  // Findings come in the same order.
  assert.deepEqual(chainFindingsOf(shuffled).map((f) => `${f.id} ${f.host}`), [
    'INTEGRITY-FUTURE exec-tls-old', 'INTEGRITY-FUTURE exec-kex-busy', 'INTEGRITY-FUTURE exec-kex-quiet',
    'EXPOSURE-HNDL exec-mixed', 'INTEGRITY-FUTURE exec-mixed',
    'EXPOSURE-HNDL data-high', 'EXPOSURE-HNDL data-medium-clear', 'EXPOSURE-HNDL data-low',
  ]);
});

test('the rule of a red endpoint is the weakest one its red requests fired', () => {
  assert.deepEqual(WEAK_RULE_ORDER, ['R-CLEARTEXT', 'R-CERT', 'R-TLS-OLD', 'R-KEX-CLASSICAL', 'R-KEX-MIXED', 'R-AUTH-CLASSICAL']);
  assert.equal(weakRuleOf('red', ['R-KEX-CLASSICAL', 'R-TLS-OLD', 'R-KEX-CLASSICAL']), 'R-TLS-OLD');
  assert.equal(weakRuleOf('red', ['R-AUTH-CLASSICAL', 'R-CERT']), 'R-CERT');
  assert.equal(weakRuleOf('red', ['R-CUSTOM', 'R-KEX-CLASSICAL']), 'R-KEX-CLASSICAL', 'a rule the order does not know ranks last');
  assert.equal(weakRuleOf('red', ['R-CUSTOM']), 'R-CUSTOM');
  // Inconsistent is named by R-KEX-MIXED, unless a request was weaker still.
  assert.equal(weakRuleOf('inconsistent', ['R-KEX-CLASSICAL']), 'R-KEX-MIXED');
  assert.equal(weakRuleOf('inconsistent', ['R-TLS-OLD', 'R-CERT']), 'R-CERT');
  for (const state of ['green', 'unknown', 'intercepted', 'not-observed']) assert.equal(weakRuleOf(state, ['R-KEX-CLASSICAL']), null);

  // An Inconsistent endpoint in a recording.
  const page = chainSite();
  page.request('https://scripts.vendor.net/more.js', { type: 'Script', initiator: { type: 'parser', url: DOC }, tls: CLASSICAL, connectionId: 4242 });
  const inv = page.recording().inventory;
  const vendor = endpoint(inv, 'scripts.vendor.net');
  assert.equal(vendor.state, 'inconsistent');
  assert.equal(vendor.weakRule, 'R-KEX-MIXED');
  assert.equal(inv.pageVerdict.text, 'Weakest link: scripts.vendor.net runs code in the page with classical key exchange on some of its connections (R-KEX-MIXED).');
});

// ---- recordings without roles -----------------------------------------------------------

test('a recording made before roles existed has no page verdict and no findings: “not recorded”', () => {
  const rec = chainSite({ 'scripts.vendor.net': { tls: CLASSICAL } }).recording();
  const { tiers, ...meta } = rec.meta;
  const old = assembleRecording({
    meta: { ...meta, schema: 2, capture: { cacheDisabled: true } },
    resources: rec.resources.map(({ frame, facts, sri, documentUrl, loaderId, ...kept }) => structuredClone(kept)),
    certs: structuredClone(rec.certs),
  });
  assert.equal(old.inventory.pageVerdict, null);
  assert.deepEqual(old.inventory.findings, []);
  assert.equal(old.inventory.counts.findings, null);
  assert.ok(old.inventory.endpoints.every((e) => e.findings.length === 0));
  assert.equal(summaryOf(old.inventory).pageVerdict, null);
  assert.equal(old.inventory.verdict, 'red', 'the verdict of the endpoints is there as before');

  const bom = JSON.parse(cbomJson(old, { fullUrls: false }));
  assert.equal(bom.metadata.component.properties.find((p) => p.name === 'schrodingers-cop:page-verdict').value, 'not recorded');
  assert.deepEqual(cbomErrors(bom), []);
  const rows = endpointRows(old);
  assert.ok(rows.rows.every((row) => row[column(rows, 'page_verdict')] === '' && row[column(rows, 'findings')] === ''));
});

// ---- Loaded by --------------------------------------------------------------------------

test('“Loaded by” shows the hosts a request came through, so the fan-out of a tag manager shows', () => {
  const page = sampleSite();
  const GTM = 'https://www.googletagmanager.com/gtm.js?id=GTM-ABC123';
  page.script('https://connect.facebook.net/en_US/fbevents.js', GTM);
  page.script('https://snap.licdn.com/li.lms-analytics/insight.min.js', GTM);
  page.request('https://www.facebook.com/tr?id=1', { type: 'Image', initiator: scriptInitiator('https://connect.facebook.net/en_US/fbevents.js') });
  const rec = page.recording();
  const detail = (host) => endpointDetail(rec.inventory, rec.resources, endpoint(rec.inventory, host).key);

  // The page loaded the tag manager, which loaded the analytics script, which sent the beacon.
  assert.deepEqual(detail('www.google-analytics.com').loadedBy, {
    paths: [
      { hosts: ['www.example.com', 'www.googletagmanager.com'], requests: 1 },
      { hosts: ['www.example.com', 'www.googletagmanager.com', 'www.google-analytics.com'], requests: 1 },
    ],
    distinct: 2,
  });
  // Each host the tag manager loads from names it.
  for (const host of ['connect.facebook.net', 'snap.licdn.com']) {
    assert.deepEqual(detail(host).loadedBy.paths, [{ hosts: ['www.example.com', 'www.googletagmanager.com'], requests: 1 }], host);
  }
  assert.deepEqual(detail('www.facebook.com').loadedBy.paths, [{ hosts: ['www.example.com', 'www.googletagmanager.com', 'connect.facebook.net'], requests: 1 }]);
  // The page itself: its document has no path, its own script was loaded by it.
  assert.deepEqual(detail('www.example.com').loadedBy.paths, [{ hosts: [], requests: 1 }, { hosts: ['www.example.com'], requests: 1 }]);

  // The host of the initiator, per request.
  const beacon = detail('www.google-analytics.com').resources.find((r) => r.type === 'Ping');
  assert.equal(beacon.initiatorHost, 'www.google-analytics.com');
  assert.equal(detail('www.googletagmanager.com').resources[0].initiatorHost, 'www.example.com');
  assert.equal(detail('www.example.com').resources.find((r) => r.type === 'Document').initiatorHost, '');

  // In the CSV files: per request its own path and initiator host, per endpoint the path most of its requests took.
  const requests = resourceRows(rec);
  const requestCell = (url, name) => requests.rows.find((row) => row[column(requests, 'url')] === url)[column(requests, name)];
  assert.equal(requestCell('https://www.google-analytics.com/collect', 'loaded_by'), 'www.example.com > www.googletagmanager.com > www.google-analytics.com');
  assert.equal(requestCell('https://www.google-analytics.com/collect', 'initiator_host'), 'www.google-analytics.com');
  assert.equal(requestCell('https://www.example.com/', 'loaded_by'), '');
  const endpoints = endpointRows(rec);
  const endpointCell = (host, name) => endpoints.rows.find((row) => row[column(endpoints, 'host')] === host)[column(endpoints, name)];
  assert.equal(endpointCell('connect.facebook.net', 'loaded_by'), 'www.example.com > www.googletagmanager.com');
});

// ---- exports ----------------------------------------------------------------------------

test('exports carry the page verdict, the findings and the paths; the recording file brings them back', () => {
  const page = chainSite({ 'scripts.vendor.net': { tls: CLASSICAL }, 'collect.metrics.net': { tls: CLASSICAL } });
  const rec = page.recording('example.com', { integrityObserved: true });

  // CSV: the new columns come last, so the columns of work packages 1 and 2 keep their places.
  // (Work package 4 adds its priority columns after them.)
  const at = (header, name) => header.indexOf(name);
  assert.deepEqual(RESOURCE_CSV_HEADER.slice(at(RESOURCE_CSV_HEADER, 'page_verdict'), at(RESOURCE_CSV_HEADER, 'shelf_life')), ['page_verdict', 'findings', 'loaded_by', 'initiator_host']);
  assert.deepEqual(ENDPOINT_CSV_HEADER.slice(at(ENDPOINT_CSV_HEADER, 'page_verdict'), at(ENDPOINT_CSV_HEADER, 'shelf_life')), ['page_verdict', 'findings', 'loaded_by']);
  assert.equal(at(RESOURCE_CSV_HEADER, 'page_verdict'), at(RESOURCE_CSV_HEADER, 'integrity') + 1, 'right after the columns of work package 2');
  const endpoints = endpointRows(rec);
  const cell = (host, name) => endpoints.rows.find((row) => row[column(endpoints, 'host')] === host)[column(endpoints, name)];
  assert.ok(endpoints.rows.every((row) => row[column(endpoints, 'page_verdict')] === 'red'));
  assert.equal(cell('scripts.vendor.net', 'findings'), 'INTEGRITY-FUTURE');
  assert.equal(cell('collect.metrics.net', 'findings'), 'EXPOSURE-HNDL');
  assert.equal(cell('collect.metrics.net', 'loaded_by'), 'www.example.com > scripts.vendor.net');
  assert.equal(cell('img.photos.net', 'findings'), '');

  // CBOM: still valid, with the page verdict on the target and the findings on the services.
  const bom = JSON.parse(cbomJson(rec, { fullUrls: false }));
  assert.deepEqual(cbomErrors(bom), []);
  const target = Object.fromEntries(bom.metadata.component.properties.map((p) => [p.name.replace('schrodingers-cop:', ''), p.value]));
  assert.equal(target['page-verdict'], 'red');
  assert.equal(target['page-verdict-headline'], `Broken chain. ${rec.inventory.pageVerdict.text}`);
  assert.equal(target['weakest-link'], 'scripts.vendor.net (executes, R-KEX-CLASSICAL)');
  assert.equal(target.findings, 'EXPOSURE-HNDL:1 INTEGRITY-FUTURE:1');
  const service = (host) => Object.fromEntries(bom.services.find((s) => s.name.startsWith(`${host}:`)).properties.map((p) => [p.name.replace('schrodingers-cop:', ''), p.value]));
  assert.equal(service('collect.metrics.net').findings, 'EXPOSURE-HNDL');
  assert.equal(service('collect.metrics.net')['weak-rule'], 'R-KEX-CLASSICAL');
  assert.equal(service('collect.metrics.net')['loaded-by'], 'www.example.com > scripts.vendor.net');
  assert.equal(service('img.photos.net').findings, undefined);

  // Contact pack: what the endpoint does in the page, and its finding.
  const pack = contactPack(rec.inventory, endpoint(rec.inventory, 'collect.metrics.net').key, rec.meta).text;
  assert.match(pack, /^Role in the page: Receives data; data tier medium\.$/m);
  assert.match(pack, /^Finding EXPOSURE-HNDL \(priority P2\): collect\.metrics\.net receives page data/m);

  // The recording file holds no verdict of its own: it is judged again on import, and
  // comes back with the same page verdict and findings.
  const back = assembleRecording(importNative(exportNative(rec, { fullUrls: false })));
  assert.deepEqual(back.inventory.pageVerdict, rec.inventory.pageVerdict);
  assert.deepEqual(back.inventory.findings, rec.inventory.findings);
});
