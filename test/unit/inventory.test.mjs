import test from 'node:test';
import assert from 'node:assert/strict';

import {
  CATALOGUE, CATEGORIES, FLAG, applyLabels, buildInventory, contactPack, endpointDetail, matchHost, matchUrl,
  registrableDomain, summaryOf, compareRecordings, comparisonRows, describeCertificate, describeChain,
  buildBaseline, cbomJson, endpointCsv, explainNoEvidence, extensionIdOf, extensionReport, resourceCsv, siteResources,
} from '../../extension/core/index.js';
import { Page, CLASSICAL, TLS12, scriptInitiator, sampleSite } from '../helpers/cdp-fixtures.mjs';
import { makeCert } from '../helpers/make-cert.mjs';

test('catalogue is well formed, versioned and free of duplicates (ATT-03, ATT-08)', () => {
  assert.equal(CATALOGUE.format, 'schrodingers-cop-catalogue');
  assert.match(CATALOGUE.version, /^\d{4}\.\d+\.\d+$/);
  assert.ok(CATALOGUE.licence);
  assert.ok(CATALOGUE.entries.length >= 200);
  const ids = new Set();
  const hostLevel = new Map();
  for (const e of CATALOGUE.entries) {
    assert.match(e.id, /^[a-z0-9-]+$/, e.id);
    assert.ok(!ids.has(e.id), `duplicate id ${e.id}`);
    ids.add(e.id);
    assert.ok(e.product && e.vendor, e.id);
    assert.ok(CATEGORIES.includes(e.category) && e.category !== 'unknown', `${e.id}: ${e.category}`);
    assert.ok(Array.isArray(e.domains) && e.domains.length, e.id);
    for (const d of e.domains) {
      assert.match(d, /^[a-z0-9.-]+\.[a-z0-9-]+$/, `${e.id}: ${d}`);
      if (!e.paths) {
        assert.ok(!hostLevel.has(d), `${d} is claimed by ${hostLevel.get(d)} and ${e.id}`);
        hostLevel.set(d, e.id);
      }
    }
    for (const p of e.paths ?? []) assert.ok(p.startsWith('/'), `${e.id}: ${p}`);
  }
});

test('catalogue matching: path entries win for URLs and never label a whole host', () => {
  assert.equal(matchUrl('https://www.googletagmanager.com/gtm.js?id=GTM-1').id, 'google-tag-manager');
  assert.equal(matchUrl('https://www.googletagmanager.com/gtag/js?id=G-1').id, 'google-gtag');
  assert.equal(matchHost('www.googletagmanager.com').id, 'google-tag-manager');
  assert.equal(matchHost('www.google-analytics.com').vendor, 'Google');
  assert.equal(matchHost('fonts.gstatic.com').category, 'fonts');
  assert.equal(matchHost('unknown-vendor.example'), null);
  assert.equal(matchHost('notgoogle-analytics.com'), null);
});

test('acceptance: tag manager that loads an analytics script shows chain depth 2 with both components named', () => {
  const rec = sampleSite().recording();
  const analytics = rec.resources.find((r) => r.url === 'https://www.google-analytics.com/analytics.js');
  assert.equal(rec.inventory.resourceInfo[analytics.id].d, 2);
  const detail = endpointDetail(rec.inventory, rec.resources, 'https://www.google-analytics.com:443');
  const row = detail.resources.find((r) => r.id === analytics.id);
  assert.equal(row.depth, 2);
  assert.deepEqual(row.chain.map((n) => n.url), ['https://www.example.com/', 'https://www.googletagmanager.com/gtm.js', 'https://www.google-analytics.com/analytics.js']);
  assert.equal(row.chain[1].product, 'Google Tag Manager');
  assert.equal(row.chain[2].product, 'Google Analytics');
  // The beacon sent by the analytics script sits one level further down.
  const beacon = rec.resources.find((r) => r.url === 'https://www.google-analytics.com/collect');
  assert.equal(rec.inventory.resourceInfo[beacon.id].d, 3);
  const gtm = rec.inventory.components.find((c) => c.url === 'https://www.googletagmanager.com/gtm.js');
  assert.equal(gtm.vendor, 'Google');
  assert.equal(gtm.depth, 1);
  assert.equal(gtm.requestCount, 1);
});

test('inventory lists endpoints with party, category, organisation and verdict', () => {
  const rec = sampleSite().recording();
  const inv = rec.inventory;
  const byKey = Object.fromEntries(inv.endpoints.map((e) => [e.key, e]));
  assert.deepEqual(Object.keys(byKey).sort(), [
    'https://cdn.jsdelivr.net:443', 'https://www.example.com:443', 'https://www.google-analytics.com:443', 'https://www.googletagmanager.com:443',
  ]);
  const first = byKey['https://www.example.com:443'];
  assert.equal(first.party, 'first');
  assert.equal(first.category, 'first-party');
  assert.equal(first.verdict, 'green');
  assert.equal(first.dataCarrying, false, 'data-carrying is a property of red endpoints');
  const ga = byKey['https://www.google-analytics.com:443'];
  assert.equal(ga.party, 'third');
  assert.equal(ga.category, 'analytics');
  assert.equal(ga.organisation, 'Google');
  assert.equal(ga.verdict, 'red');
  assert.deepEqual(ga.ruleIds, ['R-KEX-CLASSICAL']);
  assert.equal(ga.dataCarrying, true);
  assert.ok(ga.flags.includes(FLAG.TRACKER));
  assert.ok(ga.flags.includes(FLAG.KEX_CLASSICAL));
  assert.ok(ga.flags.includes(FLAG.AUTH_CLASSICAL));
  assert.equal(ga.requestCount, 2);
  assert.equal(ga.connections[0].group, 'X25519');
  assert.equal(byKey['https://www.googletagmanager.com:443'].category, 'tag-manager');
  assert.equal(byKey['https://cdn.jsdelivr.net:443'].category, 'cdn');
  assert.equal(inv.verdict, 'red');
  assert.deepEqual(inv.counts.endpoints, { red: 1, green: 3, unknown: 0, total: 4 });
  assert.equal(inv.counts.dataCarryingRed, 1);
  assert.equal(inv.counts.firstParty, 1);
  assert.equal(inv.counts.thirdParty, 3);
  assert.equal(inv.catalogueVersion, CATALOGUE.version);
  assert.equal(inv.ruleSetVersion, '1.1.0');
});

test('endpoints sort red data-carrying first, then red, unknown, green; most requests first within a group', () => {
  const page = new Page();
  page.document('https://www.example.com/');
  page.request('https://green-a.example.net/1');
  page.request('https://green-b.example.net/1');
  page.request('https://green-b.example.net/2');
  page.request('https://unknown.example.net/1', { fromDiskCache: true });
  page.request('https://red-quiet.example.net/1', { tls: CLASSICAL });
  page.request('https://red-busy.example.net/1', { tls: CLASSICAL });
  page.request('https://red-busy.example.net/2', { tls: CLASSICAL });
  page.request('https://red-data.example.net/1', { tls: TLS12, cookies: true });
  page.request('http://red-clear.example.net/1', { body: true, method: 'POST' });
  page.request('http://red-clear.example.net/2');
  const inv = page.recording().inventory;
  assert.deepEqual(inv.endpoints.map((e) => e.host), [
    'red-clear.example.net', 'red-data.example.net', 'red-busy.example.net', 'red-quiet.example.net',
    'unknown.example.net', 'green-b.example.net', 'green-a.example.net', 'www.example.com',
  ]);
  assert.equal(inv.verdict, 'red');
  assert.equal(inv.counts.dataCarryingRed, 2);
});

test('recording verdicts: green only when every endpoint is green, otherwise incomplete without a red', () => {
  const green = new Page();
  green.document('https://www.example.com/');
  green.request('https://cdn.example.net/a.js');
  assert.equal(green.recording().inventory.verdict, 'green');

  const incomplete = new Page();
  incomplete.document('https://www.example.com/');
  incomplete.request('https://cdn.example.net/a.js', { fromDiskCache: true });
  assert.equal(incomplete.recording().inventory.verdict, 'incomplete');

  // An endpoint with both a cache hit and a live green handshake is green.
  const mixed = new Page();
  mixed.document('https://www.example.com/');
  mixed.request('https://www.example.com/cached.css', { fromDiskCache: true });
  assert.equal(mixed.recording().inventory.verdict, 'green');
});

test('excursion hosts are captured as third parties (LC-11)', () => {
  const page = new Page();
  page.document('https://www.example.com/');
  page.request('https://login.idp.example.org/authorize', { type: 'Document' });
  const rec = page.recording('example.com', { excursionHosts: ['login.idp.example.org'] });
  const ep = rec.inventory.endpoints.find((e) => e.host === 'login.idp.example.org');
  assert.equal(ep.party, 'third');
  assert.equal(ep.excursion, true);
});

test('suspected TLS interception: a known product issuer, or one private issuer across unrelated sites (CLS-06)', () => {
  const page = new Page();
  const issuer = 'Bitdefender Personal CA.Net-Defender';
  page.document('https://www.example.com/', { tls: { issuer, certificateTransparencyCompliance: 'unknown' } });
  page.request('https://cdn.vendor-a.net/x.js', { tls: { issuer, subjectName: 'cdn.vendor-a.net', certificateTransparencyCompliance: 'unknown' } });
  const inv = page.recording().inventory;
  const warning = inv.warnings.find((w) => w.code === FLAG.INTERCEPTION);
  assert.ok(warning);
  assert.match(warning.message, /on your list of trusted interception products/);
  assert.ok(inv.endpoints.every((e) => e.flags.includes(FLAG.INTERCEPTION)));

  const proxy = new Page();
  const corp = 'Contoso Internal Inspection CA';
  proxy.document('https://www.example.com/', { tls: { issuer: corp, certificateTransparencyCompliance: 'unknown' } });
  proxy.request('https://a.vendor-one.net/x', { tls: { issuer: corp, subjectName: 'a.vendor-one.net', certificateTransparencyCompliance: 'unknown' } });
  proxy.request('https://b.vendor-two.org/x', { tls: { issuer: corp, subjectName: 'b.vendor-two.org', certificateTransparencyCompliance: 'unknown' } });
  const inv2 = proxy.recording().inventory;
  assert.match(inv2.warnings.find((w) => w.code === FLAG.INTERCEPTION).message, /describe the proxy/);

  // A public CA that serves many sites is not interception.
  const normal = sampleSite().recording().inventory;
  assert.equal(normal.warnings.filter((w) => w.code === FLAG.INTERCEPTION).length, 0);
});

test('unattributed endpoints take user labels that persist per endpoint (ATT-06)', () => {
  const page = new Page();
  page.document('https://www.example.com/');
  page.request('https://collector.unknown-vendor.io/v1/e', { tls: CLASSICAL, type: 'Fetch' });
  const rec = page.recording();
  const before = rec.inventory.endpoints.find((e) => e.host === 'collector.unknown-vendor.io');
  assert.equal(before.organisation, 'unattributed');
  assert.equal(before.category, 'api');
  assert.equal(before.categorySource, 'inferred');
  const labelled = applyLabels(rec.inventory, { 'https://collector.unknown-vendor.io:443': { vendor: 'Acme Metrics', category: 'analytics', contact: 'security@acme.example' } });
  const after = labelled.endpoints.find((e) => e.host === 'collector.unknown-vendor.io');
  assert.equal(after.organisation, 'Acme Metrics');
  assert.equal(after.organisationSource, 'label');
  assert.equal(after.category, 'analytics');
  assert.equal(after.contact, 'security@acme.example');
  assert.ok(after.flags.includes(FLAG.TRACKER));
  assert.equal(before.organisation, 'unattributed', 'the stored inventory is not modified');
});

test('TLS terminator is named from allowlisted headers (ATT-05)', () => {
  const page = new Page();
  page.document('https://www.example.com/', { responseHeaders: { server: 'cloudflare', 'cf-ray': 'x' } });
  const ep = page.recording().inventory.endpoints[0];
  assert.equal(ep.tlsTerminator.organisation, 'Cloudflare');
});

test('contact pack carries the evidence for one red third party (UI-07)', () => {
  const rec = sampleSite().recording();
  const pack = contactPack(rec.inventory, 'https://www.google-analytics.com:443', rec.meta);
  assert.match(pack.subject, /www\.google-analytics\.com/);
  assert.match(pack.text, /key exchange group X25519/);
  assert.match(pack.text, /R-KEX-CLASSICAL/);
  assert.match(pack.text, /one client, one network path, one moment/i);
  assert.match(pack.text, /X25519MLKEM768/);
});

test('summary for the live panel is small and keeps the order', () => {
  const rec = sampleSite().recording();
  const s = summaryOf(rec.inventory);
  assert.deepEqual(s.endpoints.map((e) => e.key), rec.inventory.endpoints.map((e) => e.key));
  assert.equal(s.endpoints[0].connections, undefined);
  assert.deepEqual(s.endpoints[0].groups, ['X25519']);
});

test('acceptance: comparing two recordings that differ in one endpoint reports exactly that endpoint', () => {
  const a = sampleSite().recording('example.com', { id: 'rec-a' });
  const page = sampleSite();
  page.parserScript('https://widget.newvendor.net/widget.9c1f44aa01.js', 'https://www.example.com/', { tls: CLASSICAL });
  const b = page.recording('example.com', { id: 'rec-b' });
  const diff = compareRecordings(a, b);
  assert.deepEqual(diff.endpoints.added.map((e) => e.key), ['https://widget.newvendor.net:443']);
  assert.deepEqual(diff.endpoints.removed, []);
  assert.deepEqual(diff.endpoints.changed, []);
  assert.equal(diff.endpoints.unchanged, 4);
  assert.equal(diff.components.added.length, 1);
  assert.match(diff.components.added[0].key, /^https:\/\/widget\.newvendor\.net\/widget\./);
  const reverse = compareRecordings(b, a);
  assert.deepEqual(reverse.endpoints.removed.map((e) => e.key), ['https://widget.newvendor.net:443']);
  const { header, rows } = comparisonRows(diff);
  assert.ok(header.length >= 6);
  assert.ok(rows.some((r) => r.includes('https://widget.newvendor.net:443')));
});

test('comparison reports verdict transitions and TLS changes per endpoint (CMP-02, CMP-03)', () => {
  const before = new Page();
  before.document('https://www.example.com/');
  before.request('https://api.vendor.net/v1', { tls: { ...CLASSICAL, issuer: 'Old CA', subjectName: 'api.vendor.net' } });
  const after = new Page();
  after.document('https://www.example.com/');
  after.request('https://api.vendor.net/v1', { tls: { issuer: 'New CA', subjectName: 'api.vendor.net', validTo: 1800000000 } });
  const diff = compareRecordings(before.recording('example.com', { id: 'a' }), after.recording('example.com', { id: 'b' }));
  assert.equal(diff.endpoints.changed.length, 1);
  const change = diff.endpoints.changed[0];
  assert.equal(change.key, 'https://api.vendor.net:443');
  assert.deepEqual(change.verdictChange, { from: 'red', to: 'green' });
  const facts = Object.fromEntries(change.changes.map((c) => [c.field, c]));
  assert.equal(facts.keyExchangeGroup.from, 'X25519');
  assert.equal(facts.keyExchangeGroup.to, 'X25519MLKEM768');
  assert.equal(facts.certificateIssuer.from, 'Old CA');
  assert.equal(facts.certificateIssuer.to, 'New CA');
  assert.ok(facts.certificateValidTo);
  assert.equal(facts.tlsProtocol, undefined);
  assert.equal(facts.cipher, undefined);
  assert.equal(diff.verdictChange.from, 'red');
  assert.equal(diff.verdictChange.to, 'green');
});

test('hashed file names fold so a new build is not a new resource (CMP-05)', () => {
  const a = new Page();
  a.document('https://www.example.com/');
  a.parserScript('https://www.example.com/assets/app.3f9a1c2b7d.js', 'https://www.example.com/');
  const b = new Page();
  b.document('https://www.example.com/');
  b.parserScript('https://www.example.com/assets/app.77aa00bb11.js', 'https://www.example.com/');
  const folded = compareRecordings(a.recording('example.com', { id: 'a' }), b.recording('example.com', { id: 'b' }));
  assert.equal(folded.resources.added, 0);
  assert.equal(folded.components.added.length, 0);
  const exact = compareRecordings(a.recording('example.com', { id: 'a' }), b.recording('example.com', { id: 'b' }), { foldHashes: false });
  assert.equal(exact.resources.added, 1);
});

test('certificate reader names public key and signature algorithms (CAP-09)', () => {
  const ec = makeCert({ hosts: ['example.com'], keyType: 'ec', commonName: 'example.com', issuerName: 'Test Root', issuerOrganisation: 'Test Org' });
  const d = describeCertificate(ec.der);
  assert.equal(d.subject, 'example.com');
  assert.equal(d.issuer, 'Test Root');
  assert.equal(d.issuerOrganisation, 'Test Org');
  assert.equal(d.publicKeyFamily, 'ECDSA');
  assert.equal(d.publicKeyCurve, 'P-256');
  assert.equal(d.pqPublicKey, false);
  assert.equal(d.pqSignature, false);
  assert.match(d.signatureAlgorithm, /ECDSA/i);
  assert.ok(d.notAfter > d.notBefore);
  const rsa = describeCertificate(makeCert({ hosts: ['example.com'], keyType: 'rsa' }).der.toString('base64'));
  assert.equal(rsa.publicKeyFamily, 'RSA');
  assert.equal(rsa.publicKeyBits, 2048);
  assert.deepEqual(describeChain(['not a certificate', ec.der]).length, 1);
  assert.throws(() => describeCertificate(Buffer.from([1, 2, 3])));
});

test('registrable domain decides party for multi-label suffixes', () => {
  const page = new Page();
  page.document('https://shop.example.co.uk/');
  page.request('https://static.example.co.uk/a.js');
  page.request('https://other.co.uk/a.js');
  const inv = buildInventory({ targetDomain: registrableDomain('shop.example.co.uk'), resources: page.resources(), certs: page.certs() });
  const party = Object.fromEntries(inv.endpoints.map((e) => [e.host, e.party]));
  assert.deepEqual(party, { 'shop.example.co.uk': 'first', 'static.example.co.uk': 'first', 'other.co.uk': 'third' });
});

test('script initiator stacks resolve to the nearest recorded script', () => {
  const page = new Page();
  page.document('https://www.example.com/');
  page.parserScript('https://www.example.com/app.js', 'https://www.example.com/');
  const r = page.request('https://api.vendor.net/x', { type: 'Fetch', initiator: scriptInitiator('https://www.example.com/app.js', 'https://www.example.com/') });
  assert.equal(r.initiator.url, 'https://www.example.com/app.js');
  const inv = page.recording().inventory;
  assert.equal(inv.resourceInfo[r.id].d, 2);
  assert.equal(inv.resourceInfo[r.id].c, 'https://www.example.com/app.js');
});

// ---- traffic of other browser extensions, and why an endpoint is unknown --------------

const HELPER = 'kbfnbcaeplbcioakkpcpgfkobkghlhen';
const HELPER_URL = `chrome-extension://${HELPER}`;

/** A green site, with or without an extension that calls home from its pages. */
function siteWithExtension({ extension = true, extensionTls = CLASSICAL } = {}) {
  const page = new Page();
  const doc = 'https://www.example.com/';
  page.document(doc);
  page.parserScript('https://www.example.com/app.js', doc);
  const out = { page };
  if (extension) {
    // A content script calls home, puts a script into the page, and loads a file of its own.
    out.beacon = page.request('https://telemetry.helper.example/log?user=QUERY-SECRET', { type: 'Fetch', method: 'POST', body: true, initiator: scriptInitiator(`${HELPER_URL}/content.js`), tls: extensionTls });
    out.injected = page.request('https://cdn.helper.example/widget.js', { type: 'Script', initiator: scriptInitiator(`${HELPER_URL}/content.js`) });
    out.fromInjected = page.request('https://api.helper.example/v1', { type: 'Fetch', initiator: scriptInitiator('https://cdn.helper.example/widget.js') });
    page.request(`${HELPER_URL}/font.woff2`, { type: 'Font', initiator: { type: 'parser', url: doc } });
  }
  // The page's own call, made through a function the extension wraps for every caller.
  out.wrapped = page.request('https://api.example.com/items', { type: 'Fetch', initiator: extension ? scriptInitiator(`${HELPER_URL}/wrap.js`, 'https://www.example.com/app.js') : scriptInitiator('https://www.example.com/app.js') });
  out.rec = page.recording();
  return out;
}

test('extension IDs are read from extension addresses only', () => {
  assert.equal(extensionIdOf(`${HELPER_URL}/content.js`), HELPER);
  assert.equal(extensionIdOf(HELPER_URL), HELPER);
  assert.equal(extensionIdOf(`CHROME-EXTENSION://${HELPER.toUpperCase()}/a.js`), HELPER);
  assert.equal(extensionIdOf('https://www.example.com/chrome-extension://x'), null);
  assert.equal(extensionIdOf(`chrome-extension://${HELPER}x/a.js`), null);
  assert.equal(extensionIdOf('chrome-extension://short/a.js'), null);
  assert.equal(extensionIdOf(undefined), null);
});

test('requests of another browser extension are kept apart from the site: no verdict, no endpoint, no export', () => {
  const { rec, beacon, injected, fromInjected, wrapped } = siteWithExtension();
  const inv = rec.inventory;

  // The site is judged by its own traffic alone.
  assert.equal(inv.verdict, 'green');
  assert.deepEqual(inv.endpoints.map((e) => e.host).sort(), ['api.example.com', 'www.example.com']);
  assert.equal(inv.counts.resources.total, 3);
  assert.deepEqual(inv.counts.extensions, { count: 1, requests: 3, endpoints: 3, red: 1 });
  assert.ok(!inv.components.some((c) => c.url.includes('helper.example') || c.url.startsWith('chrome-extension:')));
  assert.equal(endpointDetail(inv, rec.resources, 'https://telemetry.helper.example:443'), null);

  // A direct call, a script the extension put into the page and what that script fetched.
  for (const r of [beacon, injected, fromInjected]) assert.equal(inv.resourceInfo[r.id].x, HELPER, r.url);
  // A stack with a script of the page on it stays with the page, attributed to that script.
  assert.equal(inv.resourceInfo[wrapped.id].x, undefined);
  assert.equal(wrapped.initiator.url, 'https://www.example.com/app.js');
  assert.equal(inv.resourceInfo[wrapped.id].c, 'https://www.example.com/app.js');

  assert.equal(inv.extensions.length, 1);
  const x = inv.extensions[0];
  assert.equal(x.id, HELPER);
  assert.equal(x.verdict, 'red');
  assert.equal(x.dataCarrying, true);
  assert.equal(x.requestCount, 3);
  assert.deepEqual(x.endpoints.map((e) => `${e.verdict} ${e.host}`), ['red telemetry.helper.example', 'green api.helper.example', 'green cdn.helper.example']);

  // The user is told, and a red one is a risk with something to do about it.
  const note = inv.warnings.find((w) => w.code === 'extension-traffic');
  assert.match(note.message, /1 other browser extension sent 3 requests to 3 endpoints/);
  assert.match(note.message, /left out of the verdict, the endpoint list and the exports/);
  const risk = inv.warnings.find((w) => w.code === 'extension-traffic-red');
  assert.equal(risk.severity, 'risk');
  assert.equal(risk.scope, 'browser');
  assert.deepEqual(risk.hosts, ['telemetry.helper.example']);
  assert.match(risk.message, /^Risk: an extension in this browser made connections without PQ key exchange \(telemetry\.helper\.example\), and sent cookies, credentials or a request body over them\./);
  assert.match(risk.message, /Remove the extension, or ask your IT department to find out why this traffic exists\./);

  const summary = summaryOf(inv);
  assert.equal(summary.extensions[0].endpointCount, 3);
  assert.deepEqual(summary.extensions[0].endpoints[0].groups, ['X25519']);

  // Exports, baseline and comparison describe the site.
  assert.ok(!resourceCsv(rec).includes('helper.example'));
  assert.ok(!endpointCsv(rec).includes('helper.example'));
  assert.equal(siteResources(rec).length, 3);
  const bom = JSON.parse(cbomJson(rec));
  assert.deepEqual(bom.services.map((s) => s.name).sort(), ['api.example.com:443', 'www.example.com:443']);
  // The file says that traffic was left out. The risk concerns the browser of whoever
  // recorded, not the site, so it is no part of a file about the site.
  assert.ok(bom.metadata.properties.some((p) => p.name === 'schrodingers-cop:warning:extension-traffic'));
  assert.ok(!bom.metadata.properties.some((p) => p.name === 'schrodingers-cop:warning:extension-traffic-red'));
  assert.ok(!JSON.stringify(bom).includes(HELPER), 'the extension ID is not in the file');
  const baseline = buildBaseline(rec, { environment: 'production', roles: { main: 'https://www.example.com' } });
  assert.ok(!JSON.stringify(baseline).includes('helper.example'));
  const diff = compareRecordings(siteWithExtension({ extension: false }).rec, rec);
  assert.equal(diff.endpoints.added.length, 0);
  assert.equal(diff.resources.added, 0);

  // The list for the IT department names the extension, its endpoints and addresses, without query strings.
  const report = extensionReport(inv, rec.resources, rec.meta);
  assert.match(report.text, new RegExp(`Extension ID: ${HELPER}`));
  assert.match(report.text, /Red: https:\/\/telemetry\.helper\.example:443, rule R-KEX-CLASSICAL, 1 request/);
  assert.match(report.text, /POST https:\/\/telemetry\.helper\.example\/log\n/);
  assert.match(report.text, /Data-carrying: the requests sent a request body\./);
  assert.match(report.text, /remove the extension, or ask the IT department/);
  assert.ok(!report.text.includes('QUERY-SECRET'));
  assert.equal(extensionReport(siteWithExtension({ extension: false }).rec.inventory, [], {}), null);
});

test('extension traffic with PQ key exchange is noted and is no risk', () => {
  const { rec } = siteWithExtension({ extensionTls: {} });
  assert.equal(rec.inventory.extensions[0].verdict, 'green');
  assert.deepEqual(rec.inventory.warnings.map((w) => w.code), ['extension-traffic']);
  assert.equal(siteWithExtension({ extension: false }).rec.inventory.warnings.length, 0);
});

test('an unknown endpoint says what happened to its requests', () => {
  const page = new Page();
  page.document('https://www.example.com/');
  page.request('https://px.tracker.example/collect', { type: 'Image', fail: { errorText: 'net::ERR_BLOCKED_BY_CLIENT', blockedReason: 'other' } });
  page.request('https://sync.tracker.example/p', { type: 'Image', fail: { errorText: 'net::ERR_ABORTED', canceled: true } });
  page.request('https://sync.tracker.example/q', { type: 'Image', pending: true });
  const rec = page.recording();
  const blocked = rec.inventory.endpoints.find((e) => e.host === 'px.tracker.example');
  assert.equal(blocked.verdict, 'unknown');
  assert.deepEqual(blocked.evidenceReasons, { blocked: 1 });
  assert.deepEqual(blocked.failures, ['net::ERR_BLOCKED_BY_CLIENT, blocked: other']);
  assert.equal(explainNoEvidence(blocked.evidenceReasons, blocked.failures),
    '1 request was blocked in the browser before it was sent. The browser reported: net::ERR_BLOCKED_BY_CLIENT, blocked: other. That error usually means an ad blocker, a privacy extension or security software stopped the request.');

  const mixed = summaryOf(rec.inventory).endpoints.find((e) => e.host === 'sync.tracker.example');
  assert.deepEqual(mixed.evidenceReasons, { cancelled: 1, pending: 1 });
  assert.equal(explainNoEvidence(mixed.evidenceReasons, mixed.failures),
    '1 request was cancelled before an answer came; 1 request was still waiting for an answer when the recording stopped. The browser reported: net::ERR_ABORTED.');
  assert.equal(explainNoEvidence({}, []), '');
  assert.equal(explainNoEvidence({ 'websocket-tls-not-exposed': 2 }), '2 requests were a WebSocket, for which Chrome reports no TLS details.');

  const service = JSON.parse(cbomJson(rec)).services.find((s) => s.name === 'sync.tracker.example:443');
  assert.equal(service.properties.find((p) => p.name === 'schrodingers-cop:no-evidence-reasons').value, 'cancelled:1 pending:1');
});

test('the PDF viewer that ships inside Chrome is the browser, not another extension', () => {
  const VIEWER = 'mhjfbmdgcfjbbpaeojofohoefgiehjai';
  const page = new Page();
  page.document('https://www.example.com/');
  page.request(`chrome-extension://${VIEWER}/index.html`, { type: 'Document', initiator: { type: 'other' }, frameId: 'PDF' });
  page.request('https://www.example.com/report.pdf', { type: 'Fetch', tls: CLASSICAL, initiator: scriptInitiator(`chrome-extension://${VIEWER}/pdf_viewer_wrapper.js`) });
  const inv = buildInventory({ targetDomain: 'example.com', resources: page.resources(), certs: page.certs() });
  assert.deepEqual(inv.extensions, []);
  assert.equal(inv.warnings.some((w) => w.code.startsWith('extension-traffic')), false);
  assert.equal(inv.endpoints.find((e) => e.host === 'www.example.com').requestCount, 2, 'the document and the PDF count for the site');
  assert.equal(inv.verdict, 'red', 'a PDF fetched over a classical connection is a finding about the site');
});
