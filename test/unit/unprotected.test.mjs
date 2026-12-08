// “Unprotected now”: a word and a place within red for an endpoint that had no encryption
// or a certificate problem. It is counted as a part of the red endpoints and breaks a tie
// in the order of the list after UI-02. It is not a state and not a colour: the outcome,
// the states, the page verdict and the gate do not read it.

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  ENDPOINT_CSV_HEADER, ENDPOINT_STATES, FIX, FIXES, FIX_TEXT, RESOURCE_CSV_HEADER, SENSITIVITY_NOTICE, STATE,
  UNPROTECTED_EXPLANATION, UNPROTECTED_LABEL, UNPROTECTED_REASON, UNPROTECTED_RULES, VENDOR_ASK_HEADER, WEAK_RULE_ORDER,
  buildBaseline, cbomJson, contactPack, endpointRows, evaluateGate, fixOptionsOf, isUnprotectedNow, normalisePolicy, outcomeOf, resourceRows,
  sortEndpoints, stateRank, summaryOf, toCsv, unprotectedCountText, unprotectedCounts, unprotectedRuleOf, vendorAskList, vendorAskRows,
} from '../../extension/core/index.js';
import { CLASSICAL, Page, TLS12 } from '../helpers/cdp-fixtures.mjs';
import { cbomErrors } from '../helpers/cbom-schema.mjs';

const DOC = 'https://www.example.com/';
const CERT_ERROR = { fail: { errorText: 'net::ERR_CERT_DATE_INVALID' } };
const endpoint = (inventory, host) => inventory.endpoints.find((e) => e.host === host);

/** A page with every way of being red, and endpoints that are not red. */
function everyRed() {
  const page = new Page();
  page.document(DOC, { cookies: true });
  page.request('http://plain.example.net/a.png', { type: 'Image' });
  page.request('https://expired.example.net/a.js', { type: 'Script', ...CERT_ERROR });
  page.request('https://classical.example.net/a.js', { type: 'Script', tls: CLASSICAL });
  page.request('https://old.example.net/a.css', { type: 'Stylesheet', tls: TLS12 });
  // Inconsistent: PQ on one connection, classical on another.
  page.request('https://mixed.example.net/1', { connectionId: 71 });
  page.request('https://mixed.example.net/2', { tls: CLASSICAL, connectionId: 72 });
  // Inconsistent, and one of its requests met a certificate problem as well.
  page.request('https://mixed-expired.example.net/1', { connectionId: 81 });
  page.request('https://mixed-expired.example.net/2', { tls: CLASSICAL, connectionId: 82 });
  page.request('https://mixed-expired.example.net/3', CERT_ERROR);
  page.request('https://cached.example.net/a.png', { type: 'Image', fromDiskCache: true });
  page.request('https://green.example.net/a.js', { type: 'Script' });
  return page;
}

test('the rules that say “unprotected today” are the first two of the weakest-link order', () => {
  assert.deepEqual(UNPROTECTED_RULES, ['R-CLEARTEXT', 'R-CERT']);
  assert.deepEqual(WEAK_RULE_ORDER.slice(0, UNPROTECTED_RULES.length), UNPROTECTED_RULES);
  for (const id of UNPROTECTED_RULES) assert.match(UNPROTECTED_REASON[id], /today\.$/, `${id} says why in a sentence`);
  assert.equal(UNPROTECTED_LABEL, 'Unprotected now');
  assert.match(UNPROTECTED_EXPLANATION, /no state and no colour, and never change the outcome\.$/);
});

test('a red endpoint is unprotected now when its rules include R-CLEARTEXT or R-CERT, and is counted once, as a part of red', () => {
  const { inventory } = everyRed().recording();
  const read = Object.fromEntries(inventory.endpoints.map((e) => [e.host, [e.state, unprotectedRuleOf(e)]]));
  assert.deepEqual(read, {
    'plain.example.net': ['red', 'R-CLEARTEXT'],
    'expired.example.net': ['red', 'R-CERT'],
    'mixed-expired.example.net': ['inconsistent', 'R-CERT'],
    'classical.example.net': ['red', null],
    'old.example.net': ['red', null],
    'mixed.example.net': ['inconsistent', null],
    'cached.example.net': ['not-observed', null],
    'green.example.net': ['green', null],
    'www.example.com': ['green', null],
  });
  const { counts } = inventory;
  assert.deepEqual(counts.unprotectedNow, { 'total': 3, 'R-CLEARTEXT': 1, 'R-CERT': 2 });
  assert.deepEqual(counts.unprotectedNow, unprotectedCounts(inventory.endpoints), 'derived from the state and the rule IDs the endpoints already have');
  const red = counts.states.red + counts.states.inconsistent;
  assert.equal(red, 6);
  assert.ok(counts.unprotectedNow.total <= red, 'a part of the red count');
  assert.equal(counts.unprotectedNow.total, counts.unprotectedNow['R-CLEARTEXT'] + counts.unprotectedNow['R-CERT'], 'each endpoint under one rule');
  // The panel reads the same from the summary: the count, and the state and rule IDs of each row.
  const summary = summaryOf(inventory);
  assert.deepEqual(summary.counts.unprotectedNow, counts.unprotectedNow);
  assert.deepEqual(summary.endpoints.filter(isUnprotectedNow).map((e) => e.host).sort(), ['expired.example.net', 'mixed-expired.example.net', 'plain.example.net']);
});

test('only a red endpoint has the word: the same rule IDs on any other state say nothing', () => {
  for (const state of ENDPOINT_STATES) {
    const expected = state === STATE.RED || state === STATE.INCONSISTENT;
    for (const id of UNPROTECTED_RULES) {
      assert.equal(unprotectedRuleOf({ state, ruleIds: ['R-INTERCEPTED', id] }), expected ? id : null, `${state} with ${id}`);
      assert.equal(isUnprotectedNow({ state, ruleIds: [id] }), expected, `${state} with ${id}`);
    }
  }
  assert.equal(unprotectedRuleOf({ state: 'red', ruleIds: ['R-CERT', 'R-CLEARTEXT'] }), 'R-CLEARTEXT', 'the first of the two rules names it');
  for (const id of ['R-TLS-OLD', 'R-KEX-CLASSICAL', 'R-KEX-MIXED', 'R-AUTH-CLASSICAL', 'R-CERT-CA-KEY', 'R-CERT-EXPIRING']) {
    assert.equal(unprotectedRuleOf({ state: 'red', ruleIds: [id] }), null, `${id} is not one of the two rules`);
  }
  for (const ep of [null, undefined, {}, { state: 'red' }, { ruleIds: ['R-CERT'] }]) assert.equal(isUnprotectedNow(ep), false);
  assert.deepEqual(unprotectedCounts([]), { 'total': 0, 'R-CLEARTEXT': 0, 'R-CERT': 0 });
  assert.deepEqual(unprotectedCounts(undefined), { 'total': 0, 'R-CLEARTEXT': 0, 'R-CERT': 0 });
});

test('the order of the list: UI-02 as written, then unprotected endpoints first, then most requests', () => {
  const page = new Page();
  page.document(DOC);
  page.request('https://green.example.net/1');
  page.request('https://cached.example.net/1', { fromDiskCache: true });
  // Red and data-carrying: the classical one is busier, the cleartext one is unprotected.
  for (const n of [1, 2, 3]) page.request(`https://data-busy.example.net/${n}`, { tls: CLASSICAL, cookies: true });
  page.request('http://data-clear.example.net/1', { method: 'POST', body: true });
  // Red without data: two classical ones, two unprotected ones with fewer requests.
  for (const n of [1, 2, 3, 4]) page.request(`https://busy.example.net/${n}`, { tls: CLASSICAL });
  page.request('https://quiet.example.net/1', { tls: TLS12 });
  page.request('https://expired.example.net/1', CERT_ERROR);
  page.request('http://clear.example.net/1');
  page.request('http://clear.example.net/2');
  const { inventory } = page.recording();
  const rows = inventory.endpoints.map((e) => [e.host, e.dataCarrying, isUnprotectedNow(e), e.requestCount]);
  assert.deepEqual(rows, [
    ['data-clear.example.net', true, true, 1],
    ['data-busy.example.net', true, false, 3],
    ['clear.example.net', false, true, 2],
    ['expired.example.net', false, true, 1],
    ['busy.example.net', false, false, 4],
    ['quiet.example.net', false, false, 1],
    ['cached.example.net', false, false, 1],
    ['green.example.net', false, false, 1],
    ['www.example.com', false, false, 1],
  ]);
  // UI-02 holds as written: red first, and among red the endpoints that carried data first.
  const ranks = inventory.endpoints.map((e) => stateRank(e.state, e.dataCarrying));
  assert.deepEqual(ranks, [...ranks].sort((a, b) => a - b));
  const at = (host) => inventory.endpoints.findIndex((e) => e.host === host);
  assert.ok(at('data-busy.example.net') < at('clear.example.net'), 'an endpoint that carried data stays before an unprotected one that carried none');
  // The order is a property of the endpoints, not of the order they were seen in.
  assert.deepEqual(sortEndpoints([...inventory.endpoints].reverse()).map((e) => e.host), rows.map(([host]) => host));
});

test('the count in words has its total and says why; nothing is said when there is none', () => {
  assert.equal(unprotectedCountText({ 'total': 1, 'R-CLEARTEXT': 1, 'R-CERT': 0 }, 6), '1 of 6 unprotected now: no encryption');
  assert.equal(unprotectedCountText({ 'total': 3, 'R-CLEARTEXT': 3, 'R-CERT': 0 }, 3), '3 of 3 unprotected now: no encryption');
  assert.equal(unprotectedCountText({ 'total': 1, 'R-CLEARTEXT': 0, 'R-CERT': 1 }, 6), '1 of 6 unprotected now: a certificate problem');
  assert.equal(unprotectedCountText({ 'total': 3, 'R-CLEARTEXT': 1, 'R-CERT': 2 }, 6), '3 of 6 unprotected now: 1 without encryption · 2 with a certificate problem');
  assert.equal(unprotectedCountText({ 'total': 0, 'R-CLEARTEXT': 0, 'R-CERT': 0 }, 6), '');
  // A summary stored before the count existed has none: no line, no error.
  for (const none of [undefined, null, {}]) assert.equal(unprotectedCountText(none, 6), '');
  const { inventory } = everyRed().recording();
  assert.equal(unprotectedCountText(inventory.counts.unprotectedNow, 6), '3 of 6 unprotected now: 1 without encryption · 2 with a certificate problem');
});

test('acceptance: why an endpoint is red moves no outcome, state, colour or gate finding', () => {
  // The same page three times. The image host is red each time: classical, cleartext, certificate problem.
  const site = (image) => {
    const page = new Page();
    page.document(DOC, { cookies: true });
    page.parserScript('https://cdn.vendor.net/lib.js', DOC, { tls: { ...CLASSICAL, subjectName: 'cdn.vendor.net' } });
    image(page);
    return page.recording();
  };
  const classical = site((page) => page.request('https://img.vendor.net/a.png', { type: 'Image', tls: { ...CLASSICAL, subjectName: 'img.vendor.net' } }));
  const cleartext = site((page) => page.request('http://img.vendor.net/a.png', { type: 'Image' }));
  const certificate = site((page) => page.request('https://img.vendor.net/a.png', { type: 'Image', ...CERT_ERROR }));
  assert.deepEqual([classical, cleartext, certificate].map((rec) => rec.inventory.counts.unprotectedNow.total), [0, 1, 1]);

  const judged = (rec) => ({
    verdict: rec.inventory.verdict,
    outcome: outcomeOf(rec.inventory.counts.states),
    states: rec.inventory.counts.states,
    colours: rec.inventory.counts.endpoints,
    pageVerdict: rec.inventory.pageVerdict.verdict,
    // By host: the place in the list is the one thing the word may change.
    endpoints: rec.inventory.endpoints.map((e) => [e.host, e.state, e.verdict, e.dataCarrying]).sort(),
  });
  assert.deepEqual(judged(cleartext), judged(classical));
  assert.deepEqual(judged(certificate), judged(classical));
  assert.deepEqual(endpoint(cleartext.inventory, 'img.vendor.net').ruleIds, ['R-CLEARTEXT'], 'the rule says why, as before');
  assert.deepEqual(endpoint(certificate.inventory, 'img.vendor.net').ruleIds, ['R-CERT']);

  // The gate: a new red image host is reported alike, whatever made it red.
  const policy = normalisePolicy(undefined).policy;
  const baseline = buildBaseline(site(() => {}), { environment: 'staging' });
  const gate = (rec) => {
    const result = evaluateGate(baseline, buildBaseline(rec, { environment: 'staging', status: 'proposed' }), policy);
    return { failed: result.failed, findings: result.findings.map((f) => [f.type, f.action]).sort() };
  };
  assert.ok(gate(classical).findings.length > 0, 'the new endpoint is reported');
  assert.deepEqual(gate(cleartext), gate(classical));
  assert.deepEqual(gate(certificate), gate(classical));
  assert.ok(!JSON.stringify(buildBaseline(cleartext, { environment: 'staging' })).includes('unprotected'), 'the baseline does not hold the word');
});

test('the fix options of an unprotected endpoint start with its reason, by owner; every other endpoint keeps its options', () => {
  const REASON_FIXES = [FIX.SERVE_HTTPS, FIX.USE_HTTPS, FIX.FIX_CERTIFICATE, FIX.ASK_VENDOR_FIX_CERTIFICATE];
  for (const fix of REASON_FIXES) assert.ok(FIXES.includes(fix) && /\.$/.test(FIX_TEXT[fix]), `${fix} is in the catalogue with a sentence`);
  assert.deepEqual(FIXES.slice(0, REASON_FIXES.length), REASON_FIXES, 'first in the catalogue, as they are shown first');
  assert.match(FIX_TEXT[FIX.SERVE_HTTPS], /over https/);
  assert.match(FIX_TEXT[FIX.ASK_VENDOR_FIX_CERTIFICATE], /^Ask the vendor to serve a certificate the browser accepts/);

  const red = (extra) => ({ verdict: 'red', state: 'red', party: 'third', organisation: 'Vendor', ...extra });
  // No encryption: https first, then what there was for the key exchange.
  assert.deepEqual(fixOptionsOf(red({ party: 'first', ruleIds: ['R-CLEARTEXT'] })), [FIX.SERVE_HTTPS, FIX.ENABLE_HYBRID_KEX]);
  assert.deepEqual(fixOptionsOf(red({ pageRoles: ['passive'], ruleIds: ['R-CLEARTEXT'] })), [FIX.USE_HTTPS, FIX.ASK_VENDOR, FIX.REMOVE]);
  assert.deepEqual(fixOptionsOf(red({ pageRoles: ['receives-data'], ruleIds: ['R-CLEARTEXT'] })), [FIX.USE_HTTPS, FIX.ROUTE_FIRST_PARTY, FIX.REDUCE_PAYLOAD, FIX.ASK_VENDOR, FIX.REMOVE]);
  // A certificate problem: a certificate the browser accepts first.
  assert.deepEqual(fixOptionsOf(red({ party: 'first', ruleIds: ['R-CERT'] })), [FIX.FIX_CERTIFICATE, FIX.ENABLE_HYBRID_KEX]);
  assert.deepEqual(fixOptionsOf(red({ pageRoles: ['executes'], sri: { status: 'none' }, ruleIds: ['R-CERT'] })), [FIX.ASK_VENDOR_FIX_CERTIFICATE, FIX.PIN_SRI, FIX.SELF_HOST, FIX.REMOVE]);
  assert.deepEqual(fixOptionsOf(red({ state: 'inconsistent', pageRoles: ['passive'], ruleIds: ['R-KEX-MIXED', 'R-PQ-KEX', 'R-CERT'] })), [FIX.ASK_VENDOR_FIX_CERTIFICATE, FIX.ASK_VENDOR, FIX.REMOVE]);
  // Encrypted with a classical key exchange, or not red: as before.
  assert.deepEqual(fixOptionsOf(red({ party: 'first', ruleIds: ['R-KEX-CLASSICAL'] })), [FIX.ENABLE_HYBRID_KEX]);
  assert.deepEqual(fixOptionsOf(red({ pageRoles: ['passive'], ruleIds: ['R-TLS-OLD'] })), [FIX.ASK_VENDOR, FIX.REMOVE]);
  assert.deepEqual(fixOptionsOf({ verdict: 'unknown', state: 'intercepted', party: 'third', ruleIds: ['R-INTERCEPTED', 'R-CERT'] }), []);
  assert.deepEqual(fixOptionsOf({ verdict: 'green', state: 'green', party: 'third', ruleIds: ['R-PQ-KEX'] }), []);

  // On a recording: the unprotected endpoints lead with their reason, the others have none of the four.
  const { inventory } = everyRed().recording();
  const first = Object.fromEntries(inventory.endpoints.map((e) => [e.host, e.fixes[0] ?? null]));
  assert.equal(first['plain.example.net'], FIX.USE_HTTPS);
  assert.equal(first['expired.example.net'], FIX.ASK_VENDOR_FIX_CERTIFICATE);
  assert.equal(first['mixed-expired.example.net'], FIX.ASK_VENDOR_FIX_CERTIFICATE);
  for (const e of inventory.endpoints) {
    assert.equal(e.fixes.filter((fix) => REASON_FIXES.includes(fix)).length, isUnprotectedNow(e) ? 1 : 0, e.host);
    if (!e.fixes.length) assert.ok(e.state !== 'red' && e.state !== 'inconsistent', `${e.host} needs no fix`);
  }
  for (const f of inventory.findings) for (const fix of f.fixes) assert.ok(FIXES.includes(fix), `${f.id}: ${fix}`);
});

test('the exports say which red endpoints are unprotected: a last CSV column, a CBOM property, the vendor ask list and the contact pack', () => {
  const rec = everyRed().recording();
  const expected = {
    'plain.example.net': 'R-CLEARTEXT',
    'expired.example.net': 'R-CERT',
    'mixed-expired.example.net': 'R-CERT',
    'classical.example.net': '',
    'old.example.net': '',
    'mixed.example.net': '',
    'cached.example.net': '',
    'green.example.net': '',
    'www.example.com': '',
  };

  // CSV: one column, placed last, in both files. The state and colour columns say what they said.
  for (const header of [ENDPOINT_CSV_HEADER, RESOURCE_CSV_HEADER]) {
    assert.equal(header.at(-1), 'unprotected_now', 'last, so no column before it moves');
    assert.equal(header.filter((name) => name === 'unprotected_now').length, 1);
  }
  const table = endpointRows(rec);
  const at = (name) => table.header.indexOf(name);
  assert.deepEqual(Object.fromEntries(table.rows.map((r) => [r[at('host')], r[at('unprotected_now')]])), expected);
  for (const r of table.rows) {
    const ep = endpoint(rec.inventory, r[at('host')]);
    assert.deepEqual([r[at('endpoint_state')], r[at('endpoint_verdict')], r[at('rule_ids')]], [ep.state, ep.verdict, ep.ruleIds.join(' ')]);
    assert.equal(r.length, table.header.length);
  }
  const requests = resourceRows(rec);
  for (const r of requests.rows) {
    assert.equal(r.length, requests.header.length);
    assert.equal(r.at(-1), expected[r[requests.header.indexOf('host')]], `every request of ${r[requests.header.indexOf('host')]} says what its endpoint says`);
  }
  assert.ok(toCsv(table.header, table.rows).includes(SENSITIVITY_NOTICE), 'the export says it is sensitive');

  // CBOM: a property on the services that are unprotected, and their number among the red ones.
  const bom = JSON.parse(cbomJson(rec, { fullUrls: false }));
  assert.deepEqual(cbomErrors(bom), []);
  const valueOf = (properties, name) => properties.find((p) => p.name === `schrodingers-cop:${name}`)?.value;
  const services = Object.fromEntries(bom.services.map((s) => [s.name.replace(/:\d+$/, ''), valueOf(s.properties, 'unprotected-now') ?? '']));
  assert.deepEqual(services, expected);
  for (const s of bom.services) assert.equal(valueOf(s.properties, 'state'), endpoint(rec.inventory, s.name.replace(/:\d+$/, '')).state, 'the state is the state');
  const text = JSON.stringify(bom);
  assert.ok(text.includes('{"name":"schrodingers-cop:endpoints-red-unprotected-now","value":"3"}'));
  assert.ok(text.includes(SENSITIVITY_NOTICE));

  // Vendor ask list: the column comes last, and the fix options start with the reason.
  assert.equal(VENDOR_ASK_HEADER.at(-1), 'unprotected_now');
  const asked = Object.fromEntries(vendorAskList(rec.inventory).flatMap((g) => g.endpoints.map((e) => [e.host, [e.unprotected, e.fixes[0]]])));
  assert.deepEqual(asked['plain.example.net'], ['R-CLEARTEXT', FIX.USE_HTTPS]);
  assert.deepEqual(asked['expired.example.net'], ['R-CERT', FIX.ASK_VENDOR_FIX_CERTIFICATE]);
  assert.equal(asked['classical.example.net'][0], '');
  const rows = vendorAskRows(rec.inventory, SENSITIVITY_NOTICE);
  const col = (name) => VENDOR_ASK_HEADER.indexOf(name);
  assert.deepEqual(Object.fromEntries(rows.map((r) => [r[col('host')], r[col('unprotected_now')]])),
    Object.fromEntries(Object.entries(expected).filter(([host]) => host in asked)));
  for (const r of rows) assert.equal(r.length, VENDOR_ASK_HEADER.length);
  assert.ok(toCsv(VENDOR_ASK_HEADER, rows).includes(SENSITIVITY_NOTICE));

  // Contact pack: what to ask for first is the reason; the key exchange comes after it.
  const pack = (host) => contactPack(rec.inventory, endpoint(rec.inventory, host).key, rec.meta);
  const plain = pack('plain.example.net');
  assert.equal(plain.subject, 'No encryption on plain.example.net');
  assert.match(plain.text, /\nUnprotected now: No encryption: the address is http or ws, so nothing protects what this endpoint carries today\.\n/);
  assert.match(plain.text, /\nRequest: serve this endpoint over https, or wss for a WebSocket\. Over http or ws nothing is encrypted today\.\nRequest: then enable a hybrid post-quantum key exchange group for TLS 1\.3 on this endpoint\.\n/);
  assert.match(plain.text, / {2}- Load it by an https address/);
  const expired = pack('expired.example.net');
  assert.equal(expired.subject, 'Certificate problem on expired.example.net');
  assert.match(expired.text, /\nUnprotected now: Certificate problem: /);
  assert.match(expired.text, /\nRequest: serve a certificate the browser accepts: valid today, issued for this host name, from a CA the browser trusts, with its full chain\.\nRequest: then enable a hybrid/);
  const classical = pack('classical.example.net');
  assert.equal(classical.subject, 'Post-quantum key exchange not negotiated on classical.example.net');
  assert.doesNotMatch(classical.text, /Unprotected now|then enable|over https|certificate the browser accepts/);
  assert.match(classical.text, /\nRequest: enable a hybrid post-quantum key exchange group for TLS 1\.3 on this endpoint\.\n/);
});
