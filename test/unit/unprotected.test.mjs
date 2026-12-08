// “Unprotected now”: a word and a place within red for an endpoint that had no encryption
// or a certificate problem. It is counted as a part of the red endpoints and breaks a tie
// in the order of the list after UI-02. It is not a state and not a colour: the outcome,
// the states, the page verdict and the gate do not read it.

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  ENDPOINT_STATES, STATE, UNPROTECTED_EXPLANATION, UNPROTECTED_LABEL, UNPROTECTED_REASON, UNPROTECTED_RULES, WEAK_RULE_ORDER,
  buildBaseline, evaluateGate, isUnprotectedNow, normalisePolicy, outcomeOf, sortEndpoints, stateRank, summaryOf,
  unprotectedCountText, unprotectedCounts, unprotectedRuleOf,
} from '../../extension/core/index.js';
import { CLASSICAL, Page, TLS12 } from '../helpers/cdp-fixtures.mjs';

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
