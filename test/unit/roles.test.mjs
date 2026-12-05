// Unit tests of work package 2 of the improvement brief: roles, data facts and data tiers
// (section 3.2), where a request was made, and Subresource Integrity per element.
// The last tests are the explicit ones the brief asks for: no header value, cookie value,
// body or full query string reaches storage or an export.

import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';

import {
  CaptureSession, DEFAULT_TIER_THRESHOLDS, ENDPOINT_CSV_HEADER, FORBIDDEN_METHOD_PATTERNS, FRAME, OBSERVER_BINDING, OBSERVER_GLOBAL,
  OBSERVER_WORLD, ProtocolError, RECORDING_SCHEMA, RESOURCE_CSV_HEADER, ROLE, ROLES, SRI, TIER, TIERS, TRANSPORT, assembleRecording, buildGateBundle,
  cbomJson, contactPack, countQueryParams, createGuard, createMeta, dataFactsOf, dataTierOf, endpointCsv, endpointDetail, endpointRows, exportNative,
  extensionReport, hasRoleFacts, higherTier, importNative, integrityObserverSource, integrityObserverStopSource, inventoryOptions, isPinnable,
  normaliseTierThresholds, readIntegrityMessage, readIntegrityPayload, requestRole, resourceCsv, resourceRows, roleRank, runsCode, sortRoles, sriOf,
  summaryOf, toPlaywright, transportOf,
} from '../../extension/core/index.js';
import { CLASSICAL, Page, T0, sampleSite, scriptInitiator } from '../helpers/cdp-fixtures.mjs';
import { cbomErrors } from '../helpers/cbom-schema.mjs';
import { sampleJourney } from '../helpers/journey-fixture.mjs';

const DOC = 'https://www.example.com/';
const PAY = 'https://pay.checkout.net/form';
const endpoint = (inventory, host) => inventory.endpoints.find((e) => e.host === host);
const column = (table, name) => table.header.indexOf(name);
const total = (object, keys) => keys.reduce((n, key) => n + (object[key] ?? 0), 0);

/** A page with one host per role, and a frame of another origin that takes a payment. */
function rolesSite(options = {}) {
  const page = new Page(options);
  page.document(DOC, { cookies: true });
  page.parserScript('https://scripts.vendor.net/lib.js', DOC, { tls: CLASSICAL });
  page.request('https://collect.metrics.net/hit', { type: 'Ping', method: 'POST', body: true, initiator: scriptInitiator('https://scripts.vendor.net/lib.js'), tls: CLASSICAL });
  page.request('https://img.photos.net/a.png', { type: 'Image', tls: CLASSICAL });
  page.request('https://fonts.typehost.net/a.woff2', { type: 'Font' });
  page.frame('FRAME-PAY', PAY);
  page.request('https://pay.checkout.net/pay.js', { type: 'Script', frameId: 'FRAME-PAY', documentURL: PAY });
  page.request('https://api.checkout.net/charge', { type: 'Fetch', method: 'POST', body: true, auth: true, frameId: 'FRAME-PAY', documentURL: PAY });
  return page;
}

// ---- acceptance: roles -----------------------------------------------------------------

test('every endpoint has at least one role, and so has every request that reached an endpoint', () => {
  for (const page of [sampleSite(), rolesSite()]) {
    page.request('data:text/plain,hi');
    const rec = page.recording();
    const { inventory } = rec;
    assert.ok(inventory.endpoints.length >= 3);
    for (const ep of inventory.endpoints) {
      assert.ok(Array.isArray(ep.pageRoles) && ep.pageRoles.length >= 1, `${ep.host} has a role`);
      assert.ok(ep.pageRoles.every((role) => ROLES.includes(role)));
      assert.deepEqual(ep.pageRoles, sortRoles(ep.pageRoles), 'in rank order, without repeats');
      assert.ok(TIERS.includes(ep.dataTier), `${ep.host} has a data tier`);
      assert.equal(total(ep.tierCounts, TIERS), ep.requestCount, 'every request of the endpoint has one tier');
      assert.ok(total(ep.roleCounts, ROLES) >= ep.requestCount, 'and at least one role');
      // “Passive” is a role of an endpoint only when it is the only one.
      for (const role of ROLES) assert.equal(ep.pageRoles.includes(role), ep.roleCounts[role] > 0 && (role !== 'passive' || ep.pageRoles.length === 1), `${ep.host} ${role}`);
    }
    let withEndpoint = 0;
    for (const r of rec.resources) {
      const info = inventory.resourceInfo[r.id];
      if (r.endpoint) {
        withEndpoint += 1;
        assert.ok(info.r.length >= 1 && info.r.every((role) => ROLES.includes(role)), `${r.url} has a role`);
        assert.ok(TIERS.includes(info.t));
      } else {
        assert.equal(info?.r, undefined, 'an address that is not a network request reaches no endpoint and has no role');
      }
    }
    assert.ok(withEndpoint >= 6);

    const c = inventory.counts.roles;
    assert.equal(c.recorded, true);
    assert.equal(c.notRecorded, 0);
    assert.equal(c.total, inventory.endpoints.length);
    assert.equal(total(c, ROLES), c.total, 'each endpoint is counted once, under the role that ranks first');
    const red = inventory.counts.redRoles;
    assert.equal(red.total, inventory.endpoints.filter((e) => e.verdict === 'red').length);
    assert.equal(total(red, ROLES), red.total);
    assert.equal(total(inventory.counts.dataTiers, TIERS), inventory.endpoints.length);
  }
});

test('a host that serves a script and a host that only receives beacons get different roles', () => {
  const rec = rolesSite().recording();
  const { inventory } = rec;
  const roles = Object.fromEntries(inventory.endpoints.map((e) => [e.host, e.pageRoles]));
  assert.deepEqual(roles, {
    'www.example.com': ['executes', 'receives-data'],
    'scripts.vendor.net': ['executes'],
    'collect.metrics.net': ['receives-data'],
    'img.photos.net': ['passive'],
    'fonts.typehost.net': ['passive'],
    'pay.checkout.net': ['frames'],
    'api.checkout.net': ['frames'],
  });
  assert.notDeepEqual(roles['scripts.vendor.net'], roles['collect.metrics.net']);

  const tiers = Object.fromEntries(inventory.endpoints.map((e) => [e.host, e.dataTier]));
  assert.deepEqual(tiers, {
    'www.example.com': 'high', // cookies to the first party
    'scripts.vendor.net': 'none',
    'collect.metrics.net': 'medium', // a body to a third party
    'img.photos.net': 'none',
    'fonts.typehost.net': 'none',
    'pay.checkout.net': 'none',
    'api.checkout.net': 'high', // an Authorization header: the tier is worked out inside a frame too
  });

  assert.deepEqual(inventory.counts.roles, { recorded: true, 'executes': 2, 'receives-data': 1, 'frames': 2, 'passive': 2, notRecorded: 0, total: 7 });
  // Red: the three classical third parties, one of each kind.
  assert.deepEqual(inventory.counts.redRoles, { 'executes': 1, 'receives-data': 1, 'frames': 0, 'passive': 1, notRecorded: 0, total: 3 });
  assert.deepEqual(inventory.counts.dataTiers, { high: 2, medium: 1, low: 0, none: 4 });

  // A role never changes a colour (brief, section 5: nothing here is a verdict).
  assert.equal(endpoint(inventory, 'scripts.vendor.net').verdict, 'red');
  assert.equal(endpoint(inventory, 'pay.checkout.net').verdict, 'green');

  // What the panel list and the expanded row get.
  const summary = summaryOf(inventory);
  const listed = summary.endpoints.find((e) => e.host === 'collect.metrics.net');
  assert.deepEqual(listed.pageRoles, ['receives-data']);
  assert.equal(listed.dataTier, 'medium');
  const detail = endpointDetail(inventory, rec.resources, endpoint(inventory, 'collect.metrics.net').key);
  assert.deepEqual(detail.resources[0].roles, ['receives-data']);
  assert.equal(detail.resources[0].tier, 'medium');
  assert.deepEqual(detail.resources[0].dataFacts, { hasBody: true, bodyBytes: null, hasCookieHeader: false, hasAuthorizationHeader: false, queryParamCount: 0, method: 'POST', transport: 'beacon' });
});

// ---- transport, tier and role of one request ---------------------------------------------

test('the transport follows from the resource type, the method and what started the request', () => {
  const script = { type: 'script' };
  const cases = [
    [{ type: 'Fetch' }, TRANSPORT.FETCH],
    [{ type: 'XHR' }, TRANSPORT.XHR],
    [{ type: 'Ping', initiator: script }, TRANSPORT.BEACON],
    [{ type: 'Ping', initiator: { type: 'other' } }, TRANSPORT.PING],
    [{ type: 'Ping' }, TRANSPORT.PING],
    [{ type: 'WebSocket' }, TRANSPORT.WEBSOCKET],
    [{ type: 'EventSource' }, TRANSPORT.EVENTSOURCE],
    [{ type: 'WebTransport' }, TRANSPORT.WEBTRANSPORT],
    [{ type: 'Document', method: 'POST' }, TRANSPORT.FORM],
    [{ type: 'Document', method: 'post' }, TRANSPORT.FORM],
    [{ type: 'Document', method: 'GET' }, TRANSPORT.NAVIGATION],
    [{ type: 'Document' }, TRANSPORT.NAVIGATION],
    [{ type: 'Other', method: 'OPTIONS', initiator: { type: 'preflight' } }, TRANSPORT.PREFLIGHT],
    [{ type: 'Fetch', initiator: { type: 'preflight' } }, TRANSPORT.PREFLIGHT],
    [{ type: 'Preflight' }, TRANSPORT.PREFLIGHT],
    [{ type: 'Image' }, TRANSPORT.SUBRESOURCE],
    [{ type: 'Script' }, TRANSPORT.SUBRESOURCE],
    [{ type: 'Stylesheet' }, TRANSPORT.SUBRESOURCE],
    [{ type: 'Font' }, TRANSPORT.SUBRESOURCE],
    [{ type: 'Other' }, TRANSPORT.SUBRESOURCE],
    [{}, TRANSPORT.SUBRESOURCE],
    [null, TRANSPORT.SUBRESOURCE],
  ];
  for (const [resource, expected] of cases) assert.equal(transportOf(resource), expected, JSON.stringify(resource));
  // The seven transports the brief names are all there.
  for (const name of ['fetch', 'xhr', 'beacon', 'ping', 'websocket', 'form', 'navigation']) assert.ok(Object.values(TRANSPORT).includes(name), name);
});

test('the data tier follows the brief: high, medium, low, with the query thresholds of the settings', () => {
  const req = (o = {}) => ({
    type: o.type ?? 'Fetch', method: o.method ?? 'GET', initiator: o.initiator ?? { type: 'script' },
    sens: { cookies: Boolean(o.cookies), auth: Boolean(o.auth), body: Boolean(o.body) },
    facts: { bodyBytes: o.bodyBytes ?? null, queryParamCount: o.query === undefined ? 0 : o.query },
    frame: 'top',
  });
  const cases = [
    // high: an Authorization header, a form submission, or cookies sent to a first-party endpoint
    [req({ auth: true }), 'third', TIER.HIGH],
    [req({ auth: true }), 'first', TIER.HIGH],
    [req({ type: 'Document', method: 'POST' }), 'third', TIER.HIGH],
    [req({ type: 'Document', method: 'POST', body: true }), 'first', TIER.HIGH],
    [req({ cookies: true }), 'first', TIER.HIGH],
    [req({ type: 'Image', cookies: true }), 'first', TIER.HIGH],
    // medium: a body, or cookies sent to a third party
    [req({ cookies: true }), 'third', TIER.MEDIUM],
    [req({ body: true, method: 'POST' }), 'third', TIER.MEDIUM],
    [req({ body: true, method: 'POST' }), 'first', TIER.MEDIUM],
    [req({ type: 'Ping', body: true, method: 'POST' }), 'third', TIER.MEDIUM],
    [req({ cookies: true, query: 5 }), 'third', TIER.MEDIUM],
    // low: query parameters only. One is enough on a request a script sends data with.
    [req({ query: 1 }), 'third', TIER.LOW],
    [req({ type: 'XHR', query: 1 }), 'first', TIER.LOW],
    [req({ type: 'Ping', query: 2 }), 'third', TIER.LOW],
    [req({ type: 'EventSource', query: 1 }), 'third', TIER.LOW],
    // Every other request only from three: a version or a size on an image address is not data.
    [req({ type: 'Image', query: 2 }), 'third', TIER.NONE],
    [req({ type: 'Image', query: 3 }), 'third', TIER.LOW],
    [req({ type: 'Script', query: 1 }), 'third', TIER.NONE],
    [req({ type: 'Script', query: 3 }), 'third', TIER.LOW],
    [req({ type: 'Document', query: 2 }), 'first', TIER.NONE],
    [req({ type: 'Document', query: 3 }), 'first', TIER.LOW],
    [req({ type: 'Other', method: 'OPTIONS', initiator: { type: 'preflight' }, query: 2 }), 'third', TIER.NONE],
    // none
    [req(), 'third', TIER.NONE],
    [req({ type: 'EventSource' }), 'third', TIER.NONE],
    [req({ type: 'Image' }), 'first', TIER.NONE],
    [req({ query: null }), 'third', TIER.NONE],
    // An open channel: its messages are not observed, so it is never “no data”.
    [req({ type: 'WebSocket' }), 'third', TIER.LOW],
    [req({ type: 'WebTransport', method: 'CONNECT' }), 'first', TIER.LOW],
    [req({ type: 'WebSocket', cookies: true }), 'first', TIER.HIGH],
    [req({ type: 'WebSocket', cookies: true }), 'third', TIER.MEDIUM],
  ];
  for (const [resource, party, expected] of cases) assert.equal(dataTierOf(resource, party), expected, `${JSON.stringify(resource)} to a ${party} party`);

  // The thresholds are settings. 0 switches a group off; a channel still counts.
  const off = { lowQueryParamsData: 0, lowQueryParamsOther: 0 };
  assert.equal(dataTierOf(req({ query: 9 }), 'third', off), TIER.NONE);
  assert.equal(dataTierOf(req({ type: 'Image', query: 9 }), 'third', off), TIER.NONE);
  assert.equal(dataTierOf(req({ type: 'WebSocket' }), 'third', off), TIER.LOW);
  assert.equal(dataTierOf(req({ cookies: true }), 'third', off), TIER.MEDIUM, 'the thresholds only move the line between low and none');
  const strict = { lowQueryParamsData: 4, lowQueryParamsOther: 1 };
  assert.equal(dataTierOf(req({ query: 3 }), 'third', strict), TIER.NONE);
  assert.equal(dataTierOf(req({ query: 4 }), 'third', strict), TIER.LOW);
  assert.equal(dataTierOf(req({ type: 'Image', query: 1 }), 'third', strict), TIER.LOW);

  assert.deepEqual(DEFAULT_TIER_THRESHOLDS, { lowQueryParamsData: 1, lowQueryParamsOther: 3 });
  assert.deepEqual(normaliseTierThresholds(undefined), { lowQueryParamsData: 1, lowQueryParamsOther: 3 });
  assert.deepEqual(normaliseTierThresholds({ lowQueryParamsData: 0, lowQueryParamsOther: 1000 }), { lowQueryParamsData: 0, lowQueryParamsOther: 1000 });
  assert.deepEqual(normaliseTierThresholds({ lowQueryParamsData: -1, lowQueryParamsOther: 1001 }), { lowQueryParamsData: 1, lowQueryParamsOther: 3 });
  assert.deepEqual(normaliseTierThresholds({ lowQueryParamsData: 2.5, lowQueryParamsOther: '2' }), { lowQueryParamsData: 1, lowQueryParamsOther: 3 });
  assert.deepEqual(normaliseTierThresholds({ lowQueryParamsData: 2, extra: 'x' }), { lowQueryParamsData: 2, lowQueryParamsOther: 3 });

  assert.equal(higherTier('low', 'high'), 'high');
  assert.equal(higherTier('medium', 'none'), 'medium');
  assert.equal(higherTier('none', 'none'), 'none');
  assert.equal(higherTier('nonsense', 'low'), 'low');
});

test('the role follows from the resource type, the frame and the data tier', () => {
  const req = (o = {}) => ({
    type: o.type ?? 'Image', method: o.method ?? 'GET', initiator: { type: 'other' },
    sens: { cookies: Boolean(o.cookies), auth: Boolean(o.auth), body: Boolean(o.body) },
    facts: { bodyBytes: null, queryParamCount: o.query ?? 0 },
    frame: o.frame ?? 'top',
  });
  const role = (resource, party = 'third') => requestRole(resource, party);

  // executes: a script or a document in the page, or in a frame or worker of its origin
  assert.deepEqual(role(req({ type: 'Script' })), { role: 'executes', roles: ['executes'], tier: 'none' });
  assert.deepEqual(role(req({ type: 'Script', frame: 'same-origin' })).roles, ['executes']);
  assert.deepEqual(role(req({ type: 'Document' }), 'first').roles, ['executes'], 'the top-level document is the page itself');
  assert.deepEqual(role(req({ type: 'Document', frame: 'same-origin' }), 'first').roles, ['executes']);
  // receives-data: any data tier above none
  assert.deepEqual(role(req({ type: 'Ping', method: 'POST', body: true })), { role: 'receives-data', roles: ['receives-data'], tier: 'medium' });
  assert.deepEqual(role(req({ type: 'Image', query: 3 })).roles, ['receives-data'], 'a tracking pixel');
  assert.deepEqual(role(req({ type: 'WebSocket' })).roles, ['receives-data']);
  // both: a script fetched with cookies runs code and carried data
  assert.deepEqual(role(req({ type: 'Script', cookies: true }), 'first'), { role: 'executes', roles: ['executes', 'receives-data'], tier: 'high' });
  assert.deepEqual(role(req({ type: 'Document', method: 'POST' }), 'first').roles, ['executes', 'receives-data']);
  // passive: everything else
  for (const type of ['Image', 'Font', 'Media', 'Stylesheet', 'Manifest', 'Other', 'Fetch', 'XHR', 'EventSource']) {
    assert.deepEqual(role(req({ type })), { role: 'passive', roles: ['passive'], tier: 'none' }, type);
  }
  // frames: everything in a frame of another origin, whatever it is. The tier is still worked out.
  for (const type of ['Document', 'Script', 'Image', 'Fetch', 'WebSocket']) assert.deepEqual(role(req({ type, frame: 'cross-origin' })).roles, ['frames'], type);
  assert.deepEqual(role(req({ type: 'Document', method: 'POST', frame: 'cross-origin', body: true })), { role: 'frames', roles: ['frames'], tier: 'high' });
  assert.deepEqual(role(req({ type: 'Fetch', frame: 'cross-origin', cookies: true })), { role: 'frames', roles: ['frames'], tier: 'medium' });

  assert.equal(runsCode({ type: 'Script' }), true);
  assert.equal(runsCode({ type: 'Document' }), true);
  assert.equal(runsCode({ type: 'Stylesheet' }), false);
  assert.equal(runsCode(null), false);

  assert.deepEqual(ROLES, ['executes', 'receives-data', 'frames', 'passive']);
  assert.deepEqual(sortRoles(['passive', 'receives-data', 'executes', 'receives-data']), ['executes', 'receives-data', 'passive']);
  assert.equal(roleRank(['passive', 'frames']), 2);
  assert.equal(roleRank(['executes']), 0);
  assert.equal(roleRank([]), ROLES.length);
  assert.equal(roleRank(null), ROLES.length);

  assert.equal(hasRoleFacts(req()), true);
  assert.equal(hasRoleFacts({ type: 'Image', sens: { cookies: false, auth: false, body: false } }), false, 'a record of an earlier schema');
  assert.equal(hasRoleFacts({ facts: { queryParamCount: 0 } }), false);
  assert.equal(hasRoleFacts(null), false);
});

// ---- data facts at capture ---------------------------------------------------------------

test('of a query string only the number of parameters is kept', () => {
  const cases = [
    ['https://a.example/b', 0],
    ['https://a.example/b?', 0],
    ['https://a.example/b?x', 1],
    ['https://a.example/b?x=1', 1],
    ['https://a.example/b?x=1&y=2&z', 3],
    ['https://a.example/b?&&x=1&&', 1],
    ['https://a.example/b?x=1#y=2&z=3', 1],
    ['https://a.example/b#frag?x=1&y=2', 0],
    ['http://a.example/b?x=1&y=2', 2],
    ['wss://a.example/ws?ticket=1', 1],
    ['ws://a.example/ws?a=1&b=2', 2],
    ['data:text/html,<a href="?x=1&y=2">', 0],
    ['blob:https://a.example/uuid?x=1', 0],
    ['about:blank?x=1', 0],
    ['', 0],
    [null, 0],
    [42, 0],
  ];
  for (const [url, expected] of cases) assert.equal(countQueryParams(url), expected, String(url));
  assert.equal(countQueryParams(`https://a.example/?${'x=1&'.repeat(20_000)}`), 9999, 'capped');

  const page = new Page();
  page.document(DOC);
  const r = page.request('https://api.example.com/search?q=shoes&page=2&token=abc#top', { type: 'Fetch' });
  assert.deepEqual(r.facts, { bodyBytes: null, queryParamCount: 3 });
  assert.equal(r.url, 'https://api.example.com/search');
});

test('of a request body only the size is kept, as the Content-Length header gives it', () => {
  const page = new Page();
  page.document(DOC);
  // The header arrives with the extra-info event, as Chrome sends it.
  const beacon = page.request('https://collect.metrics.net/hit', { type: 'Ping', method: 'POST', body: true, extraHeaders: { 'Content-Length': '12' } });
  assert.deepEqual(beacon.facts, { bodyBytes: 12, queryParamCount: 0 });
  assert.equal(beacon.sens.body, true);
  // Or with the request itself.
  const form = page.request('https://www.example.com/order', { type: 'Document', method: 'POST', body: true, requestHeaders: { 'content-length': '36' }, frameId: 'OTHER-FRAME' });
  assert.equal(form.facts.bodyBytes, 36);
  // The extra-info event can come first.
  page.event('Network.requestWillBeSentExtraInfo', { requestId: 'EARLY', associatedCookies: [], headers: { 'content-length': '7' } });
  const early = page.request('https://api.example.com/save', { requestId: 'EARLY', type: 'Fetch', method: 'POST', body: true });
  assert.equal(early.facts.bodyBytes, 7);
  // No header, no size; a header that is not a plain number is ignored.
  assert.equal(page.request('https://api.example.com/a', { type: 'Fetch', method: 'POST', body: true }).facts.bodyBytes, null);
  for (const value of ['abc', '-1', '1e3', '12 ', ' 12', '1'.repeat(16), '', '12, 12', '0x10']) {
    const r = page.request('https://api.example.com/b', { type: 'Fetch', method: 'POST', body: true, extraHeaders: { 'Content-Length': value } });
    const expected = value.trim() === '12' ? 12 : null;
    assert.equal(r.facts.bodyBytes, expected, JSON.stringify(value));
  }
  assert.equal(page.request('https://api.example.com/c', { type: 'Fetch', method: 'POST', extraHeaders: { 'Content-Length': '0' } }).facts.bodyBytes, 0);

  // Each redirect hop has its own facts.
  page.request('https://api.example.com/old?a=1&b=2', { requestId: 'HOPS', type: 'Fetch', pending: true });
  const second = page.request('https://api.example.com/new', { requestId: 'HOPS', type: 'Fetch', redirectResponse: page.response('https://api.example.com/old', { status: 302 }) });
  const first = page.resources().find((r) => r.requestId === 'HOPS' && r.hop === 0);
  assert.equal(first.facts.queryParamCount, 2);
  assert.equal(second.facts.queryParamCount, 0);

  const facts = dataFactsOf(beacon);
  assert.deepEqual(Object.keys(facts), ['hasBody', 'bodyBytes', 'hasCookieHeader', 'hasAuthorizationHeader', 'queryParamCount', 'method', 'transport'], 'the facts of section 3.2, under their names');
  assert.deepEqual(facts, { hasBody: true, bodyBytes: 12, hasCookieHeader: false, hasAuthorizationHeader: false, queryParamCount: 0, method: 'POST', transport: 'ping' });
  // A record of an earlier schema has the three yes/no facts and nothing else.
  assert.deepEqual(dataFactsOf({ type: 'Fetch', method: 'POST', sens: { cookies: true, auth: false, body: true } }), { hasBody: true, bodyBytes: null, hasCookieHeader: true, hasAuthorizationHeader: false, queryParamCount: null, method: 'POST', transport: 'fetch' });
});

// ---- where a request was made ---------------------------------------------------------------

test('a request is made in the top-level document, in a frame of its origin, or in a frame of another origin', () => {
  const page = new Page();
  const top = page.document(DOC);
  assert.equal(top.frame, FRAME.TOP);
  assert.equal(top.documentUrl, DOC);
  assert.equal(top.loaderId, 'L1');
  assert.equal(page.request('https://cdn.vendor.net/a.js', { type: 'Script' }).frame, FRAME.TOP);

  // A frame of another origin in the same process: its document and what it loads.
  const payDoc = page.frame('F-PAY', 'https://pay.checkout.net/form?order=1');
  assert.equal(payDoc.frame, FRAME.CROSS_ORIGIN, 'the document of a frame is judged by its own address');
  assert.equal(payDoc.documentUrl, 'https://pay.checkout.net/form', 'kept without its query string');
  assert.equal(page.request('https://pay.checkout.net/pay.js', { type: 'Script', frameId: 'F-PAY' }).frame, FRAME.CROSS_ORIGIN);
  assert.equal(page.request('https://www.example.com/logo.png', { type: 'Image', frameId: 'F-PAY' }).frame, FRAME.CROSS_ORIGIN, 'by the frame that asked, not by where the request went');

  // A frame of the same origin.
  assert.equal(page.frame('F-SAME', 'https://www.example.com/widget').frame, FRAME.SAME_ORIGIN);
  assert.equal(page.request('https://cdn.vendor.net/b.js', { type: 'Script', frameId: 'F-SAME' }).frame, FRAME.SAME_ORIGIN);
  // Same site, other origin: a subdomain, a port or a scheme is another origin.
  assert.equal(page.frame('F-SUB', 'https://shop.example.com/embed').frame, FRAME.CROSS_ORIGIN);
  assert.equal(page.frame('F-PORT', 'https://www.example.com:8443/embed').frame, FRAME.CROSS_ORIGIN);

  // A frame without an address of its own has the origin of its parent.
  page.frame('F-SRCDOC', 'about:srcdoc', { securityOrigin: 'https://www.example.com' });
  assert.equal(page.request('https://cdn.vendor.net/c.js', { type: 'Script', frameId: 'F-SRCDOC', documentURL: 'about:srcdoc' }).frame, FRAME.SAME_ORIGIN);
  page.frame('F-BLANK', 'about:blank');
  assert.equal(page.request('https://cdn.vendor.net/d.js', { type: 'Script', frameId: 'F-BLANK', documentURL: 'about:blank' }).frame, FRAME.SAME_ORIGIN);
  page.frame('F-NESTED', 'about:srcdoc', { parentId: 'F-PAY' });
  assert.equal(page.request('https://cdn.vendor.net/e.js', { type: 'Script', frameId: 'F-NESTED', documentURL: 'about:srcdoc' }).frame, FRAME.CROSS_ORIGIN, 'inside a frame of another origin');
  page.frame('F-DATA', 'data:text/html,<p>hi</p>');
  assert.equal(page.request('https://cdn.vendor.net/f.js', { type: 'Script', frameId: 'F-DATA', documentURL: 'data:text/html,<p>hi</p>' }).frame, FRAME.CROSS_ORIGIN, 'a data: document has an origin of its own');

  // A sandboxed frame is kept apart whatever its address says. The browser says so when the document commits.
  page.capture.takeDirty();
  const sandboxed = page.frame('F-SANDBOX', 'https://www.example.com/untrusted', { sandboxed: true });
  assert.equal(sandboxed.frame, FRAME.CROSS_ORIGIN);
  assert.ok(page.capture.takeDirty().resources.includes(sandboxed), 'the corrected record is written again');
  assert.equal(page.request('https://cdn.vendor.net/g.js', { type: 'Script', frameId: 'F-SANDBOX' }).frame, FRAME.CROSS_ORIGIN);
  assert.equal(page.capture.frames.get('F-SANDBOX').origin, null);

  // A frame nobody announced: the document the request names decides; what is not known counts with the page.
  assert.equal(page.request('https://cdn.vendor.net/h.js', { type: 'Script', frameId: 'F-UNKNOWN', documentURL: 'https://ads.vendor.net/slot' }).frame, FRAME.CROSS_ORIGIN);
  assert.equal(page.request('https://cdn.vendor.net/i.js', { type: 'Script', frameId: 'F-UNKNOWN', documentURL: 'https://www.example.com/other' }).frame, FRAME.SAME_ORIGIN);
  assert.equal(page.request('https://cdn.vendor.net/j.js', { type: 'Script', frameId: 'F-UNKNOWN', documentURL: '' }).frame, FRAME.SAME_ORIGIN);

  // Only one of three words is stored about it.
  for (const r of page.resources()) assert.ok(Object.values(FRAME).includes(r.frame), r.url);
});

test('a frame in a process of its own, a worker, a preflight and a WebSocket are placed too', () => {
  const page = new Page();
  page.document(DOC);

  // A frame in a process of its own has a session of its own.
  page.capture.registerSession('S-CHAT', { type: 'iframe', url: '', parent: '' });
  assert.equal(page.request('https://embed.chat.net/early.js', { type: 'Script', session: 'S-CHAT', frameId: null }).frame, FRAME.CROSS_ORIGIN, 'before its document is known');
  page.event('Page.frameNavigated', { frame: { id: 'F-CHAT', parentId: 'FRAME-MAIN', url: 'https://embed.chat.net/widget', loaderId: 'LC', securityOrigin: 'https://embed.chat.net' } }, 'S-CHAT');
  assert.equal(page.request('https://embed.chat.net/config.json', { type: 'Fetch', session: 'S-CHAT', frameId: 'F-CHAT' }).frame, FRAME.CROSS_ORIGIN);
  page.event('Network.webSocketCreated', { requestId: 'WS-CHAT', url: 'wss://socket.chat.net/live', initiator: { type: 'script' } }, 'S-CHAT');
  assert.equal(page.capture.current('WS-CHAT').frame, FRAME.CROSS_ORIGIN, 'a WebSocket names no frame and is placed with its session');
  // The same, for a frame of the page's own origin that the browser put in another process.
  page.capture.registerSession('S-OWN', { type: 'iframe', url: '', parent: '' });
  page.event('Page.frameNavigated', { frame: { id: 'F-OWN', parentId: 'FRAME-MAIN', url: 'https://www.example.com/embed', loaderId: 'LO', securityOrigin: 'https://www.example.com' } }, 'S-OWN');
  page.event('Network.webSocketCreated', { requestId: 'WS-OWN', url: 'wss://api.example.com/live', initiator: { type: 'script' } }, 'S-OWN');
  assert.equal(page.capture.current('WS-OWN').frame, FRAME.SAME_ORIGIN);

  // Workers have the origin of their script.
  const worker = (id, info) => { page.capture.registerSession(id, info); return page.request(`https://api.example.com/from-${id}`, { type: 'Fetch', session: id, frameId: null }).frame; };
  assert.equal(worker('S-W1', { type: 'worker', url: 'https://www.example.com/worker.js?build=7', parent: '' }), FRAME.SAME_ORIGIN);
  assert.equal(worker('S-W2', { type: 'shared_worker', url: 'https://www.example.com/shared.js', parent: '' }), FRAME.SAME_ORIGIN);
  assert.equal(worker('S-W3', { type: 'service_worker', url: 'https://www.example.com/sw.js', parent: '' }), FRAME.SAME_ORIGIN);
  assert.equal(worker('S-W4', { type: 'worker', url: 'blob:https://www.example.com/0b0e3c1e-4d5f-4a6b-8c7d-9e0f1a2b3c4d', parent: '' }), FRAME.SAME_ORIGIN, 'a worker from a blob has the origin that made the blob');
  assert.equal(worker('S-W5', { type: 'worker', url: 'https://embed.chat.net/worker.js', parent: 'S-CHAT' }), FRAME.CROSS_ORIGIN, 'a worker of a frame of another origin');
  assert.equal(worker('S-W6', { type: 'worker', url: 'blob:https://embed.chat.net/1c1f4d2f-5e6a-4b7c-9d8e-0f1a2b3c4d5e', parent: 'S-CHAT' }), FRAME.CROSS_ORIGIN);
  assert.equal(worker('S-W7', { type: 'worker', url: 'data:text/javascript,postMessage(1)', parent: '' }), FRAME.SAME_ORIGIN, 'a worker without an origin of its own counts with what started it');
  assert.equal(worker('S-W8', { type: 'worker', url: 'data:text/javascript,postMessage(1)', parent: 'S-CHAT' }), FRAME.CROSS_ORIGIN);
  // A worker request that names a frame is still judged by the worker.
  assert.equal(page.request('https://api.example.com/w', { type: 'Fetch', session: 'S-W5', frameId: 'FRAME-MAIN' }).frame, FRAME.CROSS_ORIGIN);
  // The script of a worker is requested by the page, and Chrome reports it as a script: it runs code.
  const workerScript = page.request('https://www.example.com/worker.js?build=7', { type: 'Script', documentURL: 'https://www.example.com/worker.js?build=7' });
  assert.deepEqual(requestRole(workerScript, 'first').roles, ['executes']);

  // A CORS preflight names no frame. It belongs where the request it clears was made.
  page.frame('F-PAY', PAY);
  const charge = page.request('https://api.checkout.net/charge', { requestId: 'CHARGE', type: 'Fetch', method: 'POST', body: true, frameId: 'F-PAY', documentURL: PAY });
  const preflight = page.request('https://api.checkout.net/charge', { type: 'Other', method: 'OPTIONS', frameId: null, documentURL: 'https://api.checkout.net/charge', initiator: { type: 'preflight', requestId: 'CHARGE' } });
  assert.equal(charge.frame, FRAME.CROSS_ORIGIN);
  assert.equal(preflight.frame, FRAME.CROSS_ORIGIN);
  assert.equal(transportOf(preflight), TRANSPORT.PREFLIGHT);
  assert.deepEqual(requestRole(preflight, 'third').roles, ['frames']);
  const topFetch = page.request('https://api.partner.net/v1', { requestId: 'TOPFETCH', type: 'Fetch', method: 'POST', body: true });
  const topPreflight = page.request('https://api.partner.net/v1', { type: 'Other', method: 'OPTIONS', frameId: null, documentURL: 'https://api.partner.net/v1', initiator: { type: 'preflight', requestId: 'TOPFETCH' } });
  assert.equal(topFetch.frame, FRAME.TOP);
  assert.equal(topPreflight.frame, FRAME.TOP);
  assert.deepEqual(requestRole(topPreflight, 'third'), { role: 'passive', roles: ['passive'], tier: 'none' }, 'the preflight itself carries nothing');

  // A WebSocket of the page.
  page.event('Network.webSocketCreated', { requestId: 'WS-TOP', url: 'wss://api.example.com/ws?ticket=1', initiator: scriptInitiator('https://www.example.com/app.js') });
  const ws = page.capture.current('WS-TOP');
  assert.equal(ws.frame, FRAME.TOP);
  assert.deepEqual(ws.facts, { bodyBytes: null, queryParamCount: 1 });
  assert.deepEqual(requestRole(ws, 'first'), { role: 'receives-data', roles: ['receives-data'], tier: 'low' });
  page.event('Network.webSocketWillSendHandshakeRequest', { requestId: 'WS-TOP', request: { headers: { Cookie: 'sid=1' } } });
  assert.equal(requestRole(ws, 'first').tier, 'high', 'cookies on the handshake, to the first party');
});

test('after a restart of the background worker the frames are known again', () => {
  const page = new Page();
  page.document(DOC);
  page.frame('F-PAY', PAY);
  page.frame('F-SANDBOX', 'https://www.example.com/untrusted', { sandboxed: true });
  const state = JSON.parse(JSON.stringify({ frames: [...page.capture.frames.entries()], mainFrameId: page.capture.mainFrameId, resources: page.resources() }));

  const again = new CaptureSession({ startedAt: T0 });
  again.restore(state);
  const request = (requestId, url, frameId) => {
    again.handle('', 'Network.requestWillBeSent', { requestId, loaderId: 'L1', documentURL: DOC, request: { url, method: 'GET', headers: {} }, timestamp: 1, wallTime: T0 / 1000, initiator: { type: 'other' }, type: 'Script', frameId });
    return again.current(requestId);
  };
  assert.equal(request('A1', 'https://cdn.vendor.net/a.js', 'FRAME-MAIN').frame, FRAME.TOP);
  assert.equal(request('A2', 'https://cdn.vendor.net/b.js', 'F-PAY').frame, FRAME.CROSS_ORIGIN);
  assert.equal(request('A3', 'https://cdn.vendor.net/c.js', 'F-SANDBOX').frame, FRAME.CROSS_ORIGIN, 'the opaque origin of a sandboxed frame survives');
});

// ---- Subresource Integrity ---------------------------------------------------------------

test('a script or stylesheet is pinned when the element that loaded it has an integrity attribute', () => {
  const page = new Page();
  page.document(DOC);
  const lib = 'https://cdn.vendor.net/lib.js';

  // The element is seen first, the request follows.
  assert.equal(page.capture.noteIntegrity([{ element: 'script', url: lib, pinned: true }]), false, 'no request record changed yet');
  const first = page.parserScript(lib, DOC);
  assert.equal(first.sri, true);

  // The request is seen first, the element follows.
  const css = page.request('https://cdn.vendor.net/site.css?v=3', { type: 'Stylesheet' });
  assert.equal(css.sri, null, 'nothing known yet');
  page.capture.takeDirty();
  assert.equal(page.capture.noteIntegrity([{ element: 'stylesheet', url: 'https://cdn.vendor.net/site.css', pinned: true }]), true);
  assert.equal(css.sri, true);
  assert.deepEqual(page.capture.takeDirty().resources, [css], 'the record is written again');
  assert.equal(page.capture.noteIntegrity([{ element: 'stylesheet', url: 'https://cdn.vendor.net/site.css', pinned: true }]), false, 'a repeat changes nothing');

  // An element without the attribute.
  const plain = page.parserScript('https://cdn.vendor.net/plain.js', DOC);
  page.capture.noteIntegrity([{ element: 'script', url: 'https://cdn.vendor.net/plain.js', pinned: false }]);
  assert.equal(plain.sri, false);

  // One element without the attribute is enough to load an address unchecked, in either order.
  assert.equal(page.capture.noteIntegrity([{ element: 'script', url: lib, pinned: false }]), true);
  assert.equal(first.sri, false);
  page.capture.noteIntegrity([{ element: 'script', url: lib, pinned: true }]);
  assert.equal(first.sri, false, 'and a pinned one after it does not undo that');
  assert.equal(page.parserScript(lib, DOC).sri, false);

  // The address is matched without its query string, which is never kept.
  page.capture.noteIntegrity([{ element: 'script', url: 'https://cdn.vendor.net/versioned.js?v=INTEGRITY-QUERY#frag', pinned: true }]);
  assert.equal(page.parserScript('https://cdn.vendor.net/versioned.js?v=2', DOC).sri, true);
  assert.ok(![...page.capture.integrity.keys()].join(' ').includes('INTEGRITY-QUERY'));

  // Only scripts and stylesheets: an image at a pinned address is not covered.
  page.capture.noteIntegrity([{ element: 'script', url: 'https://cdn.vendor.net/odd', pinned: true }]);
  assert.equal(page.request('https://cdn.vendor.net/odd', { type: 'Image' }).sri, null);
  // A script nobody reported an element for (a module import, importScripts, a worker script).
  assert.equal(page.request('https://cdn.vendor.net/module.js', { type: 'Script' }).sri, null);

  // A redirect: the browser checks the hash against the body that arrives in the end, so every hop is covered.
  page.capture.noteIntegrity([{ element: 'script', url: 'https://cdn.vendor.net/moved.js', pinned: true }]);
  page.request('https://cdn.vendor.net/moved.js', { requestId: 'MOVED', type: 'Script', pending: true });
  const landed = page.request('https://mirror.vendor.net/moved-here.js', { requestId: 'MOVED', type: 'Script', redirectResponse: page.response('https://cdn.vendor.net/moved.js', { status: 302 }) });
  assert.equal(landed.sri, true);
  assert.equal(page.resources().find((r) => r.requestId === 'MOVED' && r.hop === 0).sri, true);
  page.capture.noteIntegrity([{ element: 'script', url: 'https://cdn.vendor.net/moved.js', pinned: false }]);
  assert.equal(landed.sri, false, 'and both follow when the element turns out not to be pinned');

  // Garbage is ignored.
  assert.equal(page.capture.noteIntegrity(null), false);
  assert.equal(page.capture.noteIntegrity([null, {}, { url: '' }, { url: 42 }]), false);

  // After a restart of the background worker the facts are rebuilt from the stored records.
  const again = new CaptureSession({ startedAt: T0 });
  again.restore({ resources: JSON.parse(JSON.stringify(page.resources())) });
  assert.equal(again.integrity.get('https://cdn.vendor.net/site.css'), true);
  assert.equal(again.integrity.get(lib), false);
  assert.equal(again.integrity.get('https://cdn.vendor.net/moved.js'), false, 'a redirect hop is filed under the address its element named');
  assert.equal(again.integrity.has('https://mirror.vendor.net/moved-here.js'), false);
  assert.equal(again.noteIntegrity([{ element: 'stylesheet', url: 'https://cdn.vendor.net/site.css', pinned: false }]), true);
  assert.equal([...again.resources.values()].find((r) => r.url === 'https://cdn.vendor.net/site.css').sri, false);

  // The number of addresses remembered is bounded.
  const many = new CaptureSession({ startedAt: T0 });
  many.noteIntegrity(Array.from({ length: 10_050 }, (_, i) => ({ element: 'script', url: `https://cdn.vendor.net/${i}.js`, pinned: true })));
  assert.equal(many.integrity.size, 10_000);
});

test('integrity rolls up per endpoint: all, some, none, n/a', () => {
  const script = (sri) => ({ type: 'Script', sri });
  const style = (sri) => ({ type: 'Stylesheet', sri });
  assert.deepEqual(sriOf([script(true), style(true)]), { status: 'all', scripts: { pinned: 1, total: 1 }, stylesheets: { pinned: 1, total: 1 } });
  assert.deepEqual(sriOf([script(true), script(false), style(null)]), { status: 'some', scripts: { pinned: 1, total: 2 }, stylesheets: { pinned: 0, total: 1 } });
  assert.equal(sriOf([script(false), script(null)]).status, SRI.NONE, 'no element seen counts as not pinned');
  assert.equal(sriOf([{ type: 'Image', sri: null }, { type: 'Fetch', sri: true }]).status, SRI.NA);
  assert.equal(sriOf([]).status, SRI.NA);
  assert.equal(sriOf([script('yes')]).status, SRI.NONE, 'only true counts');
  assert.equal(isPinnable({ type: 'Script' }), true);
  assert.equal(isPinnable({ type: 'Stylesheet' }), true);
  assert.equal(isPinnable({ type: 'Font' }), false);

  const build = () => {
    const page = new Page();
    page.document(DOC);
    page.parserScript('https://pinned.vendor.net/a.js', DOC);
    page.request('https://pinned.vendor.net/a.css', { type: 'Stylesheet' });
    page.parserScript('https://mixed.vendor.net/a.js', DOC);
    page.parserScript('https://mixed.vendor.net/b.js', DOC);
    page.parserScript('https://open.vendor.net/a.js', DOC);
    page.request('https://img.vendor.net/a.png', { type: 'Image' });
    page.capture.noteIntegrity([
      { element: 'script', url: 'https://pinned.vendor.net/a.js', pinned: true },
      { element: 'stylesheet', url: 'https://pinned.vendor.net/a.css', pinned: true },
      { element: 'script', url: 'https://mixed.vendor.net/a.js', pinned: true },
      { element: 'script', url: 'https://mixed.vendor.net/b.js', pinned: false },
    ]);
    return page;
  };
  const observed = build().recording('example.com', { integrityObserved: true });
  assert.deepEqual(observed.meta.capture, { cacheDisabled: true, sri: true, csp: false });
  const status = Object.fromEntries(observed.inventory.endpoints.map((e) => [e.host, e.sri.status]));
  assert.deepEqual(status, { 'www.example.com': 'n/a', 'pinned.vendor.net': 'all', 'mixed.vendor.net': 'some', 'open.vendor.net': 'none', 'img.vendor.net': 'n/a' });
  assert.deepEqual(endpoint(observed.inventory, 'mixed.vendor.net').sri, { status: 'some', scripts: { pinned: 1, total: 2 }, stylesheets: { pinned: 0, total: 0 } });
  assert.equal(observed.inventory.integrityObserved, true);
  assert.equal(summaryOf(observed.inventory).endpoints.find((e) => e.host === 'pinned.vendor.net').sri.status, 'all');
  // Integrity never changes a colour (brief, non-goals).
  assert.deepEqual(observed.inventory.endpoints.map((e) => e.verdict), build().recording().inventory.endpoints.map((e) => e.verdict));

  // Without the observer nothing is known, and nothing is claimed.
  const unobserved = build().recording();
  assert.equal(unobserved.meta.capture.sri, false);
  assert.equal(unobserved.inventory.integrityObserved, false);
  for (const ep of unobserved.inventory.endpoints) assert.equal(ep.sri, null, ep.host);
});

// ---- the integrity observer ---------------------------------------------------------------

test('a message of the integrity observer is checked field by field', () => {
  const ok = { kind: 'integrity', items: [['s', 'https://cdn.vendor.net/a.js', 1], ['l', 'https://cdn.vendor.net/a.css', 0], ['s', 'http://cdn.vendor.net/b.js', true]] };
  assert.deepEqual(readIntegrityMessage(ok), [
    { element: 'script', url: 'https://cdn.vendor.net/a.js', pinned: true },
    { element: 'stylesheet', url: 'https://cdn.vendor.net/a.css', pinned: false },
    { element: 'script', url: 'http://cdn.vendor.net/b.js', pinned: true },
  ]);
  assert.deepEqual(readIntegrityPayload(JSON.stringify(ok)), readIntegrityMessage(ok));

  for (const bad of [null, undefined, 'text', 42, [], {}, { kind: 'step', items: ok.items }, { kind: 'integrity' }, { kind: 'integrity', items: 'x' }, { kind: 'integrity', items: {} }]) {
    assert.deepEqual(readIntegrityMessage(bad), [], JSON.stringify(bad));
  }
  const items = [
    null, 'x', [], ['s'], ['s', 'https://a.example/x.js'], // too short
    ['x', 'https://a.example/x.js', 1], // not a script or a stylesheet
    ['s', 42, 1], ['s', '', 1],
    ['s', 'javascript:alert(1)', 1], ['s', 'data:text/javascript,1', 1], ['s', 'file:///etc/passwd', 1], ['s', '//a.example/x.js', 1], ['l', 'chrome-extension://abc/x.css', 1],
    ['s', `https://a.example/${'x'.repeat(2048)}`, 1], // too long
  ];
  assert.deepEqual(readIntegrityMessage({ kind: 'integrity', items }), []);
  // Anything but 1 or true is “not pinned”.
  for (const value of [0, false, null, 'yes', '1', 2, {}]) assert.equal(readIntegrityMessage({ kind: 'integrity', items: [['s', 'https://a.example/x.js', value]] })[0].pinned, false, JSON.stringify(value));
  // At most 200 items of one message are read.
  const flood = { kind: 'integrity', items: Array.from({ length: 500 }, (_, i) => ['s', `https://a.example/${i}.js`, 1]) };
  assert.equal(readIntegrityMessage(flood).length, 200);

  for (const text of ['', 'not json', '{', 'null', '[]', '{"kind":"integrity"}', undefined, null]) assert.deepEqual(readIntegrityPayload(text), [], String(text));
  // A text longer than the limit is cut, and what is cut does not parse.
  const long = JSON.stringify({ kind: 'integrity', items: Array.from({ length: 150 }, (_, i) => ['s', `https://a.example/${String(i).padStart(4, '0')}${'x'.repeat(1500)}.js`, 1]) });
  assert.ok(long.length > 200_000);
  assert.deepEqual(readIntegrityPayload(long), []);
  assert.equal(readIntegrityMessage(JSON.parse(long)).length, 150, 'the same items in a text of ordinary length are read');
});

/** A document small enough to run the observer source against, without a browser. */
function fakeDocument(bindingName, { failingBinding = false } = {}) {
  const sent = [];
  const timers = [];
  const listeners = [];
  const observers = [];
  const element = (localName, attrs = {}, children = []) => ({
    nodeType: 1,
    localName,
    attrs: { ...attrs },
    children,
    // The properties resolve to an absolute address in a browser; the fixtures give one.
    get src() { return this.attrs.src ?? ''; },
    get href() { return this.attrs.href ?? ''; },
    get rel() { return this.attrs.rel ?? ''; },
    // What a real element also has, and the observer must never read.
    textContent: 'ELEMENT-TEXT-MARK',
    outerHTML: '<script nonce="NONCE-MARK">ELEMENT-TEXT-MARK</script>',
    nonce: 'NONCE-MARK',
    getAttribute(name) { return Object.hasOwn(this.attrs, name) ? this.attrs[name] : null; },
    get firstElementChild() { return this.children[0] ?? null; },
    querySelectorAll() {
      const out = [];
      const walk = (node) => {
        for (const child of node.children) {
          if ((child.localName === 'script' && child.attrs.src) || (child.localName === 'link' && child.attrs.href)) out.push(child);
          walk(child);
        }
      };
      walk(this);
      return out;
    },
  });
  const root = element('html');
  const sandbox = {
    document: { documentElement: root },
    MutationObserver: class {
      constructor(callback) { this.callback = callback; this.connected = false; observers.push(this); }
      observe(target, options) { this.connected = true; this.target = target; this.options = options; }
      disconnect() { this.connected = false; }
    },
    setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; },
    clearTimeout: () => {},
    addEventListener: (type, fn) => { listeners.push({ type, fn }); },
    removeEventListener: (type, fn) => { const i = listeners.findIndex((l) => l.type === type && l.fn === fn); if (i !== -1) listeners.splice(i, 1); },
    [bindingName]: (text) => { if (failingBinding) throw new Error('binding gone'); sent.push(text); },
  };
  const context = vm.createContext(sandbox);
  return {
    sent, timers, listeners, observers, element, root, context, sandbox,
    run: (source) => vm.runInContext(source, context),
    /** Run the timers that are waiting, as the 80 ms passing would. */
    tick() { for (const t of timers.splice(0)) t.fn(); },
    mutate(records) { for (const o of observers) if (o.connected) o.callback(records); },
    items() { return sent.flatMap((text) => JSON.parse(text).items); },
  };
}

test('the integrity observer reports the kind of element, its address without query string, and yes or no', () => {
  const dom = fakeDocument('__binding');
  const { element } = dom;
  const sha = 'sha384-HASH-MARK-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC';
  dom.root.children.push(element('head', {}, [
    element('script', { src: 'https://cdn.vendor.net/pinned.js?v=VERSION-MARK#FRAGMENT-MARK', integrity: sha, crossorigin: 'anonymous' }),
    element('script', { src: 'https://cdn.vendor.net/open.js' }),
    element('script', {}), // inline: no address, nothing to report
    element('script', { src: 'data:text/javascript,INLINE-DATA-MARK' }),
    element('link', { rel: 'stylesheet', href: 'https://cdn.vendor.net/site.css', integrity: 'sha256-AAAA sha512-BBBB' }),
    element('link', { rel: 'STYLESHEET alternate', href: 'https://cdn.vendor.net/alt.css' }),
    element('link', { rel: 'preload', href: 'https://cdn.vendor.net/preloaded.css', integrity: sha }),
    element('link', { rel: 'icon', href: 'https://cdn.vendor.net/icon.png' }),
    element('script', { src: 'https://cdn.vendor.net/md5.js', integrity: 'md5-AAAA' }), // not a hash the browser checks
    element('script', { src: 'https://cdn.vendor.net/empty.js', integrity: '' }),
  ]));

  const source = integrityObserverSource('__binding');
  dom.run(source);
  assert.equal(dom.sent.length, 0, 'reports are batched');
  assert.equal(dom.timers.length, 1);
  assert.equal(dom.timers[0].ms, 80);
  dom.tick();
  assert.equal(dom.sent.length, 1);
  assert.deepEqual(JSON.parse(dom.sent[0]), {
    kind: 'integrity',
    items: [
      ['s', 'https://cdn.vendor.net/pinned.js', 1],
      ['s', 'https://cdn.vendor.net/open.js', 0],
      ['l', 'https://cdn.vendor.net/site.css', 1],
      ['l', 'https://cdn.vendor.net/alt.css', 0],
      ['s', 'https://cdn.vendor.net/md5.js', 0],
      ['s', 'https://cdn.vendor.net/empty.js', 0],
    ],
  });
  assert.equal(readIntegrityPayload(dom.sent[0]).length, 6, 'and the extension reads exactly that');

  // What the observer watches: elements added and four attributes, nothing else.
  assert.equal(dom.observers.length, 1);
  assert.deepEqual(JSON.parse(JSON.stringify(dom.observers[0].options)), { childList: true, subtree: true, attributes: true, attributeFilter: ['src', 'href', 'integrity', 'rel', 'content', 'http-equiv'] });

  // An element a script inserts after load, on its own or inside something else.
  const late = element('script', { src: 'https://cdn.vendor.net/late.js?cb=LATE-QUERY-MARK', integrity: sha });
  const nested = element('div', {}, [element('section', {}, [element('script', { src: 'https://cdn.vendor.net/nested.js' }), element('link', { rel: 'stylesheet', href: 'https://cdn.vendor.net/nested.css' })])]);
  dom.mutate([{ type: 'childList', addedNodes: [late, { nodeType: 3 }, nested] }]);
  dom.tick();
  assert.deepEqual(JSON.parse(dom.sent[1]).items, [['s', 'https://cdn.vendor.net/late.js', 1], ['s', 'https://cdn.vendor.net/nested.js', 0], ['l', 'https://cdn.vendor.net/nested.css', 0]]);

  // An attribute that changes is reported again; one that does not is not.
  delete late.attrs.integrity;
  dom.mutate([{ type: 'attributes', target: late }]);
  dom.mutate([{ type: 'attributes', target: late }]);
  dom.mutate([{ type: 'attributes', target: nested }]);
  dom.tick();
  assert.deepEqual(JSON.parse(dom.sent[2]).items, [['s', 'https://cdn.vendor.net/late.js', 0]]);
  dom.mutate([{ type: 'attributes', target: late }]);
  dom.tick();
  assert.equal(dom.sent.length, 3);

  // Forty items go out at once, without waiting.
  dom.mutate([{ type: 'childList', addedNodes: Array.from({ length: 45 }, (_, i) => element('script', { src: `https://cdn.vendor.net/many-${i}.js` })) }]);
  assert.equal(dom.sent.length, 4);
  assert.equal(JSON.parse(dom.sent[3]).items.length, 40);
  // What is still waiting goes out when the document is left.
  assert.deepEqual(dom.listeners.map((l) => l.type), ['pagehide']);
  dom.listeners[0].fn();
  assert.equal(JSON.parse(dom.sent[4]).items.length, 5);

  // Nothing but tag, address and 0 or 1 ever leaves the page.
  const everything = dom.sent.join('\n');
  for (const mark of ['HASH-MARK', 'VERSION-MARK', 'FRAGMENT-MARK', 'LATE-QUERY-MARK', 'INLINE-DATA-MARK', 'NONCE-MARK', 'ELEMENT-TEXT-MARK', 'anonymous', 'preloaded', 'icon.png', 'sha256', 'sha384', '?', '#']) {
    assert.ok(!everything.includes(mark), `${mark} was reported`);
  }
  for (const item of dom.items()) {
    assert.equal(item.length, 3);
    assert.ok(item[0] === 's' || item[0] === 'l');
    assert.ok(item[1].startsWith('https://cdn.vendor.net/'));
    assert.ok(item[2] === 0 || item[2] === 1);
  }

  // Installed twice, it runs once.
  dom.run(source);
  assert.equal(dom.observers.length, 1);
  assert.equal(typeof dom.sandbox[OBSERVER_GLOBAL].stop, 'function');

  // The stop text disconnects it and removes its listener; nothing is reported after that.
  dom.run(integrityObserverStopSource());
  assert.equal(dom.observers[0].connected, false);
  assert.deepEqual(dom.listeners, []);
  dom.observers[0].callback([{ type: 'childList', addedNodes: [element('script', { src: 'https://cdn.vendor.net/after-stop.js' })] }]);
  dom.tick();
  assert.equal(dom.sent.length, 5);
  dom.run(integrityObserverStopSource()); // and a second stop is harmless

  // The source makes no request, reads no storage and evaluates nothing.
  for (const banned of ['fetch(', 'XMLHttpRequest', 'sendBeacon', 'WebSocket', 'EventSource', 'localStorage', 'sessionStorage', 'indexedDB', 'document.cookie', 'eval(', 'Function(', 'innerHTML', 'outerHTML', 'textContent', 'innerText', '.value', 'postMessage']) {
    assert.ok(!source.includes(banned), `the observer source contains ${banned}`);
  }
  assert.ok(source.length < 4000, 'small enough to read in one sitting');
});

test('the integrity observer stops when its binding is gone, and does nothing in a page without one', () => {
  const broken = fakeDocument('__binding', { failingBinding: true });
  broken.root.children.push(broken.element('script', { src: 'https://cdn.vendor.net/a.js' }));
  broken.run(integrityObserverSource('__binding'));
  broken.tick();
  assert.equal(broken.observers[0].connected, false);
  assert.deepEqual(broken.listeners, []);

  // The binding is named by the caller; another name is never called.
  const other = fakeDocument('__somethingElse');
  other.root.children.push(other.element('script', { src: 'https://cdn.vendor.net/a.js' }));
  other.run(integrityObserverSource('__binding'));
  other.tick();
  assert.deepEqual(other.sent, []);

  // A document where the observer cannot start (no MutationObserver, no document) is left alone.
  const bare = vm.createContext({ setTimeout() { return 0; }, clearTimeout() {}, removeEventListener() {} });
  vm.runInContext(integrityObserverSource('__binding'), bare);
  vm.runInContext(integrityObserverStopSource(), bare);
  vm.runInContext(integrityObserverStopSource(), vm.createContext({}));
});

// ---- the protocol guard ---------------------------------------------------------------------

test('the gate runner can install the bundled integrity observer and nothing else (SEC-03)', () => {
  const source = integrityObserverSource(OBSERVER_BINDING);
  const stop = integrityObserverStopSource();
  const guard = createGuard('gate', { worldName: OBSERVER_WORLD, bindingName: OBSERVER_BINDING, observerSource: source, observerStopSource: stop });
  assert.deepEqual(guard.command('Runtime.enable', { anything: 1 }), {});
  assert.deepEqual(guard.command('Runtime.addBinding', { name: 'other', executionContextId: 1 }), { name: OBSERVER_BINDING, executionContextName: OBSERVER_WORLD });
  assert.deepEqual(guard.command('Page.addScriptToEvaluateOnNewDocument', { source, worldName: 'main', includeCommandLineAPI: true }), { source, worldName: OBSERVER_WORLD, runImmediately: true });
  assert.deepEqual(guard.command('Page.addScriptToEvaluateOnNewDocument', { source: stop }), { source: stop, worldName: OBSERVER_WORLD, runImmediately: true });
  for (const other of ['alert(1)', `${source} alert(1)`, '', undefined, 42, 'RECORDER']) {
    assert.throws(() => guard.command('Page.addScriptToEvaluateOnNewDocument', { source: other }), /Only the bundled/, String(other));
  }
  assert.equal(guard.event('Runtime.bindingCalled', { name: OBSERVER_BINDING, payload: '{}' }), true);
  assert.equal(guard.event('Runtime.bindingCalled', { name: 'somethingElse', payload: '{}' }), false);
  assert.equal(guard.event('Runtime.consoleAPICalled', {}), false);
  assert.equal(guard.event('Runtime.executionContextCreated', {}), false);
  for (const method of ['Runtime.evaluate', 'Runtime.callFunctionOn', 'Page.navigate', 'Page.reload', 'Input.dispatchKeyEvent', 'DOM.getAttributes', 'DOM.getOuterHTML', 'Network.getResponseBody', 'Network.getCookies', 'Fetch.enable']) {
    assert.throws(() => guard.command(method, {}), ProtocolError, method);
  }
  for (const method of guard.methods) for (const pattern of FORBIDDEN_METHOD_PATTERNS) assert.ok(!pattern.test(method), `${method} is on the gate allowlist`);

  // Without the observer source the gate profile installs nothing and hears no binding.
  for (const options of [undefined, {}, { worldName: OBSERVER_WORLD, bindingName: OBSERVER_BINDING }, { observerSource: source }, { bindingName: OBSERVER_BINDING, observerSource: source }, { recorderSource: 'RECORDER', recorderStopSource: 'STOP', worldName: 'w', bindingName: 'b' }]) {
    const bare = createGuard('gate', options);
    assert.throws(() => bare.command('Runtime.enable', {}), ProtocolError, JSON.stringify(options));
    assert.throws(() => bare.command('Runtime.addBinding', {}), ProtocolError);
    assert.throws(() => bare.command('Page.addScriptToEvaluateOnNewDocument', { source }), ProtocolError);
    assert.throws(() => bare.command('Page.addScriptToEvaluateOnNewDocument', { source: 'RECORDER' }), ProtocolError);
    assert.equal(bare.event('Runtime.bindingCalled', { name: options?.bindingName ?? OBSERVER_BINDING }), false);
  }

  // The recorded tab installs the journey recorder and the observer, in one world, on one binding.
  const capture = createGuard('capture', { recorderSource: 'RECORDER', recorderStopSource: 'RECORDER-STOP', observerSource: source, observerStopSource: stop, worldName: 'scc', bindingName: 'sccStep' });
  for (const bundled of ['RECORDER', 'RECORDER-STOP', source, stop]) {
    assert.deepEqual(capture.command('Page.addScriptToEvaluateOnNewDocument', { source: bundled }), { source: bundled, worldName: 'scc', runImmediately: true });
  }
  assert.throws(() => capture.command('Page.addScriptToEvaluateOnNewDocument', { source: 'alert(1)' }), /Only the bundled/);
});

// ---- older recordings and files ---------------------------------------------------------------

/** The recording as schema 2 stored it: no role facts on the requests, no thresholds, no integrity. */
function asSchema2(rec) {
  const { tiers, ...meta } = rec.meta;
  return {
    meta: { ...meta, schema: 2, capture: { cacheDisabled: true } },
    resources: rec.resources.map(({ frame, facts, sri, documentUrl, loaderId, ...old }) => structuredClone(old)),
    certs: structuredClone(rec.certs),
    steps: [],
    events: [],
  };
}

test('a recording made before roles existed shows “not recorded”, and nothing stored is rewritten', () => {
  const stored = asSchema2(rolesSite().recording());
  const before = JSON.stringify(stored);
  const opened = assembleRecording(stored);
  assert.equal(JSON.stringify(stored), before, 'opening changes nothing that is stored');
  const { inventory } = opened;
  for (const ep of inventory.endpoints) {
    assert.equal(ep.pageRoles, null, ep.host);
    assert.equal(ep.roleCounts, null);
    assert.equal(ep.dataTier, null);
    assert.equal(ep.sri, null);
  }
  assert.deepEqual(inventory.counts.roles, { recorded: false, 'executes': 0, 'receives-data': 0, 'frames': 0, 'passive': 0, notRecorded: 7, total: 7 });
  assert.equal(inventory.counts.redRoles.notRecorded, 3);
  assert.deepEqual(inventory.counts.dataTiers, { high: 0, medium: 0, low: 0, none: 0 });
  assert.equal(inventory.integrityObserved, false);
  // What that schema did capture is still shown.
  assert.equal(endpoint(inventory, 'collect.metrics.net').dataCarrying, true);
  assert.equal(endpoint(inventory, 'img.photos.net').dataCarrying, false);
  assert.deepEqual(inventoryOptions(stored.meta), { targetDomain: 'example.com', excursionHosts: [], ruleSet: stored.meta.ruleSet, preflight: null, tiers: null, integrityObserved: false, cspObserved: false, atMs: stored.meta.stoppedAtMs ?? stored.meta.startedAtMs, roleFacts: false });

  // The schema decides what a recording can show, also when its records hold more than
  // its schema knew: nothing is derived for it that it did not record as such.
  const full = rolesSite().recording();
  const hybrid = assembleRecording({ meta: { ...full.meta, schema: 2 }, resources: full.resources, certs: full.certs, steps: [], events: [] });
  assert.equal(hybrid.inventory.counts.roles.recorded, false);
  assert.ok(hybrid.inventory.endpoints.every((ep) => ep.pageRoles === null && ep.dataTier === null));
  assert.equal(inventoryOptions(full.meta).roleFacts, true);

  // Exports of it leave the new cells empty rather than guess.
  const endpoints = endpointRows(opened);
  for (const row of endpoints.rows) {
    assert.equal(row[column(endpoints, 'page_roles')], '');
    assert.equal(row[column(endpoints, 'data_tier')], '');
    assert.equal(row[column(endpoints, 'sri')], '');
    assert.equal(String(row[column(endpoints, 'schema')]), '2');
  }
  const resources = resourceRows(opened);
  for (const row of resources.rows) {
    assert.equal(row[column(resources, 'request_roles')], '');
    assert.equal(row[column(resources, 'request_data_tier')], '');
    assert.equal(row[column(resources, 'frame')], '');
    assert.equal(row[column(resources, 'query_param_count')], '');
    assert.equal(row[column(resources, 'body_bytes')], '');
    assert.equal(row[column(resources, 'integrity')], '');
  }
  const bom = JSON.parse(cbomJson(opened));
  assert.deepEqual(cbomErrors(bom), []);
  for (const service of bom.services) {
    const names = service.properties.map((p) => p.name);
    assert.ok(!names.includes('schrodingers-cop:page-roles') && !names.includes('schrodingers-cop:data-tier') && !names.includes('schrodingers-cop:sri'), service.name);
  }
  assert.equal(opened.resources.length, stored.resources.length);
});

test('exports carry roles, data tier, data facts and integrity; the recording file brings them back', () => {
  const page = rolesSite();
  page.request('https://scripts.vendor.net/track.js?a=1&b=2&c=3', { type: 'Script', tls: CLASSICAL, extraHeaders: { 'Content-Length': '0' } });
  page.request('https://scripts.vendor.net/site.css', { type: 'Stylesheet', tls: CLASSICAL });
  page.capture.noteIntegrity([{ element: 'script', url: 'https://scripts.vendor.net/lib.js', pinned: true }, { element: 'stylesheet', url: 'https://scripts.vendor.net/site.css', pinned: true }]);
  const rec = page.recording('example.com', { integrityObserved: true, tiers: { lowQueryParamsData: 2, lowQueryParamsOther: 3 } });
  assert.deepEqual(rec.meta.tiers, { lowQueryParamsData: 2, lowQueryParamsOther: 3 });
  assert.equal(rec.meta.schema, RECORDING_SCHEMA);

  // CSV: the new columns come after the old ones, so a sheet built on the old layout still reads.
  for (const name of ['page_roles', 'data_tier', 'sri']) assert.ok(ENDPOINT_CSV_HEADER.includes(name) && RESOURCE_CSV_HEADER.includes(name), name);
  const factsAt = RESOURCE_CSV_HEADER.indexOf('request_roles');
  assert.equal(RESOURCE_CSV_HEADER[factsAt - 1], 'sri', 'the request columns follow the endpoint columns of work package 2');
  assert.deepEqual(RESOURCE_CSV_HEADER.slice(factsAt, factsAt + 10), ['request_roles', 'request_data_tier', 'transport', 'has_body', 'body_bytes', 'has_cookie_header', 'has_authorization_header', 'query_param_count', 'frame', 'integrity']);
  assert.ok(ENDPOINT_CSV_HEADER.includes('data_carrying') && RESOURCE_CSV_HEADER.includes('data_carrying'), 'the old column stays');

  const endpoints = endpointRows(rec);
  const cell = (host, name) => endpoints.rows.find((row) => row[column(endpoints, 'host')] === host)[column(endpoints, name)];
  assert.equal(cell('scripts.vendor.net', 'page_roles'), 'executes receives-data', 'its stylesheet is a passive request, but the endpoint is not passive');
  assert.deepEqual(rec.inventory.endpoints.find((e) => e.host === 'scripts.vendor.net').roleCounts, { 'executes': 2, 'receives-data': 1, 'frames': 0, 'passive': 1 });
  assert.equal(cell('scripts.vendor.net', 'data_tier'), 'low');
  assert.equal(cell('scripts.vendor.net', 'sri'), 'some');
  assert.equal(cell('collect.metrics.net', 'page_roles'), 'receives-data');
  assert.equal(cell('collect.metrics.net', 'sri'), 'n/a');
  assert.equal(cell('pay.checkout.net', 'page_roles'), 'frames');
  assert.equal(cell('pay.checkout.net', 'sri'), 'none');
  assert.equal(cell('img.photos.net', 'page_roles'), 'passive');
  assert.equal(cell('www.example.com', 'data_tier'), 'high');
  for (const row of endpoints.rows) assert.equal(row.length, endpoints.header.length);

  const resources = resourceRows(rec);
  const requestRow = (url) => {
    const row = resources.rows.find((r) => r[column(resources, 'url')] === url);
    return Object.fromEntries(['request_roles', 'request_data_tier', 'transport', 'has_body', 'body_bytes', 'has_cookie_header', 'has_authorization_header', 'query_param_count', 'frame', 'integrity'].map((name) => [name, row[column(resources, name)]]));
  };
  assert.deepEqual(requestRow('https://scripts.vendor.net/lib.js'), { request_roles: 'executes', request_data_tier: 'none', transport: 'subresource', has_body: false, body_bytes: '', has_cookie_header: false, has_authorization_header: false, query_param_count: 0, frame: 'top', integrity: 'pinned' });
  assert.deepEqual(requestRow('https://scripts.vendor.net/track.js'), { request_roles: 'executes receives-data', request_data_tier: 'low', transport: 'subresource', has_body: false, body_bytes: 0, has_cookie_header: false, has_authorization_header: false, query_param_count: 3, frame: 'top', integrity: 'not pinned' });
  assert.deepEqual(requestRow('https://collect.metrics.net/hit'), { request_roles: 'receives-data', request_data_tier: 'medium', transport: 'beacon', has_body: true, body_bytes: '', has_cookie_header: false, has_authorization_header: false, query_param_count: 0, frame: 'top', integrity: '' });
  assert.deepEqual(requestRow('https://api.checkout.net/charge'), { request_roles: 'frames', request_data_tier: 'high', transport: 'fetch', has_body: true, body_bytes: '', has_cookie_header: false, has_authorization_header: true, query_param_count: 0, frame: 'cross-origin', integrity: '' });
  for (const row of resources.rows) assert.equal(row.length, resources.header.length);
  assert.ok(resourceCsv(rec).includes('request_roles') && endpointCsv(rec).includes('page_roles'));

  // CBOM: still valid CycloneDX 1.7, with the three facts as properties of each service.
  const bom = JSON.parse(cbomJson(rec));
  assert.deepEqual(cbomErrors(bom), []);
  const property = (host, name) => bom.services.find((s) => s.name.startsWith(host)).properties.find((p) => p.name === `schrodingers-cop:${name}`)?.value;
  assert.equal(property('scripts.vendor.net', 'page-roles'), 'executes receives-data');
  assert.equal(property('scripts.vendor.net', 'data-tier'), 'low');
  assert.equal(property('scripts.vendor.net', 'sri'), 'some');
  assert.equal(property('pay.checkout.net', 'page-roles'), 'frames');

  // The recording file: version 3 brings every fact back, checked on the way in.
  const file = JSON.parse(JSON.stringify(exportNative(rec)));
  const back = assembleRecording(importNative(file));
  assert.deepEqual(back.meta.tiers, { lowQueryParamsData: 2, lowQueryParamsOther: 3 }, 'a file is read with the thresholds it was made with');
  assert.deepEqual(back.meta.capture, { cacheDisabled: true, sri: true, csp: false });
  assert.deepEqual(back.inventory.endpoints.map((e) => [e.host, e.pageRoles, e.dataTier, e.sri]), rec.inventory.endpoints.map((e) => [e.host, e.pageRoles, e.dataTier, e.sri]));
  assert.deepEqual(back.inventory.counts.roles, rec.inventory.counts.roles);
  assert.deepEqual(back.resources.map((r) => [r.frame, r.facts, r.sri, r.documentUrl, r.loaderId]), rec.resources.map((r) => [r.frame, r.facts, r.sri, r.documentUrl, r.loaderId]));

  // A file someone edited: every new field is bounded or dropped.
  const edited = structuredClone(file);
  edited.meta.tiers = { lowQueryParamsData: -5, lowQueryParamsOther: 'many' };
  edited.meta.capture = { cacheDisabled: 'no', sri: 'yes' };
  Object.assign(edited.resources[0], { frame: 'cross-origin<script>', facts: { bodyBytes: 12, queryParamCount: 1 } });
  Object.assign(edited.resources[1], { frame: 'top', facts: { bodyBytes: -1, queryParamCount: 1e9, secret: 'FILE-FACT-MARK' }, sri: 'pinned', documentUrl: 'https://www.example.com/a?session=FILE-QUERY-MARK#x', loaderId: 'L'.repeat(500) });
  Object.assign(edited.resources[2], {
    frame: 'top', facts: 'FILE-FACT-MARK',
    headers: { 'server': 'nginx', 'set-cookie': 'sid=FILE-HEADER-MARK', 'Authorization': 'Bearer FILE-HEADER-MARK', 'via': { nested: 'FILE-HEADER-MARK' } },
    headerPresence: ['cf-ray', 'FILE-HEADER-MARK'],
  });
  const cleaned = importNative(edited);
  assert.deepEqual(cleaned.resources[2].headers, { server: 'nginx' }, 'a file brings in the value of a header on the allowlist and of no other');
  assert.deepEqual(cleaned.resources[2].headerPresence, ['cf-ray']);
  assert.ok(!JSON.stringify(cleaned).includes('FILE-HEADER-MARK'));
  assert.deepEqual(cleaned.meta.tiers, { lowQueryParamsData: 1, lowQueryParamsOther: 3 });
  assert.deepEqual(cleaned.meta.capture, { cacheDisabled: true, sri: false, csp: false });
  assert.equal('frame' in cleaned.resources[0], false, 'a frame that is not one of the three words: the request shows no role');
  assert.equal('facts' in cleaned.resources[0], false);
  assert.deepEqual(cleaned.resources[1].facts, { bodyBytes: null, queryParamCount: 9999 });
  assert.equal(cleaned.resources[1].sri, null);
  assert.equal(cleaned.resources[1].documentUrl, 'https://www.example.com/a');
  assert.equal(cleaned.resources[1].loaderId.length, 64);
  assert.equal('facts' in cleaned.resources[2], false);
  assert.ok(!JSON.stringify(cleaned).includes('FILE-FACT-MARK') && !JSON.stringify(cleaned).includes('FILE-QUERY-MARK'));
  assert.equal(assembleRecording(cleaned).inventory.counts.roles.recorded, false, 'and the recording says that roles are not known for all of it');
});

// ---- acceptance: nothing secret is persisted ---------------------------------------------------

/** Every string that must never be stored or exported, each fed in through one event field. */
const MARKS = Object.freeze({
  requestQuery: 'QUERY-MARK-A1',
  requestFragment: 'FRAGMENT-MARK-A2',
  userInfo: 'USERINFO-MARK-A3',
  documentQuery: 'DOCURL-MARK-A4',
  frameQuery: 'FRAMEURL-MARK-A5',
  initiatorStackQuery: 'STACK-MARK-A6',
  initiatorUrlQuery: 'PARSER-MARK-A7',
  webSocketQuery: 'WSQUERY-MARK-A8',
  workerQuery: 'WORKER-MARK-A9',
  observerQuery: 'OBSERVER-MARK-B1',
  redirectLocation: 'LOCATION-MARK-B2',
  requestHeader: 'REQHEADER-MARK-B3',
  ownCookie: 'OWNCOOKIE-MARK-B4',
  ownAuthorization: 'OWNAUTH-MARK-B5',
  extraHeader: 'EXTRAHEADER-MARK-B6',
  extraCookie: 'COOKIE-SECRET-VALUE',
  extraAuthorization: 'AUTH-SECRET-VALUE',
  body: 'secret-body-content',
  responseHeader: 'RESPHEADER-MARK-B7',
  responseSetCookie: 'SET-COOKIE-SECRET',
  responseCustom: 'HEADER-SECRET-VALUE',
  webSocketCookie: 'WSCOOKIE-MARK-B8',
  webSocketSetCookie: 'WSSETCOOKIE-MARK-B9',
  blobId: 'b10b1d00-aaaa-4bbb-8ccc-0123456789ab',
});

/** Drive a capture with every marker, taking what goes to storage after each event. */
function markedCapture(options = {}) {
  const page = new Page(options);
  const fed = [];
  const stored = { resources: [], certs: [], frames: [] };
  const feed = page.event.bind(page);
  page.event = (method, params, sessionId = '') => {
    fed.push(JSON.stringify(params));
    feed(method, params, sessionId);
    // A flush after every event: whatever is dirty at any moment is what storage gets.
    const batch = structuredClone(page.capture.takeDirty());
    stored.resources.push(...batch.resources);
    stored.certs.push(...batch.certs);
    stored.frames.push(structuredClone([...page.capture.frames.entries()]));
    return page;
  };

  const lib = `https://scripts.vendor.net/lib.js?key=${MARKS.initiatorStackQuery}`;
  page.document(`https://www.example.com/account?session=${MARKS.requestQuery}&view=2#${MARKS.requestFragment}`, {
    cookies: true, documentURL: `https://www.example.com/account?session=${MARKS.documentQuery}`,
    requestHeaders: { 'X-Api-Key': MARKS.requestHeader, Cookie: `own=${MARKS.ownCookie}`, Authorization: `Basic ${MARKS.ownAuthorization}` },
    responseHeaders: { 'x-session': MARKS.responseHeader, server: 'nginx' },
  });
  page.request(lib, { type: 'Script', tls: CLASSICAL, documentURL: `https://www.example.com/account?session=${MARKS.documentQuery}`, initiator: { type: 'parser', url: `https://www.example.com/account?session=${MARKS.initiatorUrlQuery}`, lineNumber: 3 } });
  page.request(`https://collect.metrics.net/hit?uid=${MARKS.requestQuery}&e=click`, {
    type: 'Ping', method: 'POST', body: true, cookies: true, auth: true, tls: CLASSICAL, initiator: scriptInitiator(lib),
    extraHeaders: { 'X-Csrf': MARKS.extraHeader, 'Content-Length': '36' },
  });
  page.request(`https://user:${MARKS.userInfo}@img.photos.net/a.png?size=2`, { type: 'Image' });
  // A request another browser extension made in the page: it is reported apart from the site.
  page.request(`https://sync.otherextension.net/v1?u=${MARKS.requestQuery}`, { type: 'Fetch', cookies: true, initiator: scriptInitiator('chrome-extension://abcdefghijklmnopabcdefghijklmnop/content.js') });
  // A redirect whose Location carries a token.
  page.request(`https://www.example.com/r?next=${MARKS.requestQuery}`, { requestId: 'MARKED-REDIRECT', type: 'Fetch', pending: true });
  page.request('https://api.example.com/landed', {
    requestId: 'MARKED-REDIRECT', type: 'Fetch',
    redirectResponse: page.response('https://www.example.com/r', { status: 302, responseHeaders: { location: `https://api.example.com/landed?code=${MARKS.redirectLocation}` } }),
  });
  // A frame of another origin, with a form inside it.
  page.frame('F-PAY', `https://pay.checkout.net/form?order=${MARKS.frameQuery}`);
  page.request('https://pay.checkout.net/submit', { type: 'Document', method: 'POST', body: true, frameId: 'F-PAY', documentURL: `https://pay.checkout.net/form?order=${MARKS.frameQuery}`, extraHeaders: { 'Content-Length': '120' } });
  // A worker, and a worker made from a blob.
  const register = (id, info) => { fed.push(JSON.stringify(info)); page.capture.registerSession(id, info); };
  register('S-WORKER', { type: 'worker', url: `https://www.example.com/worker.js?build=${MARKS.workerQuery}`, parent: '' });
  page.request(`https://api.example.com/worker-data?since=${MARKS.requestQuery}`, { type: 'Fetch', session: 'S-WORKER', frameId: null, cookies: true });
  register('S-BLOB', { type: 'worker', url: `blob:https://www.example.com/${MARKS.blobId}`, parent: '' });
  page.request('https://api.example.com/blob-data', { type: 'Fetch', session: 'S-BLOB', frameId: null, documentURL: `blob:https://www.example.com/${MARKS.blobId}` });
  // A WebSocket with a ticket in its address and a cookie on its handshake.
  page.event('Network.webSocketCreated', { requestId: 'MARKED-WS', url: `wss://api.example.com/ws?ticket=${MARKS.webSocketQuery}`, initiator: scriptInitiator(lib) });
  page.event('Network.webSocketWillSendHandshakeRequest', { requestId: 'MARKED-WS', request: { headers: { Cookie: `ws=${MARKS.webSocketCookie}` } } });
  page.event('Network.webSocketHandshakeResponseReceived', { requestId: 'MARKED-WS', response: { status: 101, headers: { 'Set-Cookie': MARKS.webSocketSetCookie } } });
  // What the integrity observer could send if it sent an address with its query string.
  const report = JSON.stringify({ kind: 'integrity', items: [['s', `https://scripts.vendor.net/lib.js?key=${MARKS.observerQuery}`, 1]] });
  fed.push(report);
  page.capture.noteIntegrity(readIntegrityPayload(report));
  page.event('Page.frameDetached', { frameId: 'F-PAY' }); // one more flush

  return { page, fed: fed.join('\n'), stored };
}

/** The keys a stored request record may have. A new one has to be added here on purpose. */
const RECORD_KEYS = [
  'id', 'requestId', 'hop', 'url', 'scheme', 'host', 'port', 'endpoint', 'method', 'type', 'at', 't', 'session', 'frameId', 'frame', 'documentUrl',
  'loaderId', 'initiator', 'status', 'mimeType', 'remoteIp', 'remotePort', 'httpProtocol', 'fromDiskCache', 'fromMemoryCache', 'fromPrefetchCache',
  'fromServiceWorker', 'connectionId', 'connectionReused', 'failure', 'sens', 'facts', 'sri', 'mixedContent', 'securityState', 'tls', 'certKey',
  'headers', 'headerPresence', 'evidenceReason', 'verdict', 'ruleId', 'flags', 'done',
];
const KEPT_RESPONSE_HEADERS = ['server', 'via', 'alt-svc', 'x-cache', 'x-served-by'];

test('no header value, cookie value, body or full query string is persisted', () => {
  const { page, fed, stored } = markedCapture();
  for (const [where, mark] of Object.entries(MARKS)) assert.ok(fed.includes(mark), `the test feeds a marker for ${where}`);
  assert.ok(stored.resources.length > 20, 'records were handed to storage many times over');

  // 1. What is handed to storage while recording: request records, certificates, the frame list.
  const persisted = JSON.stringify(stored);
  for (const [where, mark] of Object.entries(MARKS)) assert.ok(!persisted.includes(mark), `storage holds the ${where} marker`);
  for (const sign of ['?', '#', 'Bearer', 'Basic ', 'sid=', 'own=', 'ws=', '@img']) assert.ok(!persisted.includes(sign), `storage holds ${JSON.stringify(sign)}`);

  // 2. The shape of a stored record: a fixed set of keys, and only facts, counts, sizes and hostnames in the new ones.
  for (const r of stored.resources) {
    // A document also keeps its parsed Content Security Policy (work package 6, decision D9).
    const keys = r.type === 'Document' && 'csp' in r ? [...RECORD_KEYS, 'csp'] : RECORD_KEYS;
    assert.deepEqual(Object.keys(r).sort(), [...keys].sort(), `the keys of the record for ${r.url}`);
    if (r.csp) assert.deepEqual(Object.keys(r.csp), ['policies', 'findings']);
    assert.deepEqual(Object.keys(r.sens), ['cookies', 'auth', 'body']);
    for (const value of Object.values(r.sens)) assert.equal(typeof value, 'boolean');
    assert.deepEqual(Object.keys(r.facts), ['bodyBytes', 'queryParamCount']);
    assert.ok(r.facts.bodyBytes === null || Number.isInteger(r.facts.bodyBytes));
    assert.ok(Number.isInteger(r.facts.queryParamCount));
    assert.ok(Object.values(FRAME).includes(r.frame));
    assert.ok(r.sri === null || typeof r.sri === 'boolean');
    assert.equal(typeof r.documentUrl, 'string');
    assert.deepEqual(Object.keys(r.initiator), ['type', 'link', 'url', 'line', 'parent', 'stack']);
    // Response headers: only the five that name infrastructure keep a value, as before this work package.
    for (const name of Object.keys(r.headers)) assert.ok(KEPT_RESPONSE_HEADERS.includes(name), `the value of the response header ${name} is stored`);
    for (const name of r.headerPresence) assert.equal(typeof name, 'string');
  }
  for (const frames of stored.frames) {
    for (const [, frame] of frames) assert.deepEqual(Object.keys(frame).filter((key) => !['url', 'parentId', 'origin'].includes(key)), []);
  }

  // 3. The facts themselves are there: counts, sizes, yes or no.
  const last = (url) => stored.resources.findLast((r) => r.url === url);
  const beacon = last('https://collect.metrics.net/hit');
  assert.deepEqual(beacon.facts, { bodyBytes: 36, queryParamCount: 2 });
  assert.deepEqual(beacon.sens, { cookies: true, auth: true, body: true });
  const doc = last('https://www.example.com/account');
  assert.deepEqual(doc.facts, { bodyBytes: null, queryParamCount: 2 });
  assert.deepEqual(doc.sens, { cookies: true, auth: true, body: false });
  assert.equal(doc.documentUrl, 'https://www.example.com/account');
  assert.deepEqual(doc.headers, { server: 'nginx' });
  assert.equal(last('https://img.photos.net/a.png').facts.queryParamCount, 1);
  assert.equal(last('https://pay.checkout.net/submit').facts.bodyBytes, 120);
  assert.equal(last('https://pay.checkout.net/submit').frame, 'cross-origin');
  assert.equal(last('https://scripts.vendor.net/lib.js').sri, true);
  assert.equal(last('https://scripts.vendor.net/lib.js').initiator.url, 'https://www.example.com/account');
  const ws = last('wss://api.example.com/ws');
  assert.deepEqual(ws.facts, { bodyBytes: null, queryParamCount: 1 });
  assert.equal(ws.sens.cookies, true);
  assert.equal(last('https://api.example.com/blob-data').documentUrl, 'blob:https://www.example.com');
  assert.equal(last('https://api.example.com/worker-data').initiator.url, 'https://www.example.com/worker.js');

  // 4. The recording as it is assembled, listed, opened and exported.
  const rec = page.recording('example.com', { integrityObserved: true }, { steps: sampleJourney() });
  const outputs = {
    'the recording meta': JSON.stringify(rec.meta),
    'the inventory': JSON.stringify(rec.inventory),
    'the endpoint list of the panel': JSON.stringify(summaryOf(rec.inventory)),
    'the expanded endpoints': JSON.stringify(rec.inventory.endpoints.map((ep) => endpointDetail(rec.inventory, rec.resources, ep.key))),
    'the recording file': JSON.stringify(exportNative(rec)),
    'the recording file asked for full URLs': JSON.stringify(exportNative(rec, { fullUrls: true })),
    'the resource CSV': resourceCsv(rec),
    'the resource CSV asked for full URLs': resourceCsv(rec, { fullUrls: true }),
    'the endpoint CSV': endpointCsv(rec),
    'the CBOM': cbomJson(rec),
    'the CBOM asked for full URLs': cbomJson(rec, { fullUrls: true }),
    'the Playwright script': JSON.stringify(toPlaywright(rec, {})),
    'the gate bundle': JSON.stringify(buildGateBundle(rec, { environment: 'staging' })),
    'the vendor contact packs': JSON.stringify(rec.inventory.endpoints.map((ep) => contactPack(rec.inventory, ep.key, rec.meta))),
    'the extension report': JSON.stringify(extensionReport(rec.inventory, rec.resources, rec.meta)),
    'the recording file, imported again': JSON.stringify(importNative(JSON.parse(JSON.stringify(exportNative(rec))))),
  };
  for (const [what, text] of Object.entries(outputs)) {
    assert.ok(text.length > 100, `${what} is not empty`);
    for (const [where, mark] of Object.entries(MARKS)) assert.ok(!text.includes(mark), `${what} holds the ${where} marker`);
  }
  // And the facts did travel: the beacon host shows its role and tier in every table.
  assert.ok(outputs['the endpoint CSV'].includes('receives-data'));
  assert.ok(outputs['the resource CSV'].includes('beacon'));
  assert.deepEqual(endpoint(rec.inventory, 'collect.metrics.net').pageRoles, ['receives-data']);
  assert.equal(endpoint(rec.inventory, 'collect.metrics.net').dataTier, 'high');
  assert.equal(endpoint(rec.inventory, 'pay.checkout.net').dataTier, 'high', 'a form submitted inside a frame');
});

test('the per-recording full URL option is the one place a query string is kept', () => {
  const { stored } = markedCapture({ fullUrls: true });
  // The address of each request itself: its query string and its fragment.
  const kept = new Set([MARKS.requestQuery, MARKS.requestFragment, MARKS.initiatorStackQuery, MARKS.frameQuery, MARKS.webSocketQuery]);
  for (const r of stored.resources) {
    assert.deepEqual(Object.keys(r).sort(), [...RECORD_KEYS, 'fullUrl', ...(r.type === 'Document' && 'csp' in r ? ['csp'] : [])].sort());
    const { fullUrl, ...rest } = r;
    const text = JSON.stringify(rest);
    for (const [where, mark] of Object.entries(MARKS)) assert.ok(!text.includes(mark), `with full URLs on, a field other than fullUrl holds the ${where} marker`);
    for (const [where, mark] of Object.entries(MARKS)) {
      if (!kept.has(mark)) assert.ok(!String(fullUrl).includes(mark), `fullUrl holds the ${where} marker`);
    }
    assert.ok(!String(fullUrl).includes('@'), 'never the user info');
  }
  assert.ok(stored.resources.some((r) => r.fullUrl.includes(MARKS.requestQuery)), 'the address of the request itself, by explicit choice');
  // The role facts are the same with the option on or off.
  const plain = markedCapture().stored.resources;
  const facts = (list) => list.map((r) => [r.url, r.frame, r.facts, r.sens, r.sri, r.documentUrl]);
  assert.deepEqual(facts(stored.resources), facts(plain));
});

// ---- settings -------------------------------------------------------------------------------------

test('the tier thresholds are settings, kept in range, and travel with the recording', async () => {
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
    assert.equal(store.DEFAULT_SETTINGS.tierLowQueryParamsData, DEFAULT_TIER_THRESHOLDS.lowQueryParamsData);
    assert.equal(store.DEFAULT_SETTINGS.tierLowQueryParamsOther, DEFAULT_TIER_THRESHOLDS.lowQueryParamsOther);
    let next = await store.setSettings({ tierLowQueryParamsData: 0, tierLowQueryParamsOther: 5 });
    assert.equal(next.tierLowQueryParamsData, 0, '0 switches the rule off');
    assert.equal(next.tierLowQueryParamsOther, 5);
    next = await store.setSettings({ tierLowQueryParamsData: 99999, tierLowQueryParamsOther: -4 });
    assert.equal(next.tierLowQueryParamsData, 1000);
    assert.equal(next.tierLowQueryParamsOther, 5, 'a negative number is not taken');
    next = await store.setSettings({ tierLowQueryParamsData: 'many', tierLowQueryParamsOther: 2.6 });
    assert.equal(next.tierLowQueryParamsData, 1000);
    assert.equal(next.tierLowQueryParamsOther, 3);
  } finally {
    delete globalThis.chrome;
  }

  // The recording keeps the numbers it was made with, and is read with them.
  const meta = createMeta({ targetDomain: 'example.com', tiers: { lowQueryParamsData: 0, lowQueryParamsOther: 2 } });
  assert.deepEqual(meta.tiers, { lowQueryParamsData: 0, lowQueryParamsOther: 2 });
  assert.deepEqual(createMeta({ targetDomain: 'example.com' }).tiers, DEFAULT_TIER_THRESHOLDS);
  assert.deepEqual(inventoryOptions(meta).tiers, meta.tiers);

  const build = (tiers) => {
    const page = new Page();
    page.document(DOC);
    page.request('https://api.partner.net/v1?user=1', { type: 'Fetch' });
    page.request('https://img.partner.net/p.gif?a=1&b=2', { type: 'Image' });
    return page.recording('example.com', { tiers });
  };
  const byDefault = build(undefined).inventory;
  assert.deepEqual(endpoint(byDefault, 'api.partner.net').pageRoles, ['receives-data']);
  assert.deepEqual(endpoint(byDefault, 'img.partner.net').pageRoles, ['passive']);
  const changed = build({ lowQueryParamsData: 0, lowQueryParamsOther: 2 }).inventory;
  assert.deepEqual(endpoint(changed, 'api.partner.net').pageRoles, ['passive']);
  assert.deepEqual(endpoint(changed, 'img.partner.net').pageRoles, ['receives-data']);
  assert.deepEqual(changed.tiers, { lowQueryParamsData: 0, lowQueryParamsOther: 2 });
  assert.deepEqual(summaryOf(changed).tiers, { lowQueryParamsData: 0, lowQueryParamsOther: 2 });
});
