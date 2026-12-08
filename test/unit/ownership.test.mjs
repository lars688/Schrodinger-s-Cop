// Unit tests of work package 7 of the improvement brief: owner type, fix options, the
// vendor ask list and the history by organisation.
//
// Acceptance (brief, WP7): every red finding has an owner type and at least one fix option;
// the vendor export contains no payload data.

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  ENDPOINT_CSV_HEADER, FIX, FIXES, FIX_TEXT, OWNER_TYPE, OWNER_TYPES, RESOURCE_CSV_HEADER, SENSITIVITY_NOTICE, VENDOR_ASK_HEADER,
  cbomJson, contactPack, endpointRows, fixOptionsOf, organisationHistory, organisationSummaryOf, ownerTypeOf, toCsv,
  vendorAskList, vendorAskRows,
} from '../../extension/core/index.js';
import { CLASSICAL, Page, scriptInitiator } from '../helpers/cdp-fixtures.mjs';
import { cbomErrors } from '../helpers/cbom-schema.mjs';

const DOC = 'https://www.example.com/';

/**
 *   www.example.com       the document with cookies, classical: first party, red
 *   scripts.vendor.net    a script, classical: third party, runs code
 *   collect.metrics.net   a beacon with a body, classical: third party, receives data
 *   img.photos.net        an image, classical: third party, passive
 *   cdn.pq.net            a script over PQ: green, needs nothing
 */
function site() {
  const page = new Page();
  page.document(DOC, { cookies: true, tls: CLASSICAL });
  page.parserScript('https://scripts.vendor.net/lib.js?v=3&token=secret', DOC, { tls: CLASSICAL });
  page.request('https://collect.metrics.net/hit?user=alice@example.org', { type: 'Ping', method: 'POST', body: true, initiator: scriptInitiator('https://scripts.vendor.net/lib.js?v=3&token=secret'), tls: CLASSICAL });
  page.request('https://img.photos.net/private/a.png', { type: 'Image', initiator: { type: 'parser', url: DOC }, tls: CLASSICAL });
  page.parserScript('https://cdn.pq.net/ok.js', DOC);
  return page;
}

const byHost = (rec) => Object.fromEntries(rec.inventory.endpoints.map((e) => [e.host, e]));

test('acceptance: every red finding has an owner type and at least one fix option from the catalogue', () => {
  const rec = site().recording();
  assert.ok(rec.inventory.findings.length >= 3, 'the fixture raises findings');
  for (const f of rec.inventory.findings) {
    assert.ok(OWNER_TYPES.includes(f.owner?.type), `${f.id} ${f.host}`);
    assert.ok(f.fixes.length >= 1, `${f.id} ${f.host}`);
    for (const fix of f.fixes) assert.ok(FIXES.includes(fix) && FIX_TEXT[fix], fix);
  }
  for (const ep of rec.inventory.endpoints) {
    if (ep.verdict === 'red') assert.ok(ep.fixes.length >= 1, ep.host);
    else assert.deepEqual(ep.fixes, [], `${ep.host} needs no fix`);
  }
});

test('the owner type is first party, vendor with its organisation, or unattributed', () => {
  assert.equal(ownerTypeOf({ party: 'first', organisation: 'Example' }), OWNER_TYPE.FIRST_PARTY);
  assert.equal(ownerTypeOf({ party: 'third', organisation: 'Google' }), OWNER_TYPE.VENDOR);
  assert.equal(ownerTypeOf({ party: 'third', organisation: 'unattributed' }), OWNER_TYPE.UNATTRIBUTED);
  assert.equal(ownerTypeOf({ party: 'third' }), OWNER_TYPE.UNATTRIBUTED);
  const eps = byHost(site().recording());
  assert.deepEqual(eps['www.example.com'].owner, { type: 'first-party', organisation: null });
  assert.equal(eps['scripts.vendor.net'].owner.type, 'unattributed');
});

test('the fix options follow owner and role, from the fixed catalogue', () => {
  const red = (extra) => ({ verdict: 'red', state: 'red', party: 'third', organisation: 'Vendor', ...extra });
  assert.deepEqual(fixOptionsOf(red({ party: 'first' })), [FIX.ENABLE_HYBRID_KEX]);
  assert.deepEqual(fixOptionsOf({ verdict: 'unknown', state: 'inconsistent', party: 'first' }), [FIX.FIX_EDGE_CONFIG, FIX.ENABLE_HYBRID_KEX]);
  assert.deepEqual(fixOptionsOf(red({ pageRoles: ['executes'], sri: { status: 'none' } })), [FIX.PIN_SRI, FIX.SELF_HOST, FIX.REMOVE]);
  assert.deepEqual(fixOptionsOf(red({ pageRoles: ['executes'], sri: { status: 'all' } })), [FIX.SELF_HOST, FIX.REMOVE], 'nothing left to pin');
  assert.deepEqual(fixOptionsOf(red({ pageRoles: ['receives-data'] })), [FIX.ROUTE_FIRST_PARTY, FIX.REDUCE_PAYLOAD, FIX.ASK_VENDOR, FIX.REMOVE]);
  assert.deepEqual(fixOptionsOf(red({ pageRoles: ['executes', 'receives-data'], sri: { status: 'some' } })), [FIX.PIN_SRI, FIX.SELF_HOST, FIX.ROUTE_FIRST_PARTY, FIX.REDUCE_PAYLOAD, FIX.ASK_VENDOR, FIX.REMOVE]);
  assert.deepEqual(fixOptionsOf(red({ pageRoles: ['passive'] })), [FIX.ASK_VENDOR, FIX.REMOVE]);
  assert.deepEqual(fixOptionsOf(red({ pageRoles: null })), [FIX.ASK_VENDOR, FIX.REMOVE], 'roles not recorded');
  assert.deepEqual(fixOptionsOf({ verdict: 'green', state: 'green', party: 'third' }), []);
  const eps = byHost(site().recording());
  assert.deepEqual(eps['collect.metrics.net'].fixes, [FIX.ROUTE_FIRST_PARTY, FIX.REDUCE_PAYLOAD, FIX.ASK_VENDOR, FIX.REMOVE]);
  assert.deepEqual(eps['img.photos.net'].fixes, [FIX.ASK_VENDOR, FIX.REMOVE]);
});

test('owner and fixes never change a colour, a state or a rule', () => {
  const rec = site().recording();
  for (const ep of rec.inventory.endpoints) {
    const { owner, fixes, ...rest } = ep;
    assert.deepEqual(fixOptionsOf(rest), fixes);
    assert.equal(rest.verdict, ep.verdict);
  }
  assert.deepEqual(rec.inventory.counts.owners, { 'first-party': 1, 'vendor': 0, 'unattributed': 3 });
});

test('acceptance: the vendor ask list groups by organisation and carries no payload data', () => {
  const rec = site().recording();
  const list = vendorAskList(rec.inventory);
  assert.deepEqual(list.map((g) => g.organisation), ['Unattributed']);
  assert.deepEqual(list[0].endpoints.map((e) => e.host).sort(), ['collect.metrics.net', 'img.photos.net', 'scripts.vendor.net']);
  const beacon = list[0].endpoints.find((e) => e.host === 'collect.metrics.net');
  assert.deepEqual(Object.keys(beacon).sort(), ['caKey', 'certFlags', 'findings', 'fixes', 'host', 'port', 'requests', 'roles', 'ruleIds', 'state', 'unprotected']);
  assert.equal(beacon.unprotected, '', 'encrypted, with a classical key exchange');
  assert.equal(beacon.requests, 1);
  assert.match(beacon.roles, /receives-data/);
  assert.deepEqual(beacon.ruleIds, ['R-KEX-CLASSICAL']);
  const text = toCsv(VENDOR_ASK_HEADER, vendorAskRows(rec.inventory, SENSITIVITY_NOTICE));
  assert.ok(text.includes(SENSITIVITY_NOTICE), 'the export says it is sensitive');
  for (const forbidden of ['https://', 'http://', '/lib.js', '/hit', 'token', 'secret', 'alice', '?', 'private/a.png', 'www.example.com']) {
    assert.ok(!text.includes(forbidden), `the vendor export holds no “${forbidden}”`);
  }
  // A named vendor gets its own group, before the unattributed ones.
  const named = vendorAskList({ endpoints: rec.inventory.endpoints.map((e) => (e.host === 'img.photos.net' ? { ...e, organisation: 'Photos Inc' } : e)) });
  assert.deepEqual(named.map((g) => [g.organisation, g.ownerType, g.endpoints.length]), [['Photos Inc', 'vendor', 1], ['Unattributed', 'unattributed', 2]]);
});

test('the history by organisation counts sites, endpoints and roles; older recordings are not recorded', () => {
  const rec = site().recording();
  assert.deepEqual(rec.meta.organisations, organisationSummaryOf(rec.inventory));
  assert.deepEqual(rec.meta.organisations[0].roles, ['executes', 'passive', 'receives-data']);
  const other = { meta: { ...rec.meta, id: 'other', targetDomain: 'example.org' } };
  const old = { ...rec.meta, id: 'old', organisations: undefined };
  const running = { ...rec.meta, id: 'running', status: 'recording', organisations: undefined };
  const { rows, notRecorded } = organisationHistory([rec.meta, other.meta, old, running]);
  assert.equal(notRecorded, 1);
  assert.equal(rows.length, 1);
  assert.deepEqual(rows[0].sites, ['example.com', 'example.org']);
  assert.deepEqual(rows[0].hosts, ['collect.metrics.net', 'img.photos.net', 'scripts.vendor.net']);
  assert.equal(rows[0].recordings, 2);
  for (const value of JSON.stringify(rec.meta.organisations).match(/"[^"]*"/g)) assert.ok(!value.includes('/'), `only hostnames and roles: ${value}`);
});

test('the CSV, the CBOM and the contact pack carry owner type and fix options', () => {
  const rec = site().recording();
  for (const header of [ENDPOINT_CSV_HEADER, RESOURCE_CSV_HEADER]) assert.deepEqual(header.slice(header.indexOf('owner_type'), header.indexOf('owner_type') + 2), ['owner_type', 'fix_options']);
  const table = endpointRows(rec);
  const cell = (host, name) => table.rows.find((r) => r[table.header.indexOf('host')] === host)[table.header.indexOf(name)];
  assert.equal(cell('www.example.com', 'owner_type'), 'first-party');
  assert.equal(cell('www.example.com', 'fix_options'), 'enable-hybrid-kex');
  assert.equal(cell('cdn.pq.net', 'fix_options'), '');
  const bom = JSON.parse(cbomJson(rec, { fullUrls: false }));
  assert.deepEqual(cbomErrors(bom), []);
  assert.match(JSON.stringify(bom), /"fix-options"[^}]*"route-first-party reduce-payload ask-vendor remove"|route-first-party reduce-payload ask-vendor remove/);
  const ep = byHost(rec)['collect.metrics.net'];
  const pack = contactPack(rec.inventory, ep.key, rec.meta);
  assert.match(pack.text, /Owner: Unattributed third party\. Options:\n {2}- Route the data through a first-party endpoint/);
});
