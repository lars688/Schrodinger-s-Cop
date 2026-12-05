// Unit tests of work package 5 of the improvement brief: authentication and certificate agility.
//
// Acceptance (brief, WP5): certificate and signature data appear in the endpoint detail and
// the exports, and no test can make them change an Exposure colour.

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  CERT_CAPS, CERT_FLAG, ENDPOINT_CSV_HEADER, LIFETIME_BAND, RESOURCE_CSV_HEADER, assembleRecording, capAt, cbomJson, chainAgility,
  contactPack, endpointAgility, endpointDetail, endpointRows, leafAgility, lifetimeBandOf, nextCapAfter, signatureClass, summaryOf,
} from '../../extension/core/index.js';
import { CLASSICAL, Page, T0 } from '../helpers/cdp-fixtures.mjs';
import { cbomErrors } from '../helpers/cbom-schema.mjs';

const DAY = 86_400;
const AT = Date.parse('2026-12-01T00:00:00Z');
const at = AT / 1000;
const cert = (fromDaysAgo, toDaysAhead, extra = {}) => ({ key: 'c1', subject: 'example.com', issuer: 'WE1', validFrom: at - fromDaysAgo * DAY, validTo: at + toDaysAhead * DAY, ...extra });

test('lifetime bands break at 10, 100 and 200 days', () => {
  assert.equal(lifetimeBandOf(1), LIFETIME_BAND.SHORT);
  assert.equal(lifetimeBandOf(10), LIFETIME_BAND.SHORT);
  assert.equal(lifetimeBandOf(11), LIFETIME_BAND.AUTOMATED);
  assert.equal(lifetimeBandOf(100), LIFETIME_BAND.AUTOMATED);
  assert.equal(lifetimeBandOf(101), LIFETIME_BAND.STANDARD);
  assert.equal(lifetimeBandOf(200), LIFETIME_BAND.STANDARD);
  assert.equal(lifetimeBandOf(201), LIFETIME_BAND.LONG);
  assert.equal(lifetimeBandOf(NaN), null);
  assert.equal(leafAgility(cert(50, 50), { atMs: AT }).band, LIFETIME_BAND.AUTOMATED);
  assert.equal(leafAgility(cert(5, 2), { atMs: AT }).band, LIFETIME_BAND.SHORT);
  assert.equal(leafAgility(cert(300, 98), { atMs: AT }).band, LIFETIME_BAND.LONG);
});

test('lifetime, remaining days and remaining fraction count from the end of the recording', () => {
  const r = leafAgility(cert(60, 30), { atMs: AT });
  assert.equal(r.lifetimeDays, 90);
  assert.equal(r.remainingDays, 30);
  assert.equal(r.remainingFraction, 0.333);
  const expired = leafAgility(cert(100, -3), { atMs: AT });
  assert.equal(expired.remainingDays, -3);
  assert.equal(expired.remainingFraction, 0);
  assert.equal(leafAgility({ validFrom: 0, validTo: 0 }, { atMs: AT }), null, 'no validity, no reading');
  assert.equal(leafAgility({ validFrom: at, validTo: at - 1 }, { atMs: AT }), null);
});

test('R-CERT-RENEWAL-LATE below a third of the lifetime, R-CERT-EXPIRING below the days set', () => {
  assert.deepEqual(leafAgility(cert(50, 40), { atMs: AT }).flags, [], '40 of 90 days left');
  assert.deepEqual(leafAgility(cert(61, 29), { atMs: AT }).flags, [CERT_FLAG.RENEWAL_LATE], '29 of 90 days left');
  assert.deepEqual(leafAgility(cert(85, 5), { atMs: AT }).flags.sort(), [CERT_FLAG.EXPIRING, CERT_FLAG.RENEWAL_LATE]);
  assert.deepEqual(leafAgility(cert(2, 7), { atMs: AT }).flags, [], 'seven days left is not fewer than seven');
  assert.deepEqual(leafAgility(cert(2, 6), { atMs: AT }).flags, [CERT_FLAG.EXPIRING]);
  assert.deepEqual(leafAgility(cert(2, 6), { atMs: AT, expiringDays: 3 }).flags, [], 'the days are a setting');
  assert.deepEqual(leafAgility(cert(2, 20), { atMs: AT, expiringDays: 30 }).flags, [CERT_FLAG.EXPIRING]);
});

test('the lifetime cap follows the issue date: 398, 200 from 15 March 2026, 100 from 2027, 47 from 2029', () => {
  assert.deepEqual(CERT_CAPS.map((c) => c.maxDays), [398, 200, 100, 47]);
  assert.equal(capAt(Date.parse('2026-03-14T23:59:59Z')).maxDays, 398);
  assert.equal(capAt(Date.parse('2026-03-15T00:00:00Z')).maxDays, 200);
  assert.equal(capAt(Date.parse('2027-03-15T00:00:00Z')).maxDays, 100);
  assert.equal(capAt(Date.parse('2029-03-15T00:00:00Z')).maxDays, 47);
  assert.deepEqual(nextCapAfter(AT), CERT_CAPS[2]);
  assert.equal(nextCapAfter(Date.parse('2030-01-01T00:00:00Z')), null);
  const long = leafAgility(cert(250, 100), { atMs: AT });
  assert.equal(long.capDays, 200, 'issued in 2026 after 15 March');
  assert.equal(long.overCap, true);
  assert.deepEqual(long.nextCap, { from: '2027-03-15', maxDays: 100 });
});

test('the handshake signature is classical, PQ, hybrid or unknown', () => {
  assert.equal(signatureClass(0x0403), 'classical');
  assert.equal(signatureClass(0x0804), 'classical');
  assert.equal(signatureClass(0x0807), 'classical');
  assert.equal(signatureClass(0x0905), 'pq');
  assert.equal(signatureClass(0xfefe), 'unknown');
  assert.equal(signatureClass(undefined), 'unknown');
});

test('the chain lists every certificate with its key and signature, and the key that lives longest', () => {
  const chain = chainAgility([
    { subject: 'example.com', issuer: 'WE1', notBefore: at - 10 * DAY, notAfter: at + 80 * DAY, publicKeyAlgorithm: 'ECDSA', publicKeyCurve: 'P-256', signatureAlgorithm: 'ecdsa-with-SHA256' },
    { subject: 'WE1', issuer: 'GTS Root R4', notBefore: at - 700 * DAY, notAfter: at + 1000 * DAY, publicKeyAlgorithm: 'ECDSA', publicKeyCurve: 'P-256', signatureAlgorithm: 'ecdsa-with-SHA384' },
    { subject: 'GTS Root R4', issuer: 'GTS Root R4', notBefore: at - 3000 * DAY, notAfter: at + 4000 * DAY, publicKeyAlgorithm: 'ECDSA', publicKeyCurve: 'P-384', signatureAlgorithm: 'ecdsa-with-SHA384' },
  ]);
  assert.equal(chain.certificates.length, 3);
  assert.deepEqual(chain.certificates.map((c) => c.publicKeyBits), [256, 256, 384]);
  assert.equal(chain.certificates[1].issuer, 'GTS Root R4');
  assert.equal(chain.longestLivedChainKey.subject, 'GTS Root R4');
  assert.equal(chain.longestLivedChainKey.publicKeyBits, 384);
  assert.equal(chainAgility([]), null);
});

test('behind interception nothing is read: “not valid behind interception”', () => {
  const certs = { c1: cert(85, 5) };
  const a = endpointAgility({ state: 'intercepted', certKeys: ['c1'], connections: [{ sigScheme: 0x0804 }] }, certs, { atMs: AT });
  assert.equal(a.status, 'intercepted');
  assert.equal(a.text, 'not valid behind interception');
  assert.deepEqual(a.flags, []);
  assert.equal(a.leaf, null);
  const read = endpointAgility({ state: 'red', certKeys: ['c1'], connections: [{ sigScheme: 0x0804 }, { sigScheme: 0x0905 }] }, certs, { atMs: AT });
  assert.equal(read.status, 'read');
  assert.equal(read.signatureClass, 'classical', 'the weakest signature speaks for the endpoint');
  assert.equal(read.chain, null, 'no chain for this endpoint');
  assert.deepEqual(read.flags, [CERT_FLAG.EXPIRING, CERT_FLAG.RENEWAL_LATE]);
});

// ---- the recording ----------------------------------------------------------------------

const DOC = 'https://www.example.com/';

function site({ docTls = {}, vendorTls = {}, imageTls = {} } = {}) {
  const page = new Page();
  page.document(DOC, { cookies: true, tls: { ...CLASSICAL, ...docTls } });
  page.parserScript('https://scripts.vendor.net/lib.js', DOC, { tls: { ...CLASSICAL, ...vendorTls } });
  page.request('https://img.photos.net/a.png', { type: 'Image', initiator: { type: 'parser', url: DOC }, tls: imageTls });
  return page;
}

/** Everything of a recording a colour, a rule or a finding depends on. */
function colours(rec) {
  const inv = rec.inventory;
  return {
    pageVerdict: inv.pageVerdict ? { verdict: inv.pageVerdict.verdict, weakest: inv.pageVerdict.weakest?.key ?? null } : null,
    findings: inv.findings.map((f) => `${f.id} ${f.endpoint}`),
    endpoints: inv.endpoints.map((e) => [e.key, e.verdict, e.state, e.ruleIds.join(' '), e.pageRoles?.join(' ') ?? null, e.dataTier, e.priority ?? null]),
    resources: Object.entries(inv.resourceInfo).map(([id, r]) => [id, r.s, r.r?.join(' ') ?? null]),
  };
}

test('acceptance: no certificate or signature input changes a colour, a state, a rule or a finding', () => {
  const baseline = colours(site().recording());
  let seed = 7;
  const rand = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648; };
  const schemes = [0x0403, 0x0804, 0x0807, 0x0905, 0xfefe, undefined];
  const nowS = T0 / 1000;
  const anyTls = () => {
    const from = Math.round(nowS - rand() * 900 * DAY);
    return { validFrom: from, validTo: Math.round(from + (rand() * 800 - 50) * DAY), serverSignatureAlgorithm: schemes[Math.floor(rand() * schemes.length)] };
  };
  for (let i = 0; i < 40; i += 1) {
    for (const certExpiringDays of [0, 7, 365]) {
      const page = site({ docTls: anyTls(), vendorTls: anyTls(), imageTls: anyTls() });
      const rec = page.recording('example.com', {}, { certExpiringDays });
      const reassembled = assembleRecording({ meta: rec.meta, resources: page.resources(), certs: page.certs(), steps: [], events: [] }, { certExpiringDays });
      assert.deepEqual(colours(rec), baseline, `run ${i}, ${certExpiringDays} days`);
      assert.deepEqual(colours(reassembled), baseline);
    }
  }
});

test('the endpoint detail, the summary and the contact pack carry certificate and signature data', () => {
  const rec = site().recording();
  const ep = rec.inventory.endpoints.find((e) => e.host === 'scripts.vendor.net');
  // The fixture leaf: valid 90 days, 16 left at the end of the recording.
  assert.equal(ep.agility.status, 'read');
  assert.equal(ep.agility.leaf.lifetimeDays, 90);
  assert.equal(ep.agility.leaf.band, LIFETIME_BAND.AUTOMATED);
  assert.ok(ep.agility.leaf.remainingDays > 0 && ep.agility.leaf.remainingDays < 30);
  assert.deepEqual(ep.certFlags, [CERT_FLAG.RENEWAL_LATE]);
  assert.equal(ep.agility.signatureClass, 'classical');
  const detail = endpointDetail(rec.inventory, rec.resources, ep.key);
  assert.equal(detail.endpoint.agility.leaf.lifetimeDays, 90);
  const summary = summaryOf(rec.inventory);
  const row = summary.endpoints.find((e) => e.key === ep.key);
  assert.deepEqual(row.certFlags, [CERT_FLAG.RENEWAL_LATE]);
  assert.equal(row.agility.band, LIFETIME_BAND.AUTOMATED);
  assert.equal(rec.inventory.counts.agility.flags[CERT_FLAG.RENEWAL_LATE], 3);
  const pack = contactPack(rec.inventory, ep.key, rec.meta);
  assert.match(pack.text, /Certificate: lifetime 90 days \(automated-likely\), \d+ days left when the recording ended; R-CERT-RENEWAL-LATE\. Handshake signature: classical\./);
});

test('the CSV and the CBOM carry signature class, lifetime, remaining days, band and flags', () => {
  const rec = site().recording();
  for (const header of [ENDPOINT_CSV_HEADER, RESOURCE_CSV_HEADER]) {
    for (const name of ['signature_class', 'cert_lifetime_days', 'cert_remaining_days', 'cert_lifetime_band', 'cert_flags']) assert.ok(header.includes(name), name);
  }
  const table = endpointRows(rec);
  const row = table.rows.find((r) => r[table.header.indexOf('host')] === 'scripts.vendor.net');
  const cell = (name) => row[table.header.indexOf(name)];
  assert.equal(cell('signature_class'), 'classical');
  assert.equal(String(cell('cert_lifetime_days')), '90');
  assert.equal(cell('cert_lifetime_band'), 'automated-likely');
  assert.equal(cell('cert_flags'), 'R-CERT-RENEWAL-LATE');
  assert.equal(cell('endpoint_verdict'), 'red', 'the colour column is unchanged');
  const bom = JSON.parse(cbomJson(rec, { fullUrls: false }));
  assert.deepEqual(cbomErrors(bom), []);
  const props = (component) => Object.fromEntries((component.properties ?? []).map((p) => [p.name.replace(/^[^:]*:/, '').replace(/^.*:/, ''), p.value]));
  const certificate = bom.components.find((c) => c.cryptoProperties?.assetType === 'certificate');
  assert.equal(props(certificate)['lifetime-days'], '90');
  assert.equal(props(certificate)['lifetime-band'], 'automated-likely');
  assert.equal(props(certificate)['cert-flags'], 'R-CERT-RENEWAL-LATE');
});
