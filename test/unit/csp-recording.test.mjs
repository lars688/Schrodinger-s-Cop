// Unit tests of work package 6 in a recording: policies captured per document, the
// status of each request and endpoint, weak links, latent hosts and the exports.
// The matcher and the evaluator have their own tests in csp.test.mjs.
//
// Acceptance (brief, WP6): a document without CSP marks all its endpoints broadly-allowed;
// no CSP grade per resource host.

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  ENDPOINT_CSV_HEADER, RESOURCE_CSV_HEADER, assembleRecording, cbomJson, endpointRows, exportNative, importNative, readIntegrityMessage,
  resourceRows, summaryOf,
} from '../../extension/core/index.js';
import { CLASSICAL, Page, scriptInitiator } from '../helpers/cdp-fixtures.mjs';
import { cbomErrors } from '../helpers/cbom-schema.mjs';

const DOC = 'https://www.example.com/';
const POLICY = [
  "script-src 'self' https://scripts.vendor.net 'nonce-SECRETNONCE123'",
  'img-src *',
  'connect-src https://collect.metrics.net https://unused.example.net',
  'report-uri https://r.example.com/csp?token=REPORTSECRET',
].join('; ');

function site({ headers = { 'content-security-policy': POLICY, 'content-security-policy-report-only': "default-src 'self'" }, meta = null } = {}) {
  const page = new Page();
  page.document(DOC, { cookies: true, tls: CLASSICAL, responseHeaders: headers });
  if (meta) page.capture.noteIntegrity(readIntegrityMessage({ kind: 'integrity', items: [['m', DOC, meta]] }));
  page.parserScript('https://scripts.vendor.net/lib.js', DOC, { tls: CLASSICAL });
  page.request('https://collect.metrics.net/hit', { type: 'Ping', method: 'POST', body: true, initiator: scriptInitiator('https://scripts.vendor.net/lib.js'), tls: CLASSICAL });
  page.request('https://img.photos.net/a.png', { type: 'Image', initiator: { type: 'parser', url: DOC }, tls: CLASSICAL });
  page.parserScript('https://cdn.pq.net/ok.js', DOC);
  return page;
}

const record = (page, observed = true) => page.recording('example.com', { integrityObserved: true, cspObserved: observed });
const byHost = (rec) => Object.fromEntries(rec.inventory.endpoints.map((e) => [e.host, e]));

test('each endpoint gets the status of its most loosely governed request, and red with a status is a weak link', () => {
  const eps = byHost(record(site()));
  assert.equal(eps['www.example.com'].csp, null, 'nothing governs the top-level document');
  assert.equal(eps['scripts.vendor.net'].csp.status, 'allowlisted');
  assert.deepEqual(eps['scripts.vendor.net'].csp.directives, ['script-src']);
  assert.equal(eps['scripts.vendor.net'].csp.link, 'accepted-weak-link');
  assert.equal(eps['collect.metrics.net'].csp.status, 'allowlisted');
  assert.deepEqual(eps['collect.metrics.net'].csp.directives, ['connect-src']);
  assert.equal(eps['img.photos.net'].csp.status, 'broadly-allowed');
  assert.equal(eps['img.photos.net'].csp.link, 'unmanaged-weak-link');
  assert.equal(eps['cdn.pq.net'].csp.status, 'delegated', 'not named in script-src, but a nonce can allow any script');
  assert.equal(eps['cdn.pq.net'].csp.link, null, 'green is never a weak link');
  assert.equal(eps['scripts.vendor.net'].csp.reportOnly, 'not-allowed', 'Report-Only is judged apart');
});

test('acceptance: a document without CSP marks all its endpoints broadly-allowed', () => {
  const rec = record(site({ headers: {} }));
  for (const ep of rec.inventory.endpoints) {
    if (ep.host === 'www.example.com') continue;
    assert.equal(ep.csp.status, 'broadly-allowed', ep.host);
    assert.equal(ep.csp.reportOnly, null);
  }
  assert.equal(byHost(rec)['img.photos.net'].csp.link, 'unmanaged-weak-link');
  assert.deepEqual(rec.inventory.csp.counts.endpoints, { 'allowlisted': 0, 'delegated': 0, 'broadly-allowed': 4, 'not-allowed': 0 });
  assert.equal(rec.inventory.csp.documents[0].policies.length, 0);
});

test('a <meta http-equiv> policy is added to its document', () => {
  const eps = byHost(record(site({ headers: { 'content-security-policy': 'img-src *' }, meta: 'img-src https://img.photos.net' })));
  assert.equal(eps['img.photos.net'].csp.status, 'allowlisted', 'both enforced policies allow it, one by name');
  assert.equal(eps['img.photos.net'].csp.link, 'accepted-weak-link');
  const doc = record(site({ headers: {}, meta: "script-src 'self'" })).inventory.csp.documents[0];
  assert.deepEqual(doc.policies.map((p) => [p.disposition, p.source]), [['enforce', 'meta']]);
});

test('the document shows its policies, the evaluator findings and the latent hosts', () => {
  const rec = record(site());
  const [doc] = rec.inventory.csp.documents;
  assert.equal(doc.url, DOC);
  assert.equal(doc.top, true);
  assert.deepEqual(doc.policies.map((p) => p.disposition), ['enforce', 'report']);
  assert.ok(doc.findings.length > 0, 'CSP Evaluator finds img-src * and the missing object-src');
  assert.ok(doc.findings.every((f) => typeof f.severity === 'string' && typeof f.description === 'string'));
  assert.deepEqual(doc.latent.map((l) => l.source), ['https://unused.example.net']);
  assert.equal(rec.inventory.csp.counts.latent, 1);
  const summary = summaryOf(rec.inventory);
  assert.equal(summary.csp.recorded, true);
  assert.equal(summary.endpoints.find((e) => e.host === 'img.photos.net').csp.link, 'unmanaged-weak-link');
});

test('no nonce, hash or report query is stored, and the recording file cannot bring one in', () => {
  const page = site();
  const rec = record(page);
  const stored = JSON.stringify(page.resources());
  for (const secret of ['SECRETNONCE123', 'REPORTSECRET', 'token=']) assert.ok(!stored.includes(secret), secret);
  const doc = page.resources().find((r) => r.type === 'Document');
  assert.deepEqual(Object.keys(doc.csp), ['policies', 'findings']);
  const file = exportNative(rec);
  assert.ok(!JSON.stringify(file).includes('SECRETNONCE123'));
  // A file that carries a nonce gets it replaced on import, and the statuses come back.
  const tampered = JSON.parse(JSON.stringify(file));
  const fileDoc = tampered.resources.find((r) => r.type === 'Document');
  fileDoc.csp.policies[0].directives['script-src'].push("'nonce-SMUGGLED999'");
  fileDoc.csp.findings = [{ severity: 'high', description: 'SMUGGLED999' }];
  const back = importNative(JSON.stringify(tampered));
  assert.ok(!JSON.stringify(back).includes('SMUGGLED999'));
  const reopened = assembleRecording(back);
  assert.equal(byHost(reopened)['img.photos.net'].csp.link, 'unmanaged-weak-link');
  assert.equal(reopened.meta.capture.csp, true);
});

test('a policy never changes a colour; a recording without the capture shows “not recorded”', () => {
  const colours = (rec) => rec.inventory.endpoints.map((e) => [e.host, e.verdict, e.state, e.ruleIds.join(' '), e.findings.join(' ')]);
  const withCsp = record(site());
  const without = record(site(), false);
  const noPolicy = record(site({ headers: {} }));
  assert.deepEqual(colours(withCsp), colours(without));
  assert.deepEqual(colours(noPolicy), colours(without));
  assert.deepEqual(withCsp.inventory.pageVerdict.verdict, without.inventory.pageVerdict.verdict);
  assert.equal(without.inventory.csp.recorded, false);
  assert.ok(without.inventory.endpoints.every((e) => e.csp === null));
  assert.equal(summaryOf(without.inventory).csp.recorded, false);
});

test('the CSV and the CBOM carry the CSP status and the weak link; there is no CSP grade', () => {
  const rec = record(site());
  for (const header of [ENDPOINT_CSV_HEADER, RESOURCE_CSV_HEADER]) {
    assert.deepEqual(header.slice(header.indexOf('csp_status'), header.indexOf('csp_status') + 2), ['csp_status', 'csp_link']);
    assert.ok(!header.some((h) => /grade|score/.test(h)), 'no grade or score column');
  }
  const table = endpointRows(rec);
  const cell = (host, name) => table.rows.find((r) => r[table.header.indexOf('host')] === host)[table.header.indexOf(name)];
  assert.equal(cell('img.photos.net', 'csp_status'), 'broadly-allowed');
  assert.equal(cell('img.photos.net', 'csp_link'), 'unmanaged-weak-link');
  assert.equal(cell('www.example.com', 'csp_status'), '');
  const resources = resourceRows(rec);
  const script = resources.rows.find((r) => r[resources.header.indexOf('host')] === 'scripts.vendor.net');
  assert.equal(script[resources.header.indexOf('csp_status')], 'allowlisted');
  const bom = JSON.parse(cbomJson(rec, { fullUrls: false }));
  assert.deepEqual(cbomErrors(bom), []);
  assert.ok(JSON.stringify(bom).includes('unmanaged-weak-link'));
});
