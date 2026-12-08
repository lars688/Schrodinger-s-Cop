// The owasp.org reference recording: a real page, recorded with this extension on
// 5 December 2026 by scripts/record-reference.mjs and redacted by scripts/make-fixture.mjs
// (journey, name, identifiers, query strings and remote addresses removed).
//
// It is read here as any recording file is read, and every lens of the improvement brief
// is checked against what that page actually did: request accounting (WP1), roles and data
// (WP2), the page verdict (WP3), priority (WP4), certificates (WP5), CSP (WP6), owners
// (WP7) and the exports. To refresh it, record anew and update the numbers below.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import {
  ENDPOINT_STATES, REQUEST_STATES, assembleRecording, caKeyText, cbomJson, endpointRows, exportNative, importNative, resourceRows, summaryOf, vendorAskList,
} from '../../extension/core/index.js';
import { cbomErrors } from '../helpers/cbom-schema.mjs';

const FIXTURE = fileURLToPath(new URL('../fixtures/owasp.org-2026-12-05.json', import.meta.url));
const file = JSON.parse(readFileSync(FIXTURE, 'utf8'));
const rec = assembleRecording(importNative(file));
const inv = rec.inventory;
const SITE = 'owasp.org';
const STORAGE = 'remssssfmrgmyzqnpeas.supabase.co';
const ep = (host) => inv.endpoints.find((e) => e.host === host);
const sum = (counts, keys) => keys.reduce((n, k) => n + (counts[k] ?? 0), 0);

test('owasp.org: the fixture is redacted: no journey, no name, no query string, documentation addresses only', () => {
  assert.equal(file.format, 'schrodingers-cop-recording');
  assert.deepEqual(file.steps ?? [], []);
  assert.deepEqual(file.events ?? [], []);
  assert.equal(file.meta.name ?? '', '');
  const text = JSON.stringify(file);
  assert.ok(!/https?:\/\/[^"]*[?#]/.test(text), 'no address keeps a query string or fragment');
  for (const r of file.resources) assert.ok(r.remoteIp === null || r.remoteIp.startsWith('198.18.'), r.remoteIp);
});

test('owasp.org: every request is in one state, the buckets add up, and the totals are those its author saw', () => {
  const { counts } = inv;
  assert.equal(counts.requests.total, 155);
  assert.equal(counts.states.total, 2);
  assert.equal(sum(counts.requests, REQUEST_STATES), counts.requests.total);
  assert.equal(sum(counts.states, ENDPOINT_STATES), counts.states.total);
  assert.equal(counts.requests.total, file.recorded.counts.resources.total);
  assert.equal(counts.requests.green, 155, 'every request negotiated X25519MLKEM768');
  for (const e of inv.endpoints) {
    assert.equal(e.state, 'green', e.host);
    assert.deepEqual(e.ruleIds, ['R-PQ-KEX']);
    assert.deepEqual([...new Set(e.connections.map((c) => c.group))], ['X25519MLKEM768']);
  }
  assert.equal(ep(SITE).requestCount, 154);
  assert.equal(ep(STORAGE).requestCount, 1);
});

test('owasp.org: roles, data tier, attribution and the page verdict', () => {
  assert.deepEqual(ep(SITE).pageRoles, ['executes', 'receives-data']);
  assert.deepEqual(ep(SITE).roleCounts, { executes: 35, 'receives-data': 153, frames: 0, passive: 1 }, 'one passive request, counted per request only');
  assert.equal(ep(SITE).dataTier, 'high');
  assert.equal(ep(SITE).party, 'first');
  assert.equal(ep(SITE).sri.status, 'none', 'the site loads its own scripts without integrity attributes');
  assert.deepEqual(ep(STORAGE).pageRoles, ['passive']);
  assert.equal(ep(STORAGE).party, 'third');
  assert.equal(ep(STORAGE).organisation, 'Supabase');
  assert.equal(inv.pageVerdict.verdict, 'green');
  assert.equal(inv.pageVerdict.title, 'Chain holds');
  assert.deepEqual(inv.findings, [], 'no red link, so no finding and no priority');
  assert.deepEqual(inv.priority.counts, { P1: 0, P2: 0, P3: 0 });
});

test('owasp.org: certificates and signatures are read, and are classical', () => {
  for (const [host, scheme, remaining, flags] of [[SITE, 'rsa_pss_rsae_sha256', 65, []], [STORAGE, 'ecdsa_secp256r1_sha256', 48, ['R-CERT-CA-KEY']]]) {
    const a = ep(host).agility;
    assert.equal(a.status, 'read', host);
    assert.deepEqual(a.signatures.map((s) => s.name), [scheme]);
    assert.equal(a.signatureClass, 'classical');
    assert.equal(a.leaf.lifetimeDays, 90);
    assert.equal(a.leaf.band, 'automated-likely');
    assert.equal(a.leaf.remainingDays, remaining, 'counted from the end of the recording');
    assert.deepEqual(ep(host).certFlags, flags);
  }
  assert.equal(ep(SITE).verdict, 'green', 'a classical signature leaves the colour alone');
});

test('owasp.org: the CA keys above its certificates, read against the Chrome Root Program rule', () => {
  // The chain of the page was read: three RSA certificates above the leaf, so no rule applies.
  const site = ep(SITE).agility.caKey;
  assert.deepEqual([site.status, site.basis, site.keys.length], ['clear', 'chain', 0]);
  // The storage host has no chain of its own. Its issuer name is a CA key of the policy pack.
  const storage = ep(STORAGE).agility.caKey;
  assert.deepEqual([storage.status, storage.basis, storage.from, storage.inForce, storage.daysLeft], ['affected', 'issuer-name', '2027-03-15', false, 100]);
  assert.deepEqual(storage.keys.map((k) => [k.subject, k.family, k.curve, k.bits, k.source]), [['WE1', 'ECDSA', 'P-256', 256, 'pack']]);
  assert.equal(caKeyText(storage), 'Issued under WE1 (ECDSA P-256), matched by issuer name. Chrome plans to block a certificate under such a CA key from 15 March 2027, 100 days after this recording.');
  assert.deepEqual({ ...inv.counts.agility.caKey, rule: inv.counts.agility.caKey.rule.programId },
    { affected: 1, clear: 1, notRead: 0, total: 2, chain: 0, issuerName: 1, rule: 'chrome-root-program', from: '2027-03-15', inForce: false, daysLeft: 100 });
  // It is green and stays green: the reading is about the certificate, not the key exchange.
  assert.equal(ep(STORAGE).state, 'green');
  assert.equal(inv.pageVerdict.verdict, 'green');
  assert.deepEqual(inv.findings, []);
});

test('owasp.org: the CSP of the page, its evaluator findings, latent hosts and the status of each endpoint', () => {
  assert.equal(rec.meta.capture.csp, true);
  assert.equal(inv.csp.documents.length, 1);
  const [doc] = inv.csp.documents;
  assert.equal(doc.url, 'https://owasp.org/');
  assert.deepEqual(doc.policies.map((p) => [p.disposition, p.source]), [['enforce', 'header'], ['report', 'header']]);
  assert.ok(!JSON.stringify(doc.policies).match(/'nonce-[A-Za-z0-9+/=]{8,}'/), 'no nonce value is kept');
  assert.equal(doc.findings.length, 7);
  assert.deepEqual(doc.findings.filter((f) => f.severity === 'high').map((f) => [f.directive, f.type]), [['script-src', 'script-unsafe-inline']]);
  assert.equal(doc.latent.length, 13);
  assert.ok(doc.latent.some((l) => l.source === 'https://www.youtube.com'));
  assert.equal(ep(SITE).csp.status, 'broadly-allowed');
  assert.deepEqual(ep(SITE).csp.statusCounts, { allowlisted: 151, 'broadly-allowed': 2 });
  assert.equal(ep(STORAGE).csp.status, 'allowlisted');
  assert.deepEqual(ep(STORAGE).csp.directives, ['img-src']);
  for (const e of inv.endpoints) assert.equal(e.csp.link, null, 'green endpoints are never weak links');
});

test('owasp.org: no key exchange to fix, one certificate to ask a vendor about, and the exports agree with the inventory', () => {
  assert.deepEqual(ep(SITE).fixes, []);
  assert.deepEqual(ep(STORAGE).fixes, ['ask-vendor-certificate']);
  assert.equal(ep(STORAGE).owner.type, 'vendor');
  assert.deepEqual(vendorAskList(inv, { certificates: false }), [], 'no weak key exchange to ask about');
  const ask = vendorAskList(inv);
  assert.deepEqual(ask.map((g) => [g.organisation, g.endpoints.map((e) => [e.host, e.state, e.certFlags.join(' '), e.fixes.join(' ')])]),
    [['Supabase', [[STORAGE, 'green', 'R-CERT-CA-KEY', 'ask-vendor-certificate']]]]);
  const endpoints = endpointRows(rec);
  assert.equal(endpoints.rows.length, 2);
  const col = (name) => endpoints.header.indexOf(name);
  for (const row of endpoints.rows) {
    assert.equal(row[col('endpoint_verdict')], 'green');
    assert.equal(row[col('signature_class')], 'classical');
  }
  assert.equal(resourceRows(rec).rows.length, 155);
  assert.deepEqual(cbomErrors(JSON.parse(cbomJson(rec, { fullUrls: false }))), []);
  const again = assembleRecording(importNative(JSON.stringify(exportNative(rec))));
  assert.deepEqual(again.inventory.endpoints.map((e) => [e.host, e.state, e.csp?.status, e.agility.leaf.remainingDays]),
    inv.endpoints.map((e) => [e.host, e.state, e.csp?.status, e.agility.leaf.remainingDays]), 'a round trip through the file changes nothing');
  assert.equal(summaryOf(inv).pageVerdict.verdict, 'green');
});
