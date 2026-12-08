// The CA key reading: the keys of the CA certificates above a leaf certificate, read
// against the dated rules browser vendors announced (the trust programs of the policy pack).
//
// Acceptance: the reading appears in the endpoint, the counts, the fix options, the vendor
// ask list, the contact pack, the gate and the exports; it says how each key was read; and
// no test can make it change an Exposure colour, a state, a rule or a finding.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import Ajv from 'ajv';

import {
  CA_KEY_BASIS, CA_KEY_STATUS, CERT_FLAG, CERT_FLAG_TEXT, ENDPOINT_CSV_HEADER, FIX, FIX_TEXT, POLICY_PACK, RESOURCE_CSV_HEADER, SENSITIVITY_NOTICE, VENDOR_ASK_HEADER,
  assembleRecording, buildBaseline, caKeyReading, caKeyRules, caKeyText, cbomJson, contactPack, defaultPolicy, endpointAgility, endpointRows, evaluateGate,
  issuerKeysOf, longDate, normalisePolicy, organisationSummaryOf, packCaKey, policyExcerpt, reevaluateRecording, resourceRows, summaryOf, toCsv, trustPrograms,
  validatePack, vendorAskList, vendorAskRows, withPolicyPack,
} from '../../extension/core/index.js';
import { CLASSICAL, Page, tls } from '../helpers/cdp-fixtures.mjs';
import { cbomErrors } from '../helpers/cbom-schema.mjs';

const schema = JSON.parse(readFileSync(fileURLToPath(new URL('../../policy/policy-pack.schema.json', import.meta.url)), 'utf8'));
const schemaValid = new Ajv({ allErrors: true, strict: false }).compile(schema);
const clone = (value) => JSON.parse(JSON.stringify(value));

const AT = Date.parse('2026-12-05T12:00:00Z');
const BLOCK = '2027-03-15';
const LEAF_END = tls().validTo;

// Chain links as core/x509.js describes them.
const leaf = (extra = {}) => ({ subject: 'www.example.com', issuer: 'WE1', notAfter: LEAF_END, publicKeyAlgorithm: 'EC', publicKeyFamily: 'ECDSA', publicKeyCurve: 'P-256', ...extra });
const ecCa = (subject, curve, issuer = 'Some Root') => ({ subject, issuer, publicKeyAlgorithm: 'EC', publicKeyFamily: 'ECDSA', publicKeyCurve: curve });
const rsaCa = (subject, bits = 2048, issuer = 'Some Root') => ({ subject, issuer, publicKeyAlgorithm: 'RSA', publicKeyFamily: 'RSA', publicKeyBits: bits });
const cert = (issuer, chain = null) => ({ key: `c-${issuer}`, subject: 'www.example.com', issuer, validFrom: AT / 1000 - 864000, validTo: AT / 1000 + 6912000, chain });

test('the pack carries the Chrome Root Program rule with its source, and CA keys with a fingerprint and a source', () => {
  const programs = trustPrograms();
  assert.deepEqual(programs.map((p) => [p.id, p.product]), [['chrome-root-program', 'Chrome']]);
  const [program] = programs;
  assert.match(program.scope, /Chrome Root Store/);
  assert.match(program.scope, /not covered/, 'the scope says what the rule leaves out');
  assert.deepEqual(program.rules.map((r) => [r.appliesTo.kind, r.appliesTo.family, r.appliesTo.curve, r.from, r.status]), [['ca-key', ['ECDSA'], ['P-256'], BLOCK, 'disallowed']]);
  assert.ok(program.rules[0].citation.document && program.rules[0].citation.section);
  assert.ok(POLICY_PACK.sources.some((s) => s.url === program.document.url), 'the announcement is a source of the pack');

  assert.ok(POLICY_PACK.caKeys.length >= 5);
  for (const key of POLICY_PACK.caKeys) {
    assert.ok(key.name && key.family && key.source, key.name);
    assert.match(key.sha256, /^[0-9a-f]{64}$/, `${key.name} names the certificate it was read from`);
    assert.equal(caKeyRules(key).length, 1, `${key.name} is in the pack because a rule applies to it`);
  }
  assert.equal(new Set(POLICY_PACK.caKeys.map((k) => k.name)).size, POLICY_PACK.caKeys.length, 'one entry per name');
  assert.equal(packCaKey('WE1').curve, 'P-256');
  assert.equal(packCaKey('YE1'), null);
  assert.equal(packCaKey(''), null);
  assert.equal(packCaKey(undefined), null);

  assert.deepEqual(caKeyRules({ family: 'ECDSA', curve: 'P-256' }).map((r) => [r.programId, r.product, r.from, r.status]), [['chrome-root-program', 'Chrome', BLOCK, 'disallowed']]);
  assert.deepEqual(caKeyRules({ family: 'ECDSA', curve: 'P-384' }), []);
  assert.deepEqual(caKeyRules({ family: 'RSA', curve: null }), []);
  assert.deepEqual(caKeyRules(null), []);
  assert.equal(longDate(BLOCK), '15 March 2027');
  assert.equal(longDate('soon'), 'soon', 'a text that is not a date is left as it is');
});

test('a pack without the two sections is valid; a rule without a date, a key, a citation or a known status is not', () => {
  const bare = clone(POLICY_PACK);
  delete bare.trustPrograms;
  delete bare.caKeys;
  assert.deepEqual(validatePack(bare), [], 'a pack from before the trust programs still reads');
  assert.ok(schemaValid(bare), JSON.stringify(schemaValid.errors));
  assert.deepEqual(withPolicyPack(bare, () => trustPrograms()), []);

  const broken = [
    ['no date', (p) => { delete p.trustPrograms[0].rules[0].from; }],
    ['not a date', (p) => { p.trustPrograms[0].rules[0].from = 'next spring'; }],
    ['a status the texts cannot say', (p) => { p.trustPrograms[0].rules[0].status = 'deprecated'; }],
    ['a kind that is not read', (p) => { p.trustPrograms[0].rules[0].appliesTo.kind = 'leaf-key'; }],
    ['no key to apply to', (p) => { delete p.trustPrograms[0].rules[0].appliesTo.family; delete p.trustPrograms[0].rules[0].appliesTo.curve; }],
    ['no citation', (p) => { delete p.trustPrograms[0].rules[0].citation; }],
    ['no product', (p) => { delete p.trustPrograms[0].product; }],
    ['a CA key without a source', (p) => { delete p.caKeys[0].source; }],
    ['a CA key without a family', (p) => { delete p.caKeys[0].family; }],
  ];
  for (const [name, mutate] of broken) {
    const pack = clone(POLICY_PACK);
    mutate(pack);
    assert.ok(validatePack(pack).length > 0, `the runtime check refuses: ${name}`);
    assert.equal(schemaValid(pack), false, `the schema refuses: ${name}`);
  }
});

test('a chain that was read gives the keys themselves: the CA certificates count, the leaf does not', () => {
  const affected = caKeyReading([cert('WE1', [leaf(), ecCa('WE1', 'P-256', 'GTS Root R4'), ecCa('GTS Root R4', 'P-384', 'GTS Root R4')])], { atMs: AT });
  assert.deepEqual([affected.status, affected.basis, affected.from, affected.inForce, affected.daysLeft], [CA_KEY_STATUS.AFFECTED, CA_KEY_BASIS.CHAIN, BLOCK, false, 100]);
  assert.deepEqual(affected.keys.map((k) => [k.subject, k.family, k.curve, k.bits, k.basis, k.source]), [['WE1', 'ECDSA', 'P-256', 256, 'chain', 'chain']]);
  assert.equal(affected.rule.product, 'Chrome');
  assert.equal(caKeyText(affected), 'Issued under WE1 (ECDSA P-256), read from the chain. Chrome plans to block a certificate under such a CA key from 15 March 2027, 100 days after this recording.');

  // A leaf with such a key under CA certificates without one. The issuer name is in the
  // pack, and the chain that was read still decides.
  const clear = caKeyReading([cert('WE1', [leaf(), rsaCa('WE1'), rsaCa('Some Root', 4096)])], { atMs: AT });
  assert.deepEqual([clear.status, clear.basis, clear.keys.length, clear.rule, clear.from, clear.daysLeft], [CA_KEY_STATUS.CLEAR, CA_KEY_BASIS.CHAIN, 0, null, null, null]);
  assert.equal(caKeyText(clear), 'No browser rule in the policy pack applies to a CA key above this certificate. The CA keys were read from the chain.');

  const root = caKeyReading([cert('Issuing CA', [leaf({ issuer: 'Issuing CA' }), rsaCa('Issuing CA'), ecCa('Old Root', 'P-256', 'Old Root')])], { atMs: AT });
  assert.deepEqual([root.status, root.keys.map((k) => k.subject)], [CA_KEY_STATUS.AFFECTED, ['Old Root']], 'a root counts like any CA certificate');

  const both = caKeyReading([cert('Issuing CA', [leaf(), ecCa('Issuing CA', 'P-256'), ecCa('Cross', 'P-256')])], { atMs: AT });
  assert.deepEqual(both.keys.map((k) => k.subject), ['Issuing CA', 'Cross'], 'every CA key a rule applies to is named');
});

test('without a chain the issuer name is matched: against the chains of the recording, then the pack; otherwise not read', () => {
  const seen = issuerKeysOf({ a: cert('Private Issuing CA 7', [leaf(), ecCa('Private Issuing CA 7', 'P-256'), rsaCa('Private Root', 4096)]) });
  assert.deepEqual([...seen.keys()], ['Private Issuing CA 7', 'Private Root'], 'CA certificates only, never the leaf');

  const recording = caKeyReading([cert('Private Issuing CA 7')], { atMs: AT, issuerKeys: seen });
  assert.deepEqual([recording.status, recording.basis, recording.keys[0].source], [CA_KEY_STATUS.AFFECTED, CA_KEY_BASIS.ISSUER_NAME, 'recording']);
  assert.match(caKeyText(recording), /^Issued under Private Issuing CA 7 \(ECDSA P-256\), matched by issuer name\. /);

  const pack = caKeyReading([cert('WE1')], { atMs: AT, issuerKeys: seen });
  assert.deepEqual([pack.status, pack.basis, pack.keys[0].source, pack.keys[0].bits], [CA_KEY_STATUS.AFFECTED, CA_KEY_BASIS.ISSUER_NAME, 'pack', 256]);
  assert.deepEqual(caKeyReading([cert('WE1', [])], { atMs: AT }).keys.map((k) => k.source), ['pack'], 'an empty chain is no chain');
  // A chain that holds the leaf alone showed no CA key: it is never read as clear.
  assert.deepEqual(caKeyReading([cert('WE1', [leaf()])], { atMs: AT }).keys.map((k) => [k.basis, k.source]), [['issuer-name', 'pack']]);
  assert.equal(caKeyReading([cert('YE1', [leaf({ issuer: 'YE1' })])], { atMs: AT }).status, CA_KEY_STATUS.NOT_READ);

  const unknown = caKeyReading([cert('YE1')], { atMs: AT, issuerKeys: seen });
  assert.deepEqual([unknown.status, unknown.basis, unknown.keys.length], [CA_KEY_STATUS.NOT_READ, null, 0]);
  assert.match(caKeyText(unknown), /^Not read: /);

  // A name the recording saw with a key no rule applies to: clear, and said to be by name.
  const byName = caKeyReading([cert('Private Root')], { atMs: AT, issuerKeys: seen });
  assert.deepEqual([byName.status, byName.basis], [CA_KEY_STATUS.CLEAR, CA_KEY_BASIS.ISSUER_NAME]);
  assert.match(caKeyText(byName), /The CA keys were matched by issuer name\.$/);
  // The recording comes before the pack: what was seen beats what was listed.
  const shadow = caKeyReading([cert('WE1')], { atMs: AT, issuerKeys: new Map([['WE1', { subject: 'WE1', family: 'RSA', curve: null, bits: 2048, source: 'recording' }]]) });
  assert.equal(shadow.status, CA_KEY_STATUS.CLEAR);

  // Two certificates on one endpoint: one unread keeps it from being clear, one affected makes it affected.
  assert.equal(caKeyReading([cert('Private Root'), cert('YE1')], { atMs: AT, issuerKeys: seen }).status, CA_KEY_STATUS.NOT_READ);
  const mixed = caKeyReading([cert('YE1'), cert('WE1'), cert('Private Issuing CA 7', [leaf(), ecCa('Private Issuing CA 7', 'P-256')])], { atMs: AT, issuerKeys: seen });
  assert.deepEqual([mixed.status, mixed.basis, mixed.keys.map((k) => `${k.subject} ${k.basis}`)], [CA_KEY_STATUS.AFFECTED, CA_KEY_BASIS.CHAIN, ['WE1 issuer-name', 'Private Issuing CA 7 chain']]);
});

test('the date counts from the end of the recording: days left before it, in force from it', () => {
  const at = (iso) => caKeyReading([cert('WE1')], { atMs: Date.parse(iso) });
  assert.deepEqual([at('2027-03-14T12:00:00Z').inForce, at('2027-03-14T12:00:00Z').daysLeft], [false, 1]);
  assert.match(caKeyText(at('2027-03-14T12:00:00Z')), /from 15 March 2027, 1 day after this recording\.$/);
  assert.deepEqual([at('2027-03-14T23:59:59Z').inForce, at('2027-03-14T23:59:59Z').daysLeft], [false, 1]);
  assert.deepEqual([at('2027-03-15T00:00:00Z').inForce, at('2027-03-15T00:00:00Z').daysLeft], [true, 0]);
  assert.equal(caKeyText(at('2027-06-01T00:00:00Z')), 'Issued under WE1 (ECDSA P-256), matched by issuer name. Chrome set 15 March 2027 as the date from which it blocks a certificate under such a CA key.');
  for (const text of [caKeyText(at('2026-12-05T00:00:00Z')), caKeyText(at('2027-06-01T00:00:00Z')), CERT_FLAG_TEXT[CERT_FLAG.CA_KEY], FIX_TEXT[FIX.REPLACE_CERTIFICATE], FIX_TEXT[FIX.ASK_VENDOR_CERTIFICATE]]) {
    assert.doesNotMatch(text, /broken|insecure|unsafe|compliant|quantum[\s-]?(safe|secure|proof)/i, 'it says what was announced, not that a key is broken');
  }
});

test('a pack without a trust program reads nothing; no certificate, nothing; behind interception, nothing', () => {
  const { trustPrograms: dropped, ...older } = POLICY_PACK;
  assert.ok(dropped.length);
  assert.equal(withPolicyPack(older, () => caKeyReading([cert('WE1')], { atMs: AT })), null);
  assert.equal(caKeyReading([], { atMs: AT }), null);
  assert.equal(caKeyReading(undefined, { atMs: AT }), null);
  const certs = { 'c-WE1': cert('WE1') };
  const intercepted = endpointAgility({ state: 'intercepted', certKeys: ['c-WE1'], connections: [] }, certs, { atMs: AT });
  assert.equal(intercepted.caKey, null);
  assert.deepEqual(intercepted.flags, []);
  const read = endpointAgility({ state: 'green', certKeys: ['c-WE1'], connections: [] }, certs, { atMs: AT });
  assert.equal(read.caKey.status, CA_KEY_STATUS.AFFECTED);
  assert.deepEqual(read.flags, [CERT_FLAG.CA_KEY]);
});

// ---- the recording ----------------------------------------------------------------------

const DOC = 'https://www.example.com/';
const DOC_KEY = 'https://www.example.com:443';

/**
 *   www.example.com      the document with cookies, classical: first party, red
 *   scripts.vendor.net   a script, classical: third party, red, runs code
 *   cdn.pq.net           a script over PQ: third party, green
 */
function site({ docIssuer = 'YE1', vendorIssuer = 'YE1', pqIssuer = 'YE1', chain = null } = {}) {
  const page = new Page();
  page.document(DOC, { cookies: true, tls: { ...CLASSICAL, issuer: docIssuer, subjectName: 'www.example.com' } });
  page.parserScript('https://scripts.vendor.net/lib.js', DOC, { tls: { ...CLASSICAL, issuer: vendorIssuer, subjectName: 'scripts.vendor.net' } });
  page.parserScript('https://cdn.pq.net/ok.js', DOC, { tls: { issuer: pqIssuer, subjectName: 'cdn.pq.net' } });
  if (chain) assert.equal(page.capture.attachChain(DOC_KEY, chain), true, 'the chain belongs to the document');
  return page;
}
const all = { docIssuer: 'WE1', vendorIssuer: 'WE1', pqIssuer: 'WE1' };
const byHost = (rec) => Object.fromEntries(rec.inventory.endpoints.map((e) => [e.host, e]));

/** Everything of a recording a colour, a rule or a finding depends on. */
function colours(rec) {
  const inv = rec.inventory;
  return {
    verdict: inv.verdict,
    pageVerdict: inv.pageVerdict ? { verdict: inv.pageVerdict.verdict, title: inv.pageVerdict.title, weakest: inv.pageVerdict.weakest?.key ?? null } : null,
    findings: inv.findings.map((f) => `${f.id} ${f.endpoint} ${f.priority ?? ''}`),
    states: inv.counts.states,
    requests: inv.counts.requests,
    endpoints: inv.endpoints.map((e) => [e.key, e.verdict, e.state, e.ruleIds.join(' '), e.flags.join(' '), e.pageRoles?.join(' ') ?? null, e.dataTier, e.priority ?? null, e.policy?.kex ?? null]),
    resources: Object.entries(inv.resourceInfo).map(([id, r]) => [id, r.s, r.r?.join(' ') ?? null]),
  };
}

test('acceptance: no CA key, issuer name or chain changes a colour, a state, a rule or a finding', () => {
  const baseline = colours(site().recording());
  const p256Chain = [leaf(), ecCa('WE1', 'P-256', 'GTS Root R4'), ecCa('GTS Root R4', 'P-384', 'GTS Root R4')];
  const rsaChain = [leaf({ issuer: 'YR1' }), rsaCa('YR1'), rsaCa('Some Root', 4096)];
  const variants = [
    { docIssuer: 'WE1' }, { vendorIssuer: 'WE1' }, { pqIssuer: 'WE1' }, all,
    { docIssuer: 'WE1', chain: p256Chain }, { ...all, chain: p256Chain },
    { docIssuer: 'YR1', chain: rsaChain }, { docIssuer: 'YR1', vendorIssuer: 'YR1', pqIssuer: 'Some Root', chain: rsaChain },
  ];
  let flagged = 0;
  for (const variant of variants) {
    const page = site(variant);
    const rec = page.recording();
    flagged += rec.inventory.counts.agility.flags[CERT_FLAG.CA_KEY];
    assert.deepEqual(colours(rec), baseline, JSON.stringify(Object.keys(variant)));
    const again = assembleRecording({ meta: rec.meta, resources: page.resources(), certs: page.certs(), steps: [], events: [] });
    assert.deepEqual(colours(again), baseline, 'and read again from its stamp');
    for (const stopAt of ['2027-03-14T00:00:00Z', '2027-03-15T00:00:00Z', '2030-01-01T00:00:00Z']) {
      const later = assembleRecording({ meta: { ...rec.meta, stoppedAtMs: Date.parse(stopAt) }, resources: page.resources(), certs: page.certs(), steps: [], events: [] });
      assert.deepEqual(colours(later), baseline, `and after ${stopAt}`);
    }
  }
  assert.ok(flagged >= 9, 'the variants do raise the flag, so the comparison means something');
});

test('the recording: the flag, the counts, the summary, and a stamp that keeps the CA keys it used', () => {
  const rec = site(all).recording();
  const eps = byHost(rec);
  for (const host of ['www.example.com', 'scripts.vendor.net', 'cdn.pq.net']) {
    assert.deepEqual(eps[host].certFlags.filter((f) => f === CERT_FLAG.CA_KEY), [CERT_FLAG.CA_KEY], host);
    assert.equal(eps[host].agility.caKey.basis, CA_KEY_BASIS.ISSUER_NAME);
  }
  assert.equal(eps['cdn.pq.net'].state, 'green', 'a green endpoint is flagged and stays green');
  const counts = rec.inventory.counts.agility;
  assert.equal(counts.flags[CERT_FLAG.CA_KEY], 3);
  assert.deepEqual(counts.caKey, {
    affected: 3, clear: 0, notRead: 0, total: 3, chain: 0, issuerName: 3,
    rule: { programId: 'chrome-root-program', product: 'Chrome', title: 'Chrome Root Program', url: trustPrograms()[0].document.url, from: BLOCK, status: 'disallowed' },
    from: BLOCK, inForce: false, daysLeft: counts.caKey.daysLeft,
  });
  assert.ok(counts.caKey.daysLeft > 90 && counts.caKey.daysLeft < 110);
  assert.deepEqual(rec.meta.counts.agility.caKey, counts.caKey, 'the history keeps the count and the short rule, not the citation');
  assert.deepEqual(summaryOf(rec.inventory).endpoints.find((e) => e.host === 'cdn.pq.net').agility.caKey, { status: 'affected', basis: 'issuer-name', from: BLOCK });

  // The stamp: the trust programs, and of the CA keys only the issuers this recording saw.
  assert.deepEqual(rec.meta.cryptoPolicy.pack.caKeys.map((k) => k.name), ['WE1']);
  assert.deepEqual(rec.meta.cryptoPolicy.pack.trustPrograms, POLICY_PACK.trustPrograms);
  assert.deepEqual(site().recording().meta.cryptoPolicy.pack.caKeys, [], 'none seen, none kept');
  assert.equal(policyExcerpt({}).caKeys.length, POLICY_PACK.caKeys.length, 'without a list of issuers every CA key is kept');
  assert.deepEqual(validatePack({ ...rec.meta.cryptoPolicy.pack }), []);
  const stamped = assembleRecording({ meta: rec.meta, resources: rec.resources, certs: rec.certs });
  assert.equal(stamped.policyStamped, true);
  assert.deepEqual(stamped.inventory.counts.agility.caKey, counts.caKey, 'read from the stamp alone, it says the same');

  // No endpoint read: no count, so the summary shows nothing.
  const unread = site().recording().inventory.counts.agility.caKey;
  assert.deepEqual([unread.affected, unread.notRead, unread.total], [0, 3, 3]);
});

test('a chain read for the document names its CA key from the chain, and lends it to an endpoint with the same issuer', () => {
  const chain = [leaf({ issuer: 'Private Issuing CA 7' }), ecCa('Private Issuing CA 7', 'P-256', 'Private Root'), rsaCa('Private Root', 4096, 'Private Root')];
  const rec = site({ docIssuer: 'Private Issuing CA 7', vendorIssuer: 'Private Issuing CA 7', chain }).recording();
  const eps = byHost(rec);
  assert.deepEqual(eps['www.example.com'].agility.caKey.keys.map((k) => [k.subject, k.basis, k.source]), [['Private Issuing CA 7', 'chain', 'chain']]);
  assert.deepEqual(eps['scripts.vendor.net'].agility.caKey.keys.map((k) => [k.subject, k.basis, k.source]), [['Private Issuing CA 7', 'issuer-name', 'recording']]);
  assert.equal(eps['cdn.pq.net'].agility.caKey.status, CA_KEY_STATUS.NOT_READ);
  const { affected, notRead, chain: byChain, issuerName } = rec.inventory.counts.agility.caKey;
  assert.deepEqual([affected, notRead, byChain, issuerName], [2, 1, 1, 1]);
});

test('fix options, the vendor ask list and the contact pack name the certificate, beside the key exchange', () => {
  const rec = site(all).recording();
  const eps = byHost(rec);
  assert.deepEqual(eps['www.example.com'].fixes, [FIX.ENABLE_HYBRID_KEX, FIX.REPLACE_CERTIFICATE]);
  assert.deepEqual(eps['scripts.vendor.net'].fixes, [FIX.PIN_SRI, FIX.SELF_HOST, FIX.ASK_VENDOR_CERTIFICATE, FIX.REMOVE]);
  assert.deepEqual(eps['cdn.pq.net'].fixes, [FIX.ASK_VENDOR_CERTIFICATE], 'green: nothing to do about the key exchange');
  assert.deepEqual(byHost(site().recording())['cdn.pq.net'].fixes, []);

  const ask = vendorAskList(rec.inventory);
  const hosts = ask.flatMap((g) => g.endpoints.map((e) => e.host)).sort();
  assert.deepEqual(hosts, ['cdn.pq.net', 'scripts.vendor.net'], 'third parties only, the green one too');
  const green = ask.flatMap((g) => g.endpoints).find((e) => e.host === 'cdn.pq.net');
  assert.deepEqual([green.state, green.certFlags, green.fixes], ['green', [CERT_FLAG.CA_KEY], [FIX.ASK_VENDOR_CERTIFICATE]]);
  assert.match(green.caKey, /^Issued under WE1 \(ECDSA P-256\), matched by issuer name\. Chrome plans to block/);
  // The history by organisation keeps its meaning: weak in the key exchange.
  assert.deepEqual(vendorAskList(rec.inventory, { certificates: false }).flatMap((g) => g.endpoints.map((e) => [e.host, e.certFlags, e.caKey, e.fixes.includes(FIX.ASK_VENDOR_CERTIFICATE)])), [['scripts.vendor.net', [], '', false]]);
  assert.deepEqual(organisationSummaryOf(rec.inventory).flatMap((o) => o.hosts), ['scripts.vendor.net']);

  assert.deepEqual(VENDOR_ASK_HEADER.slice(10, 13), ['notice', 'cert_flags', 'ca_key'], 'after the ten columns there were, so none of those moved');
  const rows = vendorAskRows(rec.inventory, SENSITIVITY_NOTICE);
  const row = rows.find((r) => r[VENDOR_ASK_HEADER.indexOf('host')] === 'cdn.pq.net');
  assert.equal(row[VENDOR_ASK_HEADER.indexOf('cert_flags')], CERT_FLAG.CA_KEY);
  assert.equal(row[VENDOR_ASK_HEADER.indexOf('ca_key')], green.caKey);
  assert.equal(row[VENDOR_ASK_HEADER.indexOf('notice')], SENSITIVITY_NOTICE, 'the export says it is sensitive');
  assert.ok(toCsv(VENDOR_ASK_HEADER, rows).includes(SENSITIVITY_NOTICE));

  const text = contactPack(rec.inventory, eps['cdn.pq.net'].key, rec.meta).text;
  assert.match(text, /CA key \(R-CERT-CA-KEY\): Issued under WE1 \(ECDSA P-256\), matched by issuer name\. Chrome plans to block a certificate under such a CA key from 15 March 2027, \d+ days after this recording\./);
  assert.match(text, /Source: Chrome Root Program, Chrome Root Program, announcement of 4 December 2026, https:\/\/groups\.google\.com\/a\/ccadb\.org\//);
  assert.match(text, /Request: serve a certificate from a CA chain without such a CA key before 15 March 2027\./);
  assert.doesNotMatch(contactPack(site().recording().inventory, eps['cdn.pq.net'].key, rec.meta).text, /CA key|CA chain/);
});

test('the CSV and the CBOM carry the reading, how the key was read and the rule; the colour columns stay', () => {
  const rec = site({ pqIssuer: 'WE1' }).recording();
  for (const header of [ENDPOINT_CSV_HEADER, RESOURCE_CSV_HEADER]) {
    const at = header.indexOf('ca_key_status');
    assert.deepEqual(header.slice(at - 1, at + 3), ['policy_citation', 'ca_key_status', 'ca_key', 'ca_key_rule'], 'after every column there was, so none of those moved');
    assert.deepEqual(header.slice(at + 3), ['unprotected_now'], 'only columns added later follow');
  }
  const table = endpointRows(rec);
  const cell = (host, name) => table.rows.find((r) => r[table.header.indexOf('host')] === host)[table.header.indexOf(name)];
  assert.deepEqual(['ca_key_status', 'ca_key', 'ca_key_rule', 'endpoint_verdict', 'cert_flags'].map((n) => cell('cdn.pq.net', n)),
    ['affected', 'WE1 (ECDSA P-256), matched by issuer name', 'Chrome Root Program: disallowed from 2027-03-15', 'green', 'R-CERT-CA-KEY R-CERT-RENEWAL-LATE']);
  assert.deepEqual(['ca_key_status', 'ca_key', 'ca_key_rule', 'endpoint_verdict'].map((n) => cell('www.example.com', n)), ['not-read', '', '', 'red']);
  const requests = resourceRows(rec);
  const request = requests.rows.find((r) => r[requests.header.indexOf('host')] === 'cdn.pq.net');
  assert.equal(request[requests.header.indexOf('ca_key_status')], 'affected');
  assert.equal(request.length, requests.header.length);

  const bom = JSON.parse(cbomJson(rec, { fullUrls: false }));
  assert.deepEqual(cbomErrors(bom), []);
  const props = (item) => Object.fromEntries((item.properties ?? []).map((p) => [p.name.replace(/^.*:/, ''), p.value]));
  const service = (host) => props(bom.services.find((s) => JSON.stringify(s).includes(host)));
  assert.equal(service('cdn.pq.net')['ca-key-status'], 'affected');
  assert.equal(service('cdn.pq.net')['ca-key'], 'WE1 (ECDSA P-256), matched by issuer name');
  assert.equal(service('cdn.pq.net')['ca-key-rule'], 'Chrome Root Program: disallowed from 2027-03-15');
  assert.equal(service('www.example.com')['ca-key-status'], 'not-read');
  assert.equal(service('www.example.com')['ca-key'], undefined);
  const certificates = bom.components.filter((c) => c.cryptoProperties?.assetType === 'certificate');
  const flagged = certificates.filter((c) => props(c)['ca-key']);
  assert.deepEqual(flagged.map((c) => [c.name, props(c)['ca-key'], props(c)['ca-key-rule']]), [['cdn.pq.net', 'WE1 (ECDSA P-256), matched by issuer name', 'Chrome Root Program: disallowed from 2027-03-15']]);

  // With the chain read, the certificate names the key from its own chain.
  const chained = site({ docIssuer: 'WE1', chain: [leaf(), ecCa('WE1', 'P-256', 'GTS Root R4'), ecCa('GTS Root R4', 'P-384', 'GTS Root R4')] }).recording();
  const chainedBom = JSON.parse(cbomJson(chained, { fullUrls: false }));
  assert.deepEqual(cbomErrors(chainedBom), []);
  const own = chainedBom.components.find((c) => c.cryptoProperties?.assetType === 'certificate' && c.name === 'www.example.com');
  assert.equal(props(own)['ca-key'], 'WE1 (ECDSA P-256), read from the chain');
});

test('the gate: cert-ca-key warns by default, can fail or be ignored, and says who announced what', () => {
  const run = buildBaseline(site({ pqIssuer: 'WE1' }).recording(), { environment: 'staging' });
  const flaggedEndpoint = run.endpoints.find((e) => e.endpoint === 'https://cdn.pq.net:443');
  assert.deepEqual(flaggedEndpoint.caKey, { keys: 'WE1 (ECDSA P-256)', basis: 'issuer-name', product: 'Chrome', program: 'Chrome Root Program', from: BLOCK, inForce: false });
  assert.ok(flaggedEndpoint.certFlags.includes(CERT_FLAG.CA_KEY));
  for (const e of run.endpoints) if (e !== flaggedEndpoint) assert.ok(!Object.hasOwn(e, 'caKey'), `${e.endpoint} keeps the shape it had`);

  // Approved in the baseline or not, it is reported on every run until the certificate changes.
  const byDefault = evaluateGate(run, run, defaultPolicy());
  assert.equal(byDefault.failed, false);
  assert.deepEqual(byDefault.findings.map((f) => [f.type, f.action, f.endpoint, f.blockFrom]), [['cert-ca-key', 'warn', 'https://cdn.pq.net:443', BLOCK]]);
  assert.equal(byDefault.findings[0].message,
    'https://cdn.pq.net:443 presented a certificate issued under WE1 (ECDSA P-256), matched by issuer name; Chrome plans to block such a certificate from 15 March 2027 (R-CERT-CA-KEY).');

  const policyOf = (findings, formatVersion = 2) => normalisePolicy({ format: 'schrodingers-cop-policy', formatVersion, findings });
  assert.deepEqual(policyOf({ 'cert-ca-key': 'fail' }).problems, []);
  const strict = evaluateGate(run, run, policyOf({ 'cert-ca-key': 'fail' }).policy);
  assert.equal(strict.failed, true);
  assert.equal(evaluateGate(run, run, policyOf({ 'cert-ca-key': 'ignore' }).policy).findings[0].action, 'ignore');
  assert.equal(evaluateGate(run, run, policyOf({}, 1).policy).failed, false, 'a format 1 policy warns too, and never fails on it');

  // In force, and a run summary that carries the flag alone.
  const inForce = clone(run);
  inForce.endpoints.find((e) => e.caKey).caKey.inForce = true;
  assert.match(evaluateGate(run, inForce, defaultPolicy()).findings[0].message, /; Chrome set 15 March 2027 as the date from which it blocks such a certificate \(R-CERT-CA-KEY\)\.$/);
  const bare = clone(run);
  for (const e of bare.endpoints) delete e.caKey;
  assert.match(evaluateGate(run, bare, defaultPolicy()).findings[0].message, /issued under a CA key that a browser vendor set a block date for \(R-CERT-CA-KEY\)\.$/);
  // No flag, no finding.
  const clean = buildBaseline(site().recording(), { environment: 'staging' });
  assert.deepEqual(evaluateGate(clean, clean, defaultPolicy()).findings, []);
});

test('a recording stamped with an older pack shows no CA key reading until it is re-evaluated', () => {
  const page = site({ pqIssuer: 'WE1' });
  const rec = page.recording();
  const { trustPrograms: dropped, caKeys, ...olderPack } = rec.meta.cryptoPolicy.pack;
  assert.ok(dropped.length && caKeys.length);
  const meta = { ...rec.meta, cryptoPolicy: { ...rec.meta.cryptoPolicy, packVersion: '2026.12.0', pack: { ...olderPack, packVersion: '2026.12.0' } } };
  const stored = { meta, resources: page.resources(), certs: page.certs(), steps: [], events: [] };

  const before = assembleRecording(stored);
  assert.equal(before.policyStamped, true);
  for (const e of before.inventory.endpoints) {
    assert.equal(e.agility.caKey, null, e.host);
    assert.ok(!e.certFlags.includes(CERT_FLAG.CA_KEY));
    assert.ok(!e.fixes.includes(FIX.ASK_VENDOR_CERTIFICATE));
  }
  assert.equal(before.inventory.counts.agility.caKey, null);
  const beforeTable = endpointRows(before);
  const caKeyAt = beforeTable.header.indexOf('ca_key_status');
  assert.deepEqual(beforeTable.rows.map((r) => r.slice(caKeyAt, caKeyAt + 3)), beforeTable.rows.map(() => ['', '', '']), 'the export of the old reading is empty there too');

  const next = reevaluateRecording(stored, { atMs: AT });
  const after = assembleRecording({ ...stored, meta: next.meta, resources: next.resources });
  assert.equal(after.meta.cryptoPolicy.packVersion, POLICY_PACK.packVersion);
  assert.equal(byHost(after)['cdn.pq.net'].agility.caKey.status, CA_KEY_STATUS.AFFECTED);
  assert.equal(after.inventory.counts.agility.caKey.affected, 1);
  assert.deepEqual(colours(after), colours(before), 're-evaluating brings the reading in and moves no colour');
});
