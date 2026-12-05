// WP10, the cryptographic policy pack: the pack itself, the evaluator, and the acceptance
// criteria that unit tests can show (2, 3, 4, 6, 7 and the rule about IANA's Recommended column).
// Criterion 1 is test/unit/wp10-golden.test.mjs; 5 is test/unit/policy-refresh.test.mjs.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import Ajv from 'ajv';

import {
  DEFAULT_POLICY_PROFILE, DEFAULT_PROJECTION_DATE, POLICY_PACK, POLICY_PACK_VERSION, RULESET, assembleRecording, cbomJson, classifyResource, createMeta, derivedAllowlist,
  endpointRows, evaluate, finishMeta, importNative, keyBitsOf, packGroup, policyProfiles, resourceRows, restampMeta, reevaluateRecording, statusUnderText, stampedPack,
  validatePack, withPolicyPack,
} from '../../extension/core/index.js';
import { bundledText } from '../../scripts/policy-bundle.mjs';
import { policyStatusFailures } from '../../gate/src/runner.mjs';
import { parseArguments } from '../../gate/src/cli.mjs';
import { Page, T0 } from '../helpers/cdp-fixtures.mjs';
import { cbomErrors } from '../helpers/cbom-schema.mjs';

const root = new URL('../../', import.meta.url);
const read = (rel) => readFileSync(fileURLToPath(new URL(rel, root)), 'utf8');
const packText = read('policy/policy-pack.json');
const schema = JSON.parse(read('policy/policy-pack.schema.json'));
const validate = new Ajv({ allErrors: true, strict: false }).compile(schema);

test('the bundled pack is policy/policy-pack.json, version 2026.12.0, and it passes its schema and the runtime checks', () => {
  assert.equal(read('extension/core/data/policy-pack.generated.js'), bundledText(packText), 'run node scripts/policy-bundle.mjs');
  const pack = JSON.parse(packText);
  assert.equal(POLICY_PACK_VERSION, '2026.12.0');
  assert.ok(validate(pack), JSON.stringify(validate.errors));
  assert.deepEqual(validatePack(pack), []);
  assert.equal(DEFAULT_POLICY_PROFILE, 'nist-ir-8547');
  assert.equal(DEFAULT_PROJECTION_DATE, '2031-01-01');
  assert.deepEqual(policyProfiles().map((p) => p.id), ['nist-ir-8547', 'eu-roadmap']);
});

test('acceptance 2: no algorithm the pack classifies is named in shipped code outside policy/', () => {
  const needles = new Set();
  for (const g of POLICY_PACK.groups.filter((e) => e.review)) for (const n of [g.iana.name, ...(g.aliases ?? [])]) needles.add(n);
  for (const s of POLICY_PACK.signatureSchemes.filter((e) => e.review)) needles.add(s.iana.name);
  for (const c of POLICY_PACK.ciphers) { needles.add(c.chrome); if (c.suites?.tls13) needles.add(c.suites.tls13); }
  for (const o of POLICY_PACK.oids) needles.add(o.oid);
  // Structure, not classification: the DER parser must know which key OIDs carry curve
  // parameters (EC) or a modulus (RSA) to read them at all.
  const allowed = new Set(['extension/core/x509.js|1.2.840.10045.2.1', 'extension/core/x509.js|1.2.840.113549.1.1.1']);
  const files = [];
  for (const dir of ['extension', 'gate/src']) {
    for (const rel of readdirSync(fileURLToPath(new URL(dir, root)), { recursive: true })) {
      const path = `${dir}/${String(rel).replaceAll('\\', '/')}`;
      if (!/\.(m?js|html)$/.test(path) || path.includes('/vendor/') || path.endsWith('policy-pack.generated.js')) continue;
      files.push(path);
    }
  }
  assert.ok(files.length > 40, 'the walk found the code');
  const hits = [];
  for (const path of files) {
    const code = read(path).split('\n').filter((line) => !/^\s*(\/\/|\*|\/\*)/.test(line)).join('\n');
    for (const needle of needles) {
      const at = code.indexOf(needle);
      if (at === -1) continue;
      const before = code[at - 1] ?? ' ';
      const after = code[at + needle.length] ?? ' ';
      if (/[\w.]/.test(before) || /[\w]/.test(after) || (after === '.' && /\d/.test(code[at + needle.length + 1] ?? ''))) continue;
      if (!allowed.has(`${path}|${needle}`)) hits.push(`${path}: ${needle}`);
    }
  }
  assert.deepEqual(hits, []);
  // The curve sizes moved from agility.js into the pack with the values the code used.
  const sizes = { 'P-256': 256, 'P-384': 384, 'P-521': 521, secp256k1: 256, brainpoolP256r1: 256, brainpoolP384r1: 384, Ed25519: 256, Ed448: 456 };
  for (const [name, bits] of Object.entries(sizes)) {
    assert.equal(keyBitsOf({ publicKeyCurve: name }) ?? keyBitsOf({ publicKeyAlgorithm: name }), bits, name);
  }
  assert.equal(keyBitsOf({ publicKeyCurve: 'nonesuch' }), null);
});

test('acceptance 6: the pack fails validation when a profile rule lacks a citation', () => {
  for (const [p, r] of [[0, 0], [0, 5], [1, 2]]) {
    const pack = JSON.parse(packText);
    delete pack.profiles[p].rules[r].citation;
    assert.equal(validate(pack), false, `schema, profile ${p} rule ${r}`);
    assert.ok(validatePack(pack).some((m) => /citation/.test(m)), `runtime, profile ${p} rule ${r}`);
    const empty = JSON.parse(packText);
    empty.profiles[p].rules[r].citation = { document: 'NIST IR 8547' };
    assert.equal(validate(empty), false, 'a citation needs a section');
    assert.ok(validatePack(empty).length);
  }
});

test('the pack refuses a class for an entry nobody reviewed, and PQ key exchange for a classical group', () => {
  const pack = JSON.parse(packText);
  const unreviewed = pack.groups.find((g) => g.review === null);
  unreviewed.class = 'pq';
  assert.equal(validate(pack), false);
  assert.ok(validatePack(pack).some((m) => /nobody reviewed/.test(m)));
  const again = JSON.parse(packText);
  again.groups.find((g) => g.iana.name === 'x25519').kexCounts = true;
  assert.equal(validate(again), false);
  assert.ok(validatePack(again).some((m) => /only a pq or hybrid group/.test(m)));
});

test('IANA Recommended is a field of its own and never the class', () => {
  const byName = (n) => POLICY_PACK.groups.find((g) => g.iana.name === n);
  assert.equal(byName('X25519MLKEM768').iana.recommended, 'Y');
  assert.equal(byName('SecP256r1MLKEM768').iana.recommended, 'N');
  assert.equal(byName('X25519MLKEM768').class, byName('SecP256r1MLKEM768').class, 'same class whatever IANA recommends');
  assert.equal(byName('X25519Kyber768Draft00').iana.recommended, 'D');
  assert.equal(byName('x25519').iana.recommended, 'Y');
  assert.equal(byName('x25519').class, 'classical', 'recommended by the IETF and classical');
  assert.equal(byName('MLKEM768').class, 'unknown', 'not reviewed yet, whatever its name says');
  // Flipping the column changes nothing the evaluator says.
  const pack = JSON.parse(packText);
  for (const g of pack.groups) g.iana.recommended = g.iana.recommended === 'Y' ? 'N' : 'Y';
  for (const name of ['X25519MLKEM768', 'SecP256r1MLKEM768', 'X25519', 'P-256', 'MLKEM768']) {
    const before = evaluate({ kind: 'kex', name }, 'nist-ir-8547', '2031-01-01');
    const after = evaluate({ kind: 'kex', name }, 'nist-ir-8547', '2031-01-01', pack);
    assert.deepEqual([after.class, after.status], [before.class, before.status], name);
  }
});

test('D2: X25519Kyber768Draft00 is a hybrid that does not count as PQ key exchange, so it stays red', () => {
  const g = packGroup('X25519Kyber768Draft00');
  assert.equal(g.class, 'hybrid');
  assert.equal(g.kexCounts, false);
  assert.ok(!RULESET.pqAllowlist.groups.some((x) => x.name === 'X25519Kyber768Draft00'));
  const r = classifyResource({ url: 'https://a.example/', scheme: 'https', securityState: 'secure', tls: { protocol: 'TLS 1.3', group: 'X25519Kyber768Draft00', sigScheme: 0x0804 } });
  assert.deepEqual([r.verdict, r.ruleId], ['red', 'R-KEX-CLASSICAL']);
  assert.equal(evaluate({ kind: 'kex', name: 'X25519Kyber768Draft00' }, 'nist-ir-8547', '2031-01-01').status, 'not-assessed', 'pre-standard Kyber is not ML-KEM (Table 5)');
});

test('acceptance 3: an unknown code point gives Unknown with R-POLICY-UNKNOWN, and nothing crashes', () => {
  for (const observation of [
    { kind: 'kex', name: 'NotAGroup' }, { kind: 'kex', name: 'MLKEM768' }, { kind: 'kex', name: '' }, { kind: 'kex' },
    { kind: 'signature', code: 0xfefe }, { kind: 'signature', code: 0x0202 }, { kind: 'signature', code: 'nonsense' }, { kind: 'signature', code: null },
    { kind: 'cipher', name: 'AES_128_CCM' }, { kind: 'protocol', name: 'TLS 9.9' }, { kind: 'whatever' }, null, undefined,
  ]) {
    const r = evaluate(observation, 'nist-ir-8547', '2031-01-01');
    assert.equal(r.class, 'unknown', JSON.stringify(observation));
    assert.equal(r.status, 'not-assessed');
    assert.equal(r.ruleId, 'R-POLICY-UNKNOWN');
    assert.equal(r.citation, null);
    assert.equal(r.packVersion, '2026.12.0');
  }
  for (const group of ['NotAGroup', 'MLKEM768', 'curveSM2MLKEM768']) {
    for (const protocol of ['TLS 1.3', 'QUIC']) {
      const c = classifyResource({ url: 'https://a.example/', scheme: 'https', securityState: 'secure', tls: { protocol, group, sigScheme: 0xfefe, cipher: 'NOPE' } });
      assert.deepEqual([c.verdict, c.ruleId], ['unknown', 'R-POLICY-UNKNOWN'], `${protocol} ${group}`);
    }
  }
  // A whole recording with such a group assembles, exports and reads Unknown.
  const page = new Page();
  page.document('https://www.example.com/', { tls: { keyExchangeGroup: 'MLKEM1024X448', serverSignatureAlgorithm: 0xfefe } });
  const rec = page.recording();
  const ep = rec.inventory.endpoints[0];
  assert.equal(ep.verdict, 'unknown');
  assert.deepEqual(ep.ruleIds, ['R-POLICY-UNKNOWN']);
  assert.equal(ep.policy.kex, 'not-assessed');
  assert.equal(ep.connections[0].policy.kex.ruleId, 'R-POLICY-UNKNOWN');
  assert.deepEqual(cbomErrors(JSON.parse(cbomJson(rec))), []);
  assert.equal(endpointRows(rec).rows.length, 1);
});

test('NIST IR 8547: dates and statuses as Tables 2 to 6 give them', () => {
  const at = (kind, key, date, profile = 'nist-ir-8547') => evaluate(kind === 'signature' ? { kind, code: key } : { kind, name: key }, profile, date).status;
  for (const g of ['X25519', 'P-256', 'P-384', 'FFDHE2048', 'X448']) {
    assert.equal(at('kex', g, '2030-12-31'), 'acceptable', g);
    assert.equal(at('kex', g, '2031-01-01'), 'deprecated', g);
    assert.equal(at('kex', g, '2035-12-31'), 'deprecated', g);
    assert.equal(at('kex', g, '2036-01-01'), 'disallowed', g);
  }
  for (const g of ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024']) assert.equal(at('kex', g, '2040-01-01'), 'acceptable', g);
  for (const s of [0x0804, 0x0403, 0x0807]) {
    assert.equal(at('signature', s, '2030-06-01'), 'acceptable');
    assert.equal(at('signature', s, '2031-01-01'), 'deprecated');
    assert.equal(at('signature', s, '2036-01-01'), 'disallowed');
  }
  assert.equal(at('signature', 0x0201, '2026-12-05'), 'deprecated', 'SHA-1, footnote 4');
  assert.equal(at('signature', 0x0201, '2031-01-01'), 'disallowed');
  for (const s of [0x0904, 0x0905, 0x0906]) assert.equal(at('signature', s, '2040-01-01'), 'acceptable');
  assert.equal(at('cipher', 'AES_128_GCM', '2031-01-01'), 'acceptable');
  assert.equal(at('cipher', 'CHACHA20_POLY1305', '2031-01-01'), 'not-assessed', 'not in Table 6 or 7');
  assert.equal(at('cipher', '3DES_EDE_CBC', '2029-12-31'), 'not-assessed');
  assert.equal(at('cipher', '3DES_EDE_CBC', '2030-01-01'), 'disallowed');
  assert.equal(at('protocol', 'TLS 1.2', '2031-01-01'), 'not-assessed');
  const r = evaluate({ kind: 'kex', name: 'X25519' }, 'nist-ir-8547', '2031-01-01');
  assert.deepEqual([r.citation.document, r.citation.section, r.citation.table], ['NIST IR 8547', '4.1.2', 'Table 4']);
  assert.equal(statusUnderText(r), 'Status under NIST IR 8547 on 2031-01-01: Deprecated');
  assert.ok(!/complian/i.test(statusUnderText(r)));
});

test('EU roadmap (high-risk use cases): classical public-key crypto is disallowed after 2030, hybrids are acceptable', () => {
  const at = (o, date) => evaluate(o, 'eu-roadmap', date).status;
  assert.equal(at({ kind: 'kex', name: 'X25519' }, '2030-12-31'), 'not-assessed');
  assert.equal(at({ kind: 'kex', name: 'X25519' }, '2031-01-01'), 'disallowed');
  assert.equal(at({ kind: 'signature', code: 0x0804 }, '2031-01-01'), 'disallowed');
  assert.equal(at({ kind: 'kex', name: 'X25519MLKEM768' }, '2031-01-01'), 'acceptable');
  assert.equal(at({ kind: 'signature', code: 0x0905 }, '2031-01-01'), 'not-assessed', 'the roadmap keeps no algorithm list');
  assert.equal(at({ kind: 'cipher', name: 'AES_256_GCM' }, '2031-01-01'), 'not-assessed');
  assert.equal(evaluate({ kind: 'kex', name: 'X25519' }, 'no-such-profile', '2031-01-01').profileId, 'nist-ir-8547', 'an unknown profile falls back to the default');
});

const owasp = JSON.parse(read('test/fixtures/owasp.org-2026-12-05.json'));
const colours = (rec) => rec.inventory.endpoints.map((e) => [e.host, e.verdict, e.state, e.ruleIds.join(' '), e.flags.join(' '), e.agility?.signatureClass, e.connections.map((c) => `${c.verdict}/${c.ruleId}`).join(' ')]);

test('acceptance 4: switching profile or date changes status fields only', () => {
  const stored = importNative(owasp);
  const base = assembleRecording(stored);
  const seen = new Set();
  for (const [policyProfile, asOfDate] of [['nist-ir-8547', '2026-12-05'], ['nist-ir-8547', '2031-01-01'], ['nist-ir-8547', '2036-01-01'], ['eu-roadmap', '2031-01-01'], [undefined, undefined]]) {
    const rec = assembleRecording(stored, { policyProfile, asOfDate });
    assert.deepEqual(colours(rec), colours(base), `${policyProfile} ${asOfDate}`);
    assert.deepEqual(rec.inventory.counts.requests, base.inventory.counts.requests);
    assert.equal(rec.inventory.pageVerdict.verdict, base.inventory.pageVerdict.verdict);
    assert.deepEqual(rec.inventory.priority.counts, base.inventory.priority.counts);
    seen.add(rec.inventory.endpoints.map((e) => `${e.policy.kex}/${e.policy.signature}`).join(' '));
  }
  assert.equal(base.inventory.cryptoPolicy.asOfDate, '2031-01-01', 'the default date');
  assert.equal(base.inventory.cryptoPolicy.profileId, 'nist-ir-8547', 'the default profile');
  assert.deepEqual(base.inventory.endpoints.map((e) => [e.policy.kex, e.policy.signature]), [['acceptable', 'deprecated'], ['acceptable', 'deprecated']]);
  assert.ok(seen.size >= 3, 'the statuses did change');
});

test('acceptance 7: a recording keeps its result until the user re-evaluates it', () => {
  // A recording made when the pack classified MLKEM768 as PQ key exchange...
  const older = JSON.parse(packText);
  older.packVersion = '2026.11.9';
  Object.assign(older.groups.find((g) => g.iana.name === 'MLKEM768'), { class: 'pq', kexCounts: true, cyclonedx: { family: 'ML-KEM', primitive: 'kem', parameterSet: '768' }, review: { by: 'test', date: '2026-11-01', basis: 'test' } });
  older.allowlist.version = 'test-older';
  // Recorded while that pack was the bundled one: capture, rule set and stamp all from it.
  const stored = withPolicyPack(older, () => {
    const ruleSet = { ...RULESET, pqAllowlist: derivedAllowlist(older) };
    const page = new Page({ ruleSet });
    page.document('https://www.example.com/', { tls: { keyExchangeGroup: 'MLKEM768' } });
    page.request('https://cdn.example.net/app.js', { type: 'Script', tls: { keyExchangeGroup: 'X25519' } });
    page.capture.finalize();
    const resources = page.resources();
    const certs = page.certs();
    let meta = createMeta({ id: 'r7', targetDomain: 'example.com', startUrl: 'https://www.example.com/', startedAtMs: T0, ruleSet });
    const rec = assembleRecording({ meta, resources, certs });
    meta = finishMeta(meta, { reason: 'user', stoppedAtMs: T0 + 5000, inventory: rec.inventory });
    return { meta, resources, certs };
  });
  assert.ok(stored.meta.ruleSet.pqAllowlist.groups.some((g) => g.name === 'MLKEM768'));
  assert.equal(stored.meta.cryptoPolicy.packVersion, '2026.11.9');
  assert.ok(stampedPack(stored.meta.cryptoPolicy), 'the excerpt is usable');
  assert.ok(JSON.stringify(stored.meta.cryptoPolicy).length < 30_000, 'the excerpt is small');

  // ...opened with today's bundled pack, which does not classify MLKEM768: unchanged.
  const reopened = assembleRecording(stored);
  const site = reopened.inventory.endpoints.find((e) => e.host === 'www.example.com');
  assert.equal(site.verdict, 'green');
  assert.equal(site.connections[0].policy.kex.class, 'pq');
  assert.equal(site.connections[0].policy.kex.packVersion, '2026.11.9');
  assert.equal(reopened.inventory.cryptoPolicy.packVersion, '2026.11.9');
  assert.equal(reopened.policyStamped, true);
  // The exports say what the view says.
  const csv = endpointRows(reopened);
  const col = (n) => csv.header.indexOf(n);
  const row = csv.rows.find((r) => r[col('host')] === 'www.example.com');
  assert.equal(row[col('policy_pack')], '2026.11.9');
  assert.equal(row[col('kex_class')], 'pq');
  assert.equal(resourceRows(reopened).rows.length, 2);
  const bom = JSON.parse(cbomJson(reopened));
  assert.deepEqual(cbomErrors(bom), []);
  assert.equal(bom.metadata.properties.find((p) => p.name === 'schrodingers-cop:policy-pack').value, '2026.11.9');

  // A profile or date switch still changes statuses only, with the stamped classes.
  const later = assembleRecording(stored, { asOfDate: '2036-01-01' });
  assert.deepEqual(colours(later), colours(reopened));

  // Re-evaluating adopts today's pack and rules: MLKEM768 is not classified there.
  const again = reevaluateRecording(stored, { atMs: T0 + 9000 });
  assert.equal(again.meta.cryptoPolicy.packVersion, POLICY_PACK_VERSION);
  assert.equal(again.meta.cryptoPolicy.evaluatedAt, new Date(T0 + 9000).toISOString());
  assert.equal(again.meta.ruleSet, RULESET);
  assert.deepEqual([stored.meta.counts.endpoints.green, again.meta.counts.endpoints.green], [1, 0], 'the stored summary follows');
  assert.equal(stored.resources[0].verdict, 'green', 'the stored requests are not touched in place');
  const now = assembleRecording({ ...stored, ...again });
  const after = now.inventory.endpoints.find((e) => e.host === 'www.example.com');
  assert.deepEqual([after.verdict, after.ruleIds], ['unknown', ['R-POLICY-UNKNOWN']]);
  assert.equal(after.connections[0].policy.kex.class, 'unknown');
  assert.equal(now.policyStamped, true);
  // Stamping one that has none keeps its stored rules.
  const { cryptoPolicy, ...bare } = stored.meta;
  const lazy = restampMeta(bare, stored);
  assert.equal(lazy.ruleSet, stored.meta.ruleSet);
  assert.equal(lazy.cryptoPolicy.packVersion, POLICY_PACK_VERSION);
});

test('a doctored excerpt is not used, and an imported file is judged with the bundled pack', () => {
  assert.equal(stampedPack({ pack: { ...POLICY_PACK, groups: [{ ...POLICY_PACK.groups[0], class: 'quantum', review: null }] } }), null);
  assert.equal(stampedPack(null), null);
  const file = JSON.parse(JSON.stringify(owasp));
  file.meta.cryptoPolicy = { packVersion: '1999.01.0', evaluatedAt: '1999-01-01T00:00:00Z', pack: { evil: true } };
  const back = importNative(file);
  assert.equal(back.meta.sourcePackVersion, '1999.01.0');
  assert.equal(back.meta.cryptoPolicy.packVersion, POLICY_PACK_VERSION);
});

test('the gate fails on a status only when asked, and only for key exchange at or past it', () => {
  const rec = assembleRecording(importNative(owasp), { asOfDate: '2036-01-01' });
  assert.deepEqual(policyStatusFailures(rec.inventory, null), []);
  assert.deepEqual(policyStatusFailures(rec.inventory, 'deprecated'), [], 'hybrid key exchange is acceptable; the classical signature does not count');
  const page = new Page();
  page.document('https://www.example.com/', { tls: { keyExchangeGroup: 'X25519' } });
  const classical = assembleRecording({ meta: page.recording().meta, resources: page.resources(), certs: page.certs() }, { asOfDate: '2031-01-01' });
  assert.deepEqual(policyStatusFailures(classical.inventory, 'deprecated').map((f) => [f.host, f.status]), [['www.example.com', 'deprecated']]);
  assert.deepEqual(policyStatusFailures(classical.inventory, 'disallowed'), []);
  const options = parseArguments(['run', '--profile', 'eu-roadmap', '--as-of', '2031-01-01', '--fail-on-status', 'disallowed']);
  assert.deepEqual([options.profile, options.asOf, options.failOnStatus], ['eu-roadmap', '2031-01-01', 'disallowed']);
});
