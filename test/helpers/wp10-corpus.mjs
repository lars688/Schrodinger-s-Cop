// WP10 day-one corpus (docs/wp10-mapping.md §5). It runs the classification code over a
// fixed set of observations and records everything a colour, a rule ID, a signature
// class or a CBOM field depends on. scripts/wp10-golden.mjs wrote the result to
// test/fixtures/wp10-golden.json from the code before the policy pack existed, and
// test/unit/wp10-golden.test.mjs checks that the code reading the pack still gives it.

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import {
  RULESET, assembleRecording, authenticationReading, cbomJson, classifyResource, describeCipher, describeGroup, describeOid,
  endpointRows, importNative, resourceFlags, signatureClass, signatureScheme,
} from '../../extension/core/index.js';

// Groups as Chrome names them, the IANA groups the code did not know, and nonsense.
export const GROUPS = [
  'X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'X25519Kyber768Draft00', 'X25519', 'X448',
  'P-256', 'P-384', 'P-521', 'FFDHE2048', 'FFDHE3072',
  'MLKEM512', 'MLKEM768', 'MLKEM1024', 'SecP256r1MLKEM512', 'MLKEM512X25519', 'curveSM2MLKEM768', 'MLKEM1024X448', 'SecP256r1Kyber768Draft00',
  'NotAGroup', '',
];
export const UNKNOWN_GROUPS = new Set(['MLKEM512', 'MLKEM768', 'MLKEM1024', 'SecP256r1MLKEM512', 'MLKEM512X25519', 'curveSM2MLKEM768', 'MLKEM1024X448', 'SecP256r1Kyber768Draft00', 'NotAGroup']);
export const PROTOCOLS = ['TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3', 'QUIC', 'SSL 3.0', 'TLS 9.9', 'Nonsense'];
export const SIG_CODES = [0x0201, 0x0203, 0x0401, 0x0403, 0x0420, 0x0501, 0x0503, 0x0520, 0x0601, 0x0603, 0x0620, 0x0804, 0x0805, 0x0806,
  0x0807, 0x0808, 0x0809, 0x080a, 0x080b, 0x081a, 0x081b, 0x081c, 0x0904, 0x0905, 0x0906, 0xfefe, null];
export const CIPHERS = ['AES_128_GCM', 'AES_256_GCM', 'CHACHA20_POLY1305', 'AES_128_CBC', 'AES_256_CBC', '3DES_EDE_CBC', 'aes_128_gcm', 'AES_128_CCM', ''];
export const OIDS = [
  '1.2.840.113549.1.1.1', '1.2.840.113549.1.1.10', '1.2.840.10045.2.1', '1.3.101.112', '1.3.101.113', '1.2.840.10040.4.1',
  '2.16.840.1.101.3.4.3.17', '2.16.840.1.101.3.4.3.18', '2.16.840.1.101.3.4.3.19',
  '1.2.840.113549.1.1.5', '1.2.840.113549.1.1.11', '1.2.840.113549.1.1.12', '1.2.840.113549.1.1.13',
  '1.2.840.10045.4.1', '1.2.840.10045.4.3.2', '1.2.840.10045.4.3.3', '1.2.840.10045.4.3.4',
  ...Array.from({ length: 14 }, (_, i) => `2.16.840.1.101.3.4.3.${19 + i}`), '1.2.3.4',
];
const CHAINS = {
  none: null,
  classical: { chain: [{ pqSignature: false, pqPublicKey: false }, { pqSignature: false, pqPublicKey: false, selfSigned: true }] },
  pq: { chain: [{ pqSignature: true, pqPublicKey: true }, { pqSignature: false, pqPublicKey: true, selfSigned: true }] },
  mixed: { chain: [{ pqSignature: true, pqPublicKey: true }, { pqSignature: false, pqPublicKey: false }] },
  unread: { chain: [{ pqSignature: null, pqPublicKey: null }] },
};

const AUTH_RED = { ...RULESET, policy: { ...RULESET.policy, classicalAuthenticationIsRed: true } };

function resource({ protocol = 'TLS 1.3', group = 'X25519MLKEM768', sig = 0x0804, cipher = 'AES_128_GCM', state = 'secure', url = 'https://a.example/', failure = null }) {
  return { url, scheme: url.split(':')[0], securityState: state, tls: protocol === null ? null : { protocol, group, cipher, sigScheme: sig }, failure };
}

function reading(r, cert = null) {
  const out = {};
  for (const [name, rs] of [['default', RULESET], ['authRed', AUTH_RED]]) {
    const c = classifyResource(r, rs, cert);
    out[name] = { verdict: c.verdict, ruleId: c.ruleId, flags: resourceFlags(r, c), groupOnAllowlist: c.observed.groupOnAllowlist, authentication: c.observed.authentication, signatureScheme: c.observed.signatureScheme };
  }
  return out;
}

/** Everything the day-one test compares, keyed so a difference names its case. */
export function corpusReadings() {
  const cases = {};
  for (const group of GROUPS) for (const protocol of PROTOCOLS) cases[`kex ${protocol} ${group || '(none)'}`] = reading(resource({ protocol, group }));
  for (const sig of SIG_CODES) {
    for (const [chain, cert] of Object.entries(CHAINS)) cases[`auth ${sig === null ? 'none' : sig.toString(16)} ${chain}`] = reading(resource({ sig }), cert);
  }
  for (const state of ['secure', 'insecure', 'neutral']) cases[`state ${state}`] = reading(resource({ state }));
  cases['cert error'] = reading(resource({ protocol: null, failure: { errorText: 'net::ERR_CERT_AUTHORITY_INVALID' } }));
  cases.cleartext = reading(resource({ url: 'http://a.example/', protocol: null }));
  cases['no evidence'] = reading(resource({ protocol: null }));

  const tables = {
    groups: Object.fromEntries(GROUPS.map((g) => [g || '(none)', describeGroup(g)])),
    ciphers: Object.fromEntries(CIPHERS.map((c) => [c || '(none)', describeCipher(c)])),
    signatures: Object.fromEntries(SIG_CODES.map((s) => [s === null ? 'none' : s.toString(16), { scheme: signatureScheme(s), class: signatureClass(s) }])),
    oids: Object.fromEntries(OIDS.map((o) => [o, describeOid(o)])),
    authentication: Object.fromEntries(Object.entries(CHAINS).map(([k, cert]) => [k, authenticationReading({ sigScheme: 0x0804 }, cert)])),
    allowlist: RULESET.pqAllowlist,
  };
  return { cases, tables, owasp: owaspReadings() };
}

/** The parts of the owasp.org recording that the pack could change. */
export function owaspReadings() {
  const file = JSON.parse(readFileSync(fileURLToPath(new URL('../fixtures/owasp.org-2026-12-05.json', import.meta.url)), 'utf8'));
  const rec = assembleRecording(importNative(file));
  const inv = rec.inventory;
  const cbom = JSON.parse(cbomJson(rec, { fullUrls: false }));
  const old = new Set(['role', 'pq-allowlist', 'hybrid', 'authentication']);
  const components = (cbom.components ?? []).filter((c) => c.type === 'cryptographic-asset').map((c) => ({
    ref: c['bom-ref'], name: c.name, cryptoProperties: c.cryptoProperties,
    properties: (c.properties ?? []).filter((p) => old.has(p.name)),
  }));
  const rows = endpointRows(rec);
  const col = (n) => rows.header.indexOf(n);
  return {
    verdict: inv.pageVerdict.verdict,
    counts: inv.counts.requests,
    endpoints: inv.endpoints.map((e) => ({ host: e.host, state: e.state, ruleIds: e.ruleIds, flags: e.flags, authReading: e.authReading, signatureClass: e.agility?.signatureClass ?? null })),
    csv: rows.rows.map((r) => ['endpoint_verdict', 'signature_class'].map((n) => r[col(n)])),
    cbom: components,
  };
}
