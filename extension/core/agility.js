// Authentication and certificate agility (improvement brief, work package 5).
//
// Everything here reads evidence the recording already holds: the signature scheme of
// each handshake, the validity of the leaf certificate, and the chain where it was read.
// It adds fields to an endpoint and never touches its verdict, state, rules or roles:
// certificate data never changes an Exposure colour (section 7 of the brief). The flag
// IDs below start with R-CERT- but are flags of this lens, not rules: they never enter
// the rule order and never make anything red.

import { capAt, nextCapAfter } from './data/cert-caps.js';
import { signatureScheme } from './data/tls-names.js';

export const CERT_FLAG = Object.freeze({
  RENEWAL_LATE: 'R-CERT-RENEWAL-LATE',
  EXPIRING: 'R-CERT-EXPIRING',
});
export const CERT_FLAGS = Object.freeze(Object.values(CERT_FLAG));

export const CERT_FLAG_TEXT = Object.freeze({
  'R-CERT-RENEWAL-LATE': 'Less than a third of the certificate lifetime was left. Automated renewal usually replaces a certificate before that.',
  'R-CERT-EXPIRING': 'The certificate expires within the number of days set in Settings.',
});

/** Default for R-CERT-EXPIRING, in days (decision D4). */
export const DEFAULT_CERT_EXPIRING_DAYS = 7;

export const LIFETIME_BAND = Object.freeze({
  SHORT: 'short-lived',
  AUTOMATED: 'automated-likely',
  STANDARD: 'standard',
  LONG: 'long-lived',
});
export const LIFETIME_BANDS = Object.freeze(Object.values(LIFETIME_BAND));

export const LIFETIME_BAND_TEXT = Object.freeze({
  'short-lived': 'Short-lived: 10 days or less.',
  'automated-likely': 'Probably renewed automatically: 100 days or less.',
  'standard': 'Standard: 200 days or less.',
  'long-lived': 'Long-lived: more than 200 days.',
});

export const SIGNATURE_CLASS = Object.freeze({ CLASSICAL: 'classical', PQ: 'pq', HYBRID: 'hybrid', UNKNOWN: 'unknown' });

export const SIGNATURE_CLASS_TEXT = Object.freeze({
  classical: 'Classical: RSA, ECDSA or EdDSA. A quantum computer that can break it could impersonate the server.',
  pq: 'PQ: a post-quantum signature such as ML-DSA.',
  hybrid: 'Hybrid: a classical and a post-quantum signature together.',
  unknown: 'Unknown: the browser did not report the scheme, or reported one this build does not know.',
});

export const AGILITY_STATUS = Object.freeze({
  READ: 'read',
  INTERCEPTED: 'intercepted',
  NO_CERTIFICATE: 'no-certificate',
});

const DAY = 86_400;

/**
 * Class of a TLS signature scheme code point. Composite (hybrid) schemes have no IANA
 * code points yet; a name that joins ML-DSA with a classical algorithm is read as hybrid.
 */
export function signatureClass(code) {
  const scheme = signatureScheme(code);
  if (!scheme) return SIGNATURE_CLASS.UNKNOWN;
  if (/mldsa/i.test(scheme.name) && /(ecdsa|rsa|ed25519|ed448)/i.test(scheme.name)) return SIGNATURE_CLASS.HYBRID;
  if (scheme.pq === true) return SIGNATURE_CLASS.PQ;
  if (scheme.pq === false) return SIGNATURE_CLASS.CLASSICAL;
  return SIGNATURE_CLASS.UNKNOWN;
}

export function lifetimeBandOf(days) {
  if (!Number.isFinite(days)) return null;
  if (days <= 10) return LIFETIME_BAND.SHORT;
  if (days <= 100) return LIFETIME_BAND.AUTOMATED;
  if (days <= 200) return LIFETIME_BAND.STANDARD;
  return LIFETIME_BAND.LONG;
}

const CURVE_BITS = Object.freeze({ 'P-256': 256, 'P-384': 384, 'P-521': 521, secp256k1: 256, brainpoolP256r1: 256, brainpoolP384r1: 384, Ed25519: 256, Ed448: 456 });

/** Size of a public key in bits: the RSA modulus, or the size of the named curve. */
export function keyBitsOf(cert) {
  if (Number.isFinite(cert.publicKeyBits)) return cert.publicKeyBits;
  return CURVE_BITS[cert.publicKeyCurve] ?? CURVE_BITS[cert.publicKeyAlgorithm] ?? null;
}

/**
 * Lifetime and renewal of one leaf certificate.
 * @param {{validFrom: number, validTo: number}} cert validity in seconds since the epoch
 * @param {{atMs: number, expiringDays?: number}} options `atMs` is the end of the recording
 */
export function leafAgility(cert, { atMs, expiringDays = DEFAULT_CERT_EXPIRING_DAYS }) {
  const from = Number(cert.validFrom);
  const to = Number(cert.validTo);
  if (!(from > 0) || !(to > from)) return null;
  const at = atMs / 1000;
  const lifetimeDays = Math.round((to - from) / DAY);
  const remainingDays = Math.floor((to - at) / DAY);
  const remainingFraction = Math.max(0, Math.min(1, (to - at) / (to - from)));
  const cap = capAt(from * 1000);
  const next = nextCapAfter(atMs);
  const flags = [];
  if (remainingFraction < 1 / 3) flags.push(CERT_FLAG.RENEWAL_LATE);
  if (remainingDays < expiringDays) flags.push(CERT_FLAG.EXPIRING);
  return {
    certKey: cert.key,
    subject: cert.subject,
    issuer: cert.issuer,
    validFrom: from,
    validTo: to,
    lifetimeDays,
    remainingDays,
    remainingFraction: Math.round(remainingFraction * 1000) / 1000,
    band: lifetimeBandOf(lifetimeDays),
    capDays: cap.maxDays,
    overCap: lifetimeDays > cap.maxDays,
    nextCap: next ? { from: next.from, maxDays: next.maxDays } : null,
    flags,
  };
}

/** The certificates of a chain, each with key and signature, and the one that lives longest. */
export function chainAgility(chain) {
  if (!Array.isArray(chain) || !chain.length) return null;
  const certificates = chain.map((c) => ({
    subject: c.subject,
    issuer: c.issuer,
    notBefore: c.notBefore,
    notAfter: c.notAfter,
    publicKeyAlgorithm: c.publicKeyAlgorithm,
    publicKeyBits: keyBitsOf(c),
    publicKeyCurve: c.publicKeyCurve ?? null,
    signatureAlgorithm: c.signatureAlgorithm,
    pqPublicKey: c.pqPublicKey ?? null,
    pqSignature: c.pqSignature ?? null,
  }));
  let longest = null;
  for (const c of certificates) if (Number.isFinite(c.notAfter) && (!longest || c.notAfter > longest.notAfter)) longest = c;
  return {
    certificates,
    longestLivedChainKey: longest ? { subject: longest.subject, notAfter: longest.notAfter, publicKeyAlgorithm: longest.publicKeyAlgorithm, publicKeyBits: longest.publicKeyBits } : null,
  };
}

/**
 * The agility reading of one endpoint.
 * @param {object} ep a finished endpoint: state, connections, certKeys
 * @param {Map<string, object>|object} certs certificates by key
 * @param {{atMs: number, expiringDays?: number}} options
 */
export function endpointAgility(ep, certs, options) {
  const get = (key) => (certs instanceof Map ? certs.get(key) : certs?.[key]);
  // Behind interception the certificate and the handshake are the product's, not the endpoint's.
  if (ep.state === 'intercepted' || ep.interception) {
    return { status: AGILITY_STATUS.INTERCEPTED, text: 'not valid behind interception', signatures: [], leaves: [], leaf: null, chain: null, flags: [] };
  }
  const signatures = [];
  const seen = new Set();
  for (const c of ep.connections ?? []) {
    if (c.sigScheme === null || c.sigScheme === undefined || seen.has(c.sigScheme)) continue;
    seen.add(c.sigScheme);
    signatures.push({ code: c.sigScheme, name: signatureScheme(c.sigScheme)?.name ?? null, class: signatureClass(c.sigScheme) });
  }
  const leaves = (ep.certKeys ?? []).map(get).filter(Boolean).map((cert) => leafAgility(cert, options)).filter(Boolean);
  // The leaf that runs out first speaks for the endpoint.
  const leaf = [...leaves].sort((a, b) => a.remainingDays - b.remainingDays)[0] ?? null;
  const withChain = (ep.certKeys ?? []).map(get).find((cert) => cert?.chain?.length);
  const flags = [...new Set(leaves.flatMap((l) => l.flags))].sort();
  return {
    status: leaves.length || signatures.length ? AGILITY_STATUS.READ : AGILITY_STATUS.NO_CERTIFICATE,
    text: null,
    signatures,
    signatureClass: signatures.length ? worstClass(signatures.map((s) => s.class)) : null,
    leaves,
    leaf,
    chain: withChain ? chainAgility(withChain.chain) : null,
    flags,
  };
}

/** The weakest class among several: classical before unknown before hybrid before PQ. */
function worstClass(classes) {
  for (const c of ['classical', 'unknown', 'hybrid', 'pq']) if (classes.includes(c)) return c;
  return null;
}

/** Counts of the lens for a recording. */
export function agilityCounts(endpoints) {
  const counts = { flags: Object.fromEntries(CERT_FLAGS.map((f) => [f, 0])), bands: Object.fromEntries(LIFETIME_BANDS.map((b) => [b, 0])), signatureClasses: {}, intercepted: 0 };
  for (const ep of endpoints) {
    const a = ep.agility;
    if (!a) continue;
    if (a.status === AGILITY_STATUS.INTERCEPTED) { counts.intercepted += 1; continue; }
    for (const f of a.flags) counts.flags[f] += 1;
    if (a.leaf?.band) counts.bands[a.leaf.band] += 1;
    if (a.signatureClass) counts.signatureClasses[a.signatureClass] = (counts.signatureClasses[a.signatureClass] ?? 0) + 1;
  }
  return counts;
}

export { CERT_CAPS, CERT_CAPS_VERSION, capAt, nextCapAfter } from './data/cert-caps.js';
