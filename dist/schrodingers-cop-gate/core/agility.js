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
import { caKeyRules, longDate, packCaKey, packKeyBits, signatureSchemeClass, trustPrograms } from './crypto-policy.js';

export const CERT_FLAG = Object.freeze({
  RENEWAL_LATE: 'R-CERT-RENEWAL-LATE',
  EXPIRING: 'R-CERT-EXPIRING',
  CA_KEY: 'R-CERT-CA-KEY',
});
export const CERT_FLAGS = Object.freeze(Object.values(CERT_FLAG));

export const CERT_FLAG_TEXT = Object.freeze({
  'R-CERT-RENEWAL-LATE': 'Less than a third of the certificate lifetime was left. Automated renewal usually replaces a certificate before that.',
  'R-CERT-EXPIRING': 'The certificate expires within the number of days set in Settings.',
  'R-CERT-CA-KEY': 'The certificate was issued under a CA key with a block date: a browser vendor announced the date from which it blocks certificates under such a key. The key, the browser and the date are in the endpoint details.',
});

// The CA key reading: the keys of the CA certificates above a leaf, read against the dated
// rules browser vendors announced (the trust programs of the policy pack). It says what was
// observed and what the vendor announced, never that a key is broken.
export const CA_KEY_STATUS = Object.freeze({ AFFECTED: 'affected', CLEAR: 'clear', NOT_READ: 'not-read' });
export const CA_KEY_STATUSES = Object.freeze(Object.values(CA_KEY_STATUS));
export const CA_KEY_BASIS = Object.freeze({ CHAIN: 'chain', ISSUER_NAME: 'issuer-name' });

export const CA_KEY_STATUS_TEXT = Object.freeze({
  'affected': 'A CA certificate above this certificate has a key that a browser vendor set a block date for.',
  'clear': 'No browser rule in the policy pack applies to a CA key above this certificate.',
  'not-read': 'Not read: the chain is not available for this endpoint, and the key of its issuer is not known from this recording or the policy pack.',
});

export const CA_KEY_BASIS_TEXT = Object.freeze({
  'chain': 'read from the chain',
  'issuer-name': 'matched by issuer name',
});

/** Where the key behind an issuer name came from. */
export const CA_KEY_SOURCE_TEXT = Object.freeze({
  'chain': 'The key was read from the chain of this endpoint.',
  'recording': 'The chain is not available for this endpoint. The same issuer name was read in another chain of this recording.',
  'pack': 'The chain is not available for this endpoint. The policy pack holds the key of a CA certificate with this name.',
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
  unknown: 'Unknown: the browser did not report the scheme, or reported one the policy pack does not classify.',
});

export const AGILITY_STATUS = Object.freeze({
  READ: 'read',
  INTERCEPTED: 'intercepted',
  NO_CERTIFICATE: 'no-certificate',
});

const DAY = 86_400;

/**
 * Class of a TLS signature scheme code point, as the reviewed policy pack gives it (WP10).
 * A composite (hybrid) scheme is hybrid only once the pack says so; nothing is guessed from
 * its name.
 */
export function signatureClass(code) {
  const cls = signatureSchemeClass(code);
  return Object.values(SIGNATURE_CLASS).includes(cls) ? cls : SIGNATURE_CLASS.UNKNOWN;
}

export function lifetimeBandOf(days) {
  if (!Number.isFinite(days)) return null;
  if (days <= 10) return LIFETIME_BAND.SHORT;
  if (days <= 100) return LIFETIME_BAND.AUTOMATED;
  if (days <= 200) return LIFETIME_BAND.STANDARD;
  return LIFETIME_BAND.LONG;
}

/** Size of a public key in bits: the RSA modulus, or the size of the named curve (from the policy pack). */
export function keyBitsOf(cert) {
  if (Number.isFinite(cert.publicKeyBits)) return cert.publicKeyBits;
  return packKeyBits(cert.publicKeyCurve) ?? packKeyBits(cert.publicKeyAlgorithm) ?? null;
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

/** The key of a CA certificate in a chain, as the trust rules read it. */
function linkKey(link) {
  return { subject: link.subject ?? '', family: link.publicKeyFamily ?? link.publicKeyAlgorithm ?? null, curve: link.publicKeyCurve ?? null, bits: keyBitsOf(link) };
}

/**
 * The keys of the CA certificates that the chains of a recording showed, by subject name.
 * An endpoint without a chain of its own is matched against them by the name of its issuer.
 * @param {Map<string, object>|object} certs certificates by key
 * @returns {Map<string, {subject: string, family: string|null, curve: string|null, bits: number|null, source: string}>}
 */
export function issuerKeysOf(certs) {
  const out = new Map();
  const all = certs instanceof Map ? certs.values() : Object.values(certs ?? {});
  for (const cert of all) {
    for (const link of (cert?.chain ?? []).slice(1)) {
      if (link?.subject && !out.has(link.subject)) out.set(link.subject, { ...linkKey(link), source: 'recording' });
    }
  }
  return out;
}

/** The key the policy pack holds for a CA certificate of this name, or null. */
function packIssuerKey(name) {
  const known = packCaKey(name);
  if (!known) return null;
  return { subject: known.name, family: known.family, curve: known.curve ?? null, bits: known.keyBits ?? packKeyBits(known.curve) ?? null, source: 'pack' };
}

/**
 * The CA keys above the leaf certificates of one endpoint, read against the trust programs
 * of the policy pack. A chain that was read gives the keys themselves. Without a chain, or
 * with one that holds the leaf alone, the name of the issuer is all there is: it is matched against the chains of the recording,
 * then against the CA keys of the pack. A name that matches neither leaves the endpoint
 * not read: nothing is said about a key nobody saw. Returns null when the pack has no trust
 * program (a recording read with an older pack) or the endpoint presented no certificate.
 *
 * @param {object[]} leafCerts the certificate records of the endpoint
 * @param {{atMs: number, issuerKeys?: Map<string, object>|null}} options `atMs` is the end of the recording
 */
export function caKeyReading(leafCerts, { atMs, issuerKeys = null } = {}) {
  if (!trustPrograms().length || !leafCerts?.length) return null;
  const found = new Map();
  let unread = 0;
  let byName = 0;
  const add = (key, basis, source, rule) => {
    const id = `${key.subject}|${basis}`;
    if (!found.has(id)) found.set(id, { subject: key.subject, family: key.family, curve: key.curve, bits: key.bits, basis, source, rule });
  };
  for (const cert of leafCerts) {
    if (cert.chain?.length > 1) {
      for (const link of cert.chain.slice(1)) {
        const key = linkKey(link);
        const rule = caKeyRules(key)[0];
        if (rule) add(key, CA_KEY_BASIS.CHAIN, 'chain', rule);
      }
      continue;
    }
    const known = issuerKeys?.get(cert.issuer) ?? packIssuerKey(cert.issuer);
    if (!known) { unread += 1; continue; }
    byName += 1;
    const rule = caKeyRules(known)[0];
    if (rule) add(known, CA_KEY_BASIS.ISSUER_NAME, known.source, rule);
  }
  const keys = [...found.values()];
  if (!keys.length) {
    // Clear only when every certificate of the endpoint was read; the weaker basis speaks.
    if (unread) return { status: CA_KEY_STATUS.NOT_READ, basis: null, keys, rule: null, from: null, inForce: false, daysLeft: null };
    return { status: CA_KEY_STATUS.CLEAR, basis: byName ? CA_KEY_BASIS.ISSUER_NAME : CA_KEY_BASIS.CHAIN, keys, rule: null, from: null, inForce: false, daysLeft: null };
  }
  const rule = keys.map((k) => k.rule).sort((a, b) => (a.from < b.from ? -1 : a.from > b.from ? 1 : 0))[0];
  const fromMs = Date.parse(`${rule.from}T00:00:00Z`);
  return {
    status: CA_KEY_STATUS.AFFECTED,
    basis: keys.some((k) => k.basis === CA_KEY_BASIS.CHAIN) ? CA_KEY_BASIS.CHAIN : CA_KEY_BASIS.ISSUER_NAME,
    keys,
    rule,
    from: rule.from,
    inForce: atMs >= fromMs,
    daysLeft: Math.max(0, Math.ceil((fromMs - atMs) / (DAY * 1000))),
  };
}

/** “WE1 (ECDSA 256 bit)”: the name and the key of one CA certificate. */
function caKeyName(key) {
  const what = [key.family, key.curve ?? (key.bits ? `${key.bits} bit` : null)].filter(Boolean).join(' ');
  return what ? `${key.subject} (${what})` : key.subject;
}

/** The CA keys a rule applies to, by name. */
export function caKeyNames(reading) {
  return (reading?.keys ?? []).map(caKeyName).join(', ');
}

/** What the vendor announced, counted from the end of the recording. */
export function caKeyRuleText(reading) {
  const rule = reading?.rule;
  if (!rule) return '';
  if (reading.inForce) return `${rule.product} set ${longDate(rule.from)} as the date from which it blocks a certificate under such a CA key.`;
  return `${rule.product} plans to block a certificate under such a CA key from ${longDate(rule.from)}, ${reading.daysLeft} ${reading.daysLeft === 1 ? 'day' : 'days'} after this recording.`;
}

/** The CA key reading of an endpoint in words: which key, how it was read, and what was announced. */
export function caKeyText(reading) {
  if (!reading) return '';
  if (reading.status === CA_KEY_STATUS.AFFECTED) return `Issued under ${caKeyNames(reading)}, ${CA_KEY_BASIS_TEXT[reading.basis]}. ${caKeyRuleText(reading)}`;
  if (reading.status === CA_KEY_STATUS.CLEAR) return `${CA_KEY_STATUS_TEXT.clear} The CA keys were ${CA_KEY_BASIS_TEXT[reading.basis]}.`;
  return CA_KEY_STATUS_TEXT[reading.status] ?? '';
}

/** The rule a reading comes under, as a count or an export keeps it: who announced it and from when. */
export function caKeyRuleBrief(rule) {
  return rule ? { programId: rule.programId, product: rule.product, title: rule.title, url: rule.url ?? '', from: rule.from, status: rule.status } : null;
}

/** “Chrome Root Program: disallowed from 2027-03-15”, for a table cell. */
export function caKeyRuleLabel(reading) {
  const rule = reading?.rule;
  return rule ? `${rule.title}: ${rule.status} from ${rule.from}` : '';
}

/**
 * An affected reading as a baseline of the gate keeps it: the keys by name, how they were
 * read, who announced the date and the date. null for any other reading.
 */
export function caKeyBrief(reading) {
  if (reading?.status !== CA_KEY_STATUS.AFFECTED) return null;
  return { keys: caKeyNames(reading), basis: reading.basis, product: reading.rule.product, program: reading.rule.title, from: reading.from, inForce: reading.inForce };
}

/**
 * The counts of a recording in a line, for the summary: what the vendor announced, counted
 * from the end of the recording, how many endpoints were matched by name only, and how
 * many could not be read. Empty when no endpoint is affected.
 * @param {object|null} counts `counts.agility.caKey` of an inventory
 */
export function caKeyCountsText(counts) {
  if (!counts?.affected || !counts.rule) return '';
  const them = counts.affected === 1 ? 'it' : 'them';
  const when = counts.inForce
    ? `${counts.rule.product} set ${longDate(counts.from)} as the date from which it blocks ${them}`
    : `${counts.rule.product} plans to block ${them} from ${longDate(counts.from)}, ${counts.daysLeft} ${counts.daysLeft === 1 ? 'day' : 'days'} after this recording`;
  return [when, counts.issuerName ? `${counts.issuerName} matched by issuer name` : null, counts.notRead ? `${counts.notRead} not read` : null].filter(Boolean).join(' · ');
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
    publicKeyFamily: c.publicKeyFamily ?? null,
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
    return { status: AGILITY_STATUS.INTERCEPTED, text: 'not valid behind interception', signatures: [], leaves: [], leaf: null, chain: null, caKey: null, flags: [] };
  }
  const signatures = [];
  const seen = new Set();
  for (const c of ep.connections ?? []) {
    if (c.sigScheme === null || c.sigScheme === undefined || seen.has(c.sigScheme)) continue;
    seen.add(c.sigScheme);
    signatures.push({ code: c.sigScheme, name: signatureScheme(c.sigScheme)?.name ?? null, class: signatureClass(c.sigScheme) });
  }
  const records = (ep.certKeys ?? []).map(get).filter(Boolean);
  const leaves = records.map((cert) => leafAgility(cert, options)).filter(Boolean);
  // The leaf that runs out first speaks for the endpoint.
  const leaf = [...leaves].sort((a, b) => a.remainingDays - b.remainingDays)[0] ?? null;
  const withChain = records.find((cert) => cert?.chain?.length);
  const caKey = caKeyReading(records, { atMs: options.atMs, issuerKeys: options.issuerKeys ?? null });
  const flags = [...new Set([...leaves.flatMap((l) => l.flags), ...(caKey?.status === CA_KEY_STATUS.AFFECTED ? [CERT_FLAG.CA_KEY] : [])])].sort();
  return {
    status: leaves.length || signatures.length ? AGILITY_STATUS.READ : AGILITY_STATUS.NO_CERTIFICATE,
    text: null,
    signatures,
    signatureClass: signatures.length ? worstClass(signatures.map((s) => s.class)) : null,
    leaves,
    leaf,
    chain: withChain ? chainAgility(withChain.chain) : null,
    caKey,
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
  const counts = { flags: Object.fromEntries(CERT_FLAGS.map((f) => [f, 0])), bands: Object.fromEntries(LIFETIME_BANDS.map((b) => [b, 0])), signatureClasses: {}, intercepted: 0, caKey: null };
  // Endpoints by their CA key reading, of the endpoints that presented a certificate, and
  // the rule that comes first among the affected ones. null when nothing was read against
  // a trust program.
  const caKey = { affected: 0, clear: 0, notRead: 0, total: 0, chain: 0, issuerName: 0, rule: null, from: null, inForce: false, daysLeft: null };
  for (const ep of endpoints) {
    const a = ep.agility;
    if (!a) continue;
    if (a.status === AGILITY_STATUS.INTERCEPTED) { counts.intercepted += 1; continue; }
    for (const f of a.flags) counts.flags[f] += 1;
    if (a.leaf?.band) counts.bands[a.leaf.band] += 1;
    if (a.signatureClass) counts.signatureClasses[a.signatureClass] = (counts.signatureClasses[a.signatureClass] ?? 0) + 1;
    const k = a.caKey;
    if (!k) continue;
    caKey.total += 1;
    if (k.status === CA_KEY_STATUS.CLEAR) caKey.clear += 1;
    else if (k.status === CA_KEY_STATUS.NOT_READ) caKey.notRead += 1;
    else {
      caKey.affected += 1;
      if (k.basis === CA_KEY_BASIS.CHAIN) caKey.chain += 1; else caKey.issuerName += 1;
      if (!caKey.from || k.from < caKey.from) Object.assign(caKey, { rule: caKeyRuleBrief(k.rule), from: k.from, inForce: k.inForce, daysLeft: k.daysLeft });
    }
  }
  if (caKey.total) counts.caKey = caKey;
  return counts;
}

export { CERT_CAPS, CERT_CAPS_VERSION, capAt, nextCapAfter } from './data/cert-caps.js';
