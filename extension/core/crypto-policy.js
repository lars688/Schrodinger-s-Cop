// Cryptographic policy pack (WP10). Every class of a key exchange group, signature scheme,
// cipher, protocol version or certificate algorithm comes from the reviewed pack in
// policy/policy-pack.json, bundled as data/policy-pack.generated.js. Nothing here fetches.
//
// Two things are read from the pack, and they never mix:
//   class   classical, pq, hybrid, symmetric or unknown. It alone decides the colour.
//   status  acceptable, deprecated, disallowed or not-assessed, under one profile (a
//           primary document such as NIST IR 8547) at one date. It never changes a colour.
// IANA's Recommended column is kept as a field of its own. It is an IETF endorsement and
// is never read as a class.

import { POLICY_PACK_SOURCE } from './data/policy-pack.generated.js';

export const POLICY_CLASS = Object.freeze({ CLASSICAL: 'classical', PQ: 'pq', HYBRID: 'hybrid', SYMMETRIC: 'symmetric', UNKNOWN: 'unknown' });
export const POLICY_STATUS = Object.freeze({ ACCEPTABLE: 'acceptable', DEPRECATED: 'deprecated', DISALLOWED: 'disallowed', NOT_ASSESSED: 'not-assessed' });
export const POLICY_STATUSES = Object.freeze(Object.values(POLICY_STATUS));
export const POLICY_KINDS = Object.freeze(['kex', 'signature', 'cipher', 'protocol']);
export const POLICY_UNKNOWN_RULE = 'R-POLICY-UNKNOWN';
// A trust program is a browser vendor's dated plan for the keys of CA certificates. It is
// read beside the profiles and, like a status, never changes a colour.
export const TRUST_KIND = Object.freeze({ CA_KEY: 'ca-key' });
export const TRUST_STATUSES = Object.freeze(['disallowed']);

export const POLICY_STATUS_TEXT = Object.freeze({
  acceptable: 'Acceptable',
  deprecated: 'Deprecated',
  disallowed: 'Disallowed',
  'not-assessed': 'Not assessed',
});
export const POLICY_CLASS_TEXT = Object.freeze({
  classical: 'Classical',
  pq: 'PQ',
  hybrid: 'Hybrid (classical and PQ)',
  symmetric: 'Symmetric',
  unknown: 'Unknown',
  'depends-on-group': 'Depends on the key exchange group',
});
export const POLICY_KIND_TEXT = Object.freeze({ kex: 'Key exchange', signature: 'Server signature', cipher: 'Cipher', protocol: 'Protocol' });

function deepFreeze(o) {
  if (o && typeof o === 'object' && !Object.isFrozen(o)) {
    Object.freeze(o);
    for (const v of Object.values(o)) deepFreeze(v);
  }
  return o;
}

/** Canonical form used to compare group names: upper case, letters and digits only. */
export function normaliseGroupName(name) {
  return String(name ?? '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}

/**
 * Numeric TLS version: 1.3 for "TLS 1.3" and "QUIC", 1.2 for "TLS 1.2", 0.3 for "SSL 3".
 * Returns null for a string this build does not recognise.
 */
export function protocolVersion(protocol) {
  const p = String(protocol ?? '').trim();
  if (!p) return null;
  if (/^QUIC/i.test(p)) return 1.3;
  let m = /^TLS\s*v?(\d)(?:\.(\d))?$/i.exec(p);
  if (m) return Number(`${m[1]}.${m[2] ?? '0'}`);
  m = /^SSL\s*v?(\d)(?:\.(\d))?$/i.exec(p);
  if (m) return Number(`0.${m[1]}`);
  return null;
}

/**
 * Problems that make a pack unusable, checked without a schema library (the full JSON
 * Schema check runs in the tests and in CI). An empty list means the pack can be used.
 */
export function validatePack(pack) {
  const problems = [];
  if (!pack || typeof pack !== 'object') return ['The policy pack is not an object.'];
  if (pack.format !== 'schrodingers-cop-policy-pack') problems.push('format must be "schrodingers-cop-policy-pack".');
  if (!/^\d{4}\.\d{2}\.\d+$/.test(String(pack.packVersion ?? ''))) problems.push('packVersion must look like 2026.12.0.');
  const classes = new Set(Object.values(POLICY_CLASS));
  for (const key of ['groups', 'signatureSchemes', 'ciphers', 'oids']) {
    if (!Array.isArray(pack[key])) { problems.push(`${key} is missing.`); continue; }
    for (const e of pack[key]) {
      const name = e?.iana?.name ?? e?.chrome ?? e?.oid ?? '?';
      if (!classes.has(e?.class)) problems.push(`${key} ${name}: class "${e?.class}" is not one of ${[...classes].join(', ')}.`);
      if (e?.review === null && e.class !== POLICY_CLASS.UNKNOWN) problems.push(`${key} ${name}: an entry nobody reviewed must have class unknown.`);
      if (e?.kexCounts === true && e.class !== POLICY_CLASS.PQ && e.class !== POLICY_CLASS.HYBRID) problems.push(`${key} ${name}: only a pq or hybrid group can count as PQ key exchange.`);
    }
  }
  if (!Array.isArray(pack.protocols)) problems.push('protocols is missing.');
  if (typeof pack.advice?.preferredGroup !== 'string' || !pack.advice.preferredGroup) problems.push('advice.preferredGroup is missing.');
  if (typeof pack.allowlist?.version !== 'string') problems.push('allowlist.version is missing.');
  if (!Array.isArray(pack.profiles) || !pack.profiles.length) problems.push('profiles is missing or empty.');
  for (const profile of pack.profiles ?? []) {
    if (!profile?.id) { problems.push('A profile has no id.'); continue; }
    for (const [i, rule] of (profile.rules ?? []).entries()) {
      if (!POLICY_KINDS.includes(rule?.appliesTo?.kind)) problems.push(`Profile ${profile.id}, rule ${i + 1}: appliesTo.kind is missing or unknown.`);
      if (!POLICY_STATUSES.includes(rule?.status)) problems.push(`Profile ${profile.id}, rule ${i + 1}: status "${rule?.status}" is not allowed.`);
      if (!rule?.citation?.document || !rule?.citation?.section) problems.push(`Profile ${profile.id}, rule ${i + 1}: every rule needs a citation with document and section.`);
      if (rule?.from !== undefined && !/^\d{4}-\d{2}-\d{2}$/.test(rule.from)) problems.push(`Profile ${profile.id}, rule ${i + 1}: from must be a date.`);
    }
  }
  if (pack.profiles && !pack.profiles.some((p) => p.id === pack.defaultProfile)) problems.push(`The default profile "${pack.defaultProfile}" is not in the pack.`);
  // Browser trust programs and the CA keys that were read. Both are optional, so the excerpt
  // of a pack from before they existed stays usable.
  for (const program of pack.trustPrograms ?? []) {
    if (!program?.id) { problems.push('A trust program has no id.'); continue; }
    if (!program.product) problems.push(`Trust program ${program.id}: product is missing.`);
    if (!program.document?.url) problems.push(`Trust program ${program.id}: document.url is missing.`);
    for (const [i, rule] of (program.rules ?? []).entries()) {
      const where = `Trust program ${program.id}, rule ${i + 1}`;
      if (rule?.appliesTo?.kind !== TRUST_KIND.CA_KEY) problems.push(`${where}: appliesTo.kind must be ${TRUST_KIND.CA_KEY}.`);
      if (!rule?.appliesTo?.family?.length && !rule?.appliesTo?.curve?.length) problems.push(`${where}: appliesTo needs a family or a curve.`);
      if (!TRUST_STATUSES.includes(rule?.status)) problems.push(`${where}: status "${rule?.status}" is not allowed.`);
      if (!rule?.citation?.document || !rule?.citation?.section) problems.push(`${where}: every rule needs a citation with document and section.`);
      if (!normaliseProjectionDate(rule?.from)) problems.push(`${where}: from must be a date.`);
    }
  }
  for (const key of pack.caKeys ?? []) {
    if (!key?.name || !key.family || !key.source) problems.push(`caKeys ${key?.name ?? '?'}: name, family and source are needed.`);
  }
  return problems;
}

const indexCache = new WeakMap();
function indexOf(pack) {
  let idx = indexCache.get(pack);
  if (idx) return idx;
  idx = { groups: new Map(), signatures: new Map(), ciphers: new Map(), oids: new Map(), curves: new Map() };
  for (const g of pack.groups ?? []) {
    for (const n of [g.iana.name, ...(g.aliases ?? [])]) {
      const key = normaliseGroupName(n);
      if (key && !idx.groups.has(key)) idx.groups.set(key, g);
    }
  }
  for (const s of pack.signatureSchemes ?? []) idx.signatures.set(s.iana.value, s);
  for (const c of pack.ciphers ?? []) idx.ciphers.set(String(c.chrome).toUpperCase(), c);
  for (const o of pack.oids ?? []) idx.oids.set(o.oid, o);
  for (const c of pack.curves ?? []) idx.curves.set(c.oid, c);
  indexCache.set(pack, idx);
  return idx;
}

/** The pack bundled with this build. It is checked once, when this module loads. */
export const POLICY_PACK = deepFreeze(structuredClone(POLICY_PACK_SOURCE));
const bundledProblems = validatePack(POLICY_PACK);
if (bundledProblems.length) throw new Error(`The bundled policy pack is not usable:\n- ${bundledProblems.join('\n- ')}`);
export const POLICY_PACK_VERSION = POLICY_PACK.packVersion;

// The pack the functions below read when no pack is passed. It is the bundled pack, except
// while a stored recording is read with the excerpt it was evaluated with (withPolicyPack),
// so an old recording keeps its result until the user re-evaluates it (acceptance 7).
let active = POLICY_PACK;

/** The pack in force right now. */
export function activePolicyPack() {
  return active;
}

/**
 * Put another pack in force for the rest of the process, for a process that reads one pack
 * for its whole life: the gate runner with the pack of its bundle. Returns the previous one.
 */
export function setActivePolicyPack(pack) {
  const previous = active;
  active = pack ?? POLICY_PACK;
  return previous;
}

/**
 * Run fn with another pack in force, for example the excerpt stamped on a recording.
 * fn must be synchronous; the bundled pack is in force again when it returns.
 */
export function withPolicyPack(pack, fn) {
  if (!pack || pack === active) return fn();
  const previous = active;
  active = pack;
  try {
    return fn();
  } finally {
    active = previous;
  }
}
export const DEFAULT_POLICY_PROFILE = POLICY_PACK.defaultProfile;
export const DEFAULT_PROJECTION_DATE = POLICY_PACK.defaultProjectionDate;

export function packGroup(name, pack = active) {
  const key = normaliseGroupName(name);
  return key ? indexOf(pack).groups.get(key) ?? null : null;
}

export function packSignatureScheme(code, pack = active) {
  const n = typeof code === 'string' ? Number.parseInt(code, code.startsWith('0x') ? 16 : 10) : code;
  return Number.isInteger(n) ? indexOf(pack).signatures.get(n) ?? null : null;
}

export function packCipher(name, pack = active) {
  return indexOf(pack).ciphers.get(String(name ?? '').toUpperCase()) ?? null;
}

export function packProtocol(protocol, pack = active) {
  const p = String(protocol ?? '').trim();
  if (!p) return null;
  if (/^QUIC/i.test(p)) return pack.protocols.find((x) => x.name === 'QUIC') ?? null;
  const v = protocolVersion(p);
  return v === null ? null : pack.protocols.find((x) => x.name !== 'QUIC' && x.version === v) ?? null;
}

export function packOid(oid, pack = active) {
  return indexOf(pack).oids.get(String(oid ?? '')) ?? null;
}

export function packCurveName(oid, pack = active) {
  return indexOf(pack).curves.get(String(oid ?? ''))?.name ?? null;
}

/**
 * Public key size in bits of a named curve or a fixed-size key algorithm (Ed25519, Ed448),
 * or null. A size is a fact of the curve, so a pack without it falls back to the bundled one.
 */
export function packKeyBits(name, pack = active) {
  const n = String(name ?? '');
  if (!n) return null;
  for (const p of pack === POLICY_PACK ? [pack] : [pack, POLICY_PACK]) {
    const hit = (p.curves ?? []).find((c) => c.name === n && c.keyBits) ?? (p.oids ?? []).find((o) => o.name === n && o.keyBits);
    if (hit) return hit.keyBits;
  }
  return null;
}

/** Class of a key exchange group: unknown when the pack does not hold it or nobody reviewed it. */
export function groupClass(name, pack = active) {
  return packGroup(name, pack)?.class ?? POLICY_CLASS.UNKNOWN;
}

/** Class of a TLS signature scheme code point. */
export function signatureSchemeClass(code, pack = active) {
  return packSignatureScheme(code, pack)?.class ?? POLICY_CLASS.UNKNOWN;
}

/**
 * The PQ allowlist, derived: every group whose kexCounts is true, the pack's preferred
 * group first and then by code point. Rule sets keep this shape, so a rule set file and a
 * gate bundle written before the pack stay valid.
 */
export function derivedAllowlist(pack = active) {
  const preferred = normaliseGroupName(pack.advice?.preferredGroup);
  const groups = (pack.groups ?? []).filter((g) => g.kexCounts === true)
    .sort((a, b) => (normaliseGroupName(b.iana.name) === preferred) - (normaliseGroupName(a.iana.name) === preferred) || a.iana.value - b.iana.value)
    .map((g) => ({ name: g.iana.name, codePoint: g.iana.codePoint.toUpperCase().replace(/^0X/, '0x'), aliases: [...(g.aliases ?? [])] }));
  return { version: pack.allowlist.version, source: pack.allowlist.source, groups };
}

/** The lowest protocol version on which the pack says PQ key exchange is possible, as text ('1.3'). */
export function pqKexMinimumVersion(pack = active) {
  const versions = (pack.protocols ?? []).filter((p) => p.pqKexPossible).map((p) => p.version);
  return versions.length ? String(Math.min(...versions)) : '1.3';
}

/** Short name of a profile for running text: its title up to the first comma. */
export function profileLabel(profile) {
  return profile ? String(profile.title).split(',')[0] : null;
}

export function policyProfiles(pack = active) {
  return (pack.profiles ?? []).map((p) => ({ id: p.id, title: p.title, label: profileLabel(p), document: p.document, assumption: p.assumption ?? null }));
}

export function policyProfile(id, pack = active) {
  return (pack.profiles ?? []).find((p) => p.id === id) ?? null;
}

/** A projection date as YYYY-MM-DD, or null when it is not one. */
export function normaliseProjectionDate(value) {
  const text = String(value ?? '').trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(text)) return null;
  const d = new Date(`${text}T00:00:00Z`);
  return Number.isNaN(d.getTime()) || d.toISOString().slice(0, 10) !== text ? null : text;
}

function entryFor(observation, pack) {
  const kind = observation?.kind;
  if (kind === 'kex') {
    const e = packGroup(observation.name, pack);
    return { key: String(observation.name ?? ''), entry: e, cls: e?.class, family: e?.cyclonedx?.family ?? null, name: e?.iana.name ?? null, kexCounts: e?.kexCounts ?? false };
  }
  if (kind === 'signature') {
    const e = packSignatureScheme(observation.code, pack);
    const code = typeof observation.code === 'number' ? `0x${observation.code.toString(16).padStart(4, '0')}` : String(observation.code ?? '');
    return { key: code, entry: e, cls: e?.class, family: e?.cyclonedx?.family ?? null, name: e?.iana.name ?? null };
  }
  if (kind === 'cipher') {
    const e = packCipher(observation.name, pack);
    return { key: String(observation.name ?? ''), entry: e, cls: e?.class, family: e?.cyclonedx?.family ?? null, name: e?.chrome ?? null };
  }
  if (kind === 'protocol') {
    const e = packProtocol(observation.name, pack);
    return { key: String(observation.name ?? ''), entry: e, cls: e?.class, family: null, name: e?.name ?? null };
  }
  return { key: '', entry: null };
}

function applies(when, info, kind) {
  if (when.kind !== kind) return false;
  if (when.class && !when.class.includes(info.cls)) return false;
  if (when.family && !when.family.includes(info.family)) return false;
  if (when.names && !when.names.includes(info.name)) return false;
  if (typeof when.kexCounts === 'boolean' && when.kexCounts !== info.kexCounts) return false;
  return true;
}

/**
 * Evaluate one observation under a profile at a date.
 * @param {{kind: 'kex'|'signature'|'cipher'|'protocol', name?: string, code?: number|string}} observation
 * @param {string} [profileId] a profile of the pack; the pack's default when missing or unknown
 * @param {string} [asOfDate] YYYY-MM-DD; the pack's default projection date when missing
 * @returns {{kind, key, class, status, citation, packVersion, profileId, asOfDate, ruleId}}
 *   ruleId is R-POLICY-UNKNOWN when the pack does not classify what was observed.
 * Rules of a profile are read top to bottom; the last one that applies and whose date has
 * come decides. A profile that has no rule for the entry gives not-assessed.
 */
export function evaluate(observation, profileId = DEFAULT_POLICY_PROFILE, asOfDate = DEFAULT_PROJECTION_DATE, pack = active) {
  const profile = policyProfile(profileId, pack) ?? policyProfile(pack.defaultProfile, pack);
  const asOf = normaliseProjectionDate(asOfDate) ?? pack.defaultProjectionDate;
  const kind = observation?.kind;
  const info = entryFor(observation, pack);
  const base = { kind, key: info.key, packVersion: pack.packVersion, profileId: profile?.id ?? null, asOfDate: asOf };
  if (!info.entry || info.cls === POLICY_CLASS.UNKNOWN || info.cls === undefined) {
    return { ...base, class: POLICY_CLASS.UNKNOWN, status: POLICY_STATUS.NOT_ASSESSED, citation: null, ruleId: POLICY_UNKNOWN_RULE };
  }
  let status = POLICY_STATUS.NOT_ASSESSED;
  let citation = null;
  for (const rule of profile?.rules ?? []) {
    if (!applies(rule.appliesTo, info, kind)) continue;
    if (rule.from && rule.from > asOf) continue;
    status = rule.status;
    citation = rule.citation;
  }
  return { ...base, class: info.cls, status, citation, ruleId: null };
}

/**
 * The policy reading of one TLS handshake: one evaluation per part that was observed.
 * @param {{protocol?: string, group?: string, sigScheme?: number, cipher?: string}} tls
 */
export function evaluateHandshake(tls, profileId, asOfDate, pack = active) {
  if (!tls) return null;
  const out = {};
  if (tls.protocol) out.protocol = evaluate({ kind: 'protocol', name: tls.protocol }, profileId, asOfDate, pack);
  if (tls.group) out.kex = evaluate({ kind: 'kex', name: tls.group }, profileId, asOfDate, pack);
  if (tls.sigScheme !== undefined && tls.sigScheme !== null) out.signature = evaluate({ kind: 'signature', code: tls.sigScheme }, profileId, asOfDate, pack);
  if (tls.cipher) out.cipher = evaluate({ kind: 'cipher', name: tls.cipher }, profileId, asOfDate, pack);
  return out;
}

/** The browser trust programs of a pack. A pack from before they existed has none. */
export function trustPrograms(pack = active) {
  return pack.trustPrograms ?? [];
}

/**
 * A CA certificate the pack knows by its subject common name, or null. The name is compared
 * exactly: it is what the browser reports as the issuer of a leaf certificate.
 */
export function packCaKey(name, pack = active) {
  const n = String(name ?? '');
  return n ? (pack.caKeys ?? []).find((k) => k.name === n) ?? null : null;
}

/**
 * The trust-program rules that apply to the key of one CA certificate, the earliest first.
 * @param {{family?: string|null, curve?: string|null}} key
 * @returns {Array<{programId: string, product: string, title: string, scope: string|null, url: string|null, from: string, status: string, citation: object}>}
 */
export function caKeyRules(key, pack = active) {
  const out = [];
  if (!key) return out;
  for (const program of trustPrograms(pack)) {
    for (const rule of program.rules ?? []) {
      const when = rule.appliesTo ?? {};
      if (when.kind !== TRUST_KIND.CA_KEY || (!when.family && !when.curve)) continue;
      if (when.family && !when.family.includes(key.family)) continue;
      if (when.curve && !when.curve.includes(key.curve)) continue;
      out.push({
        programId: program.id, product: program.product, title: program.title, scope: program.scope ?? null,
        url: program.document?.url ?? null, from: rule.from, status: rule.status, citation: rule.citation,
      });
    }
  }
  return out.sort((a, b) => (a.from < b.from ? -1 : a.from > b.from ? 1 : 0));
}

const MONTHS = Object.freeze(['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December']);

/** "15 March 2027" for 2027-03-15; the text as it came when it is not a date. */
export function longDate(iso) {
  const date = normaliseProjectionDate(iso);
  if (!date) return String(iso ?? '');
  const [year, month, day] = date.split('-').map(Number);
  return `${day} ${MONTHS[month - 1]} ${year}`;
}

/** One line for a citation: "NIST IR 8547 §4.1.2, Table 4". */
export function citationText(citation) {
  if (!citation) return '';
  return `${citation.document} §${citation.section}${citation.table ? `, ${citation.table}` : ''}`;
}

/** "status under NIST IR 8547 on 2031-01-01: Deprecated". The UI never says "compliant". */
export function statusUnderText(reading, pack = active) {
  if (!reading) return '';
  const profile = policyProfile(reading.profileId, pack);
  const name = profileLabel(profile) ?? reading.profileId;
  return `Status under ${name} on ${reading.asOfDate}: ${POLICY_STATUS_TEXT[reading.status] ?? reading.status}`;
}

/** Order of statuses from worst to best, for roll-ups. */
export const POLICY_STATUS_ORDER = Object.freeze(['disallowed', 'deprecated', 'not-assessed', 'acceptable']);

/** The worst of a list of statuses; null for an empty list. */
export function worstStatus(statuses) {
  let best = null;
  for (const s of statuses) {
    const rank = POLICY_STATUS_ORDER.indexOf(s);
    if (rank < 0) continue;
    if (best === null || rank < POLICY_STATUS_ORDER.indexOf(best)) best = s;
  }
  return best;
}

/**
 * The part of a pack a recording needs to be read again exactly as it was evaluated: the
 * entries for what it observed (and the groups that count as PQ key exchange, the
 * protocols, OIDs and curves, which are few), every profile and every trust program. Of the
 * CA keys it keeps those whose name is the issuer of a certificate the recording saw. It
 * holds pack facts only, nothing from the recorded pages.
 * @param {{groups?: Iterable<string>, signatureSchemes?: Iterable<number>, ciphers?: Iterable<string>, issuers?: Iterable<string>}} observed
 *   without `issuers` every CA key of the pack is kept
 */
export function policyExcerpt(observed = {}, pack = active) {
  const groups = new Set();
  for (const name of observed.groups ?? []) { const e = packGroup(name, pack); if (e) groups.add(e); }
  for (const e of pack.groups ?? []) if (e.kexCounts) groups.add(e);
  const sigs = new Set();
  for (const code of observed.signatureSchemes ?? []) { const e = packSignatureScheme(code, pack); if (e) sigs.add(e); }
  const ciphers = new Set();
  for (const name of observed.ciphers ?? []) { const e = packCipher(name, pack); if (e) ciphers.add(e); }
  const issuers = observed.issuers ? new Set(observed.issuers) : null;
  const { $schema, sources, ...rest } = pack;
  return {
    ...rest,
    excerpt: true,
    sources: [],
    groups: (pack.groups ?? []).filter((e) => groups.has(e)),
    signatureSchemes: (pack.signatureSchemes ?? []).filter((e) => sigs.has(e)),
    ciphers: (pack.ciphers ?? []).filter((e) => ciphers.has(e)),
    ...(pack.caKeys ? { caKeys: issuers ? pack.caKeys.filter((k) => issuers.has(k.name)) : pack.caKeys } : {}),
  };
}

/** What a set of connections observed, for policyExcerpt. */
export function observedCrypto(connections) {
  const groups = new Set();
  const signatureSchemes = new Set();
  const ciphers = new Set();
  for (const c of connections ?? []) {
    if (c.group) groups.add(c.group);
    if (c.sigScheme !== null && c.sigScheme !== undefined) signatureSchemes.add(c.sigScheme);
    if (c.cipher) ciphers.add(c.cipher);
  }
  return { groups, signatureSchemes, ciphers };
}

/**
 * The stamp a recording keeps: which pack evaluated it, when, and the excerpt that lets it
 * be read the same way later. Re-evaluating replaces it. `issuers` are the issuer names of
 * the certificates the recording saw.
 */
export function policyStamp(connections, { evaluatedAtMs = Date.now(), pack = active, issuers } = {}) {
  return { packVersion: pack.packVersion, evaluatedAt: new Date(evaluatedAtMs).toISOString(), pack: policyExcerpt({ ...observedCrypto(connections), issuers }, pack) };
}

/**
 * The pack to read a stored recording with: the excerpt it was stamped with when that is
 * usable, otherwise the bundled one. An excerpt that fails the checks is not used.
 */
export function stampedPack(stamp) {
  const pack = stamp?.pack;
  if (!pack || typeof pack !== 'object') return null;
  return validatePack({ ...pack, profiles: pack.profiles ?? [] }).length ? null : pack;
}
