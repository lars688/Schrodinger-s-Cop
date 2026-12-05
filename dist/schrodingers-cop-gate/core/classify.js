// Classification engine (specification section 7).
// It interprets the rule set data and holds no rule of its own, so the extension
// and the gate runner cannot disagree for the same rule set version (GATE-02).

import { RULESET } from './data/ruleset.js';
import { normaliseGroupName, signatureScheme } from './data/tls-names.js';
import { POLICY_CLASS, groupClass, protocolVersion } from './crypto-policy.js';
import { schemeOf } from './util.js';

export const VERDICT = Object.freeze({ RED: 'red', GREEN: 'green', UNKNOWN: 'unknown', EXCLUDED: 'excluded' });
export const RECORDING_VERDICT = Object.freeze({ RED: 'red', GREEN: 'green', INCOMPLETE: 'incomplete' });

/** Reason codes for a request without TLS evidence (CAP-08). */
export const EVIDENCE_REASON = Object.freeze({
  CACHE: 'cache',
  SERVICE_WORKER: 'service-worker',
  FAILED: 'failed',
  BLOCKED: 'blocked',
  CANCELLED: 'cancelled',
  NON_NETWORK: 'non-network-scheme',
  // Further codes this build needs to stay honest about what it could not see.
  PENDING: 'pending',
  WEBSOCKET: 'websocket-tls-not-exposed',
  WEBTRANSPORT: 'webtransport-tls-not-exposed',
  NO_DETAILS: 'no-security-details',
  INCOMPLETE: 'handshake-result-incomplete',
});

export const EVIDENCE_REASON_TEXT = Object.freeze({
  'cache': 'Served from a cache, so no handshake took place.',
  'service-worker': 'Answered by a service worker. Its own upstream requests are judged separately.',
  'failed': 'The request failed before a handshake result was reported.',
  'blocked': 'The browser blocked the request.',
  'cancelled': 'The request was cancelled.',
  'non-network-scheme': 'Not a network request.',
  'pending': 'Still in flight when the recording stopped.',
  'websocket-tls-not-exposed': 'Chrome does not expose the TLS details of a WebSocket handshake.',
  'webtransport-tls-not-exposed': 'Chrome does not expose the TLS details of a WebTransport session.',
  'no-security-details': 'Chrome reported the response without security details.',
  'handshake-result-incomplete': 'Chrome reported the handshake without a key exchange group or with an unrecognised protocol.',
});

const NO_EVIDENCE_CLAUSE = Object.freeze({
  'cache': 'answered from a cache, so no connection was made',
  'service-worker': 'answered by a service worker, so the page made no connection of its own',
  'failed': 'failed before a TLS result was reported',
  'blocked': 'blocked in the browser before it was sent',
  'cancelled': 'cancelled before an answer came',
  'pending': 'still waiting for an answer when the recording stopped',
  'websocket-tls-not-exposed': 'a WebSocket, for which Chrome reports no TLS details',
  'webtransport-tls-not-exposed': 'a WebTransport session, for which Chrome reports no TLS details',
  'no-security-details': 'answered, but Chrome reported no TLS details',
  'handshake-result-incomplete': 'answered, but Chrome reported the handshake without a key exchange group',
});

/**
 * Why an endpoint has no verdict, in plain words: what happened to its requests and
 * what the browser said about the ones that failed.
 * @param {Record<string, number>} reasons evidence reason code → number of requests
 * @param {string[]} [failures] browser error texts
 */
export function explainNoEvidence(reasons = {}, failures = []) {
  const parts = Object.entries(reasons ?? {})
    .filter(([code, n]) => code !== EVIDENCE_REASON.NON_NETWORK && n > 0)
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
    .map(([code, n]) => `${n} ${n === 1 ? 'request was' : 'requests were'} ${NO_EVIDENCE_CLAUSE[code] ?? code}`);
  if (!parts.length) return '';
  let text = `${parts.join('; ')}.`;
  const said = (failures ?? []).filter(Boolean);
  if (said.length) text += ` The browser reported: ${said.join('; ')}.`;
  if (said.some((f) => f.includes('ERR_BLOCKED_BY_CLIENT'))) text += ' That error usually means an ad blocker, a privacy extension or security software stopped the request.';
  else if (said.some((f) => f.includes('blocked: csp'))) text += ' The content security policy of the page stopped it.';
  return text;
}

/** Flags raised independently of colour (CLS-04). */
export const FLAG = Object.freeze({
  CLEARTEXT: 'cleartext-http',
  TLS_OLD: 'tls-below-1.3',
  KEX_CLASSICAL: 'classical-key-exchange',
  CERT_ERROR: 'certificate-error',
  MIXED_CONTENT: 'mixed-content',
  TRACKER: 'tracker',
  INTERCEPTION: 'tls-interception-suspected',
  AUTH_CLASSICAL: 'classical-authentication',
});

export const FLAG_TEXT = Object.freeze({
  'cleartext-http': 'Cleartext HTTP',
  'tls-below-1.3': 'TLS below 1.3',
  'classical-key-exchange': 'Classical key exchange',
  'certificate-error': 'Certificate error',
  'mixed-content': 'Mixed content',
  'tracker': 'Tracker category',
  'tls-interception-suspected': 'Suspected TLS interception',
  'classical-authentication': 'Classical authentication',
});

/**
 * Numeric TLS version: 1.3 for "TLS 1.3" and "QUIC", 1.2 for "TLS 1.2", 0.3 for "SSL 3".
 * Returns null for a string this build does not recognise.
 */
export function tlsVersionNumber(protocol) {
  return protocolVersion(protocol);
}

/** Normalised lookup set for the PQ allowlist of a rule set. */
function allowlistSet(ruleSet) {
  let set = allowlistCache.get(ruleSet);
  if (!set) {
    set = new Set();
    for (const group of ruleSet.pqAllowlist?.groups ?? []) {
      set.add(normaliseGroupName(group.name));
      for (const alias of group.aliases ?? []) set.add(normaliseGroupName(alias));
    }
    allowlistCache.set(ruleSet, set);
  }
  return set;
}
const allowlistCache = new WeakMap();

export function isPqGroup(group, ruleSet = RULESET) {
  if (!group) return false;
  return allowlistSet(ruleSet).has(normaliseGroupName(group));
}

/**
 * Authentication reading for one connection (section 7): 'pq', 'classical' or 'unknown'.
 * It uses the server signature scheme and, where the chain was retrievable, the
 * certificate algorithms. Any classical link makes the reading classical.
 */
export function authenticationReading(tls, cert) {
  const scheme = tls ? signatureScheme(tls.sigScheme) : null;
  const readings = [];
  if (scheme && scheme.pq !== null) readings.push(scheme.pq);
  for (const link of cert?.chain ?? []) {
    // The signature on a self-signed trust anchor is never checked, so only its key counts.
    if (typeof link.pqSignature === 'boolean' && !link.selfSigned) readings.push(link.pqSignature);
    if (typeof link.pqPublicKey === 'boolean') readings.push(link.pqPublicKey);
  }
  if (!readings.length) return 'unknown';
  return readings.every(Boolean) ? 'pq' : 'classical';
}

const CERT_ERROR = /^net::ERR_(CERT_|SSL_PINNED_KEY|CERTIFICATE_TRANSPARENCY|SSL_OBSOLETE_VERSION_CERT)/i;

/** True when a request failed because the certificate was rejected. */
export function isCertificateError(errorText) {
  return CERT_ERROR.test(String(errorText ?? ''));
}

/**
 * The facts the rules look at, derived from a resource record.
 * Kept separate so the panel can show "the observed values behind every verdict" (CLS-02).
 */
export function observedValues(resource, ruleSet = RULESET, cert = null) {
  const scheme = resource.scheme || schemeOf(resource.url);
  const tls = resource.tls ?? null;
  const certificateError = isCertificateError(resource.failure?.errorText);
  const servedWithoutHandshake = Boolean(resource.fromServiceWorker || resource.fromDiskCache || resource.fromMemoryCache || resource.fromPrefetchCache);
  const hasTls = Boolean(tls && tls.protocol) && !servedWithoutHandshake;
  return {
    scheme,
    hasTlsEvidence: hasTls || certificateError,
    certificateError,
    securityState: resource.securityState ?? null,
    tlsProtocol: hasTls ? tls.protocol : null,
    tlsVersion: hasTls ? tlsVersionNumber(tls.protocol) : null,
    keyExchangeGroup: hasTls ? (tls.group || null) : null,
    groupOnAllowlist: hasTls && tls.group ? isPqGroup(tls.group, ruleSet) : null,
    // The class the policy pack gives the group (WP10); unknown when the pack has not classified it.
    groupClass: hasTls && tls.group ? groupClass(tls.group) : null,
    cipher: hasTls ? (tls.cipher || null) : null,
    signatureScheme: hasTls ? (signatureScheme(tls.sigScheme)?.name ?? null) : null,
    authentication: hasTls ? authenticationReading(tls, cert) : 'unknown',
    evidenceReason: resource.evidenceReason ?? null,
    errorText: resource.failure?.errorText ?? null,
  };
}

function test(cond, o, ruleSet) {
  if (!cond) return false;
  if (cond.any) return cond.any.some((c) => test(c, o, ruleSet));
  if (cond.all) return cond.all.every((c) => test(c, o, ruleSet));
  for (const [key, expected] of Object.entries(cond)) {
    switch (key) {
      case 'scheme':
        if (!expected.includes(o.scheme)) return false;
        break;
      case 'evidence':
        if (expected === 'none' ? o.hasTlsEvidence : !o.hasTlsEvidence) return false;
        break;
      case 'certificateError':
        if (o.certificateError !== expected) return false;
        break;
      case 'securityStateNot':
        // Only meaningful when a response with a security state arrived.
        if (!o.tlsProtocol || !o.securityState || o.securityState === expected) return false;
        break;
      case 'tlsBelow':
        if (o.tlsVersion === null || !(o.tlsVersion < Number(expected))) return false;
        break;
      case 'tlsAtLeast':
        if (o.tlsVersion === null || !(o.tlsVersion >= Number(expected))) return false;
        break;
      case 'groupOnAllowlist':
        if (o.groupOnAllowlist === null || o.groupOnAllowlist !== expected) return false;
        break;
      case 'authentication':
        if (o.authentication !== expected) return false;
        break;
      case 'groupClass':
        if (o.groupClass === null || o.groupClass !== expected) return false;
        break;
      default:
        // Unknown vocabulary never matches, so a newer rule set cannot turn something green by accident.
        return false;
    }
  }
  return true;
}

function activeRules(ruleSet) {
  let rules = rulesCache.get(ruleSet);
  if (!rules) {
    rules = [...ruleSet.rules]
      .filter((r) => !r.enabledByPolicy || ruleSet.policy?.[r.enabledByPolicy] === true)
      .sort((a, b) => a.order - b.order);
    rulesCache.set(ruleSet, rules);
  }
  return rules;
}
const rulesCache = new WeakMap();

/**
 * Classify one resource. Pass the certificate record when one is known, so the
 * authentication reading can use the chain.
 * @returns {{verdict: string, ruleId: string, observed: object}}
 */
export function classifyResource(resource, ruleSet = RULESET, cert = null) {
  const observed = observedValues(resource, ruleSet, cert);
  for (const rule of activeRules(ruleSet)) {
    if (test(rule.when, observed, ruleSet)) return { verdict: rule.verdict, ruleId: rule.id, observed };
  }
  const fallback = ruleSet.fallback ?? { id: 'R-NOEVIDENCE', verdict: VERDICT.UNKNOWN };
  return { verdict: fallback.verdict, ruleId: fallback.id, observed };
}

/** Rule text for a rule ID, for display next to a verdict. */
export function describeRule(ruleId, ruleSet = RULESET) {
  const rule = ruleSet.rules.find((r) => r.id === ruleId) ?? (ruleSet.fallback?.id === ruleId ? ruleSet.fallback : null);
  if (!rule) return { id: ruleId, summary: ruleId, description: '' };
  return { id: rule.id, order: rule.order ?? null, summary: rule.summary, description: rule.description, verdict: rule.verdict };
}

/** Flags that follow from one resource alone. Endpoint-level flags are added in the inventory. */
export function resourceFlags(resource, classification) {
  const flags = [];
  const o = classification.observed;
  if (o.scheme === 'http' || o.scheme === 'ws') flags.push(FLAG.CLEARTEXT);
  if (o.tlsVersion !== null && o.tlsVersion < 1.3) flags.push(FLAG.TLS_OLD);
  // A group the policy pack has not classified is not called classical (WP10, R-POLICY-UNKNOWN).
  if (o.tlsVersion !== null && o.keyExchangeGroup && o.groupOnAllowlist === false && o.groupClass !== POLICY_CLASS.UNKNOWN) flags.push(FLAG.KEX_CLASSICAL);
  if (o.certificateError || (o.tlsProtocol && o.securityState && o.securityState !== 'secure')) flags.push(FLAG.CERT_ERROR);
  if (resource.mixedContent && resource.mixedContent !== 'none') flags.push(FLAG.MIXED_CONTENT);
  if (o.authentication === 'classical') flags.push(FLAG.AUTH_CLASSICAL);
  return flags;
}

/**
 * Endpoint roll-up: Red if any connection is red, Green with green evidence and no red,
 * Unknown without any TLS evidence.
 * @param {Iterable<string>} verdicts resource or connection verdicts
 */
export function rollupEndpoint(verdicts) {
  let green = false;
  for (const v of verdicts) {
    if (v === VERDICT.RED) return VERDICT.RED;
    if (v === VERDICT.GREEN) green = true;
  }
  return green ? VERDICT.GREEN : VERDICT.UNKNOWN;
}

/**
 * Recording roll-up: Red if any endpoint is red, Green if every endpoint is green,
 * otherwise Incomplete. A recording without endpoints observed nothing and is Incomplete.
 */
export function rollupRecording(endpointVerdicts) {
  let count = 0;
  let allGreen = true;
  for (const v of endpointVerdicts) {
    count += 1;
    if (v === VERDICT.RED) return RECORDING_VERDICT.RED;
    if (v !== VERDICT.GREEN) allGreen = false;
  }
  if (count === 0) return RECORDING_VERDICT.INCOMPLETE;
  return allGreen ? RECORDING_VERDICT.GREEN : RECORDING_VERDICT.INCOMPLETE;
}

/** Sort rank per section 7: red and data-carrying, other red, unknown, green. */
export function sortRank(verdict, dataCarrying) {
  if (verdict === VERDICT.RED) return dataCarrying ? 0 : 1;
  if (verdict === VERDICT.UNKNOWN) return 2;
  if (verdict === VERDICT.GREEN) return 3;
  return 4;
}

/** User-facing verdict labels. Green never claims more than was observed (UI-08). */
export const VERDICT_LABEL = Object.freeze({
  red: 'Red',
  green: 'PQ key exchange observed',
  unknown: 'Unknown',
  excluded: 'Excluded',
  incomplete: 'Incomplete',
});

export const VERDICT_EXPLANATION = Object.freeze({
  red: 'At least one connection ran without PQ key exchange.',
  green: 'Every observed connection used TLS 1.3 or QUIC with a key exchange group on the PQ allowlist.',
  unknown: 'No TLS evidence was observed, so this is neither green nor red.',
  excluded: 'Not a network request.',
  incomplete: 'No red was seen, but evidence is missing for at least one endpoint.',
});

/**
 * Check that an imported rule set has the shape the engine expects.
 * @returns {string[]} problems; empty when the rule set is usable
 */
export function validateRuleSet(candidate) {
  const problems = [];
  if (!candidate || typeof candidate !== 'object') return ['The rule set is not an object.'];
  if (candidate.format !== 'schrodingers-cop-ruleset') problems.push('format must be "schrodingers-cop-ruleset".');
  if (typeof candidate.version !== 'string' || !candidate.version) problems.push('version is missing.');
  if (!Array.isArray(candidate.rules) || !candidate.rules.length) problems.push('rules is missing or empty.');
  const groups = candidate.pqAllowlist?.groups;
  if (!Array.isArray(groups)) problems.push('pqAllowlist.groups is missing.');
  else if (groups.some((g) => !g || typeof g.name !== 'string' || !g.name)) problems.push('Every allowlist group needs a name.');
  if (typeof candidate.pqAllowlist?.version !== 'string') problems.push('pqAllowlist.version is missing.');
  const verdicts = new Set(Object.values(VERDICT));
  for (const rule of candidate.rules ?? []) {
    if (!rule || typeof rule.id !== 'string') { problems.push('A rule has no id.'); continue; }
    if (!verdicts.has(rule.verdict)) problems.push(`Rule ${rule.id} has an unknown verdict.`);
    if (typeof rule.order !== 'number') problems.push(`Rule ${rule.id} has no numeric order.`);
    if (!rule.when || typeof rule.when !== 'object') problems.push(`Rule ${rule.id} has no condition.`);
  }
  return problems;
}
