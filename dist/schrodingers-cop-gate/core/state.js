// Evidence states (improvement brief, section 3.3 and work package 1).
//
// The rule engine gives every request one of four verdicts and a rule ID. Those are
// stored with the request and never rewritten. A state is derived on top of them and
// says how the evidence is to be read:
//
//   - every request has exactly one request state, so the buckets of a recording add
//     up to its request total;
//   - every endpoint has exactly one endpoint state, and its colour follows from it.
//
// Nothing in here looks at certificates beyond the issuer decision the inventory
// hands in, and nothing in here can turn a state green: green only ever comes from a
// request the rule engine judged green.

import { EVIDENCE_REASON, VERDICT } from './classify.js';

export const STATE = Object.freeze({
  RED: 'red',
  INCONSISTENT: 'inconsistent',
  INTERCEPTED: 'intercepted',
  NOT_OBSERVED: 'not-observed',
  UNKNOWN: 'unknown',
  GREEN: 'green',
  NOT_NETWORK: 'not-network',
});

/** The states a single request can have. A request is never Inconsistent: that is a fact about an endpoint. */
export const REQUEST_STATES = Object.freeze([STATE.RED, STATE.GREEN, STATE.INTERCEPTED, STATE.NOT_OBSERVED, STATE.UNKNOWN, STATE.NOT_NETWORK]);

/** The states an endpoint can have, in the order the panel lists them. */
export const ENDPOINT_STATES = Object.freeze([STATE.RED, STATE.INCONSISTENT, STATE.INTERCEPTED, STATE.NOT_OBSERVED, STATE.UNKNOWN, STATE.GREEN]);

/** Rule IDs that name a state. They sit beside the rule set and never take over one of its IDs. */
export const STATE_RULE = Object.freeze({
  MIXED: 'R-KEX-MIXED',
  INTERCEPTED: 'R-INTERCEPTED',
  NOT_OBSERVED: 'R-NOT-OBSERVED',
});

export const STATE_RULES = Object.freeze([
  {
    id: STATE_RULE.MIXED,
    state: STATE.INCONSISTENT,
    summary: 'Classical and PQ key exchange on one endpoint',
    description: 'The endpoint negotiated a PQ group on some connections and a classical group or TLS below 1.3 on others in the same recording. It counts as red: a client cannot choose which of the two it gets.',
  },
  {
    id: STATE_RULE.INTERCEPTED,
    state: STATE.INTERCEPTED,
    summary: 'TLS terminated by an interception product',
    description: 'The certificate was issued by a product on this device or network that terminates TLS. The evidence describes that product, not the endpoint, so the endpoint counts as neither red nor green.',
  },
  {
    id: STATE_RULE.NOT_OBSERVED,
    state: STATE.NOT_OBSERVED,
    summary: 'Answered without a connection',
    description: 'The request was answered from a cache, by a service worker or from a prefetch. No handshake took place in this session, so there is nothing to judge.',
  },
]);

export const STATE_LABEL = Object.freeze({
  'red': 'Red',
  'inconsistent': 'Inconsistent',
  'intercepted': 'Intercepted',
  'not-observed': 'Not observed',
  'unknown': 'Unknown',
  'green': 'Green',
  'not-network': 'Not a network request',
});

export const STATE_EXPLANATION = Object.freeze({
  'red': 'At least one connection ran without PQ key exchange.',
  'inconsistent': 'The same endpoint negotiated PQ key exchange on some connections and classical key exchange on others. It counts as red.',
  'intercepted': 'A product on this device or network terminates TLS, so the evidence describes that product and not the endpoint. It counts as neither red nor green.',
  'not-observed': 'Answered from a cache, by a service worker or from a prefetch. No handshake took place in this session.',
  'unknown': 'No TLS evidence was observed, so this is neither green nor red.',
  'green': 'Every observed connection used TLS 1.3 or QUIC with a key exchange group on the PQ allowlist.',
  'not-network': 'An address such as data: or blob: that made no network request.',
});

/** Why a request is Unknown, as the short code the summary counts by. */
export const UNKNOWN_REASON = Object.freeze({
  BLOCKED: 'blocked',
  FAILED: 'failed',
  CANCELLED: 'cancelled',
  OPAQUE: 'opaque',
  UNFINISHED: 'unfinished',
});

export const UNKNOWN_REASON_TEXT = Object.freeze({
  blocked: 'blocked in the browser',
  failed: 'failed before a TLS result',
  cancelled: 'cancelled',
  opaque: 'answered without TLS details from Chrome',
  unfinished: 'still in flight when the recording stopped',
});

/** What answered a request that made no connection. */
export const LOCAL_SOURCE = Object.freeze({ CACHE: 'cache', SERVICE_WORKER: 'service-worker', PREFETCH: 'prefetch' });

export const EVIDENCE_QUALITY = Object.freeze({
  CLEAN: 'clean',
  INTERCEPTION: 'degraded-interception',
  CACHE: 'partial-cache',
});

export const EVIDENCE_QUALITY_TEXT = Object.freeze({
  'clean': 'Nothing was intercepted and nothing was answered without a connection. A request without TLS evidence is counted as Unknown, with its reason.',
  'degraded-interception': 'A product on this device or network terminated TLS for part of the traffic. Those endpoints could not be judged.',
  'partial-cache': 'Some requests were answered without a connection (cache, service worker or prefetch), so no handshake was seen for them.',
});

/** Red rules that say “classical key exchange”. Together with a green request they make an endpoint Inconsistent. */
const CLASSICAL_KEX_RULES = new Set(['R-KEX-CLASSICAL', 'R-TLS-OLD']);

/** What answered the request locally, or null when it went to the network. */
export function localSourceOf(resource) {
  if (resource.fromServiceWorker) return LOCAL_SOURCE.SERVICE_WORKER;
  if (resource.fromPrefetchCache) return LOCAL_SOURCE.PREFETCH;
  if (resource.fromDiskCache || resource.fromMemoryCache) return LOCAL_SOURCE.CACHE;
  if (resource.evidenceReason === EVIDENCE_REASON.SERVICE_WORKER) return LOCAL_SOURCE.SERVICE_WORKER;
  if (resource.evidenceReason === EVIDENCE_REASON.CACHE) return LOCAL_SOURCE.CACHE;
  return null;
}

/** The short reason code for a request without evidence. */
export function unknownReasonOf(evidenceReason) {
  switch (evidenceReason) {
    case EVIDENCE_REASON.BLOCKED: return UNKNOWN_REASON.BLOCKED;
    case EVIDENCE_REASON.FAILED: return UNKNOWN_REASON.FAILED;
    case EVIDENCE_REASON.CANCELLED: return UNKNOWN_REASON.CANCELLED;
    case EVIDENCE_REASON.PENDING: return UNKNOWN_REASON.UNFINISHED;
    default: return UNKNOWN_REASON.OPAQUE;
  }
}

/**
 * State of one request.
 *
 * @param {object} resource a stored resource record with its verdict and rule ID
 * @param {{has(key: string): boolean}|null} [interceptedCerts] keys of the certificates an interception product issued
 * @returns {{state: string, ruleId: string, reason: string|null}}
 *   `ruleId` names the state: the stored rule ID, or the state rule that reads it differently.
 *   `reason` is the local source for Not observed and the reason code for Unknown.
 */
export function requestState(resource, interceptedCerts = null) {
  const verdict = resource.verdict;
  if (verdict === VERDICT.EXCLUDED) return { state: STATE.NOT_NETWORK, ruleId: resource.ruleId ?? 'R-NA', reason: null };
  if (verdict === VERDICT.RED || verdict === VERDICT.GREEN) {
    if (resource.certKey && interceptedCerts?.has(resource.certKey)) return { state: STATE.INTERCEPTED, ruleId: STATE_RULE.INTERCEPTED, reason: null };
    return { state: verdict, ruleId: resource.ruleId, reason: null };
  }
  const local = localSourceOf(resource);
  if (local) return { state: STATE.NOT_OBSERVED, ruleId: STATE_RULE.NOT_OBSERVED, reason: local };
  return { state: STATE.UNKNOWN, ruleId: resource.ruleId ?? 'R-NOEVIDENCE', reason: unknownReasonOf(resource.evidenceReason) };
}

/** True when a red request was red because of its key exchange, which is what Inconsistent is about. */
export function isClassicalKeyExchange(resource) {
  return resource.verdict === VERDICT.RED && CLASSICAL_KEX_RULES.has(resource.ruleId);
}

/** Request counts of one endpoint by state, all zero. */
export function emptyEndpointCounts() {
  return { 'red': 0, 'green': 0, 'intercepted': 0, 'not-observed': 0, 'unknown': 0 };
}

/** Request counts of a recording by state, all zero. */
export function emptyRequestCounts() {
  return { 'red': 0, 'green': 0, 'intercepted': 0, 'not-observed': 0, 'unknown': 0, 'not-network': 0, 'total': 0 };
}

/**
 * State of an endpoint from the states of its requests. The first line that applies decides.
 *
 * @param {Record<string, number>} counts requests of the endpoint by request state
 * @param {number} classicalKex how many of the red requests were red for their key exchange
 */
export function endpointStateOf(counts, classicalKex = 0) {
  if (counts[STATE.INTERCEPTED] > 0) return STATE.INTERCEPTED;
  if (counts[STATE.GREEN] > 0 && classicalKex > 0) return STATE.INCONSISTENT;
  if (counts[STATE.RED] > 0) return STATE.RED;
  if (counts[STATE.GREEN] > 0) return STATE.GREEN;
  if (counts[STATE.NOT_OBSERVED] > 0) return STATE.NOT_OBSERVED;
  return STATE.UNKNOWN;
}

/** The colour a state shows in: red, green, or unknown for everything that is neither. */
export function stateColour(state) {
  if (state === STATE.RED || state === STATE.INCONSISTENT) return VERDICT.RED;
  if (state === STATE.GREEN) return VERDICT.GREEN;
  if (state === STATE.NOT_NETWORK) return VERDICT.EXCLUDED;
  return VERDICT.UNKNOWN;
}

/** Sort rank of an endpoint: red and data-carrying, other red, intercepted, unknown, not observed, green. */
export function stateRank(state, dataCarrying) {
  switch (state) {
    case STATE.RED:
    case STATE.INCONSISTENT: return dataCarrying ? 0 : 1;
    case STATE.INTERCEPTED: return 2;
    case STATE.UNKNOWN: return 3;
    case STATE.NOT_OBSERVED: return 4;
    case STATE.GREEN: return 5;
    default: return 6;
  }
}

/**
 * The handshakes of an endpoint grouped by key exchange group, TLS version and HTTP
 * protocol: what an Inconsistent endpoint shows, so the two sides can be compared.
 *
 * @param {Array<object>} connections the connection observations of one endpoint
 * @returns {Array<{group: string|null, tlsProtocol: string, httpProtocol: string|null, verdict: string, requests: number, connections: number}>}
 */
export function keyExchangeMix(connections) {
  const rows = new Map();
  for (const c of connections ?? []) {
    if (!c.tlsProtocol) continue;
    const key = `${c.group ?? ''}|${c.tlsProtocol}|${c.httpProtocol ?? ''}`;
    let row = rows.get(key);
    if (!row) {
      row = { group: c.group ?? null, tlsProtocol: c.tlsProtocol, httpProtocol: c.httpProtocol ?? null, verdict: c.verdict, requests: 0, connections: 0 };
      rows.set(key, row);
    }
    if (c.verdict === VERDICT.RED) row.verdict = VERDICT.RED;
    row.requests += c.count ?? 0;
    row.connections += c.connectionCount || 1;
  }
  const rank = { red: 0, unknown: 1, green: 2 };
  return [...rows.values()].sort((a, b) => (rank[a.verdict] ?? 1) - (rank[b.verdict] ?? 1) || b.requests - a.requests
    || `${a.group}|${a.tlsProtocol}|${a.httpProtocol}`.localeCompare(`${b.group}|${b.tlsProtocol}|${b.httpProtocol}`));
}

/** One line for a key exchange mix, for a row, an export or a contact pack. */
export function describeMix(mix) {
  return (mix ?? []).map((m) => `${m.group || 'no group reported'} on ${m.tlsProtocol}${m.httpProtocol ? ` over ${m.httpProtocol}` : ''}: ${m.requests} ${m.requests === 1 ? 'request' : 'requests'} on ${m.connections} ${m.connections === 1 ? 'connection' : 'connections'}`).join('; ');
}

/**
 * Evidence quality of a recording from its request counts.
 * Interception outranks the cache: it takes whole endpoints out of the verdict.
 */
export function evidenceQualityOf(requestCounts) {
  if ((requestCounts?.[STATE.INTERCEPTED] ?? 0) > 0) return EVIDENCE_QUALITY.INTERCEPTION;
  if ((requestCounts?.[STATE.NOT_OBSERVED] ?? 0) > 0) return EVIDENCE_QUALITY.CACHE;
  return EVIDENCE_QUALITY.CLEAN;
}

/** Text of a state rule or null, so a caller can fall back to the rule set. */
export function describeStateRule(ruleId) {
  return STATE_RULES.find((r) => r.id === ruleId) ?? null;
}
