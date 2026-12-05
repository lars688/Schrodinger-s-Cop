// Roles and data facts (improvement brief, section 3.2, work package 2).
//
// A role says what a request does in the page: run code in it, carry data out of it,
// load a document into a cross-origin frame, or neither. Roles never change a colour.
// They decide, from work package 3 on, which red endpoint breaks the chain.
//
// Everything here is derived from facts that are stored per request: the resource type,
// the method, the three yes/no facts (cookies, Authorization header, body), the size of
// the body, the number of query parameters and the frame the request was made in.
// No header value, cookie value, body or query string is needed, and none is stored.

export const ROLE = Object.freeze({
  EXECUTES: 'executes',
  RECEIVES_DATA: 'receives-data',
  FRAMES: 'frames',
  PASSIVE: 'passive',
});

/** Roles in the order they are ranked and shown: the role that matters most first. */
export const ROLES = Object.freeze([ROLE.EXECUTES, ROLE.RECEIVES_DATA, ROLE.FRAMES, ROLE.PASSIVE]);

export const ROLE_LABEL = Object.freeze({
  'executes': 'Runs code',
  'receives-data': 'Receives data',
  'frames': 'Framed',
  'passive': 'Passive',
});

export const ROLE_EXPLANATION = Object.freeze({
  'executes': 'Serves a script, a worker script or a document that runs in the page, or in a frame or worker of the same origin. Whoever can change that response can change the page.',
  'receives-data': 'Receives data from the page: an Authorization header, cookies, a request body, a form, query parameters, or an open channel.',
  'frames': 'Loaded in a frame of another origin, or requested from inside one. The browser keeps such a frame apart from the page, so it has a chain of its own.',
  'passive': 'Serves images, fonts, media or stylesheets and receives no data from the page.',
});

export const TIER = Object.freeze({ HIGH: 'high', MEDIUM: 'medium', LOW: 'low', NONE: 'none' });
export const TIERS = Object.freeze([TIER.HIGH, TIER.MEDIUM, TIER.LOW, TIER.NONE]);

export const TIER_LABEL = Object.freeze({ high: 'Data: high', medium: 'Data: medium', low: 'Data: low', none: 'No data' });

export const TIER_EXPLANATION = Object.freeze({
  high: 'An Authorization header, a form submission, or cookies sent to a first-party endpoint.',
  medium: 'A request body, or cookies sent to a third party.',
  low: 'Query parameters only, or an open channel (WebSocket, WebTransport) whose messages are not observed.',
  none: 'No cookies, no Authorization header, no body, and no query parameters that count.',
});

/** How a request was made. The first seven are the brief's; the rest name what is left. */
export const TRANSPORT = Object.freeze({
  FETCH: 'fetch',
  XHR: 'xhr',
  BEACON: 'beacon',
  PING: 'ping',
  WEBSOCKET: 'websocket',
  FORM: 'form',
  NAVIGATION: 'navigation',
  EVENTSOURCE: 'eventsource',
  WEBTRANSPORT: 'webtransport',
  PREFLIGHT: 'preflight',
  SUBRESOURCE: 'subresource',
});

/** Transports a script uses to send data. One query parameter on these is already data. */
const DATA_TRANSPORTS = new Set([
  TRANSPORT.FETCH, TRANSPORT.XHR, TRANSPORT.BEACON, TRANSPORT.PING, TRANSPORT.WEBSOCKET, TRANSPORT.EVENTSOURCE, TRANSPORT.WEBTRANSPORT,
]);

/**
 * Channels the page writes to after the handshake. The messages are not observed, and
 * are never read, so an open channel counts as data at the lowest tier.
 */
const CHANNEL_TRANSPORTS = new Set([TRANSPORT.WEBSOCKET, TRANSPORT.WEBTRANSPORT]);

/**
 * From how many query parameters on a request counts as tier “low”. Kept with each
 * recording, so that a recording is read with the numbers it was made with.
 *   data   fetch, XHR, beacon, ping, WebSocket (and EventSource, WebTransport)
 *   other  every other request: image, script, stylesheet, font, media, navigation
 * 0 switches the rule off for that group.
 */
export const DEFAULT_TIER_THRESHOLDS = Object.freeze({ lowQueryParamsData: 1, lowQueryParamsOther: 3 });

const threshold = (value, fallback) => (Number.isInteger(value) && value >= 0 && value <= 1000 ? value : fallback);

/** Thresholds with every number in range; anything else falls back to the default. */
export function normaliseTierThresholds(input) {
  return {
    lowQueryParamsData: threshold(input?.lowQueryParamsData, DEFAULT_TIER_THRESHOLDS.lowQueryParamsData),
    lowQueryParamsOther: threshold(input?.lowQueryParamsOther, DEFAULT_TIER_THRESHOLDS.lowQueryParamsOther),
  };
}

/** Where the request was made, relative to the top-level document. */
export const FRAME = Object.freeze({ TOP: 'top', SAME_ORIGIN: 'same-origin', CROSS_ORIGIN: 'cross-origin' });

/** True when the record holds what a role is decided from (recording schema 3 and later). */
export function hasRoleFacts(resource) {
  return Boolean(resource?.facts && typeof resource.facts === 'object' && resource.frame);
}

/** The transport of a request, from its resource type, its method and what started it. */
export function transportOf(resource) {
  // A CORS preflight is sent by the browser, not by the page. Chrome reports it as "Other".
  if (resource?.initiator?.type === 'preflight') return TRANSPORT.PREFLIGHT;
  switch (resource?.type) {
    case 'Fetch': return TRANSPORT.FETCH;
    case 'XHR': return TRANSPORT.XHR;
    // navigator.sendBeacon and <a ping> both arrive as Ping. A script started the first.
    case 'Ping': return resource.initiator?.type === 'script' ? TRANSPORT.BEACON : TRANSPORT.PING;
    case 'WebSocket': return TRANSPORT.WEBSOCKET;
    case 'EventSource': return TRANSPORT.EVENTSOURCE;
    case 'WebTransport': return TRANSPORT.WEBTRANSPORT;
    case 'Preflight': return TRANSPORT.PREFLIGHT;
    // A form that posts loads a document with POST. A form that uses GET looks like any
    // other navigation, and its fields are counted as query parameters.
    case 'Document': return String(resource.method ?? '').toUpperCase() === 'POST' ? TRANSPORT.FORM : TRANSPORT.NAVIGATION;
    default: return TRANSPORT.SUBRESOURCE;
  }
}

/**
 * The data facts of one request, under the names the brief gives them.
 * `bodyBytes` and `queryParamCount` are null when the recording did not capture them.
 */
export function dataFactsOf(resource) {
  const facts = resource?.facts && typeof resource.facts === 'object' ? resource.facts : null;
  return {
    hasBody: Boolean(resource?.sens?.body),
    bodyBytes: Number.isInteger(facts?.bodyBytes) ? facts.bodyBytes : null,
    hasCookieHeader: Boolean(resource?.sens?.cookies),
    hasAuthorizationHeader: Boolean(resource?.sens?.auth),
    queryParamCount: Number.isInteger(facts?.queryParamCount) ? facts.queryParamCount : null,
    method: String(resource?.method ?? 'GET'),
    transport: transportOf(resource),
  };
}

/**
 * Data tier of one request (section 3.2).
 * @param {object} resource
 * @param {'first'|'third'} party of the endpoint the request went to
 * @param {object} [thresholds] see DEFAULT_TIER_THRESHOLDS
 */
export function dataTierOf(resource, party, thresholds = DEFAULT_TIER_THRESHOLDS) {
  const f = dataFactsOf(resource);
  if (f.hasAuthorizationHeader || f.transport === TRANSPORT.FORM || (f.hasCookieHeader && party === 'first')) return TIER.HIGH;
  if (f.hasBody || f.hasCookieHeader) return TIER.MEDIUM;
  if (CHANNEL_TRANSPORTS.has(f.transport)) return TIER.LOW;
  const from = DATA_TRANSPORTS.has(f.transport) ? thresholds.lowQueryParamsData : thresholds.lowQueryParamsOther;
  if (from > 0 && (f.queryParamCount ?? 0) >= from) return TIER.LOW;
  return TIER.NONE;
}

/** The higher of two tiers. */
export function higherTier(a, b) {
  const rank = (t) => { const i = TIERS.indexOf(t); return i === -1 ? TIERS.length : i; };
  return rank(a) <= rank(b) ? a : b;
}

/**
 * True when the response runs as code: a script or a document. Chrome reports the
 * script of a worker, a shared worker and a service worker as a script too. A document
 * counts because it is the code of its frame: the top-level document is the page itself.
 */
export function runsCode(resource) {
  return resource?.type === 'Script' || resource?.type === 'Document';
}

/**
 * Role of one request.
 *
 * A request made inside a frame of another origin, and the document of such a frame,
 * is `frames` and nothing else: the browser keeps that frame apart from the page. Its
 * data tier is still worked out, so that a framed payment form is not lost from view.
 *
 * Anywhere else a request can both run code and carry data (a script fetched with
 * cookies). `roles` then holds both, and `role` is the one that ranks first.
 *
 * @returns {{role: string, roles: string[], tier: string}}
 */
export function requestRole(resource, party, thresholds = DEFAULT_TIER_THRESHOLDS) {
  const tier = dataTierOf(resource, party, thresholds);
  if (resource?.frame === FRAME.CROSS_ORIGIN) return { role: ROLE.FRAMES, roles: [ROLE.FRAMES], tier };
  const roles = [];
  if (runsCode(resource)) roles.push(ROLE.EXECUTES);
  if (tier !== TIER.NONE) roles.push(ROLE.RECEIVES_DATA);
  if (!roles.length) roles.push(ROLE.PASSIVE);
  return { role: roles[0], roles, tier };
}

/** Roles in display order, without repeats. */
export function sortRoles(roles) {
  const set = new Set(roles);
  return ROLES.filter((role) => set.has(role));
}

/** Position of the role that ranks first in a set; lower ranks first. */
export function roleRank(roles) {
  if (!roles?.length) return ROLES.length;
  return Math.min(...roles.map((role) => { const i = ROLES.indexOf(role); return i === -1 ? ROLES.length : i; }));
}

// ---- Subresource Integrity ----------------------------------------------------------------

export const SRI = Object.freeze({ ALL: 'all', SOME: 'some', NONE: 'none', NA: 'n/a' });

export const SRI_LABEL = Object.freeze({
  'all': 'SRI: all pinned',
  'some': 'SRI: some pinned',
  'none': 'SRI: none pinned',
  'n/a': 'SRI: not applicable',
});

export const SRI_EXPLANATION = Object.freeze({
  'all': 'Every script and stylesheet from this endpoint was loaded by an element with an integrity attribute, so the browser refuses a changed file.',
  'some': 'Some scripts or stylesheets from this endpoint were loaded with an integrity attribute and some without.',
  'none': 'No script or stylesheet from this endpoint was loaded with an integrity attribute.',
  'n/a': 'This endpoint served no script and no stylesheet.',
});

const PINNABLE = new Set(['Script', 'Stylesheet']);

/** True for a request Subresource Integrity can cover. */
export function isPinnable(resource) {
  return PINNABLE.has(resource?.type);
}

/**
 * Roll the integrity facts of an endpoint's requests up (work package 2).
 * A script or stylesheet for which no element with an integrity attribute was seen counts
 * as not pinned: a module import, importScripts and a worker script have no such element.
 * @param {Iterable<object>} resources
 * @returns {{status: string, scripts: {pinned: number, total: number}, stylesheets: {pinned: number, total: number}}}
 */
export function sriOf(resources) {
  const scripts = { pinned: 0, total: 0 };
  const stylesheets = { pinned: 0, total: 0 };
  for (const r of resources) {
    if (!isPinnable(r)) continue;
    const bucket = r.type === 'Script' ? scripts : stylesheets;
    bucket.total += 1;
    if (r.sri === true) bucket.pinned += 1;
  }
  const total = scripts.total + stylesheets.total;
  const pinned = scripts.pinned + stylesheets.pinned;
  const status = total === 0 ? SRI.NA : pinned === total ? SRI.ALL : pinned === 0 ? SRI.NONE : SRI.SOME;
  return { status, scripts, stylesheets };
}
