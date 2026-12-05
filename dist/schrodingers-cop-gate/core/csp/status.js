// Declared versus observed (work package 6): what a document's policy says about each
// request the document was seen to make, which hosts the policy names that never
// appeared, and how that combines with the Exposure lens.
//
// Statuses of a request under the enforced policies of its document:
//
//   allowlisted      matched by an explicit host source or 'self';
//   delegated        allowed through a nonce or hash, with or without 'strict-dynamic'
//                    (the URL itself is not what the policy vouches for);
//   broadly-allowed  matched only by '*' or a bare scheme such as https:, or not
//                    restricted at all: no policy, or no directive that governs the type;
//   not-allowed      the enforced policy would block it. It can still be in a recording:
//                    a Report-Only policy does not block, and requests of another
//                    extension or of the browser are not subject to the page's policy.
//
// latent is not a request status: it names a host source of the policy that no
// recorded request matched (see latentHosts).
//
// Report-Only policies are never mixed into the enforced result. They are judged the
// same way and returned apart, in `reportOnly`.

import { STATE } from '../state.js';
import { CSP_DISPOSITION } from './parse.js';
import { governingDirective, isRequestDirective, parseSourceExpression, requestUrlForCsp, sourceMatchesUrl } from './match.js';

export const CSP_STATUS = Object.freeze({
  ALLOWLISTED: 'allowlisted',
  DELEGATED: 'delegated',
  BROADLY_ALLOWED: 'broadly-allowed',
  NOT_ALLOWED: 'not-allowed',
  LATENT: 'latent',
});

export const CSP_LINK = Object.freeze({
  ACCEPTED: 'accepted-weak-link',
  UNMANAGED: 'unmanaged-weak-link',
});

// Request types for which a nonce or hash on the element can allow an external URL.
// Hashes allow an external script only together with a matching integrity attribute;
// the recording cannot see that, so a hash counts the same as a nonce here.
const NONCE_TYPES = new Set(['script', 'stylesheet']);
// 'strict-dynamic' only changes how script-like requests are matched (CSP3 8.2).
const STRICT_DYNAMIC_TYPES = new Set(['script', 'worker']);
const STRICT_DYNAMIC_DIRECTIVES = new Set(['script-src-elem', 'script-src', 'default-src']);

/** When several policies allow a request, the most explicit reason is the one reported. */
const RANK = { [CSP_STATUS.ALLOWLISTED]: 3, [CSP_STATUS.DELEGATED]: 2, [CSP_STATUS.BROADLY_ALLOWED]: 1 };

const parseSelf = (documentUrl) => {
  try {
    return documentUrl ? new URL(documentUrl) : null;
  } catch {
    return null;
  }
};

/** The status of one request under one policy. */
function statusUnderPolicy(type, url, policy, self) {
  const directive = governingDirective(type, policy);
  if (!directive) return { status: CSP_STATUS.BROADLY_ALLOWED, directive: null, matchedBy: null };
  const sources = (policy.directives[directive] ?? []).map(parseSourceExpression);
  const kind = String(type).toLowerCase();
  const delegation = sources.find((s) => s.kind === 'nonce' || s.kind === 'hash');

  // With 'strict-dynamic', host sources, schemes, '*' and 'self' are ignored for
  // scripts: only a nonce or hash, or a script that one of those loaded, can run.
  const strictDynamic = STRICT_DYNAMIC_TYPES.has(kind) && STRICT_DYNAMIC_DIRECTIVES.has(directive)
    && sources.some((s) => s.kind === 'keyword' && s.expression.toLowerCase() === '\'strict-dynamic\'');
  if (strictDynamic) {
    return delegation
      ? { status: CSP_STATUS.DELEGATED, directive, matchedBy: '\'strict-dynamic\'' }
      : { status: CSP_STATUS.NOT_ALLOWED, directive, matchedBy: null };
  }

  let broad = null;
  for (const source of sources) {
    if (!sourceMatchesUrl(source, url, self)) continue;
    // A host source with the host "*" (https://*) names no host: it is as broad as a scheme.
    if (source.kind === 'self' || (source.kind === 'host' && source.host !== '*')) {
      return { status: CSP_STATUS.ALLOWLISTED, directive, matchedBy: source.expression };
    }
    broad ??= source.expression;
  }
  if (broad) return { status: CSP_STATUS.BROADLY_ALLOWED, directive, matchedBy: broad };
  if (delegation && NONCE_TYPES.has(kind)) return { status: CSP_STATUS.DELEGATED, directive, matchedBy: delegation.expression };
  return { status: CSP_STATUS.NOT_ALLOWED, directive, matchedBy: null };
}

/** Combines the results of several policies of one disposition: a request must pass each. */
function combine(type, url, policies, self) {
  if (!policies.length) return { status: CSP_STATUS.BROADLY_ALLOWED, directive: null, matchedBy: null };
  let best = null;
  for (const policy of policies) {
    const result = statusUnderPolicy(type, url, policy, self);
    if (result.status === CSP_STATUS.NOT_ALLOWED) return result;
    if (!best || RANK[result.status] > RANK[best.status]) best = result;
  }
  return best;
}

/**
 * The status of one observed request under the policies of the document that made it.
 *
 * @param {{url: string, type: string}} request type is a Chrome resource type
 *   ('Script', 'Stylesheet', 'Image', 'Font', 'Media', 'XHR', 'Fetch', 'EventSource',
 *   'WebSocket', 'Ping', 'Document' for a framed document, 'Manifest') or 'form' / 'worker'
 * @param {Array<{disposition?: string, directives: Record<string, string[]>}>} policies
 *   every policy of the document, enforced and Report-Only, as parsePolicy returns them
 * @param {{documentUrl?: string}} [options] documentUrl gives 'self' and the scheme of
 *   expressions written without one
 * @returns {{status: string|null, directive: string|null, matchedBy: string|null,
 *   reportOnly: {status: string, directive: string|null, matchedBy: string|null}|null}}
 *   status is null only when the URL cannot be parsed. directive is null when no
 *   directive governs the request. reportOnly is null when the document has no
 *   Report-Only policy.
 */
export function cspStatus(request, policies, options = {}) {
  const url = requestUrlForCsp(request?.url);
  if (!url) return { status: null, directive: null, matchedBy: null, reportOnly: null };
  const self = parseSelf(options.documentUrl);
  const all = Array.isArray(policies) ? policies.filter((p) => p?.directives) : [];
  const enforced = all.filter((p) => p.disposition !== CSP_DISPOSITION.REPORT);
  const report = all.filter((p) => p.disposition === CSP_DISPOSITION.REPORT);
  return {
    ...combine(request.type, url, enforced, self),
    reportOnly: report.length ? combine(request.type, url, report, self) : null,
  };
}

/**
 * Host sources of the policies that no recorded request matched: hosts the site allows
 * but this recording never reached. They are listed apart from the request statuses.
 *
 * A host source counts as reached when any observed URL matches its scheme, host and
 * port, whatever the request type and path: the question is whether the host appeared,
 * not whether it appeared under that directive. 'self', '*', bare schemes and the host
 * "*" name no host and are never latent. frame-ancestors and base-uri do not describe
 * requests of the document and are left out.
 *
 * @param {Array<{disposition?: string, directives: Record<string, string[]>}>} policies
 * @param {Array<string|{url: string}>} observedUrls
 * @param {{documentUrl?: string}} [options]
 * @returns {Array<{status: 'latent', source: string, directives: string[], disposition: 'enforce'|'report'}>}
 *   disposition is 'enforce' when at least one enforced policy names the source.
 */
export function latentHosts(policies, observedUrls, options = {}) {
  const self = parseSelf(options.documentUrl);
  const urls = (observedUrls ?? [])
    .map((u) => requestUrlForCsp(typeof u === 'string' ? u : u?.url))
    .filter(Boolean);
  const found = new Map();
  for (const policy of Array.isArray(policies) ? policies : []) {
    for (const [directive, values] of Object.entries(policy?.directives ?? {})) {
      if (!isRequestDirective(directive)) continue;
      for (const value of values) {
        const source = parseSourceExpression(value);
        if (source.kind !== 'host' || source.host === '*') continue;
        const key = value.toLowerCase();
        const entry = found.get(key) ?? { status: CSP_STATUS.LATENT, source: value, directives: [], disposition: CSP_DISPOSITION.REPORT, parsed: source };
        if (!entry.directives.includes(directive)) entry.directives.push(directive);
        if (policy.disposition !== CSP_DISPOSITION.REPORT) entry.disposition = CSP_DISPOSITION.ENFORCE;
        found.set(key, entry);
      }
    }
  }
  const out = [];
  for (const { parsed, ...entry } of found.values()) {
    const hostOnly = { ...parsed, path: '' };
    if (urls.some((url) => sourceMatchesUrl(hostOnly, url, self))) continue;
    out.push({ ...entry, directives: entry.directives.sort() });
  }
  return out.sort((a, b) => (a.source < b.source ? -1 : a.source > b.source ? 1 : 0));
}

/**
 * Combines an endpoint's Exposure state with the CSP status of a request to it.
 * Red and Inconsistent both count as red (decision D1).
 * @param {string} endpointState a value of STATE
 * @param {string} status a value of CSP_STATUS
 * @returns {'accepted-weak-link'|'unmanaged-weak-link'|null}
 */
export function linkKind(endpointState, status) {
  if (endpointState !== STATE.RED && endpointState !== STATE.INCONSISTENT) return null;
  if (status === CSP_STATUS.ALLOWLISTED) return CSP_LINK.ACCEPTED;
  if (status === CSP_STATUS.BROADLY_ALLOWED) return CSP_LINK.UNMANAGED;
  return null;
}
