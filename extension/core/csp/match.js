// Does a policy allow a request? The source matcher of work package 6.
//
// csp_evaluator judges a policy on its own; it cannot say whether a given request URL
// is allowed by it. This file does that, written against CSP Level 3, section 6.7
// ("Matching algorithms"):
//
//   - the governing directive of a request and its fallback list (6.8.3, 6.8.4);
//   - source expressions: '*', scheme-source, host-source with wildcard subdomain,
//     port and path, 'self' with the https and wss upgrades CSP3 allows (6.7.2);
//   - nonce, hash and 'strict-dynamic', which the caller turns into "delegated".
//
// The request is matched as recorded. Redirects are not followed: CSP3 ignores the path
// of a source after a redirect, and a recording does not say which request was one.

/** Default ports per scheme, for port matching (CSP3 6.7.2.8 uses the URL standard's list). */
const DEFAULT_PORT = Object.freeze({ 'http:': 80, 'https:': 443, 'ws:': 80, 'wss:': 443, 'ftp:': 21 });
const HTTP_SCHEMES = new Set(['http:', 'https:']);

/**
 * Directive lists per request type, most specific first. The first directive the
 * policy contains governs the request (CSP3 6.8.3 "Get the effective directive" and
 * 6.8.4 "Get fetch directive fallback list"). form-action has no fallback: the
 * specification does not let default-src govern form submissions.
 *
 * Keys are Chrome DevTools resource types, a few chrome.webRequest names, and the two
 * pseudo types 'form' and 'worker' that the caller sets itself.
 */
const SCRIPT = ['script-src-elem', 'script-src', 'default-src'];
const STYLE = ['style-src-elem', 'style-src', 'default-src'];
const CONNECT = ['connect-src', 'default-src'];
const FRAME = ['frame-src', 'child-src', 'default-src'];
export const CSP_DIRECTIVE_FALLBACKS = Object.freeze({
  script: SCRIPT,
  stylesheet: STYLE,
  image: ['img-src', 'default-src'],
  font: ['font-src', 'default-src'],
  media: ['media-src', 'default-src'],
  texttrack: ['media-src', 'default-src'],
  xhr: CONNECT,
  xmlhttprequest: CONNECT,
  fetch: CONNECT,
  eventsource: CONNECT,
  websocket: CONNECT,
  ping: CONNECT,
  document: FRAME,
  sub_frame: FRAME,
  manifest: ['manifest-src', 'default-src'],
  object: ['object-src', 'default-src'],
  form: ['form-action'],
  worker: ['worker-src', 'child-src', 'script-src', 'default-src'],
});

/** Directives whose sources describe requests the document makes. frame-ancestors and base-uri do not. */
export function isRequestDirective(name) {
  return name === 'form-action' || (/-src(-elem|-attr)?$/.test(name) && name !== 'frame-ancestors');
}

/**
 * The directive of a policy that governs a request type, or null when the policy
 * places no restriction on it (no directive in its fallback list, or a type CSP does
 * not govern, such as Prefetch, Preflight or CSPViolationReport).
 *
 * 'Document' stands for a document loaded into a frame. The navigation of the top-level
 * document is not governed by the document's own policy; do not pass it.
 * @param {string} requestType
 * @param {{directives: Record<string, string[]>}} policy
 * @returns {string|null}
 */
export function governingDirective(requestType, policy) {
  const list = CSP_DIRECTIVE_FALLBACKS[String(requestType ?? '').toLowerCase()];
  if (!list || !policy?.directives) return null;
  return list.find((name) => Object.hasOwn(policy.directives, name)) ?? null;
}

const HOST_SOURCE = /^(?:([a-z][a-z0-9+.-]*):\/\/)?(\*|(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*)(?::(\d+|\*))?(\/[^?#]*)?$/i;

/**
 * Classifies one source expression.
 * @param {string} expression
 * @returns {{kind: 'none'|'self'|'keyword'|'nonce'|'hash'|'wildcard'|'scheme'|'host'|'invalid',
 *   expression: string, scheme?: string, host?: string, port?: string, path?: string}}
 */
export function parseSourceExpression(expression) {
  const value = String(expression ?? '');
  const lower = value.toLowerCase();
  if (lower === '\'none\'') return { kind: 'none', expression: value };
  if (lower === '\'self\'') return { kind: 'self', expression: value };
  if (/^'nonce-/.test(lower)) return { kind: 'nonce', expression: value };
  if (/^'sha(256|384|512)-/.test(lower)) return { kind: 'hash', expression: value };
  if (/^'[a-z-]+'$/.test(lower)) return { kind: 'keyword', expression: value };
  if (value === '*') return { kind: 'wildcard', expression: value };
  if (/^[a-z][a-z0-9+.-]*:$/.test(lower)) return { kind: 'scheme', expression: value, scheme: lower };
  const host = HOST_SOURCE.exec(value);
  if (host) {
    return {
      kind: 'host', expression: value,
      scheme: host[1] ? `${host[1].toLowerCase()}:` : '',
      host: host[2].toLowerCase(),
      port: host[3] ?? '',
      path: host[4] ?? '',
    };
  }
  return { kind: 'invalid', expression: value };
}

/**
 * CSP3 6.7.2.6 "scheme-part match": the scheme of an expression matches the scheme of
 * a URL when they are equal or when the URL's scheme is the secure upgrade of it.
 * Schemes are given with their colon, as URL.protocol has them.
 */
export function schemePartMatches(expressionScheme, urlScheme) {
  const a = expressionScheme.toLowerCase();
  const b = urlScheme.toLowerCase();
  if (a === b) return true;
  if (a === 'http:' && b === 'https:') return true;
  if (a === 'ws:' && (b === 'wss:' || b === 'http:' || b === 'https:')) return true;
  if (a === 'wss:' && b === 'https:') return true;
  return false;
}

/** CSP3 6.7.2.7 "host-part match", including the rule that IP literals other than 127.0.0.1 do not match. */
function hostPartMatches(pattern, host) {
  const b = host.toLowerCase();
  if (pattern.startsWith('*')) {
    const rest = pattern.slice(1);
    return b.endsWith(rest) && b.length > rest.length;
  }
  if (pattern !== b) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(pattern) && pattern !== '127.0.0.1') return false;
  return true;
}

/**
 * CSP3 6.7.2.8 "port-part match". An expression without a port matches the default
 * port of the URL's scheme; Chrome, like the specification's upgrade rule, also lets
 * port 80 match an https URL on 443.
 */
function portPartMatches(port, url) {
  const urlPort = url.port === '' ? DEFAULT_PORT[url.protocol] ?? null : Number(url.port);
  if (port === '*') return true;
  if (port === '') return urlPort === (DEFAULT_PORT[url.protocol] ?? null);
  const wanted = Number(port);
  if (wanted === urlPort) return true;
  return wanted === 80 && urlPort === 443 && (url.protocol === 'https:' || url.protocol === 'wss:');
}

const decode = (piece) => {
  try {
    return decodeURIComponent(piece);
  } catch {
    return piece;
  }
};

/**
 * CSP3 6.7.2.9 "path-part match". A path ending in "/" matches every path below it;
 * any other path must match exactly. Both are percent-decoded first.
 */
function pathPartMatches(pattern, path) {
  if (!pattern) return true;
  if (pattern === '/' && !path) return true;
  const exact = !pattern.endsWith('/');
  const a = pattern.split('/');
  const b = (path || '/').split('/');
  if (!exact) a.pop();
  if (a.length > b.length) return false;
  if (exact && a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (decode(a[i]) !== decode(b[i])) return false;
  }
  return true;
}

/**
 * For the 'self' upgrade rule: same host, and ports that are equal or are both the
 * default port of their own scheme (so http://a on 80 and https://a on 443 qualify).
 */
function sameHostAndPort(a, b) {
  if (a.hostname.toLowerCase() !== b.hostname.toLowerCase()) return false;
  if (a.port === '' && b.port === '') return true;
  const port = (u) => (u.port === '' ? DEFAULT_PORT[u.protocol] ?? null : Number(u.port));
  return port(a) === port(b);
}

/**
 * Does one parsed source expression match a URL? Only URL-matching kinds can: 'none',
 * keywords, nonces and hashes never match a URL by themselves.
 * @param {ReturnType<typeof parseSourceExpression>} source
 * @param {URL} url the request URL, with ws: and wss: already turned into http: and https:
 * @param {URL|null} self the URL of the document whose policy this is
 * @returns {boolean}
 */
export function sourceMatchesUrl(source, url, self) {
  switch (source.kind) {
    case 'wildcard':
      // '*' covers the network schemes and the document's own scheme, never data:,
      // blob: or filesystem: (CSP3 6.7.2.5, step 1).
      return HTTP_SCHEMES.has(url.protocol) || (self != null && self.protocol === url.protocol && !['data:', 'blob:', 'filesystem:'].includes(url.protocol));
    case 'scheme':
      return schemePartMatches(source.scheme, url.protocol);
    case 'host': {
      if (!url.hostname) return false;
      if (source.scheme) {
        if (!schemePartMatches(source.scheme, url.protocol)) return false;
      } else if (!self || !schemePartMatches(self.protocol, url.protocol)) {
        // Without a scheme, the expression takes the document's scheme (CSP3 6.7.2.5, step 4.2).
        return false;
      }
      if (!hostPartMatches(source.host, url.hostname)) return false;
      if (!portPartMatches(source.port, url)) return false;
      return pathPartMatches(source.path, url.pathname);
    }
    case 'self': {
      if (!self || self.origin === 'null') return false;
      if (self.origin === url.origin) return true;
      // The upgrade rule (CSP3 6.7.2.5, step 6): same host and port, and either a
      // secure URL scheme, or an http document loading http or ws.
      if (!sameHostAndPort(self, url)) return false;
      if (url.protocol === 'https:' || url.protocol === 'wss:') return true;
      return self.protocol === 'http:' && (url.protocol === 'http:' || url.protocol === 'ws:');
    }
    default:
      return false;
  }
}

/**
 * Parses a URL as CSP sees it. WebSocket URLs are matched with the http(s) scheme, as
 * the WebSockets standard now fetches them; that is why scheme matching lets ws: match
 * http: and https:.
 * @param {string} value
 * @returns {URL|null}
 */
export function requestUrlForCsp(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol === 'ws:' || url.protocol === 'wss:') {
    url = new URL(`${url.protocol === 'ws:' ? 'http:' : 'https:'}${url.href.slice(url.protocol.length)}`);
  }
  return url;
}
