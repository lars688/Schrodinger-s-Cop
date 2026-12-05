// Capture reducer: turns DevTools Protocol events into resource records.
//
// The same class runs in the extension (events from chrome.debugger) and in the
// gate runner (events from a DevTools Protocol session next to Playwright).
// It is passive by construction: it only consumes events and never issues a command.
//
// Privacy at capture (CAP-05, CAP-06, PRV-02):
//   - request and response bodies are never read; `postData` is ignored
//   - cookie and Authorization values are never read, only their presence
//   - response headers are dropped unless they are on the infrastructure allowlist
//   - query strings and fragments are removed unless full-URL capture is on
//   - of a query string only the number of parameters is kept, of a body only its size
//     as the Content-Length header gives it, and of an element that loads a script or a
//     stylesheet only whether it has an integrity attribute (improvement brief, WP2)

import { RULESET } from './data/ruleset.js';
import { INFRA_HEADERS_PRESENCE, INFRA_HEADERS_WITH_VALUE } from './data/tls-names.js';
import { classifyResource, resourceFlags, isCertificateError, EVIDENCE_REASON, VERDICT } from './classify.js';
import { FRAME } from './roles.js';
import { evaluatePolicy, parsePolicyList } from './csp/index.js';
import { clamp, endpointOf, extensionIdOf, fullUrlForStorage, headerValue, isoWithOffset, parseUrl, redactUrl, schemeOf, stableKey } from './util.js';

const LONG_LIVED_TYPES = new Set(['WebSocket', 'EventSource', 'WebTransport', 'Media']);
const WORKER_SESSIONS = new Set(['worker', 'service_worker', 'shared_worker']);
const SECURE_SCHEMES = new Set(['https', 'wss']);
const MAX_SAN_ENTRIES = 500;
const MAX_PENDING_EXTRAS = 2000;
const MAX_EXTRAS_PER_REQUEST = 32; // one per redirect hop; Chrome follows at most 20
const IN_FLIGHT_HORIZON_MS = 30_000;
const PINNABLE_TYPES = new Set(['Script', 'Stylesheet']);
const MAX_INTEGRITY_URLS = 10_000;
const MAX_CSP_POLICIES = 8;
const MAX_CSP_FINDINGS = 60;
const MAX_CSP_TEXT = 16_384;
const MAX_QUERY_PARAMS = 9999;
const NETWORK_SCHEMES = new Set(['http', 'https', 'ws', 'wss']);

function stripFragment(url) {
  const i = url.indexOf('#');
  return i === -1 ? url : url.slice(0, i);
}

function hasHeader(headers, name) {
  return headerValue(headers, name) !== undefined;
}

/**
 * Number of parameters in the query string of an address. Counted before the query
 * string is removed; no name and no value is kept.
 */
export function countQueryParams(url) {
  const raw = typeof url === 'string' ? url : '';
  if (!NETWORK_SCHEMES.has(schemeOf(raw))) return 0;
  const hash = raw.indexOf('#');
  const address = hash === -1 ? raw : raw.slice(0, hash);
  const mark = address.indexOf('?');
  if (mark === -1) return 0;
  let n = 0;
  for (const part of address.slice(mark + 1).split('&')) if (part) n += 1;
  return Math.min(n, MAX_QUERY_PARAMS);
}

/** Size of the request body as the Content-Length header gives it, or null without one. */
function contentLength(headers) {
  const value = headerValue(headers, 'content-length');
  if (value === undefined || value === null) return null;
  const text = String(value).trim();
  if (!text || text.length > 15) return null;
  for (const ch of text) if (ch < '0' || ch > '9') return null;
  return Number(text);
}

/**
 * Origin of an http or https address, also inside a blob: address. Null for an address
 * that has no origin of its own (data:, about:) and for an opaque origin.
 */
function originOf(url) {
  const raw = typeof url === 'string' ? url : '';
  const u = parseUrl(raw.startsWith('blob:') ? raw.slice(5) : raw);
  return u && (u.protocol === 'http:' || u.protocol === 'https:') ? u.origin : null;
}

/** Script URLs on a stack, nearest caller first, across async parents. */
function stackUrls(stack) {
  const urls = [];
  let current = stack;
  let hops = 0;
  while (current && hops < 8) {
    for (const frame of current.callFrames ?? []) {
      if (frame.url && !urls.includes(frame.url)) {
        urls.push(frame.url);
        if (urls.length >= 8) return urls;
      }
    }
    current = current.parent;
    hops += 1;
  }
  return urls;
}

export class CaptureSession {
  /**
   * @param {object} options
   * @param {number} [options.startedAt] epoch milliseconds of the recording start
   * @param {boolean} [options.fullUrls] keep query strings (PRV-02 opt-in)
   * @param {object} [options.ruleSet]
   * @param {number} [options.maxResources] ceiling on stored requests (REL-02)
   * @param {() => number} [options.now]
   */
  constructor(options = {}) {
    this.startedAt = options.startedAt ?? Date.now();
    this.fullUrls = Boolean(options.fullUrls);
    this.ruleSet = options.ruleSet ?? RULESET;
    this.maxResources = options.maxResources ?? 25_000;
    this.now = options.now ?? (() => Date.now());

    /** @type {Map<number, object>} */
    this.resources = new Map();
    /** @type {Map<string, object>} */
    this.certs = new Map();
    /**
     * Frames by ID. `origin` is what the browser gave as the origin of the committed
     * document: null for an opaque one (a sandboxed frame), absent when it was not told.
     * @type {Map<string, {url: string, parentId: string|null, origin?: string|null}>}
     */
    this.frames = new Map();
    this.mainFrameId = null;
    this.limitReached = false;
    this.lastActivity = this.now();
    this.stats = { requests: 0, ignoredAfterLimit: 0 };

    this.seq = 0;
    this.byRequest = new Map();
    this.pendingExtras = new Map();
    this.sessions = new Map([['', { type: 'page', url: '', parent: null, rootFrameId: null }]]);
    this.urlIndex = new Map();
    /** Address named by a script or stylesheet element → true when every such element had an integrity attribute. */
    this.integrity = new Map();
    /** That address → the requests it led to, redirect hops included. */
    this.pinnable = new Map();
    this.frameDocs = new Map();
    this.inFlight = new Map();
    this.ignored = new Set();
    /** TLS evidence per connection, for responses Chrome reports without security details. */
    this.connections = new Map();
    this.awaitingConnection = new Map();
    this.dirtyResources = new Set();
    this.dirtyCerts = new Set();
    this.clockOffset = null;
    this.listeners = { limit: [], mainFrameNavigated: [], mainFrameViewChanged: [], popup: [], frameNavigated: [] };
  }

  on(event, fn) {
    this.listeners[event]?.push(fn);
    return this;
  }

  emit(event, payload) {
    for (const fn of this.listeners[event] ?? []) {
      try { fn(payload); } catch { /* a listener must never break capture */ }
    }
  }

  // ---- sessions and frames -------------------------------------------------

  registerSession(sessionId, info) {
    this.sessions.set(sessionId ?? '', { type: info?.type ?? 'other', url: info?.url ?? '', parent: info?.parent ?? '', rootFrameId: null });
  }

  unregisterSession(sessionId) {
    if (sessionId) this.sessions.delete(sessionId);
  }

  sessionKind(sessionId) {
    const type = this.sessions.get(sessionId ?? '')?.type ?? 'other';
    if (type === 'page' || type === 'iframe' || WORKER_SESSIONS.has(type)) return type;
    return 'other';
  }

  setMainFrame(frameId, url) {
    this.mainFrameId = frameId;
    if (url !== undefined) this.frames.set(frameId, { url: redactUrl(url), parentId: null });
  }

  // ---- where a request was made (improvement brief, section 3.2) -------------
  // In the top-level document, in a frame or worker of its origin, or in a frame of
  // another origin, which the browser keeps apart from the page. Only origins are
  // compared; nothing but one of three words is stored.

  /**
   * Origin of the document in a frame: a string, null for an opaque origin, undefined
   * when it is not known. A frame without an address of its own (about:blank, srcdoc)
   * has the origin of its parent.
   */
  originOfFrame(frameId, hops = 0) {
    const frame = frameId ? this.frames.get(frameId) : null;
    if (!frame || hops > 8) return undefined;
    if (frame.origin !== undefined) return frame.origin;
    const own = originOf(frame.url);
    if (own) return own;
    if (schemeOf(frame.url) === 'data') return null;
    return frame.parentId ? this.originOfFrame(frame.parentId, hops + 1) : undefined;
  }

  /** An origin against the origin of the top-level document. What is not known counts with the page. */
  againstTop(origin) {
    if (origin === null) return FRAME.CROSS_ORIGIN;
    const top = this.originOfFrame(this.mainFrameId);
    if (!origin || !top) return FRAME.SAME_ORIGIN;
    return origin === top ? FRAME.SAME_ORIGIN : FRAME.CROSS_ORIGIN;
  }

  /** Where the requests of a session are made, when a request names no frame. */
  sessionContext(sessionId, hops = 0) {
    const sid = sessionId ?? '';
    const session = this.sessions.get(sid);
    if (sid === '' || !session || hops > 4) return FRAME.TOP;
    if (WORKER_SESSIONS.has(session.type)) {
      // A worker has the origin of its script. One started from a data: address has no
      // origin of its own and is counted with the session that started it.
      const origin = originOf(session.url);
      if (origin) return this.againstTop(origin);
      const parent = this.sessionContext(session.parent, hops + 1);
      return parent === FRAME.TOP ? FRAME.SAME_ORIGIN : parent;
    }
    if (session.rootFrameId) return this.againstTop(this.originOfFrame(session.rootFrameId));
    // A frame in a process of its own, before its document is known.
    return session.type === 'iframe' ? FRAME.CROSS_ORIGIN : FRAME.SAME_ORIGIN;
  }

  /**
   * Where one request was made.
   * @param {object} resource with its type and frame ID set
   * @param {string} sessionId
   * @param {string} [documentURL] address of the document the request was made for
   */
  frameContext(resource, sessionId, documentURL) {
    const sid = sessionId ?? '';
    const session = this.sessions.get(sid);
    if (session && WORKER_SESSIONS.has(session.type)) return this.sessionContext(sid);
    const frameId = resource.frameId;
    if (!frameId) return this.sessionContext(sid);
    if (sid === '' && this.isMainFrame(frameId)) return FRAME.TOP;
    // The document of a frame is judged by its own address: it is about to become the
    // content of that frame. Everything else is judged by the frame that asked for it.
    if (resource.type === 'Document') return this.againstTop(originOf(resource.url) ?? (schemeOf(resource.url) === 'data' ? null : undefined));
    const known = this.originOfFrame(frameId);
    if (known !== undefined) return this.againstTop(known);
    const named = originOf(documentURL);
    if (named) return this.againstTop(named);
    return this.againstTop(schemeOf(documentURL ?? '') === 'data' ? null : undefined);
  }

  // ---- event entry point ---------------------------------------------------

  /**
   * Feed one protocol event.
   * @param {string} sessionId '' for the root session
   */
  handle(sessionId, method, params) {
    const sid = sessionId ?? '';
    switch (method) {
      case 'Network.requestWillBeSent': this.onRequestWillBeSent(sid, params); break;
      case 'Network.requestWillBeSentExtraInfo': this.onRequestExtraInfo(params); break;
      case 'Network.responseReceived': this.onResponseReceived(sid, params); break;
      case 'Network.loadingFinished': this.onLoadingFinished(params); break;
      case 'Network.loadingFailed': this.onLoadingFailed(params); break;
      case 'Network.requestServedFromCache': this.onServedFromCache(params); break;
      case 'Network.webSocketCreated': this.onWebSocketCreated(sid, params); break;
      case 'Network.webSocketWillSendHandshakeRequest': this.onWebSocketRequest(params); break;
      case 'Network.webSocketHandshakeResponseReceived': this.onWebSocketResponse(params); break;
      case 'Network.webSocketFrameError': this.onWebSocketError(params); break;
      case 'Network.webTransportCreated': this.onWebTransportCreated(sid, params); break;
      case 'Network.webTransportConnectionEstablished': this.onWebTransportEstablished(params); break;
      case 'Page.frameAttached': this.onFrameAttached(params); break;
      case 'Page.frameNavigated': this.onFrameNavigated(sid, params); break;
      case 'Page.navigatedWithinDocument': this.onNavigatedWithinDocument(sid, params); break;
      case 'Page.frameDetached': break;
      case 'Page.windowOpen': this.onWindowOpen(params); break;
      default: return;
    }
    if (method.startsWith('Network.')) this.lastActivity = this.now();
  }

  // ---- time ---------------------------------------------------------------

  wallMs(params) {
    if (typeof params.wallTime === 'number' && params.wallTime > 0) {
      if (typeof params.timestamp === 'number') this.clockOffset = params.wallTime - params.timestamp;
      return params.wallTime * 1000;
    }
    if (typeof params.timestamp === 'number' && this.clockOffset !== null) return (params.timestamp + this.clockOffset) * 1000;
    return this.now();
  }

  // ---- resource bookkeeping ------------------------------------------------

  entryFor(requestId) {
    let entry = this.byRequest.get(requestId);
    if (!entry) {
      // extras: what the extra-info events of this request said, in the order they came.
      // noExtra: hops for which the browser says there is no such event.
      entry = { ids: [], extras: this.pendingExtras.get(requestId) ?? [], noExtra: new Set() };
      this.pendingExtras.delete(requestId);
      this.byRequest.set(requestId, entry);
    }
    return entry;
  }

  current(requestId) {
    const entry = this.byRequest.get(requestId);
    if (!entry || !entry.ids.length) return null;
    return this.resources.get(entry.ids[entry.ids.length - 1]) ?? null;
  }

  /** Create a resource record, or return null once the ceiling is reached. */
  create(requestId, sessionId, url, whenMs) {
    if (this.limitReached || this.resources.size >= this.maxResources) {
      // Count each ignored request once, although several of its events arrive here.
      if (!this.ignored.has(requestId)) {
        if (this.ignored.size > 5000) this.ignored.clear();
        this.ignored.add(requestId);
        this.stats.ignoredAfterLimit += 1;
      }
      if (!this.limitReached) {
        this.limitReached = true;
        this.emit('limit', { kind: 'requests', limit: this.maxResources });
      }
      return null;
    }
    const entry = this.entryFor(requestId);
    const rawUrl = typeof url === 'string' ? url : '';
    const endpoint = endpointOf(rawUrl);
    const id = ++this.seq;
    const resource = {
      id,
      requestId: clamp(requestId, 64),
      hop: entry.ids.length,
      url: redactUrl(rawUrl),
      scheme: schemeOf(rawUrl),
      host: endpoint?.host ?? '',
      port: endpoint?.port ?? 0,
      endpoint: endpoint?.key ?? null,
      method: 'GET',
      type: 'Other',
      at: isoWithOffset(whenMs),
      t: Math.max(0, Math.round(whenMs - this.startedAt)),
      session: this.sessionKind(sessionId),
      frameId: null,
      // Where the request was made: 'top', 'same-origin' or 'cross-origin'.
      frame: this.sessionContext(sessionId),
      documentUrl: '',
      loaderId: null,
      initiator: { type: 'other', link: 'other', url: '', line: null, parent: null, stack: [] },
      status: null,
      mimeType: null,
      remoteIp: null,
      remotePort: null,
      httpProtocol: null,
      fromDiskCache: false,
      fromMemoryCache: false,
      fromPrefetchCache: false,
      fromServiceWorker: false,
      connectionId: null,
      connectionReused: null,
      failure: null,
      sens: { cookies: false, auth: false, body: false },
      // Counts and sizes only: no parameter name, no parameter value, no body.
      facts: { bodyBytes: null, queryParamCount: countQueryParams(rawUrl) },
      // Subresource Integrity of the element that loaded a script or stylesheet:
      // true, false, or null when no such element was seen.
      sri: null,
      mixedContent: 'none',
      securityState: null,
      tls: null,
      certKey: null,
      headers: {},
      headerPresence: [],
      evidenceReason: EVIDENCE_REASON.PENDING,
      verdict: VERDICT.UNKNOWN,
      ruleId: 'R-NOEVIDENCE',
      flags: [],
      done: false,
    };
    if (this.fullUrls) resource.fullUrl = fullUrlForStorage(rawUrl);
    entry.ids.push(id);
    this.resources.set(id, resource);
    this.stats.requests += 1;
    this.index(rawUrl, id);
    if (!LONG_LIVED_TYPES.has(resource.type)) this.inFlight.set(id, whenMs);
    this.matchExtras(entry);
    this.touch(resource);
    return resource;
  }

  index(rawUrl, id) {
    if (!rawUrl) return;
    this.urlIndex.set(stripFragment(rawUrl), id);
    this.urlIndex.set(redactUrl(rawUrl), id);
  }

  lookup(url, exceptId) {
    if (!url) return null;
    const id = this.urlIndex.get(stripFragment(url)) ?? this.urlIndex.get(redactUrl(url));
    return id && id !== exceptId ? id : null;
  }

  touch(resource) {
    this.dirtyResources.add(resource.id);
  }

  // ---- Network: requests ---------------------------------------------------

  onRequestWillBeSent(sessionId, params) {
    const request = params.request ?? {};
    const rawUrl = (request.url ?? '') + (request.urlFragment ?? '');
    const whenMs = this.wallMs(params);
    const previous = this.current(params.requestId);

    if (previous && !params.redirectResponse) {
      // The same request reported on a second session (seen for worker scripts). Merge.
      if (!previous.frameId && params.frameId) previous.frameId = params.frameId;
      this.touch(previous);
      return;
    }

    if (previous && params.redirectResponse) {
      if (params.redirectHasExtraInfo === false) this.withoutExtra(params.requestId, previous);
      this.applyResponse(previous, params.redirectResponse);
      this.settle(previous);
    }

    const resource = this.create(params.requestId, sessionId, rawUrl, whenMs);
    if (!resource) return;
    resource.method = clamp(request.method ?? 'GET', 16);
    resource.type = clamp(params.type ?? 'Other', 32);
    resource.frameId = params.frameId ?? previous?.frameId ?? null;
    resource.documentUrl = redactUrl(params.documentURL ?? '');
    resource.loaderId = params.loaderId ? clamp(params.loaderId, 64) : null;
    resource.frame = this.frameContext(resource, sessionId, params.documentURL);
    resource.mixedContent = request.mixedContentType ?? 'none';
    resource.sens.body = Boolean(request.hasPostData);
    this.noteHeaders(resource, request.headers);
    if (LONG_LIVED_TYPES.has(resource.type)) this.inFlight.delete(resource.id);
    this.trackPinnable(resource, params.requestId);

    if (previous && params.redirectResponse) {
      resource.initiator = { type: 'redirect', link: 'redirect', url: previous.url, line: null, parent: previous.id, stack: [] };
    } else {
      resource.initiator = this.resolveInitiator(resource, params.initiator, sessionId);
    }
    // A CORS preflight names no frame. It belongs where the request it clears was made.
    if (resource.initiator.type === 'preflight' && resource.initiator.parent) {
      const actual = this.resources.get(resource.initiator.parent);
      if (actual?.frame) resource.frame = actual.frame;
    }
    if (resource.type === 'Document' && resource.frameId) this.frameDocs.set(resource.frameId, resource.id);
    this.reclassify(resource);
  }

  resolveInitiator(resource, initiator, sessionId) {
    const type = clamp(initiator?.type ?? 'other', 24);
    const urls = type === 'script' ? stackUrls(initiator?.stack) : [];
    // Nearest caller first. When another extension wraps a function of the page, its
    // wrapper is the nearest caller; the caller that counts is the nearest script of the page.
    const wrapped = urls.some((u) => extensionIdOf(u)) && urls.some((u) => !extensionIdOf(u));
    const directUrl = (wrapped ? urls.find((u) => !extensionIdOf(u)) : urls[0]) ?? initiator?.url ?? '';
    const line = wrapped ? null : initiator?.stack?.callFrames?.[0]?.lineNumber ?? initiator?.lineNumber ?? null;
    const result = {
      type,
      link: type,
      url: redactUrl(directUrl),
      line: Number.isInteger(line) ? line : null,
      parent: null,
      stack: urls.slice(0, 8).map(redactUrl),
    };

    const isTopDocument = resource.type === 'Document' && this.isMainFrame(resource.frameId) && (sessionId ?? '') === '';
    if (isTopDocument) {
      // The top-level document is the root of every chain.
      result.link = 'navigation';
      return result;
    }

    if (type === 'preflight' && initiator?.requestId) {
      const actual = this.current(initiator.requestId);
      if (actual && actual.id !== resource.id) {
        result.parent = actual.id;
        result.url = actual.url;
        return result;
      }
    }

    let parent = this.lookup(directUrl, resource.id);
    if (!parent) {
      const session = this.sessions.get(sessionId ?? '');
      if (session && WORKER_SESSIONS.has(session.type) && session.url) {
        parent = this.lookup(session.url, resource.id);
        result.link = 'worker';
        if (!result.url) result.url = redactUrl(session.url);
      }
    }
    if (!parent && resource.type === 'Document' && resource.frameId) {
      const parentFrame = this.frames.get(resource.frameId)?.parentId;
      const doc = parentFrame ? this.frameDocs.get(parentFrame) : null;
      if (doc && doc !== resource.id) {
        parent = doc;
        result.link = 'frame';
      }
    }
    if (!parent && resource.type !== 'Document' && resource.frameId) {
      const doc = this.frameDocs.get(resource.frameId);
      if (doc && doc !== resource.id) parent = doc;
    }
    if (parent) {
      result.parent = parent;
      if (!result.url) result.url = this.resources.get(parent)?.url ?? '';
    }
    return result;
  }

  isMainFrame(frameId) {
    if (!frameId) return false;
    if (this.mainFrameId) return frameId === this.mainFrameId;
    const frame = this.frames.get(frameId);
    return frame ? frame.parentId === null : false;
  }

  onRequestExtraInfo(params) {
    const extra = {
      cookies: (params.associatedCookies ?? []).some((c) => !c.blockedReasons || c.blockedReasons.length === 0) || hasHeader(params.headers, 'cookie'),
      auth: hasHeader(params.headers, 'authorization'),
      bodyBytes: contentLength(params.headers),
    };
    const entry = this.byRequest.get(params.requestId);
    if (!entry) {
      const queue = this.pendingExtras.get(params.requestId) ?? [];
      if (queue.length < MAX_EXTRAS_PER_REQUEST) queue.push(extra);
      this.pendingExtras.set(params.requestId, queue);
      if (this.pendingExtras.size > MAX_PENDING_EXTRAS) {
        const oldest = this.pendingExtras.keys().next().value;
        this.pendingExtras.delete(oldest);
      }
      return;
    }
    if (entry.extras.length >= MAX_EXTRAS_PER_REQUEST) return;
    entry.extras.push(extra);
    this.matchExtras(entry);
  }

  /**
   * Give each hop of a request the extra-info event that belongs to it. The events carry
   * no hop number: they are matched in order, leaving out the hops for which the browser
   * says there is none (a redirect answered from the cache, for one). The match is made
   * again whenever an event or such a statement arrives, because either can come first.
   */
  matchExtras(entry) {
    let next = 0;
    for (const id of entry.ids) {
      const extra = entry.noExtra.has(id) ? null : entry.extras[next++] ?? null;
      const resource = this.resources.get(id);
      if (!resource) continue;
      const cookies = Boolean(resource.ownSens?.cookies || extra?.cookies);
      const auth = Boolean(resource.ownSens?.auth || extra?.auth);
      const bodyBytes = resource.ownSens?.bodyBytes ?? extra?.bodyBytes ?? null;
      if (cookies === resource.sens.cookies && auth === resource.sens.auth && bodyBytes === resource.facts.bodyBytes) continue;
      resource.sens.cookies = cookies;
      resource.sens.auth = auth;
      resource.facts.bodyBytes = bodyBytes;
      this.touch(resource);
    }
  }

  /** The browser says this hop has no extra-info event. */
  withoutExtra(requestId, resource) {
    const entry = this.byRequest.get(requestId);
    if (!entry || entry.noExtra.has(resource.id)) return;
    entry.noExtra.add(resource.id);
    this.matchExtras(entry);
  }

  /** Cookies or credentials in the headers of the request event itself, which belong to this hop for certain. */
  noteHeaders(resource, headers) {
    const own = resource.ownSens ?? { cookies: false, auth: false, bodyBytes: null };
    if (hasHeader(headers, 'cookie')) own.cookies = true;
    if (hasHeader(headers, 'authorization')) own.auth = true;
    const bodyBytes = contentLength(headers);
    if (bodyBytes !== null) own.bodyBytes = bodyBytes;
    Object.defineProperty(resource, 'ownSens', { value: own, enumerable: false, configurable: true });
    if (own.cookies) resource.sens.cookies = true;
    if (own.auth) resource.sens.auth = true;
    if (own.bodyBytes !== null) resource.facts.bodyBytes = own.bodyBytes;
  }

  // ---- Subresource Integrity (improvement brief, work package 2) -------------
  // The protocol does not say whether a script or stylesheet was loaded with an
  // integrity attribute. The bundled observer reports the elements it sees; here its
  // reports meet the requests, in whichever order the two arrive.

  /**
   * @param {Array<{element: string, url: string, pinned: boolean}>} items output of readIntegrityMessage
   * @returns {boolean} true when a request record changed
   */
  noteIntegrity(items) {
    let changed = false;
    for (const item of items ?? []) {
      if (item?.element === 'csp-meta') {
        if (this.noteMetaCsp(item)) changed = true;
        continue;
      }
      const url = redactUrl(item?.url ?? '');
      if (!url) continue;
      const known = this.integrity.get(url);
      if (known === undefined && this.integrity.size >= MAX_INTEGRITY_URLS) continue;
      // One element without the attribute is enough to load the address unchecked.
      const pinned = known === undefined ? Boolean(item.pinned) : known && Boolean(item.pinned);
      if (known === pinned) continue;
      this.integrity.set(url, pinned);
      for (const id of this.pinnable.get(url) ?? []) {
        const resource = this.resources.get(id);
        if (!resource || resource.sri === pinned) continue;
        resource.sri = pinned;
        this.touch(resource);
        changed = true;
      }
    }
    return changed;
  }

  /**
   * Remember a script or stylesheet request under the address its element named. A
   * redirect hop is kept under the address of the first hop: the browser checks the
   * hash against the body that arrives in the end, so the whole chain is covered.
   */
  trackPinnable(resource, requestId) {
    if (!PINNABLE_TYPES.has(resource.type) || !resource.url) return;
    const first = resource.hop > 0 ? this.resources.get(this.byRequest.get(requestId)?.ids[0]) : null;
    const key = first?.url || resource.url;
    let ids = this.pinnable.get(key);
    if (!ids) this.pinnable.set(key, ids = new Set());
    ids.add(resource.id);
    const pinned = this.integrity.get(key);
    if (pinned !== undefined) resource.sri = pinned;
  }

  // ---- Network: responses --------------------------------------------------

  onResponseReceived(sessionId, params) {
    let resource = this.current(params.requestId);
    if (!resource) {
      resource = this.create(params.requestId, sessionId, params.response?.url ?? '', this.wallMs(params));
      if (!resource) return;
      resource.type = clamp(params.type ?? 'Other', 32);
      resource.frameId = params.frameId ?? null;
      resource.loaderId = params.loaderId ? clamp(params.loaderId, 64) : null;
      resource.frame = this.frameContext(resource, sessionId);
      resource.initiator = this.resolveInitiator(resource, null, sessionId);
    }
    if (params.type && resource.type === 'Other') resource.type = clamp(params.type, 32);
    this.trackPinnable(resource, params.requestId);
    if (params.hasExtraInfo === false) this.withoutExtra(params.requestId, resource);
    this.applyResponse(resource, params.response ?? {});
    // The answer has started. A fetch whose body the page never reads gets no
    // loadingFinished for a long time, and must not hold up network-quiet detection.
    this.inFlight.delete(resource.id);
    this.reclassify(resource);
  }

  applyResponse(resource, response) {
    resource.status = Number.isInteger(response.status) ? response.status : null;
    resource.mimeType = response.mimeType ? clamp(response.mimeType, 100) : null;
    resource.remoteIp = response.remoteIPAddress ? clamp(response.remoteIPAddress, 64) : null;
    resource.remotePort = Number.isInteger(response.remotePort) ? response.remotePort : null;
    resource.httpProtocol = response.protocol ? clamp(response.protocol, 24) : null;
    resource.fromDiskCache = Boolean(response.fromDiskCache);
    resource.fromPrefetchCache = Boolean(response.fromPrefetchCache);
    resource.fromServiceWorker = Boolean(response.fromServiceWorker);
    resource.connectionId = response.connectionId ?? null;
    resource.connectionReused = typeof response.connectionReused === 'boolean' ? response.connectionReused : null;
    resource.securityState = response.securityState ? clamp(response.securityState, 24) : null;
    this.applyHeaders(resource, response.headers);

    const details = response.securityDetails;
    if (details && details.protocol) {
      resource.tls = {
        protocol: clamp(details.protocol, 24),
        keyExchange: clamp(details.keyExchange ?? '', 48),
        group: clamp(details.keyExchangeGroup ?? '', 64),
        cipher: clamp(details.cipher ?? '', 64),
        mac: details.mac ? clamp(details.mac, 32) : null,
        sigScheme: Number.isInteger(details.serverSignatureAlgorithm) ? details.serverSignatureAlgorithm : null,
        ech: Boolean(details.encryptedClientHello),
      };
      resource.certKey = this.recordCertificate(details);
      this.learnConnection(resource);
    } else if (!resource.tls) {
      this.inheritFromConnection(resource);
    }
  }

  /**
   * Chrome leaves the security details off the final response of a redirected
   * subresource. The connection ID still names the socket, so the handshake seen on
   * another response over the same socket is the handshake of this one too.
   */
  connectionKey(resource) {
    if (!Number.isFinite(resource.connectionId) || resource.connectionId <= 0 || !resource.remoteIp) return null;
    return `${resource.connectionId}|${resource.remoteIp}|${resource.remotePort ?? ''}`;
  }

  learnConnection(resource) {
    const key = this.connectionKey(resource);
    if (!key || this.connections.has(key)) return;
    this.connections.set(key, { tls: resource.tls, certKey: resource.certKey ?? null, securityState: resource.securityState ?? null });
    const waiting = this.awaitingConnection.get(key);
    if (!waiting) return;
    this.awaitingConnection.delete(key);
    for (const id of waiting) {
      const other = this.resources.get(id);
      if (other && !other.tls && this.inheritFromConnection(other)) this.reclassify(other);
    }
  }

  inheritFromConnection(resource) {
    if (!SECURE_SCHEMES.has(resource.scheme)) return false;
    if (resource.fromDiskCache || resource.fromMemoryCache || resource.fromPrefetchCache || resource.fromServiceWorker) return false;
    const key = this.connectionKey(resource);
    if (!key) return false;
    const known = this.connections.get(key);
    if (!known) {
      let waiting = this.awaitingConnection.get(key);
      if (!waiting) this.awaitingConnection.set(key, waiting = new Set());
      waiting.add(resource.id);
      return false;
    }
    resource.tls = { ...known.tls, source: 'connection' };
    resource.certKey = known.certKey;
    resource.securityState = known.securityState;
    return true;
  }

  // ---- Content Security Policy (improvement brief, work package 6) ----------
  // A document keeps its policies parsed, with nonces and hashes replaced by a placeholder
  // and report addresses without query (decision D9). The header text itself is not kept.

  /** Add one parsed policy and the findings of the evaluator for it. False when it is there already or there is no room. */
  addPolicy(csp, policy) {
    if (csp.policies.length >= MAX_CSP_POLICIES) return false;
    const same = JSON.stringify(policy);
    if (csp.policies.some((p) => JSON.stringify(p) === same)) return false;
    csp.policies.push(policy);
    const index = csp.policies.length - 1;
    for (const f of evaluatePolicy(policy)) if (csp.findings.length < MAX_CSP_FINDINGS) csp.findings.push({ ...f, policy: index });
    return true;
  }

  addPolicies(csp, text, options) {
    let added = false;
    for (const policy of parsePolicyList(String(text).slice(0, MAX_CSP_TEXT), options)) if (this.addPolicy(csp, policy)) added = true;
    return added;
  }

  noteCspHeaders(resource, headers) {
    // Policies a <meta> element declared stay; the headers are read anew.
    const meta = resource.csp?.policies.filter((p) => p.source === 'meta') ?? [];
    const csp = { policies: [], findings: [] };
    for (const [name, disposition] of [['content-security-policy', 'enforce'], ['content-security-policy-report-only', 'report']]) {
      const value = headerValue(headers, name);
      if (value !== undefined) this.addPolicies(csp, value, { disposition, source: 'header' });
    }
    for (const policy of meta) this.addPolicy(csp, policy);
    resource.csp = csp;
  }

  /** A policy of a <meta http-equiv> element, as the page observer reports it, for the document at its address. */
  noteMetaCsp(item) {
    const url = redactUrl(String(item.url ?? ''));
    let doc = null;
    for (const r of this.resources.values()) if (r.type === 'Document' && r.url === url) doc = r;
    if (!doc) return false;
    if (!doc.csp) doc.csp = { policies: [], findings: [] };
    if (!this.addPolicies(doc.csp, item.text ?? '', { disposition: 'enforce', source: 'meta' })) return false;
    this.touch(doc);
    return true;
  }

  applyHeaders(resource, headers) {
    if (!headers || typeof headers !== 'object') return;
    if (resource.type === 'Document') this.noteCspHeaders(resource, headers);
    for (const name of INFRA_HEADERS_WITH_VALUE) {
      const value = headerValue(headers, name);
      if (value !== undefined) resource.headers[name] = clamp(value, 200);
    }
    for (const name of INFRA_HEADERS_PRESENCE) {
      if (hasHeader(headers, name) && !resource.headerPresence.includes(name)) resource.headerPresence.push(name);
    }
  }

  recordCertificate(details) {
    const sanList = (details.sanList ?? []).slice(0, MAX_SAN_ENTRIES).map((s) => clamp(s, 255));
    const subject = clamp(details.subjectName ?? '', 255);
    const issuer = clamp(details.issuer ?? '', 255);
    const validFrom = Number(details.validFrom) || 0;
    const validTo = Number(details.validTo) || 0;
    const key = stableKey(`${subject}|${issuer}|${validFrom}|${validTo}|${sanList.join(',')}`);
    if (!this.certs.has(key)) {
      this.certs.set(key, {
        key,
        subject,
        sanList,
        sanTruncated: (details.sanList ?? []).length > MAX_SAN_ENTRIES,
        issuer,
        validFrom,
        validTo,
        ct: clamp(details.certificateTransparencyCompliance ?? 'unknown', 24),
        chain: null,
      });
      this.dirtyCerts.add(key);
    }
    return key;
  }

  /**
   * Attach parsed chain information to the certificate served by `origin` (CAP-09).
   * @param {string} endpointKey scheme://host:port
   * @param {Array<object>} chain output of x509.describeChain
   */
  attachChain(endpointKey, chain) {
    if (!Array.isArray(chain) || !chain.length) return false;
    const leaf = chain[0];
    for (const resource of this.resources.values()) {
      if (resource.endpoint !== endpointKey || !resource.certKey) continue;
      const cert = this.certs.get(resource.certKey);
      if (!cert || cert.chain) continue;
      // Only attach when the leaf matches what the handshake reported.
      if (leaf.notAfter && cert.validTo && Math.abs(leaf.notAfter - cert.validTo) > 1) continue;
      cert.chain = chain;
      this.dirtyCerts.add(cert.key);
      for (const other of this.resources.values()) {
        if (other.certKey === cert.key) this.reclassify(other);
      }
      return true;
    }
    return false;
  }

  onLoadingFinished(params) {
    const resource = this.current(params.requestId);
    if (resource) this.settle(resource);
  }

  onLoadingFailed(params) {
    const resource = this.current(params.requestId);
    if (!resource) return;
    resource.failure = {
      errorText: clamp(params.errorText ?? '', 120),
      canceled: Boolean(params.canceled),
      blockedReason: params.blockedReason ? clamp(params.blockedReason, 48) : null,
      corsError: params.corsErrorStatus?.corsError ? clamp(params.corsErrorStatus.corsError, 64) : null,
    };
    this.settle(resource);
  }

  onServedFromCache(params) {
    const resource = this.current(params.requestId);
    if (!resource) return;
    resource.fromMemoryCache = true;
    this.reclassify(resource);
  }

  // ---- Network: WebSocket and WebTransport ---------------------------------

  onWebSocketCreated(sessionId, params) {
    if (this.current(params.requestId)) return;
    const resource = this.create(params.requestId, sessionId, params.url ?? '', this.now());
    if (!resource) return;
    resource.type = 'WebSocket';
    this.inFlight.delete(resource.id);
    resource.initiator = this.resolveInitiator(resource, params.initiator, sessionId);
    this.reclassify(resource);
  }

  onWebSocketRequest(params) {
    const resource = this.current(params.requestId);
    if (!resource) return;
    this.noteHeaders(resource, params.request?.headers);
    this.touch(resource);
  }

  onWebSocketResponse(params) {
    const resource = this.current(params.requestId);
    if (!resource) return;
    resource.status = Number.isInteger(params.response?.status) ? params.response.status : null;
    this.applyHeaders(resource, params.response?.headers);
    this.settle(resource);
  }

  onWebSocketError(params) {
    const resource = this.current(params.requestId);
    if (!resource || resource.done) return;
    resource.failure = { errorText: clamp(params.errorMessage ?? 'WebSocket error', 120), canceled: false, blockedReason: null, corsError: null };
    this.settle(resource);
  }

  onWebTransportCreated(sessionId, params) {
    const requestId = `wt:${params.transportId}`;
    if (this.current(requestId)) return;
    const resource = this.create(requestId, sessionId, params.url ?? '', this.wallMs(params));
    if (!resource) return;
    resource.type = 'WebTransport';
    resource.method = 'CONNECT';
    this.inFlight.delete(resource.id);
    resource.initiator = this.resolveInitiator(resource, params.initiator, sessionId);
    this.reclassify(resource);
  }

  onWebTransportEstablished(params) {
    const resource = this.current(`wt:${params.transportId}`);
    if (resource) this.settle(resource);
  }

  // ---- Page ----------------------------------------------------------------

  onFrameAttached(params) {
    if (!params.frameId) return;
    if (!this.frames.has(params.frameId)) this.frames.set(params.frameId, { url: '', parentId: params.parentFrameId ?? null });
  }

  onFrameNavigated(sessionId, params) {
    const frame = params.frame;
    if (!frame?.id) return;
    const known = this.frames.get(frame.id);
    const parentId = frame.parentId ?? known?.parentId ?? null;
    const entry = { url: redactUrl(frame.url ?? ''), parentId };
    // "://" is how the browser writes an opaque origin, as a sandboxed frame has.
    if (typeof frame.securityOrigin === 'string' && frame.securityOrigin) entry.origin = originOf(frame.securityOrigin);
    this.frames.set(frame.id, entry);
    const session = sessionId === '' ? null : this.sessions.get(sessionId);
    if (session && !session.rootFrameId) session.rootFrameId = frame.id;
    // A sandboxed frame is kept apart from the page whatever its address says. Its
    // document was requested before the browser said so; it is set right here.
    if (parentId && entry.origin === null && frame.loaderId) {
      for (const id of this.byRequest.get(frame.loaderId)?.ids ?? []) {
        const doc = this.resources.get(id);
        if (!doc || doc.type !== 'Document' || doc.frame === FRAME.CROSS_ORIGIN) continue;
        doc.frame = FRAME.CROSS_ORIGIN;
        this.touch(doc);
      }
    }
    // Only the root session speaks for the recorded tab. A parentless frame on a child
    // page session is a prerender or a similar side page, not the top-level document.
    const isMain = !frame.parentId && sessionId === '';
    if (isMain) {
      this.mainFrameId = frame.id;
      this.emit('mainFrameNavigated', { url: (frame.url ?? '') + (frame.urlFragment ?? ''), frameId: frame.id, loaderId: frame.loaderId ?? null });
    }
    this.emit('frameNavigated', { frameId: frame.id, url: frame.url ?? '', main: isMain });
  }

  /** A single-page application changed the address of the tab without loading a document. */
  onNavigatedWithinDocument(sessionId, params) {
    if (sessionId !== '' || !params.frameId || params.frameId !== this.mainFrameId) return;
    this.emit('mainFrameViewChanged', { url: params.url ?? '' });
  }

  /**
   * Take the top-level navigation that left the recorded domain out of the recording
   * (LC-07): the document the tab went to belongs to the other site, and so does every
   * redirect hop from the first one outside the recorded hosts on. The browser does not
   * say whether the page or the user started the navigation (an address typed into the
   * address bar looks the same), so a hop to another site is never counted as a request
   * of the recorded one. Hops to recorded hosts before it stay.
   * @param {string} loaderId loader of the committed document, which is its request ID
   * @param {(resource: object) => boolean} [isRecordedHost] true for a hop that stays
   * @returns {{resources: number[], certs: string[]}} ids and certificate keys that were removed
   */
  discardDeparture(loaderId, isRecordedHost = () => true) {
    const none = { resources: [], certs: [] };
    const entry = loaderId ? this.byRequest.get(loaderId) : null;
    if (!entry?.ids.length) return none;
    const last = this.resources.get(entry.ids[entry.ids.length - 1]);
    if (!last || last.type !== 'Document') return none;
    let from = entry.ids.length - 1;
    for (let i = 0; i < from; i++) {
      const hop = this.resources.get(entry.ids[i]);
      if (hop && !isRecordedHost(hop)) { from = i; break; }
    }
    const removed = entry.ids.splice(from);
    const certKeys = new Set();
    for (const id of removed) {
      const resource = this.resources.get(id);
      if (!resource) continue;
      if (resource.certKey) certKeys.add(resource.certKey);
      this.resources.delete(id);
      this.dirtyResources.delete(id);
      this.inFlight.delete(id);
      if (this.frameDocs.get(resource.frameId) === id) this.frameDocs.delete(resource.frameId);
    }
    this.stats.requests = Math.max(0, this.stats.requests - removed.length);
    // A certificate only the removed requests used goes with them.
    if (certKeys.size) for (const resource of this.resources.values()) certKeys.delete(resource.certKey);
    for (const key of certKeys) {
      this.certs.delete(key);
      this.dirtyCerts.delete(key);
    }
    return { resources: removed, certs: [...certKeys] };
  }

  onWindowOpen(params) {
    this.emit('popup', { url: params.url ?? '', userGesture: Boolean(params.userGesture) });
  }

  // ---- classification ------------------------------------------------------

  evidenceReason(resource, classification) {
    if (classification.verdict === VERDICT.EXCLUDED) return EVIDENCE_REASON.NON_NETWORK;
    if (classification.verdict !== VERDICT.UNKNOWN) return null;
    if (resource.fromServiceWorker) return EVIDENCE_REASON.SERVICE_WORKER;
    if (resource.fromDiskCache || resource.fromMemoryCache || resource.fromPrefetchCache) return EVIDENCE_REASON.CACHE;
    if (resource.tls) return EVIDENCE_REASON.INCOMPLETE;
    if (resource.failure) {
      if (resource.failure.blockedReason) return EVIDENCE_REASON.BLOCKED;
      if (resource.failure.canceled) return EVIDENCE_REASON.CANCELLED;
      if (!isCertificateError(resource.failure.errorText)) return EVIDENCE_REASON.FAILED;
    }
    if (resource.type === 'WebSocket') return EVIDENCE_REASON.WEBSOCKET;
    if (resource.type === 'WebTransport') return EVIDENCE_REASON.WEBTRANSPORT;
    if (resource.status !== null) return EVIDENCE_REASON.NO_DETAILS;
    return EVIDENCE_REASON.PENDING;
  }

  reclassify(resource) {
    const cert = resource.certKey ? this.certs.get(resource.certKey) : null;
    const classification = classifyResource(resource, this.ruleSet, cert);
    resource.verdict = classification.verdict;
    resource.ruleId = classification.ruleId;
    resource.flags = resourceFlags(resource, classification);
    resource.evidenceReason = this.evidenceReason(resource, classification);
    this.touch(resource);
  }

  settle(resource) {
    resource.done = true;
    this.inFlight.delete(resource.id);
    this.reclassify(resource);
  }

  // ---- output --------------------------------------------------------------

  /** Records changed since the last call. The caller persists them (PER-03). */
  takeDirty() {
    const resources = [];
    for (const id of this.dirtyResources) {
      const r = this.resources.get(id);
      if (r) resources.push(r);
    }
    const certs = [];
    for (const key of this.dirtyCerts) {
      const c = this.certs.get(key);
      if (c) certs.push(c);
    }
    this.dirtyResources.clear();
    this.dirtyCerts.clear();
    return { resources, certs };
  }

  hasDirty() {
    return this.dirtyResources.size > 0 || this.dirtyCerts.size > 0;
  }

  /** Number of ordinary requests still in flight, ignoring stuck and long-lived ones. */
  inFlightCount(nowMs = this.now()) {
    let count = 0;
    for (const [id, started] of this.inFlight) {
      if (nowMs - started > IN_FLIGHT_HORIZON_MS) this.inFlight.delete(id);
      else count += 1;
    }
    return count;
  }

  /** True when nothing is in flight and no network event arrived for `quietMs`. */
  isQuiet(quietMs = 500, nowMs = this.now()) {
    return this.inFlightCount(nowMs) === 0 && nowMs - this.lastActivity >= quietMs;
  }

  /** Close every request that never completed. Called when the recording stops. */
  finalize() {
    for (const resource of this.resources.values()) {
      if (!resource.done) this.settle(resource);
    }
    this.inFlight.clear();
  }

  /**
   * Rebuild in-memory state from persisted records after a service worker restart.
   * Requests that were in flight are closed as pending; their events are gone.
   */
  restore({ resources = [], certs = [], frames = [], mainFrameId = null } = {}) {
    for (const cert of certs) this.certs.set(cert.key, cert);
    for (const [frameId, frame] of frames) this.frames.set(frameId, frame);
    if (mainFrameId) this.mainFrameId = mainFrameId;
    const ordered = [...resources].sort((a, b) => a.id - b.id);
    /** Request ID → address of its first hop, to file redirect hops as trackPinnable does. */
    const firstUrl = new Map();
    for (const resource of ordered) {
      if (PINNABLE_TYPES.has(resource.type) && resource.url) {
        if (!resource.hop) firstUrl.set(resource.requestId, resource.url);
        const key = (resource.hop ? firstUrl.get(resource.requestId) : null) ?? resource.url;
        let ids = this.pinnable.get(key);
        if (!ids) this.pinnable.set(key, ids = new Set());
        ids.add(resource.id);
        if (typeof resource.sri === 'boolean') {
          const known = this.integrity.get(key);
          this.integrity.set(key, known === undefined ? resource.sri : known && resource.sri);
        }
      }
      this.resources.set(resource.id, resource);
      this.seq = Math.max(this.seq, resource.id);
      this.urlIndex.set(resource.url, resource.id);
      if (resource.fullUrl) this.urlIndex.set(stripFragment(resource.fullUrl), resource.id);
      if (resource.type === 'Document' && resource.frameId) this.frameDocs.set(resource.frameId, resource.id);
      if (resource.tls && resource.tls.source !== 'connection') this.learnConnection(resource);
      if (!resource.done) this.settle(resource);
    }
    this.stats.requests = this.resources.size;
  }
}
