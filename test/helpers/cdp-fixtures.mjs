// Synthetic DevTools Protocol event sequences for unit tests.
// The shapes follow what Chromium sends; see scripts/spike-tls-log.mjs for a live dump.

import { CaptureSession, assembleRecording, createMeta, finishMeta } from '../../extension/core/index.js';

export const T0 = Date.parse('2026-12-04T09:00:00Z');

export function tls(overrides = {}) {
  return {
    protocol: 'TLS 1.3',
    keyExchange: '',
    keyExchangeGroup: 'X25519MLKEM768',
    cipher: 'AES_128_GCM',
    serverSignatureAlgorithm: 1027,
    encryptedClientHello: false,
    subjectName: 'example.com',
    sanList: ['example.com', '*.example.com'],
    issuer: 'WE1',
    validFrom: 1790000000,
    validTo: 1797776000,
    certificateTransparencyCompliance: 'compliant',
    ...overrides,
  };
}

export const CLASSICAL = { keyExchangeGroup: 'X25519' };
export const TLS12 = { protocol: 'TLS 1.2', keyExchange: 'ECDHE_RSA', keyExchangeGroup: 'P-256', cipher: 'AES_128_GCM', serverSignatureAlgorithm: 2052 };

let requestCounter = 0;
let freshConnection = 900_000;
const hostConnections = new Map();
function hostConnection(url) {
  let host = url;
  try { host = new URL(url).host; } catch { /* keep the raw text */ }
  if (!hostConnections.has(host)) hostConnections.set(host, 1000 + hostConnections.size);
  return hostConnections.get(host);
}

/** Drives a CaptureSession with whole requests instead of single events. */
export class Page {
  constructor(options = {}) {
    this.clock = T0;
    this.capture = new CaptureSession({ startedAt: T0, now: () => this.clock, ...options });
    this.mainFrame = 'FRAME-MAIN';
    this.capture.setMainFrame(this.mainFrame, 'about:blank');
    this.mono = 1000;
  }

  tick(ms = 10) {
    this.clock += ms;
    this.mono += ms / 1000;
    return this;
  }

  event(method, params, sessionId = '') {
    this.capture.handle(sessionId, method, params);
    return this;
  }

  /**
   * One complete request.
   * @returns {object} the resource record
   */
  request(url, o = {}) {
    const requestId = o.requestId ?? `R${++requestCounter}`;
    const sessionId = o.session ?? '';
    this.tick();
    const headers = { 'User-Agent': 'test', ...(o.requestHeaders ?? {}) };
    this.event('Network.requestWillBeSent', {
      requestId,
      loaderId: o.loaderId ?? 'L1',
      documentURL: o.documentURL ?? 'https://www.example.com/',
      request: { url, method: o.method ?? 'GET', headers, hasPostData: Boolean(o.body), postData: o.body ? 'secret-body-content' : undefined, mixedContentType: o.mixedContent ?? 'none' },
      timestamp: this.mono,
      wallTime: this.clock / 1000,
      initiator: o.initiator ?? { type: 'other' },
      type: o.type ?? 'Other',
      frameId: o.frameId === undefined ? this.mainFrame : o.frameId,
      redirectResponse: o.redirectResponse,
    }, sessionId);
    if (o.cookies || o.auth || o.extra || o.extraHeaders) {
      this.event('Network.requestWillBeSentExtraInfo', {
        requestId,
        associatedCookies: o.cookies ? [{ cookie: { name: 'sid', value: 'COOKIE-SECRET-VALUE' }, blockedReasons: [] }] : [],
        headers: { ...(o.cookies ? { Cookie: 'sid=COOKIE-SECRET-VALUE' } : {}), ...(o.auth ? { Authorization: 'Bearer AUTH-SECRET-VALUE' } : {}), ...(o.extraHeaders ?? {}) },
      }, sessionId);
    }
    if (o.pending) return this.capture.current(requestId);
    if (o.servedFromCache) this.event('Network.requestServedFromCache', { requestId }, sessionId);
    if (o.fail) {
      this.tick();
      this.event('Network.loadingFailed', { requestId, timestamp: this.mono, type: o.type ?? 'Other', errorText: o.fail.errorText ?? 'net::ERR_FAILED', canceled: Boolean(o.fail.canceled), blockedReason: o.fail.blockedReason }, sessionId);
      return this.capture.current(requestId);
    }
    this.tick();
    const secure = /^(https|wss):/.test(url);
    const response = this.response(url, o, secure);
    this.event('Network.responseReceived', { requestId, loaderId: 'L1', timestamp: this.mono, type: o.type ?? 'Other', response, frameId: o.frameId === undefined ? this.mainFrame : o.frameId }, sessionId);
    this.tick();
    this.event('Network.loadingFinished', { requestId, timestamp: this.mono, encodedDataLength: 100 }, sessionId);
    return this.capture.current(requestId);
  }

  response(url, o = {}, secure = /^(https|wss):/.test(url)) {
    const details = o.tls === null || !secure ? undefined : tls(o.tls ?? {});
    return {
      url,
      status: o.status ?? 200,
      statusText: '',
      headers: { 'content-type': 'text/plain', 'set-cookie': 'sid=SET-COOKIE-SECRET', 'x-custom-secret': 'HEADER-SECRET-VALUE', ...(o.responseHeaders ?? {}) },
      mimeType: o.mimeType ?? 'text/plain',
      connectionReused: false,
      // One connection per host, as with HTTP/2; a response without details gets a socket of its own.
      connectionId: o.connectionId ?? (details ? hostConnection(url) : ++freshConnection),
      remoteIPAddress: o.remoteIp ?? '203.0.113.10',
      remotePort: 443,
      fromDiskCache: Boolean(o.fromDiskCache),
      fromServiceWorker: Boolean(o.fromServiceWorker),
      fromPrefetchCache: Boolean(o.fromPrefetchCache),
      protocol: o.httpProtocol ?? (secure ? 'h2' : 'http/1.1'),
      securityState: o.securityState ?? (secure ? 'secure' : 'insecure'),
      securityDetails: details,
    };
  }

  /** Top-level document of the page. */
  document(url, o = {}) {
    const r = this.request(url, { type: 'Document', initiator: { type: 'other' }, ...o });
    this.event('Page.frameNavigated', { frame: { id: this.mainFrame, url, loaderId: 'L1', securityOrigin: new URL(url).origin, mimeType: 'text/html' } });
    return r;
  }

  /**
   * A child frame: attached, its document requested, then committed. `sandboxed` gives
   * it the opaque origin the browser reports for a sandboxed frame. `session` is the
   * session of a frame in a process of its own.
   * @returns {object} the resource record of the frame's document
   */
  frame(frameId, url, o = {}) {
    const session = o.session ?? '';
    const parentId = o.parentId ?? this.mainFrame;
    this.event('Page.frameAttached', { frameId, parentFrameId: parentId }, session);
    const requestId = o.requestId ?? `FRAME-DOC-${frameId}`;
    const network = /^https?:/.test(url);
    const r = network ? this.request(url, { type: 'Document', frameId, requestId, loaderId: requestId, documentURL: url, session, ...o.request }) : null;
    const securityOrigin = o.sandboxed ? '://' : o.securityOrigin ?? (network ? new URL(url).origin : undefined);
    this.event('Page.frameNavigated', { frame: { id: frameId, parentId, url, loaderId: requestId, securityOrigin, mimeType: 'text/html' } }, session);
    return r;
  }

  script(url, parentUrl, o = {}) {
    return this.request(url, { type: 'Script', initiator: parentUrl ? scriptInitiator(parentUrl) : { type: 'parser', url: 'https://www.example.com/', lineNumber: 5 }, ...o });
  }

  /** A script tag in the document, found by the parser. */
  parserScript(url, documentUrl, o = {}) {
    return this.request(url, { type: 'Script', initiator: { type: 'parser', url: documentUrl, lineNumber: 12 }, ...o });
  }

  resources() {
    return [...this.capture.resources.values()];
  }

  certs() {
    return [...this.capture.certs.values()];
  }

  /** Finish and assemble a recording object as storage would hand it over. */
  recording(targetDomain = 'example.com', metaOverrides = {}, extra = {}) {
    this.capture.finalize();
    let meta = createMeta({ id: 'rec-test-1', targetDomain, startUrl: 'https://www.example.com/', startedAtMs: T0, chromeVersion: '147.0.0.0', extensionVersion: '1.0.0', ...metaOverrides });
    const rec = assembleRecording({ meta, resources: this.resources(), certs: this.certs(), steps: extra.steps ?? [], events: extra.events ?? [] }, { labels: extra.labels, priorityMapping: extra.priorityMapping, certExpiringDays: extra.certExpiringDays, trustedInterception: extra.trustedInterception });
    meta = finishMeta(meta, { reason: 'user', stoppedAtMs: this.clock + 1000, inventory: rec.inventory });
    return { ...rec, meta };
  }
}

export function scriptInitiator(...urls) {
  return { type: 'script', stack: { callFrames: urls.map((url, i) => ({ functionName: `f${i}`, scriptId: String(i), url, lineNumber: 1, columnNumber: 1 })) } };
}

/** A small site: first-party document, a green CDN, a tag manager that loads an analytics script. */
export function sampleSite(options = {}) {
  const page = new Page(options);
  const doc = 'https://www.example.com/';
  page.document(doc, { cookies: true });
  page.parserScript('https://www.example.com/assets/app.3f9a1c2b7d.js', doc);
  page.parserScript('https://cdn.jsdelivr.net/npm/lib@1/lib.min.js', doc);
  page.parserScript('https://www.googletagmanager.com/gtm.js?id=GTM-ABC123', doc, { tls: { subjectName: '*.googletagmanager.com' } });
  page.script('https://www.google-analytics.com/analytics.js', 'https://www.googletagmanager.com/gtm.js?id=GTM-ABC123', { tls: { ...CLASSICAL, subjectName: '*.google-analytics.com' } });
  page.request('https://www.google-analytics.com/collect?v=1&tid=UA-1&token=QUERY-SECRET-TOKEN', {
    type: 'Ping', method: 'POST', body: true, initiator: scriptInitiator('https://www.google-analytics.com/analytics.js'), tls: { ...CLASSICAL, subjectName: '*.google-analytics.com' },
  });
  return page;
}
