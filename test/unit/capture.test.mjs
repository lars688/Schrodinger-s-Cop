import test from 'node:test';
import assert from 'node:assert/strict';

import { CaptureController, CaptureSession, EVIDENCE_REASON, VERDICT } from '../../extension/core/index.js';
import { Page, T0, tls, TLS12, CLASSICAL, scriptInitiator, sampleSite } from '../helpers/cdp-fixtures.mjs';

test('a secure response is recorded with its TLS evidence', () => {
  const page = new Page();
  const r = page.document('https://www.example.com/', { cookies: true, connectionId: 42 });
  assert.equal(r.verdict, VERDICT.GREEN);
  assert.equal(r.ruleId, 'R-PQ-KEX');
  assert.equal(r.type, 'Document');
  assert.equal(r.method, 'GET');
  assert.equal(r.status, 200);
  assert.equal(r.remoteIp, '203.0.113.10');
  assert.equal(r.remotePort, 443);
  assert.equal(r.httpProtocol, 'h2');
  assert.equal(r.connectionId, 42);
  assert.equal(r.endpoint, 'https://www.example.com:443');
  assert.deepEqual(r.tls, { protocol: 'TLS 1.3', keyExchange: '', group: 'X25519MLKEM768', cipher: 'AES_128_GCM', mac: null, sigScheme: 1027, ech: false });
  assert.equal(r.done, true);
  assert.equal(r.evidenceReason, null);
  assert.equal(r.initiator.link, 'navigation');
  assert.match(r.at, /^2026-12-04T/);
  const cert = page.capture.certs.get(r.certKey);
  assert.equal(cert.subject, 'example.com');
  assert.equal(cert.issuer, 'YE1');
  assert.deepEqual(cert.sanList, ['example.com', '*.example.com']);
  assert.equal(cert.ct, 'compliant');
  assert.equal(cert.validTo, 1797776000);
});

test('no bodies, no cookie values, no header values outside the allowlist (CAP-05, CAP-06)', () => {
  const page = new Page({ fullUrls: true });
  page.request('https://api.example.com/login?session=QUERY-SECRET-TOKEN', {
    method: 'POST', body: true, cookies: true, auth: true, type: 'Fetch',
    requestHeaders: { Authorization: 'Bearer AUTH-SECRET-VALUE', Cookie: 'sid=COOKIE-SECRET-VALUE' },
    responseHeaders: { server: 'cloudflare', via: '1.1 varnish', 'alt-svc': 'h3=":443"', 'cf-ray': 'RAY-ID-VALUE' },
  });
  const [r] = page.resources();
  assert.deepEqual(r.sens, { cookies: true, auth: true, body: true });
  assert.deepEqual(r.headers, { server: 'cloudflare', via: '1.1 varnish', 'alt-svc': 'h3=":443"' });
  assert.ok(r.headerPresence.includes('cf-ray'));
  const stored = JSON.stringify({ resources: page.resources(), certs: page.certs() });
  for (const secret of ['COOKIE-SECRET-VALUE', 'AUTH-SECRET-VALUE', 'secret-body-content', 'SET-COOKIE-SECRET', 'HEADER-SECRET-VALUE', 'RAY-ID-VALUE']) {
    assert.ok(!stored.includes(secret), `${secret} must not be stored`);
  }
  // Full-URL capture was switched on for this recording, so the query is kept in fullUrl only.
  assert.equal(r.url, 'https://api.example.com/login');
  assert.ok(r.fullUrl.includes('QUERY-SECRET-TOKEN'));
});

test('query strings and fragments are dropped at capture by default (PRV-02)', () => {
  const page = new Page();
  page.request('https://api.example.com/cb?code=QUERY-SECRET-TOKEN#access_token=FRAGMENT-SECRET', { initiator: scriptInitiator('https://www.example.com/app.js?v=CACHE-BUSTER-SECRET') });
  const stored = JSON.stringify(page.resources());
  assert.ok(!stored.includes('QUERY-SECRET-TOKEN'));
  assert.ok(!stored.includes('FRAGMENT-SECRET'));
  assert.ok(!stored.includes('CACHE-BUSTER-SECRET'));
  assert.equal(page.resources()[0].fullUrl, undefined);
});

test('every redirect hop is a resource of its own (CAP-02)', () => {
  const page = new Page();
  const id = 'REDIR1';
  page.request('http://example.com/', { requestId: id, type: 'Document', pending: true });
  const hop2 = page.request('https://example.com/', {
    requestId: id, type: 'Document', pending: true,
    redirectResponse: page.response('http://example.com/', { status: 301 }),
  });
  page.request('https://www.example.com/', {
    requestId: id, type: 'Document',
    redirectResponse: page.response('https://example.com/', { status: 302, tls: CLASSICAL }),
  });
  const all = page.resources();
  assert.equal(all.length, 3);
  assert.deepEqual(all.map((r) => r.hop), [0, 1, 2]);
  assert.deepEqual(all.map((r) => r.ruleId), ['R-CLEARTEXT', 'R-KEX-CLASSICAL', 'R-PQ-KEX']);
  assert.deepEqual(all.map((r) => r.status), [301, 302, 200]);
  assert.equal(all[1].initiator.link, 'redirect');
  assert.equal(all[1].initiator.parent, all[0].id);
  assert.equal(all[2].initiator.parent, all[1].id);
  assert.equal(all[0].done, true);
  assert.equal(hop2.id, all[1].id);
});

test('a redirected subresource takes the handshake of its connection', () => {
  // Chromium reports the final response of a redirected subresource without security details.
  const page = new Page();
  page.document('https://www.example.com/', { connectionId: 7 });
  const id = 'REDIR-IMG';
  page.request('https://www.example.com/r/hero', { requestId: id, type: 'Image', pending: true });
  const final = page.request('https://www.example.com/hero.png', {
    requestId: id, type: 'Image', tls: null, securityState: 'unknown', connectionId: 7,
    redirectResponse: page.response('https://www.example.com/r/hero', { status: 302, connectionId: 7 }),
  });
  assert.equal(final.verdict, 'green');
  assert.equal(final.ruleId, 'R-PQ-KEX');
  assert.equal(final.tls.group, 'X25519MLKEM768');
  assert.equal(final.tls.source, 'connection');
  assert.equal(final.securityState, 'secure');
  assert.equal(final.evidenceReason, null);
  assert.ok(final.certKey);
});

test('connection evidence that arrives later fills in the responses that waited for it', () => {
  const page = new Page();
  page.document('https://www.example.com/');
  const early = page.request('https://cdn.example.net/a.png', { type: 'Image', tls: null, securityState: 'unknown', connectionId: 31, remoteIp: '198.51.100.7' });
  assert.equal(early.verdict, 'unknown');
  assert.equal(early.evidenceReason, 'no-security-details');
  page.capture.takeDirty();
  page.request('https://cdn.example.net/b.png', { type: 'Image', tls: CLASSICAL, connectionId: 31, remoteIp: '198.51.100.7' });
  assert.equal(early.verdict, 'red');
  assert.equal(early.ruleId, 'R-KEX-CLASSICAL');
  assert.equal(early.tls.source, 'connection');
  assert.ok(page.capture.takeDirty().resources.some((r) => r.id === early.id), 'the filled-in record is persisted again');
});

test('connection evidence is not shared across sockets, addresses or cached responses', () => {
  const page = new Page();
  page.document('https://www.example.com/', { connectionId: 7 });
  const otherSocket = page.request('https://www.example.com/x.png', { tls: null, securityState: 'unknown', connectionId: 8 });
  const otherAddress = page.request('https://www.example.com/y.png', { tls: null, securityState: 'unknown', connectionId: 7, remoteIp: '198.51.100.99' });
  const cached = page.request('https://www.example.com/z.png', { tls: null, connectionId: 7, fromDiskCache: true });
  const noId = page.request('https://www.example.com/w.png', { tls: null, securityState: 'unknown', connectionId: 0 });
  for (const r of [otherSocket, otherAddress, cached, noId]) {
    assert.equal(r.verdict, 'unknown', r.url);
    assert.equal(r.tls, null, r.url);
  }
  assert.equal(cached.evidenceReason, 'cache');
});

test('requests without evidence carry a reason code (CAP-08)', () => {
  const page = new Page();
  const cache = page.request('https://www.example.com/a.css', { fromDiskCache: true });
  const memory = page.request('https://www.example.com/b.css', { servedFromCache: true });
  const sw = page.request('https://www.example.com/c.js', { fromServiceWorker: true });
  const failed = page.request('https://down.example.com/x', { fail: { errorText: 'net::ERR_CONNECTION_REFUSED' } });
  const blocked = page.request('https://ads.example.net/x', { fail: { errorText: 'net::ERR_BLOCKED_BY_CLIENT', blockedReason: 'inspector' } });
  const cancelled = page.request('https://www.example.com/slow', { fail: { errorText: 'net::ERR_ABORTED', canceled: true } });
  const data = page.request('data:image/png;base64,AAAA', { type: 'Image' });
  const pending = page.request('https://www.example.com/hang', { pending: true });
  assert.equal(cache.evidenceReason, EVIDENCE_REASON.CACHE);
  assert.equal(memory.evidenceReason, EVIDENCE_REASON.CACHE);
  assert.equal(sw.evidenceReason, EVIDENCE_REASON.SERVICE_WORKER);
  assert.equal(failed.evidenceReason, EVIDENCE_REASON.FAILED);
  assert.equal(blocked.evidenceReason, EVIDENCE_REASON.BLOCKED);
  assert.equal(cancelled.evidenceReason, EVIDENCE_REASON.CANCELLED);
  assert.equal(data.evidenceReason, EVIDENCE_REASON.NON_NETWORK);
  assert.equal(data.verdict, VERDICT.EXCLUDED);
  assert.equal(data.url, 'data:image/png');
  for (const r of [cache, memory, sw, failed, blocked, cancelled]) assert.equal(r.verdict, VERDICT.UNKNOWN);
  assert.equal(pending.done, false);
  page.capture.finalize();
  assert.equal(pending.done, true);
  assert.equal(pending.evidenceReason, EVIDENCE_REASON.PENDING);
});

test('a certificate error is red with rule R-CERT, not unknown', () => {
  const page = new Page();
  const r = page.request('https://expired.example.net/', { fail: { errorText: 'net::ERR_CERT_DATE_INVALID' } });
  assert.equal(r.verdict, VERDICT.RED);
  assert.equal(r.ruleId, 'R-CERT');
  assert.equal(r.evidenceReason, null);
});

test('WebSocket handshakes are recorded; cleartext is red, secure stays unknown with a reason', () => {
  const page = new Page();
  page.event('Network.webSocketCreated', { requestId: 'WS1', url: 'wss://live.example.com/socket?ticket=QUERY-SECRET-TOKEN', initiator: scriptInitiator('https://www.example.com/app.js') });
  page.event('Network.webSocketWillSendHandshakeRequest', { requestId: 'WS1', timestamp: 1, wallTime: T0 / 1000, request: { headers: { Cookie: 'sid=COOKIE-SECRET-VALUE' } } });
  page.event('Network.webSocketHandshakeResponseReceived', { requestId: 'WS1', timestamp: 2, response: { status: 101, headers: { server: 'nginx' } } });
  page.event('Network.webSocketCreated', { requestId: 'WS2', url: 'ws://legacy.example.com/socket' });
  const [secure, clear] = page.resources();
  assert.equal(secure.type, 'WebSocket');
  assert.equal(secure.status, 101);
  assert.equal(secure.sens.cookies, true);
  assert.equal(secure.verdict, VERDICT.UNKNOWN);
  assert.equal(secure.evidenceReason, EVIDENCE_REASON.WEBSOCKET);
  assert.equal(secure.url, 'wss://live.example.com/socket');
  assert.equal(clear.verdict, VERDICT.RED);
  assert.equal(clear.ruleId, 'R-CLEARTEXT');
  assert.ok(!JSON.stringify(page.resources()).includes('COOKIE-SECRET-VALUE'));
});

test('extra info that arrives before the request is paired with it', () => {
  const page = new Page();
  page.event('Network.requestWillBeSentExtraInfo', { requestId: 'EARLY', associatedCookies: [], headers: { cookie: 'a=b', authorization: 'Basic eA==' } });
  page.request('https://www.example.com/x', { requestId: 'EARLY' });
  assert.deepEqual(page.resources()[0].sens, { cookies: true, auth: true, body: false });
});

test('cookies and credentials are counted for the redirect hop that sent them, not for one answered without the network', () => {
  const request = (url, extra = {}) => ({ requestId: 'R1', request: { url, method: 'GET', headers: {} }, timestamp: 5, wallTime: T0 / 1000, type: 'Document', initiator: { type: 'other' }, ...extra });
  const sent = { requestId: 'R1', associatedCookies: [{ cookie: { name: 'sid' }, blockedReasons: [] }], headers: { authorization: 'Bearer x' } };
  const none = { requestId: 'R1', associatedCookies: [], headers: {} };
  const redirect = (url) => ({ url, status: 301, headers: {}, securityState: 'secure' });
  const flags = (page) => page.resources().map((r) => [r.host, r.sens.cookies, r.sens.auth]);

  // A redirect answered from the cache has no extra-info event. The one event belongs to the second hop.
  let page = new Page();
  page.event('Network.requestWillBeSent', request('https://old.example.com/'));
  page.event('Network.requestWillBeSentExtraInfo', sent);
  assert.deepEqual(flags(page), [['old.example.com', true, true]], 'until the browser says otherwise, the event is matched to the only hop');
  page.event('Network.requestWillBeSent', request('https://www.example.com/', { redirectResponse: redirect('https://old.example.com/'), redirectHasExtraInfo: false }));
  assert.deepEqual(flags(page), [['old.example.com', false, false], ['www.example.com', true, true]]);

  // The same when the event arrives after the second hop is known.
  page = new Page();
  page.event('Network.requestWillBeSent', request('https://old.example.com/'));
  page.event('Network.requestWillBeSent', request('https://www.example.com/', { redirectResponse: redirect('https://old.example.com/'), redirectHasExtraInfo: false }));
  page.event('Network.requestWillBeSentExtraInfo', sent);
  assert.deepEqual(flags(page), [['old.example.com', false, false], ['www.example.com', true, true]]);

  // And when the event arrives before anything else.
  page = new Page();
  page.event('Network.requestWillBeSentExtraInfo', sent);
  page.event('Network.requestWillBeSent', request('https://old.example.com/'));
  page.event('Network.requestWillBeSent', request('https://www.example.com/', { redirectResponse: redirect('https://old.example.com/'), redirectHasExtraInfo: false }));
  assert.deepEqual(flags(page), [['old.example.com', false, false], ['www.example.com', true, true]]);

  // Both hops went over the network: each keeps its own event, in order.
  page = new Page();
  page.event('Network.requestWillBeSent', request('https://old.example.com/'));
  page.event('Network.requestWillBeSentExtraInfo', none);
  page.event('Network.requestWillBeSent', request('https://www.example.com/', { redirectResponse: redirect('https://old.example.com/'), redirectHasExtraInfo: true }));
  page.event('Network.requestWillBeSentExtraInfo', sent);
  assert.deepEqual(flags(page), [['old.example.com', false, false], ['www.example.com', true, true]]);

  // A final answer without extra info takes none: a header of the request event itself still counts.
  page = new Page();
  page.event('Network.requestWillBeSent', { ...request('https://www.example.com/'), request: { url: 'https://www.example.com/', method: 'GET', headers: { Authorization: 'Basic eA==' } } });
  page.event('Network.requestWillBeSentExtraInfo', sent);
  page.event('Network.responseReceived', { requestId: 'R1', type: 'Document', timestamp: 6, hasExtraInfo: false, response: { url: 'https://www.example.com/', status: 200, headers: {}, securityState: 'secure' } });
  assert.deepEqual(flags(page), [['www.example.com', false, true]]);
});

test('blocked cookies do not count as cookies sent', () => {
  const page = new Page();
  page.event('Network.requestWillBeSentExtraInfo', { requestId: 'B1', associatedCookies: [{ cookie: { name: 'a', value: 'b' }, blockedReasons: ['SameSiteStrict'] }], headers: {} });
  page.request('https://third.example.net/x', { requestId: 'B1' });
  assert.equal(page.resources()[0].sens.cookies, false);
});

test('one request reported on two sessions is one resource', () => {
  const page = new Page();
  page.capture.registerSession('S-WORKER', { type: 'worker', url: 'https://www.example.com/worker.js' });
  page.request('https://www.example.com/worker.js', { requestId: 'W1', type: 'Script', pending: true });
  page.event('Network.requestWillBeSent', { requestId: 'W1', request: { url: 'https://www.example.com/worker.js', method: 'GET', headers: {} }, timestamp: 5, wallTime: T0 / 1000, type: 'Script', initiator: { type: 'other' } }, 'S-WORKER');
  assert.equal(page.resources().length, 1);
});

test('requests from workers and child frames are attributed to their session and parent', () => {
  const page = new Page();
  const doc = page.document('https://www.example.com/');
  const workerScript = page.request('https://www.example.com/sw.js', { type: 'Script', initiator: scriptInitiator('https://www.example.com/app.js') });
  page.capture.registerSession('S-SW', { type: 'service_worker', url: 'https://www.example.com/sw.js' });
  const fromWorker = page.request('https://api.example.com/sync', { session: 'S-SW', type: 'Fetch', frameId: null, initiator: { type: 'other' } });
  assert.equal(fromWorker.session, 'service_worker');
  assert.equal(fromWorker.initiator.parent, workerScript.id);
  assert.equal(fromWorker.initiator.link, 'worker');

  page.capture.registerSession('S-FRAME', { type: 'iframe', url: 'https://pay.vendor.net/frame' });
  page.event('Page.frameAttached', { frameId: 'FRAME-CHILD', parentFrameId: page.mainFrame });
  const frameDoc = page.request('https://pay.vendor.net/frame', { session: 'S-FRAME', type: 'Document', frameId: 'FRAME-CHILD', initiator: { type: 'other' } });
  assert.equal(frameDoc.session, 'iframe');
  assert.equal(frameDoc.initiator.parent, doc.id);
  assert.equal(frameDoc.initiator.link, 'frame');
  const inFrame = page.request('https://pay.vendor.net/pay.js', { session: 'S-FRAME', type: 'Script', frameId: 'FRAME-CHILD', initiator: { type: 'parser', url: 'https://pay.vendor.net/frame' } });
  assert.equal(inFrame.initiator.parent, frameDoc.id);
});

test('CORS preflight is linked to the request it belongs to', () => {
  const page = new Page();
  const actual = page.request('https://api.vendor.net/data', { requestId: 'ACT', type: 'Fetch', pending: true });
  const preflight = page.request('https://api.vendor.net/data', { requestId: 'PRE', type: 'Preflight', method: 'OPTIONS', initiator: { type: 'preflight', requestId: 'ACT' } });
  assert.equal(preflight.initiator.parent, actual.id);
  assert.equal(preflight.type, 'Preflight');
});

test('the request ceiling stops capture and reports it (REL-02)', () => {
  const page = new Page({ maxResources: 3 });
  let limit = null;
  page.capture.on('limit', (info) => { limit = info; });
  for (let i = 0; i < 6; i++) page.request(`https://www.example.com/${i}`);
  assert.equal(page.resources().length, 3);
  assert.deepEqual(limit, { kind: 'requests', limit: 3 });
  assert.equal(page.capture.limitReached, true);
  assert.equal(page.capture.stats.ignoredAfterLimit, 3);
});

test('dirty tracking hands over each change once (PER-03)', () => {
  const page = new Page();
  page.request('https://www.example.com/a');
  const first = page.capture.takeDirty();
  assert.equal(first.resources.length, 1);
  assert.equal(first.certs.length, 1);
  assert.equal(page.capture.hasDirty(), false);
  page.request('https://www.example.com/b');
  const second = page.capture.takeDirty();
  assert.equal(second.resources.length, 1);
  assert.equal(second.certs.length, 0);
});

test('state survives a restart through restore()', () => {
  const page = sampleSite();
  const stored = JSON.parse(JSON.stringify({ resources: page.resources(), certs: page.certs() }));
  const again = new CaptureSession({ startedAt: T0 });
  again.restore({ ...stored, mainFrameId: 'FRAME-MAIN' });
  assert.equal(again.resources.size, page.capture.resources.size);
  again.handle('', 'Network.requestWillBeSent', { requestId: 'NEW', request: { url: 'https://www.example.com/late.js', method: 'GET', headers: {} }, timestamp: 9, wallTime: T0 / 1000 + 9, type: 'Script', initiator: scriptInitiator('https://www.example.com/assets/app.3f9a1c2b7d.js'), frameId: 'FRAME-MAIN' });
  const late = again.current('NEW');
  assert.equal(late.id, page.capture.seq + 1);
  assert.ok(late.initiator.parent, 'initiator resolves against restored resources');
});

test('main-frame navigation and popups are reported; in-domain navigation keeps capturing (CAP-10, LC-14)', () => {
  const page = new Page();
  const seen = [];
  page.capture.on('mainFrameNavigated', (e) => seen.push(['nav', e.url]));
  page.capture.on('popup', (e) => seen.push(['popup', e.url]));
  page.document('https://www.example.com/');
  page.document('https://www.example.com/cart');
  page.event('Page.windowOpen', { url: 'https://help.vendor.net/chat', windowName: '', windowFeatures: [], userGesture: true });
  // A parentless frame on a child session (a prerender) is not the top-level document.
  page.capture.registerSession('S-PRERENDER', { type: 'page', url: 'https://www.example.com/next' });
  page.event('Page.frameNavigated', { frame: { id: 'OTHER', url: 'https://elsewhere.example.org/' } }, 'S-PRERENDER');
  assert.deepEqual(seen, [['nav', 'https://www.example.com/'], ['nav', 'https://www.example.com/cart'], ['popup', 'https://help.vendor.net/chat']]);
  assert.equal(page.resources().length, 2);
});

test('a single-page application that changes the address without loading a document is reported for the top-level page only', () => {
  const page = new Page();
  const seen = [];
  page.capture.on('mainFrameViewChanged', (e) => seen.push(e.url));
  page.document('https://www.example.com/');
  page.event('Page.navigatedWithinDocument', { frameId: page.mainFrame, url: 'https://www.example.com/products/42', navigationType: 'historyApi' });
  // A frame inside the page, and a page on a child session, do not speak for the tab.
  page.event('Page.navigatedWithinDocument', { frameId: 'CHILD', url: 'https://widget.vendor.net/step-2' });
  page.capture.registerSession('S-PRERENDER', { type: 'page', url: 'https://www.example.com/next' });
  page.event('Page.navigatedWithinDocument', { frameId: page.mainFrame, url: 'https://www.example.com/next#x' }, 'S-PRERENDER');
  assert.deepEqual(seen, ['https://www.example.com/products/42']);
  assert.equal(page.resources().length, 1, 'no request is made up for a view change');
});

test('a navigation that leaves the recorded site is taken out from its first hop to another site on (LC-07)', () => {
  const page = new Page();
  page.document('https://www.example.com/', {});
  const other = tls({ subjectName: 'elsewhere.example.net', sanList: ['elsewhere.example.net'] });
  const hop = (url, extra = {}) => ({ requestId: 'NAV', loaderId: 'NAV', request: { url, method: 'GET', headers: {} }, timestamp: 9, wallTime: T0 / 1000 + 1, type: 'Document', frameId: page.mainFrame, initiator: { type: 'other' }, ...extra });
  const redirected = (url, securityDetails) => ({ url, status: 302, headers: {}, securityState: securityDetails ? 'secure' : 'insecure', securityDetails, remoteIPAddress: '198.51.100.7', remotePort: securityDetails ? 443 : 80, connectionId: 7001 });
  // A link on the site goes through the site's own redirector, then through a
  // cleartext hop of the other site, to the document of the other site.
  page.event('Network.requestWillBeSent', hop('https://www.example.com/out?to=elsewhere'));
  page.event('Network.requestWillBeSent', hop('http://elsewhere.example.net/', { redirectResponse: redirected('https://www.example.com/out', tls()) }));
  page.event('Network.requestWillBeSent', hop('https://elsewhere.example.net/', { redirectResponse: redirected('http://elsewhere.example.net/') }));
  page.event('Network.responseReceived', { requestId: 'NAV', loaderId: 'NAV', timestamp: 10, type: 'Document', frameId: page.mainFrame, response: { url: 'https://elsewhere.example.net/', status: 200, headers: {}, securityState: 'secure', securityDetails: other, remoteIPAddress: '198.51.100.7', remotePort: 443, connectionId: 7002 } });
  assert.deepEqual(page.resources().map((r) => r.host), ['www.example.com', 'www.example.com', 'elsewhere.example.net', 'elsewhere.example.net']);
  const certsBefore = page.capture.certs.size;

  const removed = page.capture.discardDeparture('NAV', (r) => r.host.endsWith('example.com'));
  assert.equal(removed.resources.length, 2, 'the cleartext hop and the document of the other site');
  assert.equal(removed.certs.length, 1, 'the certificate only the other site used goes with them');
  assert.deepEqual(page.resources().map((r) => [r.host, r.url]), [['www.example.com', 'https://www.example.com/'], ['www.example.com', 'https://www.example.com/out']]);
  assert.equal(page.capture.certs.size, certsBefore - 1);
  assert.equal(page.capture.stats.requests, 2);
  const { resources, certs } = page.capture.takeDirty();
  assert.ok(resources.every((r) => r.host === 'www.example.com') && certs.every((c) => c.subject !== 'elsewhere.example.net'), 'nothing of the other site is handed on for storage');

  // Without hops, only the document is removed; an unknown loader removes nothing.
  assert.deepEqual(page.capture.discardDeparture('NOPE'), { resources: [], certs: [] });
});

test('network quiet detection for replay', () => {
  const page = new Page();
  page.request('https://www.example.com/a');
  assert.equal(page.capture.isQuiet(500), false);
  page.tick(600);
  assert.equal(page.capture.isQuiet(500), true);
  page.request('https://www.example.com/b', { pending: true });
  page.tick(600);
  assert.equal(page.capture.isQuiet(500), false);
  assert.equal(page.capture.inFlightCount(), 1);
  // A fetch whose body is never read gets its response but no loadingFinished.
  const unread = page.request('https://www.example.com/c', { pending: true });
  page.event('Network.responseReceived', { requestId: unread.requestId, timestamp: page.mono, type: 'Fetch', response: page.response('https://www.example.com/c') });
  assert.equal(page.capture.inFlightCount(), 1, 'an answered request no longer counts as in flight');
  assert.equal(unread.done, false);
});

test('5,000 requests are reduced without loss (PER-02)', () => {
  const page = new Page();
  page.document('https://www.example.com/');
  const started = performance.now();
  for (let i = 0; i < 5000; i++) {
    page.request(`https://h${i % 40}.example.net/r/${i}?q=${i}`, { type: 'Image', initiator: scriptInitiator('https://www.example.com/') , tls: i % 3 === 0 ? CLASSICAL : i % 7 === 0 ? TLS12 : {} });
  }
  const rec = page.recording();
  const elapsed = performance.now() - started;
  assert.equal(rec.resources.length, 5001);
  assert.equal(rec.inventory.counts.resources.total, 5001);
  assert.equal(rec.inventory.endpoints.length, 41);
  assert.ok(elapsed < 5000, `capture and inventory of 5,000 requests took ${Math.round(elapsed)} ms`);
});

test('controller sets up every level and resumes paused targets', async () => {
  const sent = [];
  const page = new Page();
  const controller = new CaptureController({
    capture: page.capture,
    send: (method, params, sessionId) => {
      sent.push(`${sessionId || 'root'} ${method}`);
      if (method === 'Page.getFrameTree') return Promise.resolve({ frameTree: { frame: { id: 'FRAME-MAIN', url: 'https://www.example.com/' }, childFrames: [{ frame: { id: 'C1', url: 'https://www.example.com/inner' } }] } });
      if (method === 'Network.setCacheDisabled' && sessionId === 'S-W') return Promise.reject(new Error('not supported'));
      return Promise.resolve({});
    },
  });
  await controller.start();
  assert.deepEqual(sent, ['root Network.enable', 'root Network.setCacheDisabled', 'root Page.enable', 'root Target.setAutoAttach', 'root Page.getFrameTree']);
  assert.equal(page.capture.frames.get('C1').parentId, 'FRAME-MAIN');

  sent.length = 0;
  controller.handleEvent('', 'Target.attachedToTarget', { sessionId: 'S-F', targetInfo: { targetId: 'T-F', type: 'iframe', url: 'https://pay.vendor.net/frame' }, waitingForDebugger: true });
  assert.deepEqual(sent, ['S-F Network.enable', 'S-F Network.setCacheDisabled', 'S-F Page.enable', 'S-F Target.setAutoAttach', 'S-F Runtime.runIfWaitingForDebugger']);

  sent.length = 0;
  controller.handleEvent('S-F', 'Target.attachedToTarget', { sessionId: 'S-W', targetInfo: { targetId: 'T-W', type: 'worker', url: 'https://pay.vendor.net/w.js' }, waitingForDebugger: true });
  assert.deepEqual(sent, ['S-W Network.enable', 'S-W Network.setCacheDisabled', 'S-W Target.setAutoAttach', 'S-W Runtime.runIfWaitingForDebugger']);
  assert.equal(page.capture.sessionKind('S-W'), 'worker');
  assert.equal(controller.hasTarget('T-W'), true);

  sent.length = 0;
  controller.handleEvent('', 'Target.attachedToTarget', { sessionId: 'S-X', targetInfo: { targetId: 'T-X', type: 'auction_worklet', url: '' }, waitingForDebugger: true });
  assert.deepEqual(sent, ['S-X Runtime.runIfWaitingForDebugger']);

  controller.handleEvent('S-F', 'Target.detachedFromTarget', { sessionId: 'S-W' });
  assert.equal(controller.hasTarget('T-W'), false);
  assert.equal(page.capture.sessionKind('S-W'), 'other');
  await new Promise((r) => setTimeout(r, 5)); // let the rejected setup command settle without an unhandled rejection
});
