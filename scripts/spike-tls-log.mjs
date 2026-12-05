// Feasibility spike (specification section 13.3).
// Loads a throwaway extension, attaches chrome.debugger to one tab and logs
// protocol, key exchange group and initiator per response. Also probes the
// protocol features the real build depends on.
//
//   node scripts/spike-tls-log.mjs <path-to-spike-extension> [url ...]

import { chromium } from 'playwright';
import https from 'node:https';
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import { makeCert } from '../test/helpers/make-cert.mjs';

const extDir = process.argv[2];
const extraUrls = process.argv.slice(3);
if (!extDir) { console.error('usage: spike-tls-log.mjs <extension dir> [url ...]'); process.exit(64); }

const hosts = ['site.localhost', 'cdn.vendor.localhost', 'old.vendor.localhost', 'pq.vendor.localhost'];
const cert = makeCert({ hosts });

function serve(options, handler) {
  return new Promise((resolve) => {
    const server = https.createServer({ key: cert.key, cert: cert.cert, ...options }, handler);
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

const classical = await serve({ ecdhCurve: 'X25519' }, (req, res) => { res.setHeader('access-control-allow-origin', '*'); res.end('classical'); });
const old = await serve({ maxVersion: 'TLSv1.2' }, (req, res) => { res.setHeader('access-control-allow-origin', '*'); res.end('old'); });
const pq = await serve({ ecdhCurve: 'X25519MLKEM768:X25519' }, (req, res) => { res.setHeader('access-control-allow-origin', '*'); res.end('pq'); });
const port = (s) => s.address().port;

const site = await serve({}, (req, res) => {
  if (req.url.startsWith('/worker.js')) {
    res.setHeader('content-type', 'text/javascript');
    res.end(`fetch('https://pq.vendor.localhost:${port(pq)}/from-worker');`);
    return;
  }
  if (req.url.startsWith('/frame.html')) {
    res.setHeader('content-type', 'text/html');
    res.end(`<!doctype html><title>frame</title><script>fetch('https://old.vendor.localhost:${port(old)}/from-frame')</script>`);
    return;
  }
  res.setHeader('content-type', 'text/html');
  res.end(`<!doctype html><title>spike</title>
<button id="go" aria-label="Go now">Go</button><input id="name" placeholder="Name">
<img src="https://cdn.vendor.localhost:${port(classical)}/img.png?token=secret">
<iframe src="https://site.localhost:${port(site)}/frame.html"></iframe>
<script>new Worker('/worker.js'); fetch('https://pq.vendor.localhost:${port(pq)}/x', {method:'POST', body:'b'});
document.getElementById('go').addEventListener('click', () => fetch('https://old.vendor.localhost:${port(old)}/clicked'));</script>`);
});

const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'scc-spike-'));
const context = await chromium.launchPersistentContext(userDataDir, {
  channel: 'chromium',
  headless: true,
  args: [
    `--disable-extensions-except=${extDir}`,
    `--load-extension=${extDir}`,
    `--ignore-certificate-errors-spki-list=${cert.spkiHash}`,
  ],
});

let [sw] = context.serviceWorkers();
if (!sw) sw = await context.waitForEvent('serviceworker');
console.log('extension service worker:', sw.url());

const page = await context.newPage();
await page.goto('about:blank');

const siteUrl = `https://site.localhost:${port(site)}/`;

const result = await sw.evaluate(async ({ siteUrl }) => {
  const log = [];
  const note = (...a) => log.push(a.map((x) => (typeof x === 'string' ? x : JSON.stringify(x))).join(' '));
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  note('tab', { id: tab.id, url: tab.url ?? '(no url without tabs permission)' });
  const targets = await chrome.debugger.getTargets();
  note('getTargets sample', targets.filter((t) => t.tabId === tab.id));
  const target = { tabId: tab.id };
  await chrome.debugger.attach(target, '1.3');
  const sessions = new Map();
  const send = (method, params, sessionId) => chrome.debugger.sendCommand(sessionId ? { ...target, sessionId } : target, method, params);
  const probe = async (label, fn) => { try { note(label, 'OK', await fn()); } catch (e) { note(label, 'ERR', String(e.message ?? e)); } };

  chrome.debugger.onEvent.addListener((source, method, params) => {
    const sid = source.sessionId ? source.sessionId.slice(0, 6) : 'root';
    if (method === 'Target.attachedToTarget') {
      sessions.set(params.sessionId, params.targetInfo);
      note('attached', sid, params.targetInfo.type, params.targetInfo.url, 'waiting=' + params.waitingForDebugger);
      (async () => {
        try {
          await send('Network.enable', { maxPostDataSize: 0 }, params.sessionId);
          await send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, params.sessionId);
        } catch (e) { note('child setup ERR', String(e.message)); }
        try { await send('Runtime.runIfWaitingForDebugger', {}, params.sessionId); } catch (e) { note('resume ERR', String(e.message)); }
      })();
    } else if (method === 'Network.responseReceived') {
      const r = params.response; const sd = r.securityDetails;
      note('response', sid, params.type, r.url, r.protocol, r.securityState, sd ? { p: sd.protocol, kx: sd.keyExchange, g: sd.keyExchangeGroup, c: sd.cipher, sig: sd.serverSignatureAlgorithm, ech: sd.encryptedClientHello, issuer: sd.issuer, ct: sd.certificateTransparencyCompliance, ip: r.remoteIPAddress, conn: r.connectionId } : 'no-securityDetails');
    } else if (method === 'Network.requestWillBeSent') {
      note('request', sid, params.type, params.request.url, 'init=' + params.initiator.type, params.initiator.url ?? params.initiator.stack?.callFrames?.[0]?.url ?? '', 'postData' in params.request ? 'HAS-POSTDATA-FIELD' : '', 'hasPostData=' + params.request.hasPostData, 'mixed=' + params.request.mixedContentType);
    } else if (method === 'Network.requestWillBeSentExtraInfo') {
      note('extra', sid, Object.keys(params.headers).join(','), 'cookies=' + params.associatedCookies.length);
    } else if (method === 'Runtime.bindingCalled') {
      note('binding', sid, params.name, params.payload);
    } else if (method === 'Page.frameNavigated') {
      note('frameNavigated', sid, params.frame.url, 'parent=' + (params.frame.parentId ?? 'none'));
    } else if (method.startsWith('Runtime.') || method.startsWith('Network.') || method.startsWith('Page.') || method.startsWith('Target.')) {
      // counted only
    }
  });

  await send('Network.enable', { maxPostDataSize: 0 });
  await send('Page.enable');
  await send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
  await send('Network.setCacheDisabled', { cacheDisabled: true });
  const recorder = `(() => { const send = globalThis.__sccStep; addEventListener('click', (e) => { try { send(JSON.stringify({ t: 'click', trusted: e.isTrusted, id: e.target.id, x: e.clientX, y: e.clientY })); } catch (err) {} }, true); })();`;
  await probe('addBinding(isolated)', () => send('Runtime.addBinding', { name: '__sccStep', executionContextName: 'scc_recorder' }));
  await probe('addScript(isolated)', () => send('Page.addScriptToEvaluateOnNewDocument', { source: recorder, worldName: 'scc_recorder', runImmediately: true }));
  await probe('navigate', () => send('Page.navigate', { url: siteUrl }));
  await new Promise((r) => setTimeout(r, 2500));

  await probe('getFrameTree', async () => (await send('Page.getFrameTree')).frameTree.frame.url);
  await probe('getCertificate(main)', async () => (await send('Network.getCertificate', { origin: new URL(siteUrl).origin })).tableNames.map((c) => c.length));
  await probe('getLayoutMetrics', async () => (await send('Page.getLayoutMetrics')).cssVisualViewport);
  await probe('DOM.getDocument', async () => (await send('DOM.getDocument', { depth: 0 })).root.nodeId);
  const doc = await send('DOM.getDocument', { depth: 0 });
  await probe('querySelector', () => send('DOM.querySelector', { nodeId: doc.root.nodeId, selector: '#go' }));
  await probe('queryAXTree', async () => (await send('Accessibility.queryAXTree', { nodeId: doc.root.nodeId, accessibleName: 'Go now', role: 'button' })).nodes.map((n) => ({ role: n.role?.value, name: n.name?.value, backend: n.backendDOMNodeId })));
  await probe('performSearch', async () => { const s = await send('DOM.performSearch', { query: '//button[normalize-space(.)="Go"]' }); const r = s.resultCount ? await send('DOM.getSearchResults', { searchId: s.searchId, fromIndex: 0, toIndex: s.resultCount }) : null; return { count: s.resultCount, r }; });
  const q = await send('DOM.querySelector', { nodeId: doc.root.nodeId, selector: '#go' });
  await probe('scrollIntoView', () => send('DOM.scrollIntoViewIfNeeded', { nodeId: q.nodeId }));
  const quads = await send('DOM.getContentQuads', { nodeId: q.nodeId });
  note('quads', quads);
  const [x1, y1, x2, , , y3] = quads.quads[0];
  const cx = (x1 + x2) / 2; const cy = (y1 + y3) / 2;
  await send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: cx, y: cy });
  await send('Input.dispatchMouseEvent', { type: 'mousePressed', x: cx, y: cy, button: 'left', clickCount: 1 });
  await send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: cx, y: cy, button: 'left', clickCount: 1 });
  await new Promise((r) => setTimeout(r, 1000));
  await probe('Runtime.evaluate (must stay unused)', async () => typeof (await send('Runtime.evaluate', { expression: '1+1' })));
  await probe('Browser.getVersion', async () => (await send('Browser.getVersion')).product);
  note('userAgentData', await navigator.userAgentData.getHighEntropyValues(['fullVersionList', 'platform']));
  await chrome.debugger.detach(target);
  return log;
}, { siteUrl });

for (const line of result) console.log(line);

// Second part: real sites through a page-level CDP session, to see the group strings Chrome reports.
if (extraUrls.length) {
  const p2 = await context.newPage();
  const cdp = await context.newCDPSession(p2);
  await cdp.send('Network.enable');
  cdp.on('Network.responseReceived', (e) => {
    const sd = e.response.securityDetails;
    if (e.type === 'Document' && sd) console.log('real', e.response.url, e.response.protocol, sd.protocol, sd.keyExchangeGroup, sd.cipher, 'sig=' + sd.serverSignatureAlgorithm, 'issuer=' + sd.issuer, 'ct=' + sd.certificateTransparencyCompliance, 'ech=' + sd.encryptedClientHello);
  });
  for (const url of extraUrls) {
    try { await p2.goto(url, { waitUntil: 'domcontentloaded', timeout: 20000 }); } catch (e) { console.log('real ERR', url, e.message.split('\n')[0]); }
  }
}

await context.close();
for (const s of [site, classical, old, pq]) s.close();
fs.rmSync(userDataDir, { recursive: true, force: true });
