// A small shop, served locally over several TLS configurations, for the end-to-end
// tests. Nothing here talks to the internet: the browser is started with a host
// resolver rule that maps every name to 127.0.0.1.
//
//   pq         TLS 1.3 with X25519MLKEM768      first party (two environments), check endpoint
//   classical  TLS 1.3 with X25519              CDN, tag manager, analytics, chat widget, ...
//   old        TLS 1.2 only                     a legacy vendor
//   plain      cleartext HTTP                   an image host, and the http:// front door
//   badcert    TLS with a certificate the browser does not accept

import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';
import { makeCert } from './make-cert.mjs';

export const HOSTS = Object.freeze({
  www: 'www.acme-shop.test',
  api: 'api.acme-shop.test',
  stagingWww: 'www.acme-staging.test',
  stagingApi: 'api.acme-staging.test',
  check: 'pq-check.test',
  cdn: 'static.fastcdn.test',
  gtm: 'www.googletagmanager.com',
  ga: 'www.google-analytics.com',
  chat: 'embed.chatvendor.test',
  extra: 'widgets.newvendor.test',
  elsewhere: 'www.elsewhere.test',
  classicalCheck: 'classical-check.test',
  legacy: 'legacy.oldvendor.test',
  plain: 'plain.cleartext.localhost',
  plainBlocked: 'plain.cleartext.test',
  badcert: 'badcert.vendor.test',
  // One host per role, for the page /roles-test (improvement brief, work package 2).
  pinned: 'pinned.libhost.test',
  mixed: 'mixed.libhost.test',
  beacon: 'collect.metrics.test',
  images: 'img.photohost.test',
  inner: 'inner.sandboxed.test',
});

/** A script that leaves a trace when it runs, so a test can tell that the browser accepted it. */
export const ranScript = (pathname) => `(window.__ran = window.__ran || []).push(${JSON.stringify(pathname)});`;
export const PINNED_CSS = 'body{font-family:sans-serif}';
/** The value of an integrity attribute for a text. */
export const integrityOf = (text, algorithm = 'sha384') => `${algorithm}-${crypto.createHash(algorithm).update(text).digest('base64')}`;
/** Strings the roles page sends, which a recording must never hold. */
export const ROLES_SECRETS = Object.freeze({
  query: 'ROLES-QUERY-SECRET', body: 'BEACON-BODY-SECRET', header: 'ROLES-HEADER-SECRET', response: 'ROLES-RESPONSE-SECRET',
  frame: 'ROLES-FRAME-SECRET', worker: 'ROLES-WORKER-SECRET',
});

const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==', 'base64');

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function hostOf(req) {
  return String(req.headers.host ?? '').replace(/:\d+$/, '').toLowerCase();
}

function send(res, status, type, body, headers = {}) {
  res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store', ...headers });
  res.end(body);
}

function cors(req, extra = {}) {
  const origin = req.headers.origin;
  return {
    'access-control-allow-origin': origin || '*',
    ...(origin ? { 'access-control-allow-credentials': 'true', vary: 'Origin' } : {}),
    'access-control-allow-headers': 'x-requested-with, content-type',
    'access-control-allow-methods': 'GET, POST, OPTIONS',
    ...extra,
  };
}

/**
 * Start the fixture.
 * @returns {Promise<object>} origins, browser arguments, switches and close()
 */
export async function startFixture() {
  const names = Object.values(HOSTS);
  const certs = {
    pq: makeCert({ hosts: names, commonName: 'acme fixture', issuerName: 'Fixture Issuing CA A', issuerOrganisation: 'Fixture Trust Services' }),
    classical: makeCert({ hosts: names, commonName: 'vendor fixture', issuerName: 'Fixture Issuing CA B', issuerOrganisation: 'Fixture Trust Services' }),
    classicalAlt: makeCert({ hosts: names, commonName: 'vendor fixture', issuerName: 'Other Root R9', issuerOrganisation: 'Other Trust Co' }),
    // Its issuer has the name of a CA certificate in policy/policy-pack.json (caKeys), so the
    // CA key reading matches it by issuer name.
    datedCa: makeCert({ hosts: names, commonName: 'vendor fixture', issuerName: 'WE1', issuerOrganisation: 'Google Trust Services' }),
    old: makeCert({ hosts: names, keyType: 'rsa', commonName: 'legacy fixture', issuerName: 'Fixture Legacy CA', issuerOrganisation: 'Fixture Trust Services' }),
    bad: makeCert({ hosts: names, commonName: 'not accepted' }),
  };

  /** Switches the tests flip. Keys are environment names. */
  const variant = {
    production: { extraScript: false, brokenSelector: false },
    staging: { extraScript: false, brokenSelector: false },
  };
  // ---- work packages 8 and 9 (gate policy, simulation): switch ------------------------
  // Adds a classical tracking script or a classical image to the page /gate-policy.
  variant.gatePolicy = { tracker: false, image: false };
  // ---- end of work packages 8 and 9 ---------------------------------------------------
  const hits = [];
  const sockets = new Set();
  const servers = {};
  const port = {};
  const o = {};

  const envOf = (host) => (host.endsWith('acme-staging.test') ? 'staging' : 'production');

  // ---- first party --------------------------------------------------------------

  function shell(title, body, head = '') {
    return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title>${head}</head><body>${body}</body></html>`;
  }

  function firstParty(req, res) {
    const host = hostOf(req);
    const env = envOf(host);
    const api = env === 'staging' ? o.stagingApi : o.api;
    const url = new URL(req.url, `https://${host}`);
    hits.push({ host, method: req.method, path: url.pathname, query: url.search });
    const cookieDomain = host.split('.').slice(1).join('.');
    const session = { 'set-cookie': `sid=fixture-session; Path=/; Secure; SameSite=Lax; Domain=${cookieDomain}` };

    if (host === HOSTS.check) {
      send(res, 200, 'text/plain', 'fl=fixture\nkex=X25519MLKEM768\n');
      return;
    }

    if (host.startsWith('api.')) {
      if (req.method === 'OPTIONS') { res.writeHead(204, cors(req)); res.end(); return; }
      if (url.pathname === '/events') {
        res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', ...cors(req) });
        res.write('data: hello\n\n');
        setTimeout(() => res.end(), 300);
        return;
      }
      if (url.pathname === '/basket' && req.method === 'POST') {
        req.resume();
        req.on('end', () => send(res, 200, 'application/json', '{"items":1}', cors(req)));
        return;
      }
      send(res, 200, 'application/json', JSON.stringify({ ok: true, path: url.pathname, offers: ['Tea', 'Coffee'] }), cors(req));
      return;
    }

    switch (url.pathname) {
      case '/': {
        const v = variant[env];
        const products = v.brokenSelector
          ? '<a id="nav-catalogue" href="/products">Catalogue</a>'
          : '<a id="nav-products" href="/products">Products</a>';
        send(res, 200, 'text/html', shell('Acme Shop', `
<h1>Acme Shop</h1>
<nav>${products} <a href="/checkout">Checkout</a>
<a id="leave" href="${o.elsewhere}/">Partner site</a>
<a id="popup" target="_blank" rel="noopener" href="${o.elsewhere}/popup">Partner in a new tab</a></nav>
<button id="offers" type="button">Load offers</button><ul id="offers-out"></ul>
<img alt="hero" width="8" height="8" src="${o.cdn}/hero.png?token=secret-token-123&size=2">
<img alt="redirected" width="8" height="8" src="/r/hero">
<img alt="cleartext" width="8" height="8" src="${o.plain}/pixel.png">
<img alt="blocked" width="8" height="8" srcset="${o.plainBlocked}/blocked.png 1x">
<img alt="bad certificate" width="8" height="8" src="${o.badcert}/x.png">
<iframe title="Chat" width="200" height="60" src="${o.chat}/widget.html?visitor=FRAME-TOKEN-9"></iframe>
<script src="${o.legacy}/legacy-lib.js"></script>
${v.extraScript ? `<script src="${o.extra}/widget.js"></script>` : ''}
<script>
  fetch('${api}/session', { credentials: 'include' });
  fetch('${api}/profile', { credentials: 'include', headers: { 'x-requested-with': 'fixture' } });
  new Worker('/worker.js?build=WORKER-TOKEN-7');
  const es = new EventSource('${api}/events', { withCredentials: true }); es.onmessage = () => es.close();
  try { const ws = new WebSocket('${api.replace('https:', 'wss:')}/ws'); ws.onopen = () => ws.close(); } catch (e) {}
  document.getElementById('offers').addEventListener('click', async () => {
    const data = await (await fetch('${api}/offers', { credentials: 'include' })).json();
    document.getElementById('offers-out').innerHTML = data.offers.map((x) => '<li>' + x + '</li>').join('');
  });
</script>`, `<link rel="preload" as="style" href="${o.cdn}/site.css"><link rel="stylesheet" href="${o.cdn}/site.css">
<script async src="${o.gtm}/gtm.js?id=GTM-FIX1"></script>`), session);
        return;
      }
      case '/products':
        send(res, 200, 'text/html', shell('Products', `
<h1>Products</h1><p id="basket-state">Basket is empty</p>
<button id="add" type="button">Add to basket</button>
<p><a href="/checkout">Go to checkout</a></p>
<div style="height:1600px"></div><p id="bottom">End of list</p>
<script>
  document.getElementById('add').addEventListener('click', async () => {
    const r = await fetch('${api}/basket', { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ sku: 'tea-1' }) });
    document.getElementById('basket-state').textContent = (await r.json()).items + ' item in basket';
  });
</script>`), session);
        return;
      case '/checkout':
        send(res, 200, 'text/html', shell('Checkout', `
<h1>Checkout</h1>
<form method="post" action="/order">
<p><label>Name <input name="name" autocomplete="name"></label></p>
<p><label>Email <input type="email" name="email"></label></p>
<p><label>Password <input type="password" name="password"></label></p>
<p><label>Shipping <select name="shipping"><option value="std">Standard</option><option value="fast">Express</option></select></label></p>
<p><label><input type="checkbox" name="gift"> Gift wrap</label></p>
<p><button type="submit">Place order</button></p>
</form>`,
        // Its stylesheet is loaded with an integrity attribute, so that the checkout journey meets a pinned element.
        `<link rel="stylesheet" href="${o.pinned}/pinned.css" integrity="${integrityOf(PINNED_CSS)}" crossorigin="anonymous">`), session);
        return;
      case '/order':
        req.resume();
        req.on('end', () => { res.writeHead(303, { location: '/thanks', 'cache-control': 'no-store' }); res.end(); });
        return;
      case '/notes':
        // Keyboard activation, a label apart from its control, and text edited in place.
        send(res, 200, 'text/html', shell('Notes', `
<h1>Notes</h1>
<form method="get" action="/thanks" id="search">
<p><label for="q">Search</label> <input id="q" name="q"> <button type="submit" id="go">Find notes</button></p>
</form>
<p><label id="news-label" for="news">Newsletter</label> <input type="checkbox" id="news"></p>
<p><button type="button" id="plain">Refresh list</button> <span id="count">0</span></p>
<div id="note" contenteditable="TRUE" aria-label="Note" style="min-height:40px;border:1px solid #888">Start</div>
<div id="card" style="padding:24px;border:1px solid #888"><p id="card-title">Card title</p><div id="inner" contenteditable style="min-height:30px;border:1px solid #888">Draft</div></div>
<p id="mirror" aria-labelledby="note" style="min-height:20px;border:1px solid #888"></p>
<script>
  document.getElementById('plain').addEventListener('click', () => { const c = document.getElementById('count'); c.textContent = String(Number(c.textContent) + 1); });
</script>`), session);
        return;
      case '/thanks':
        send(res, 200, 'text/html', shell('Thank you', '<h1>Thank you</h1><p id="done">Your order is placed.</p><p><a href="/">Back to the shop</a></p>'), session);
        return;
      case '/r/hero':
        res.writeHead(302, { location: `${o.cdn}/hero-redirected.png`, 'cache-control': 'no-store' });
        res.end();
        return;
      case '/worker.js':
        send(res, 200, 'text/javascript', `fetch('${api}/worker-data', { credentials: 'include' });`);
        return;
      case '/shared-test':
        send(res, 200, 'text/html', shell('Shared worker', `<h1>Shared worker</h1><script>new SharedWorker('/shared.js');</script>`));
        return;
      case '/shared.js':
        send(res, 200, 'text/javascript', `fetch('${api}/shared-ping', { credentials: 'include' });
setInterval(() => fetch('${api}/shared-ping-late', { credentials: 'include' }), 1500);`);
        return;
      case '/sw-test':
        send(res, 200, 'text/html', shell('Service worker', `<h1>Service worker</h1><p id="state">registering</p><script>
navigator.serviceWorker.register('/sw.js').then(() => navigator.serviceWorker.ready).then(async () => {
  if (!navigator.serviceWorker.controller) await new Promise((resolve) => navigator.serviceWorker.addEventListener('controllerchange', resolve, { once: true }));
  await fetch('/sw-probe'); document.getElementById('state').textContent = 'ready';
});</script>`));
        return;
      case '/sw.js':
        send(res, 200, 'text/javascript', `self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim().then(() => fetch('${api}/sw-ping'))));
self.addEventListener('fetch', (e) => { if (new URL(e.request.url).pathname === '/sw-probe') e.respondWith(new Response('from sw')); });`);
        return;
      case '/burst': {
        // Many small requests, for the volume test (PER-02).
        const n = Math.min(20000, Number(url.searchParams.get('n')) || 100);
        send(res, 200, 'text/html', shell('Burst', `<h1>Burst</h1><p id="state">running</p><script>
(async () => {
  const total = ${n}; let next = 0; let done = 0;
  const one = async () => { while (next < total) { const i = next++; try { await (await fetch('/tick?i=' + i)).text(); } catch (e) {} done++; } };
  await Promise.all(Array.from({ length: 24 }, one));
  document.getElementById('state').textContent = 'done ' + done;
})();</script>`));
        return;
      }
      case '/tick':
        send(res, 200, 'text/plain', '1');
        return;
      case '/plain':
        send(res, 200, 'text/html', shell('Plain page', '<h1>Plain page</h1><p>Nothing else is loaded here.</p>'));
        return;
      case '/roles-test': {
        // One host per role, and scripts loaded with and without an integrity attribute,
        // by the parser and by a script after load (work package 2).
        const S = ROLES_SECRETS;
        const pin = (pathname, algorithm) => integrityOf(ranScript(pathname), algorithm);
        send(res, 200, 'text/html', shell('Roles', `
<h1>Roles</h1><p id="state">loading</p>
<img alt="photo" width="8" height="8" src="${o.images}/photo.png">
<iframe title="Chat" width="200" height="60" src="${o.chat}/widget.html?visitor=${S.frame}"></iframe>
<iframe title="Sandboxed" sandbox="allow-scripts" width="200" height="60" src="/roles-sandboxed?frame=${S.frame}"></iframe>
<script src="${o.pinned}/ran/a.js?v=${S.query}" integrity="${pin('/ran/a.js')}" crossorigin="anonymous"></script>
<script src="${o.mixed}/ran/pinned.js" integrity="${pin('/ran/pinned.js', 'sha256')}" crossorigin="anonymous"></script>
<script src="${o.mixed}/ran/open.js"></script>
<script src="${o.cdn}/ran/unpinned.js"></script>
<script>
  addEventListener('load', async () => {
    const add = (src, integrity) => new Promise((resolve) => {
      const s = document.createElement('script');
      s.src = src;
      if (integrity) { s.integrity = integrity; s.crossOrigin = 'anonymous'; }
      s.onload = s.onerror = resolve;
      document.head.appendChild(s);
    });
    await add('${o.pinned}/ran/late.js', '${pin('/ran/late.js', 'sha512')}');
    await add('${o.cdn}/ran/late-open.js');
    navigator.sendBeacon('${o.beacon}/hit?e=view&uid=${S.query}', '${S.body}');
    await fetch('${api}/search?q=${S.query}', { headers: { 'x-requested-with': '${S.header}' } }).catch(() => {});
    new Worker('/roles-worker.js?build=${S.worker}');
    document.getElementById('state').textContent = 'done';
  });
</script>`, `<link rel="stylesheet" href="${o.pinned}/pinned.css" integrity="${integrityOf(PINNED_CSS)}" crossorigin="anonymous">`), { ...session, 'x-roles-secret': S.response });
        return;
      }
      case '/amber-test':
        // Everything that runs code or receives data is on the PQ server; only an image
        // comes from a classical host. The page verdict is Amber (work package 3).
        // Work package 6: a policy in the header and one in a <meta> element. Neither blocks
        // anything the page loads; the image host is allowed only by img-src *.
        send(res, 200, 'text/html', shell('Gallery', `
<h1>Gallery</h1><p id="state">loading</p>
<img alt="photo" width="8" height="8" src="${o.images}/gallery.png">
<script src="/amber.js"></script>`, `<meta http-equiv="Content-Security-Policy" content="connect-src 'self' https://unused-latent.test">`), {
          ...session,
          'content-security-policy': "script-src 'self' 'nonce-FIXTURENONCE42'; img-src *; report-uri /csp-report?token=FIXTURESECRET",
        });
        return;
      case '/amber.js':
        send(res, 200, 'text/javascript', "addEventListener('load', () => { document.getElementById('state').textContent = 'done'; });");
        return;
      case '/roles-sandboxed':
        // Same address as the page, but sandboxed: the browser keeps it apart all the same.
        send(res, 200, 'text/html', shell('Sandboxed', `<p>Sandboxed</p><script src="${o.inner}/inner.js"></script>`));
        return;
      case '/roles-worker.js':
        send(res, 200, 'text/javascript', `fetch('${api}/worker-data?since=1', { credentials: 'include' });`);
        return;
      case '/cache-test':
        // One script the browser may keep, to see what a recording shows when the cache is left on.
        send(res, 200, 'text/html', shell('Cache', '<h1>Cache</h1><script src="/cacheable.js"></script>'));
        return;
      case '/cacheable.js':
        send(res, 200, 'text/javascript', 'window.__cacheable = true;', { 'cache-control': 'public, max-age=3600' });
        return;
      // ---- work packages 8 and 9 (gate policy, simulation): new pages only --------------
      case '/gate-policy': {
        // A page whose own scripts are all on the PQ server. The switches add a classical
        // tracking script (runs code, sends a beacon) or a classical image (passive).
        const gp = variant.gatePolicy;
        send(res, 200, 'text/html', shell('Policy', `
<h1>Policy</h1><p id="state">loading</p>
${gp.tracker ? `<script async src="${o.ga}/analytics.js"></script>` : ''}
${gp.image ? `<img alt="photo" width="8" height="8" src="${o.images}/policy.png">` : ''}
<script src="/gate-policy.js"></script>`), session);
        return;
      }
      case '/gate-policy.js':
        send(res, 200, 'text/javascript', "addEventListener('load', () => { document.getElementById('state').textContent = 'done'; });");
        return;
      case '/gate-simulate':
        // The buy button comes from a script on a classical host: block that host and the
        // journey cannot click it. The tracking script on another classical host is not needed.
        send(res, 200, 'text/html', shell('Simulate', `
<h1>Simulate</h1><p id="state">loading</p><div id="slot"></div>
<script src="${o.cdn}/wp9/widget.js"></script>
<script async src="${o.ga}/analytics.js"></script>`), session);
        return;
      // ---- end of work packages 8 and 9 -------------------------------------------------
      case '/favicon.ico':
        send(res, 200, 'image/png', PNG);
        return;
      default:
        send(res, 404, 'text/plain', 'not found');
    }
  }

  // ---- third parties ------------------------------------------------------------

  function thirdParty(req, res) {
    const host = hostOf(req);
    const url = new URL(req.url, `https://${host}`);
    hits.push({ host, method: req.method, path: url.pathname, query: url.search });
    if (req.method === 'OPTIONS') { res.writeHead(204, cors(req)); res.end(); return; }
    // ---- work package 9 (simulation): the widget the page /gate-simulate needs ---------
    if (url.pathname === '/wp9/widget.js') {
      send(res, 200, 'text/javascript', "(function(){var b=document.createElement('button');b.id='buy';b.type='button';b.textContent='Buy';b.onclick=function(){document.getElementById('state').textContent='bought';};document.getElementById('slot').appendChild(b);document.getElementById('state').textContent='ready';})();");
      return;
    }
    // ---- end of work package 9 ----------------------------------------------------------
    if (host === HOSTS.gtm && url.pathname === '/gtm.js') {
      send(res, 200, 'text/javascript', `(function(){var s=document.createElement('script');s.async=true;s.src='${o.ga}/analytics.js';document.head.appendChild(s);})();`);
      return;
    }
    if (host === HOSTS.ga && url.pathname === '/analytics.js') {
      send(res, 200, 'text/javascript', `navigator.sendBeacon('${o.ga}/collect?v=1&cid=555', 'hit=pageview');`);
      return;
    }
    if (host === HOSTS.chat && url.pathname === '/widget.html') {
      send(res, 200, 'text/html', shell('Chat', `<button id="chat" type="button">Chat with us</button><script>fetch('${o.chat}/config.json');</script>`));
      return;
    }
    if (host === HOSTS.elsewhere) {
      send(res, 200, 'text/html', shell('Elsewhere', '<h1>Another site</h1>'));
      return;
    }
    if (url.pathname === '/.well-known/security.txt') {
      send(res, 200, 'text/plain', 'Contact: mailto:security@fastcdn.test\nContact: https://fastcdn.test/report\nExpires: 2031-01-01T00:00:00.000Z\nPreferred-Languages: en\n');
      return;
    }
    // Scripts that say that they ran, for the integrity checks of the roles page.
    if (url.pathname.startsWith('/ran/') && url.pathname.endsWith('.js')) { send(res, 200, 'text/javascript', ranScript(url.pathname), cors(req)); return; }
    if (url.pathname === '/pinned.css') { send(res, 200, 'text/css', PINNED_CSS, cors(req)); return; }
    // A script that loads something itself, as an injected vendor script does.
    if (url.pathname === '/chain.js') { send(res, 200, 'text/javascript', "fetch(new URL('/chain.json', document.currentScript.src).href, { mode: 'no-cors' });", cors(req)); return; }
    if (url.pathname.endsWith('.js')) { send(res, 200, 'text/javascript', '/* vendor script */', cors(req)); return; }
    if (url.pathname.endsWith('.css')) { send(res, 200, 'text/css', 'body{font-family:sans-serif}', cors(req)); return; }
    if (url.pathname.endsWith('.png')) { send(res, 200, 'image/png', PNG, cors(req)); return; }
    if (url.pathname.endsWith('.json')) { send(res, 200, 'application/json', '{}', cors(req)); return; }
    req.resume();
    send(res, 200, 'text/plain', 'ok', cors(req));
  }

  function plain(req, res) {
    const host = hostOf(req);
    const url = new URL(req.url, `http://${host}`);
    hits.push({ host, method: req.method, path: url.pathname, query: url.search, cleartext: true });
    if (host === HOSTS.www || host === HOSTS.stagingWww) {
      // The http:// front door: one cleartext hop, then HTTPS.
      const target = host === HOSTS.www ? o.www : o.stagingWww;
      res.writeHead(301, { location: `${target}${url.pathname}`, 'cache-control': 'no-store' });
      res.end();
      return;
    }
    send(res, 200, 'image/png', PNG);
  }

  function upgrade(req, socket) {
    // The WebSocket handshake only; no frames are exchanged.
    const key = req.headers['sec-websocket-key'];
    const accept = crypto.createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    socket.on('error', () => {});
    setTimeout(() => socket.destroy(), 500);
  }

  function track(server) {
    server.on('connection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
    server.on('secureConnection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
    server.on('tlsClientError', () => {});
    return server;
  }

  servers.pq = track(https.createServer({ key: certs.pq.key, cert: certs.pq.cert, ecdhCurve: 'X25519MLKEM768:X25519', minVersion: 'TLSv1.3' }, firstParty));
  servers.pq.on('upgrade', upgrade);
  servers.classical = track(https.createServer({ key: certs.classical.key, cert: certs.classical.cert, ecdhCurve: 'X25519', minVersion: 'TLSv1.3' }, thirdParty));
  servers.old = track(https.createServer({ key: certs.old.key, cert: certs.old.cert, maxVersion: 'TLSv1.2' }, thirdParty));
  servers.bad = track(https.createServer({ key: certs.bad.key, cert: certs.bad.cert }, thirdParty));
  servers.plain = track(http.createServer(plain));
  for (const [name, server] of Object.entries(servers)) port[name] = await listen(server);

  const onPq = ['www', 'api', 'stagingWww', 'stagingApi', 'check'];
  const onClassical = ['cdn', 'gtm', 'ga', 'chat', 'extra', 'elsewhere', 'classicalCheck', 'pinned', 'mixed', 'beacon', 'images', 'inner'];
  for (const name of onPq) o[name] = `https://${HOSTS[name]}:${port.pq}`;
  for (const name of onClassical) o[name] = `https://${HOSTS[name]}:${port.classical}`;
  o.legacy = `https://${HOSTS.legacy}:${port.old}`;
  o.badcert = `https://${HOSTS.badcert}:${port.bad}`;
  o.plain = `http://${HOSTS.plain}:${port.plain}`;
  o.plainBlocked = `http://${HOSTS.plainBlocked}:${port.plain}`;
  o.httpWww = `http://${HOSTS.www}:${port.plain}`;

  return {
    hosts: HOSTS,
    origins: o,
    ports: port,
    variant,
    hits,
    certs,
    /** Chromium arguments that keep all traffic on this machine and accept the fixture certificates. */
    browserArgs: [
      '--host-resolver-rules=MAP * 127.0.0.1, EXCLUDE localhost',
      `--ignore-certificate-errors-spki-list=${[certs.pq, certs.classical, certs.classicalAlt, certs.datedCa, certs.old].map((c) => c.spkiHash).join(',')}`,
    ],
    /** Swap the certificate of the classical vendors for one from another issuer. */
    useAlternateVendorCertificate(on = true) {
      const c = on ? certs.classicalAlt : certs.classical;
      servers.classical.setSecureContext({ key: c.key, cert: c.cert, ecdhCurve: 'X25519', minVersion: 'TLSv1.3' });
      for (const s of sockets) s.destroy();
    },
    /** Swap the certificate of the classical vendors for one issued under a CA name that the policy pack lists with a block date. */
    useDatedCaVendorCertificate(on = true) {
      const c = on ? certs.datedCa : certs.classical;
      servers.classical.setSecureContext({ key: c.key, cert: c.cert, ecdhCurve: 'X25519', minVersion: 'TLSv1.3' });
      for (const s of sockets) s.destroy();
    },
    async close() {
      for (const s of sockets) s.destroy();
      await Promise.all(Object.values(servers).map((s) => new Promise((resolve) => s.close(resolve))));
    },
  };
}
