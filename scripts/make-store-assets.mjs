// Makes the images the Chrome Web Store listing asks for, into store-assets/ (not tracked).
//
//   node scripts/make-store-assets.mjs
//
//   icon-128.png                  store icon: 96 px artwork with 16 px of transparent padding
//   screenshot-1-result.png       1280x800, the result of a recording that failed
//   screenshot-2-endpoints.png    1280x800, the endpoint list open at the red endpoints
//   screenshot-3-evidence.png     1280x800, one endpoint open: the rule and what was observed
//   screenshot-4-csp.png          1280x800, the content security policy of each page
//   screenshot-5-recording.png    1280x800, a recording in progress
//   promo-small-440x280.png       small promo tile
//   promo-marquee-1400x560.png    marquee promo tile
//
// It also writes the bare panel captures the user guide shows, into docs/images/ (tracked):
// panel-result.png, panel-endpoints.png, panel-evidence.png, panel-csp.png and
// panel-recording.png. They carry the time of the run, so they change with every run.
// panel-result.png shows the whole summary, down to the exports; the store screenshot of
// the result has room for the top of it.
//
// The screenshots show the real side panel, recording a made-up shop that this script
// serves on this machine (never a real site, and nothing is sent to the internet).
// Screenshots and tiles are written as 24-bit PNG with no alpha channel, as the store
// requires.

import https from 'node:https';
import tls from 'node:tls';
import { deflateSync, inflateSync } from 'node:zlib';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { render, png } from './make-icons.mjs';
import { makeCert } from '../test/helpers/make-cert.mjs';
import { launchExtension, sleep, until } from '../test/helpers/browser.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const outDir = join(root, 'store-assets');
const docsDir = join(root, 'docs', 'images');
const rawDir = process.env.STORE_ASSETS_RAW || null; // also keep the bare panel captures here

const PANEL = { width: 420, height: 720 };
const PANEL_RIGHT = 72; // space between the panel and the right edge of a screenshot
const PANEL_RADIUS = 10;
const BLUE = '#2b59c3';

// ---- the demo shop --------------------------------------------------------------------
// One first party and a handful of vendors, each with a certificate from its own made-up
// issuer, as on a real site. (One issuer across unrelated sites is what a TLS-inspecting
// proxy looks like, and the panel would say so.)

const SITES = [
  { tls: 'pq', hosts: ['www.acme-shop.test', 'api.acme-shop.test'], issuer: 'Harbour Web CA 2' },
  { tls: 'pq', hosts: ['assets.swiftedge.test'], issuer: 'Tern Secure CA G1' },
  { tls: 'classical', hosts: ['static.fastcdn.test'], issuer: 'Corvid Issuing CA 4' },
  { tls: 'classical', hosts: ['embed.chatvendor.test'], issuer: 'Alder Web CA R3' },
  { tls: 'classical', hosts: ['collect.metrics.test'], issuer: 'Mossback Server CA' },
  { tls: 'classical', hosts: ['img.photohost.test'], issuer: 'Pelikan Web CA 1' },
  { tls: 'classical', hosts: ['pay.cardgate.test'], issuer: 'Lindeberg Issuing CA' },
  { tls: 'old', hosts: ['legacy.oldvendor.test'], issuer: 'Old Quay RSA CA', keyType: 'rsa' },
];

const TLS_OPTIONS = {
  pq: { ecdhCurve: 'X25519MLKEM768:X25519', minVersion: 'TLSv1.3' },
  classical: { ecdhCurve: 'X25519', minVersion: 'TLSv1.3' },
  old: { maxVersion: 'TLSv1.2' },
};

const PIXEL = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==', 'base64');

function shopPage(title, body, head = '') {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title>${head}</head><body>
<h1>${title}</h1><nav><a id="nav-home" href="/">Home</a> <a id="nav-products" href="/products">Products</a> <a id="nav-checkout" href="/checkout">Checkout</a></nav>
${body}</body></html>`;
}

function serveShop(req, res) {
  const host = String(req.headers.host ?? '').replace(/:\d+$/, '').toLowerCase();
  const url = new URL(req.url, `https://${host}`);
  const send = (status, type, body, headers = {}) => {
    res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store', ...headers });
    res.end(body);
  };
  const cors = {
    'access-control-allow-origin': req.headers.origin || '*',
    ...(req.headers.origin ? { 'access-control-allow-credentials': 'true', vary: 'Origin' } : {}),
    'access-control-allow-headers': 'content-type',
    'access-control-allow-methods': 'GET, POST, OPTIONS',
  };
  if (req.method === 'OPTIONS') { res.writeHead(204, cors); res.end(); return; }
  req.resume();

  if (host === 'www.acme-shop.test') {
    const session = { 'set-cookie': 'sid=demo-session; Path=/; Secure; SameSite=Lax; Domain=acme-shop.test' };
    if (url.pathname === '/') {
      send(200, 'text/html', shopPage('Acme Shop', `
<img alt="Tea" width="8" height="8" src="https://img.photohost.test/hero.png">
<iframe title="Chat" width="200" height="60" src="https://embed.chatvendor.test/widget.html"></iframe>
<script src="https://static.fastcdn.test/app.js"></script>
<script src="https://assets.swiftedge.test/ui.js"></script>
<script>
  fetch('https://api.acme-shop.test/session', { credentials: 'include' });
  navigator.sendBeacon('https://collect.metrics.test/hit', 'event=view');
</script>`, '<link rel="stylesheet" href="https://static.fastcdn.test/site.css">'), session);
      return;
    }
    if (url.pathname === '/products') {
      send(200, 'text/html', shopPage('Products', `
<img alt="Tea" width="8" height="8" src="https://img.photohost.test/tea.png">
<script src="/products.js"></script>`), {
        ...session,
        'content-security-policy': "default-src 'self'; script-src 'self'; img-src 'self' https://img.photohost.test; connect-src https://api.acme-shop.test; object-src 'none'; base-uri 'none'",
      });
      return;
    }
    if (url.pathname === '/products.js') {
      send(200, 'text/javascript', "fetch('https://api.acme-shop.test/basket', { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ sku: 'tea-1' }) });");
      return;
    }
    if (url.pathname === '/checkout') {
      send(200, 'text/html', shopPage('Checkout', `
<form><p><label>Name <input name="name"></label></p><p><button type="button">Place order</button></p></form>
<script src="https://pay.cardgate.test/checkout.js"></script>
<script src="https://legacy.oldvendor.test/legacy-lib.js"></script>
<script>fetch('https://pay.cardgate.test/session', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ basket: 1 }) });</script>`), session);
      return;
    }
    if (url.pathname === '/favicon.ico') { send(200, 'image/png', PIXEL); return; }
    send(404, 'text/plain', 'not found');
    return;
  }
  if (host === 'api.acme-shop.test') { send(200, 'application/json', '{"ok":true}', cors); return; }
  if (url.pathname === '/widget.html') { send(200, 'text/html', '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Chat</title></head><body><button type="button">Chat with us</button><script src="/widget.js"></script></body></html>'); return; }
  if (url.pathname.endsWith('.js')) { send(200, 'text/javascript', '/* vendor script */', cors); return; }
  if (url.pathname.endsWith('.css')) { send(200, 'text/css', 'body{font-family:sans-serif}', cors); return; }
  if (url.pathname.endsWith('.png')) { send(200, 'image/png', PIXEL, cors); return; }
  send(200, 'application/json', '{}', cors);
}

/** Start the shop: one server per TLS configuration, one certificate per site. */
async function startShop() {
  const servers = [];
  const sockets = new Set();
  const rules = [];
  const spki = [];
  for (const [kind, options] of Object.entries(TLS_OPTIONS)) {
    const contexts = new Map();
    let first = null;
    for (const site of SITES.filter((s) => s.tls === kind)) {
      const cert = makeCert({ hosts: site.hosts, keyType: site.keyType, commonName: site.hosts[0], issuerName: site.issuer, days: 80 });
      spki.push(cert.spkiHash);
      first ??= cert;
      for (const host of site.hosts) contexts.set(host, tls.createSecureContext({ key: cert.key, cert: cert.cert, ...options }));
    }
    const server = https.createServer({
      key: first.key, cert: first.cert, ...options,
      SNICallback: (name, done) => done(null, contexts.get(name)),
    }, serveShop);
    server.on('tlsClientError', () => {});
    server.on('secureConnection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
    const port = await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => resolve(server.address().port));
    });
    for (const host of contexts.keys()) rules.push(`MAP ${host} 127.0.0.1:${port}`);
    servers.push(server);
  }
  return {
    origin: 'https://www.acme-shop.test',
    /** Each name goes to its server on this machine; every other name does not resolve. */
    browserArgs: [
      `--host-resolver-rules=${[...rules, 'MAP * ~NOTFOUND'].join(', ')}`,
      `--ignore-certificate-errors-spki-list=${spki.join(',')}`,
      '--lang=en-GB',
      '--disable-lcd-text', // grey antialiasing: no colour fringes in the images
    ],
    async close() {
      for (const s of sockets) s.destroy();
      await Promise.all(servers.map((s) => new Promise((resolve) => s.close(resolve))));
    },
  };
}

// ---- PNG: read what Chromium writes, write 24-bit RGB ---------------------------------

function crc32(buffer) {
  let c = 0xffffffff;
  for (const byte of buffer) {
    c ^= byte;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  return (c ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const head = Buffer.alloc(8);
  head.writeUInt32BE(data.length, 0);
  head.write(type, 4, 'latin1');
  const tail = Buffer.alloc(4);
  tail.writeUInt32BE(crc32(Buffer.concat([head.subarray(4), data])), 0);
  return Buffer.concat([head, data, tail]);
}

/** Decode an 8-bit, non-interlaced RGB or RGBA PNG to { width, height, channels, pixels }. */
function decodePng(file) {
  let at = 8;
  let header = null;
  const idat = [];
  while (at < file.length) {
    const length = file.readUInt32BE(at);
    const type = file.toString('latin1', at + 4, at + 8);
    const data = file.subarray(at + 8, at + 8 + length);
    if (type === 'IHDR') header = { width: data.readUInt32BE(0), height: data.readUInt32BE(4), depth: data[8], colour: data[9], interlace: data[12] };
    if (type === 'IDAT') idat.push(data);
    at += 12 + length;
  }
  if (!header || header.depth !== 8 || header.interlace !== 0 || (header.colour !== 2 && header.colour !== 6)) {
    throw new Error(`Unsupported PNG: ${JSON.stringify(header)}`);
  }
  const channels = header.colour === 6 ? 4 : 3;
  const stride = header.width * channels;
  const packed = inflateSync(Buffer.concat(idat));
  const pixels = Buffer.alloc(stride * header.height);
  for (let y = 0; y < header.height; y++) {
    const filter = packed[y * (stride + 1)];
    const line = packed.subarray(y * (stride + 1) + 1, (y + 1) * (stride + 1));
    const out = pixels.subarray(y * stride, (y + 1) * stride);
    const up = y ? pixels.subarray((y - 1) * stride, y * stride) : null;
    for (let i = 0; i < stride; i++) {
      const a = i >= channels ? out[i - channels] : 0;
      const b = up ? up[i] : 0;
      const c = up && i >= channels ? up[i - channels] : 0;
      let predicted = 0;
      if (filter === 1) predicted = a;
      else if (filter === 2) predicted = b;
      else if (filter === 3) predicted = (a + b) >> 1;
      else if (filter === 4) {
        const p = a + b - c;
        const pa = Math.abs(p - a);
        const pb = Math.abs(p - b);
        const pc = Math.abs(p - c);
        predicted = pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
      }
      out[i] = (line[i] + predicted) & 0xff;
    }
  }
  return { width: header.width, height: header.height, channels, pixels };
}

/** Re-encode a PNG as 24-bit RGB (colour type 2): no alpha channel. */
function toRgbPng(file) {
  const { width, height, channels, pixels } = decodePng(file);
  const raw = Buffer.alloc((width * 3 + 1) * height);
  for (let y = 0; y < height; y++) {
    const row = y * (width * 3 + 1);
    raw[row] = 0; // filter: none
    for (let x = 0; x < width; x++) {
      const from = (y * width + x) * channels;
      const alpha = channels === 4 ? pixels[from + 3] : 255;
      if (alpha !== 255) throw new Error(`A pixel at ${x},${y} is not opaque.`);
      pixels.copy(raw, row + 1 + x * 3, from, from + 3);
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 2; // RGB
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(raw, { level: 9 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

/**
 * Where a composed screenshot differs from the panel capture it should show, or null.
 * The capture sits at a known place; only its rounded corners are left out.
 */
function panelDifference(composed, shot) {
  const a = decodePng(composed);
  const b = decodePng(shot);
  const left = a.width - PANEL_RIGHT - b.width;
  const top = (a.height - b.height) / 2;
  for (let y = 0; y < b.height; y++) {
    for (let x = 0; x < b.width; x++) {
      const corner = (x < PANEL_RADIUS || x >= b.width - PANEL_RADIUS) && (y < PANEL_RADIUS || y >= b.height - PANEL_RADIUS);
      if (corner) continue;
      const i = ((y + top) * a.width + x + left) * a.channels;
      const j = (y * b.width + x) * b.channels;
      if (a.pixels[i] !== b.pixels[j] || a.pixels[i + 1] !== b.pixels[j + 1] || a.pixels[i + 2] !== b.pixels[j + 2]) return { x, y };
    }
  }
  return null;
}

// ---- the store icon -------------------------------------------------------------------

/** 96 px artwork centred on a transparent 128 px canvas, as the store's image guidelines ask. */
function storeIcon() {
  const art = render(96);
  const size = 128;
  const pad = (size - art.size) / 2;
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let y = 0; y < art.size; y++) {
    const from = y * (art.size * 4 + 1) + 1;
    art.raw.copy(raw, (y + pad) * (size * 4 + 1) + 1 + pad * 4, from, from + art.size * 4);
  }
  return png(size, size, raw);
}

const iconDataUrl = (size) => `data:image/png;base64,${png(size, size, render(size).raw).toString('base64')}`;

// ---- layouts --------------------------------------------------------------------------

const escapeHtml = (text) => text.replace(/[&<>"]/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[ch]));

const BASE_CSS = `
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body { width: 100%; height: 100%; overflow: hidden; }
  body { background: ${BLUE}; color: #ffffff; font-family: 'Segoe UI', system-ui, sans-serif; -webkit-font-smoothing: antialiased; }
`;

function screenshotPage({ heading, points, shot }) {
  const height = shot.readUInt32BE(20); // IHDR
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><style>${BASE_CSS}
  body { display: grid; grid-template-columns: 1fr ${PANEL.width}px; column-gap: 72px; align-items: center; padding: 0 ${PANEL_RIGHT}px 0 80px; }
  .brand { display: flex; align-items: center; gap: 14px; font-size: 22px; font-weight: 600; margin-bottom: 44px; }
  .brand img { width: 64px; height: 64px; margin-left: -8px; }
  h1 { font-size: 46px; line-height: 1.14; font-weight: 700; letter-spacing: -0.5px; margin-bottom: 30px; text-wrap: balance; }
  ul { list-style: none; display: grid; gap: 16px; }
  li { font-size: 21px; line-height: 1.4; padding-left: 30px; position: relative; color: #e6ecfa; }
  li::before { content: ''; position: absolute; left: 4px; top: 11px; width: 10px; height: 10px; border-radius: 50%; background: #f5c451; }
  .panel { width: ${PANEL.width}px; height: ${height}px; border-radius: ${PANEL_RADIUS}px; overflow: hidden; box-shadow: 0 18px 50px rgba(8, 14, 40, 0.45); background: #ffffff; }
  .panel img { display: block; width: ${PANEL.width}px; height: ${height}px; }
</style></head><body>
<div>
  <div class="brand"><img alt="" src="${iconDataUrl(128)}"><span>Schrödinger’s Cop</span></div>
  <h1>${escapeHtml(heading)}</h1>
  <ul>${points.map((p) => `<li>${escapeHtml(p)}</li>`).join('')}</ul>
</div>
<div class="panel"><img alt="" src="data:image/png;base64,${shot.toString('base64')}"></div>
</body></html>`;
}

function tilePage({ width, height }) {
  const big = width >= 1000;
  const icon = big ? 400 : 172;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><style>${BASE_CSS}
  body { display: flex; align-items: center; justify-content: center; gap: ${big ? 56 : 12}px; padding: 0 ${big ? 90 : 20}px; }
  img { width: ${icon}px; height: ${icon}px; flex: none; }
  h1 { font-size: ${big ? 84 : 31}px; line-height: 1.08; font-weight: 700; letter-spacing: -0.5px; }
  p { font-size: ${big ? 34 : 15}px; line-height: 1.35; margin-top: ${big ? 26 : 10}px; color: #e6ecfa; }
</style></head><body>
<img alt="" src="${iconDataUrl(icon * 2)}">
<div>
  <h1>Schrödinger’s<br>Cop</h1>
  <p>${big ? 'See every server a site reaches, and<br>which connections are post-quantum.' : 'Post-quantum readiness<br>of any site, as you use it'}</p>
</div>
</body></html>`;
}

// ---- run ------------------------------------------------------------------------------

mkdirSync(outDir, { recursive: true });
mkdirSync(docsDir, { recursive: true });
if (rawDir) mkdirSync(rawDir, { recursive: true });

const written = [];
function save(name, buffer, dir = outDir) {
  writeFileSync(join(dir, name), buffer);
  written.push(join(dir, name));
}

save('icon-128.png', storeIcon());

const shop = await startShop();
const ext = await launchExtension({ args: shop.browserArgs });
try {
  await ext.acceptFirstRun({ summaryFirst: true, trustFixtureCa: false });
  const site = await ext.context.newPage();
  await site.goto(`${shop.origin}/`);
  await site.waitForLoadState('load');

  const panel = await ext.context.newPage();
  await panel.setViewportSize(PANEL);
  await panel.emulateMedia({ colorScheme: 'light', reducedMotion: 'reduce' });
  await panel.goto(`${ext.panelUrl}?tab=${await ext.tabIdOf(site)}`);
  await panel.waitForSelector('.idle');

  /** The panel as the user sees it; with fit, no taller than its content. */
  const capture = async (name, { fit = false } = {}) => {
    if (fit) {
      await panel.setViewportSize({ width: PANEL.width, height: 200 });
      const content = await panel.evaluate(() => document.documentElement.scrollHeight);
      await panel.setViewportSize({ width: PANEL.width, height: Math.min(PANEL.height, content + (content % 2)) }); // even: centred on whole pixels
    }
    await sleep(300);
    const shot = await panel.screenshot({ type: 'png' });
    if (rawDir) {
      writeFileSync(join(rawDir, `${name}.png`), shot);
      writeFileSync(join(rawDir, `${name}-full.png`), await panel.screenshot({ type: 'png', fullPage: true }));
    }
    if (fit) await panel.setViewportSize(PANEL);
    return shot;
  };

  // A recording in progress: the shop's pages, one after another.
  await panel.getByRole('button', { name: 'Start recording this tab' }).click();
  await panel.locator('.live-card').waitFor();
  const id = (await ext.call('state')).active.id;
  await until(async () => (await ext.call('view', { id })).events.some((e) => e.type === 'navigation'), { what: 'the reload after the start' });
  await site.waitForLoadState('load');
  await sleep(600);
  for (const link of ['#nav-products', '#nav-checkout']) {
    await site.click(link);
    await site.waitForLoadState('load');
    await sleep(600);
  }
  const view = await ext.settledView(id);
  await until(async () => Number(await panel.locator('.live-num').innerText()) === view.summary.endpoints.length, { what: 'the live count to catch up' });
  const recording = await capture('recording', { fit: true });

  // The result.
  await panel.getByRole('button', { name: 'Stop recording' }).click();
  const card = panel.locator('.summary-card');
  await card.waitFor();
  await panel.evaluate(() => window.scrollTo(0, 0));
  const result = await capture('result');
  // The user guide shows the whole summary, down to the exports.
  const summaryEnd = await card.evaluate((el) => Math.ceil(el.getBoundingClientRect().bottom + window.scrollY) + 12);
  await panel.setViewportSize({ width: PANEL.width, height: summaryEnd + (summaryEnd % 2) });
  const resultWhole = await capture('result-whole');
  await panel.setViewportSize(PANEL);

  /** Scroll the panel so that an element sits right under the tab bar. */
  const toTop = (locator, gap = 10) => locator.evaluate((el, space) => {
    const bar = document.querySelector('[role="tablist"]').getBoundingClientRect().bottom;
    window.scrollBy(0, el.getBoundingClientRect().top - bar - space);
  }, gap);

  // The endpoint list behind the red endpoint count.
  await card.locator('[data-tile="endpoints"]').click();
  const first = panel.locator('.ep:visible').first();
  await first.waitFor();
  const listHeading = await panel.locator(':focus').elementHandle();
  await toTop(listHeading);
  const endpoints = await capture('endpoints');

  // One endpoint open: the rule that decided and what was observed.
  await first.locator('.ep-head').click();
  await toTop(listHeading);
  const evidence = await capture('evidence');
  await first.locator('.ep-head').click();

  // The content security policy of each page.
  await panel.evaluate(() => window.scrollTo(0, 0));
  await card.locator('[data-tile="csp"]').click();
  await sleep(300);
  const cspHeading = await panel.locator(':focus').elementHandle();
  // The first red or grey row, opened to say why.
  const openable = panel.locator('details.csp-row').first();
  if (await openable.count()) await openable.locator(':scope > summary').click();
  await toTop(cspHeading);
  const csp = await capture('csp');

  for (const [name, shot] of Object.entries({ result: resultWhole, endpoints, evidence, csp, recording })) {
    save(`panel-${name}.png`, toRgbPng(shot), docsDir);
  }

  /** Lay a page out and save it; a screenshot must show its panel capture pixel for pixel. */
  const compose = async (name, size, html, shot = null) => {
    for (let attempt = 1; ; attempt++) {
      const stage = await ext.context.newPage();
      await stage.setViewportSize(size);
      await stage.setContent(html, { waitUntil: 'load' });
      await stage.evaluate(async () => {
        await Promise.all([...document.images].map((img) => img.decode()));
        await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      });
      await sleep(300); // a capture taken while the new viewport settles comes out torn
      const image = await stage.screenshot({ type: 'png' });
      await stage.close();
      const off = shot ? panelDifference(image, shot) : null;
      if (!off) { save(name, toRgbPng(image)); return; }
      console.warn(`${name}: attempt ${attempt} differs from the panel capture at ${off.x},${off.y}`);
      if (attempt === 3) throw new Error(`${name}: the panel is not shown as it was captured.`);
    }
  };
  const composeShot = (name, size, options) => compose(name, size, screenshotPage(options), options.shot);

  const screenshot = { width: 1280, height: 800 };
  await composeShot('screenshot-1-result.png', screenshot, {
    heading: 'Is this site ready for post-quantum cryptography?',
    points: [
      'One clear outcome the moment you stop recording',
      'How many endpoints were reached without post-quantum key exchange, and how many pages have a bad content security policy',
      'A cryptographic and a software bill of materials in one click',
    ],
    shot: result,
  });
  await composeShot('screenshot-2-endpoints.png', screenshot, {
    heading: 'Every server the site made your browser reach',
    points: [
      'What each one does in the page: runs code, receives data, framed or passive',
      'The weakest first, with the rule that made it red',
      'One click from the count to the list behind it',
    ],
    shot: endpoints,
  });
  await composeShot('screenshot-3-evidence.png', screenshot, {
    heading: 'The evidence behind every verdict',
    points: [
      'TLS version, key exchange group, cipher and signature scheme of each connection',
      'The rule that decided, next to what was observed',
      'Certificate, loading path and options for a fix',
    ],
    shot: evidence,
  });
  await composeShot('screenshot-4-csp.png', screenshot, {
    heading: 'The content security policy of every page',
    points: [
      'A red, grey or green badge for each page, red first',
      'Which weak servers a policy accepts, and which it leaves unmanaged',
      'The findings of CSP Evaluator, without leaving the panel',
    ],
    shot: csp,
  });
  await composeShot('screenshot-5-recording.png', screenshot, {
    heading: 'Use the site the way a visitor does',
    points: [
      'Press Start recording, then sign in, search or check out',
      'Recording covers one tab, and only until you press Stop',
      'Everything stays on your device',
    ],
    shot: recording,
  });
  await compose('promo-small-440x280.png', { width: 440, height: 280 }, tilePage({ width: 440, height: 280 }));
  await compose('promo-marquee-1400x560.png', { width: 1400, height: 560 }, tilePage({ width: 1400, height: 560 }));
} finally {
  await ext.close();
  await shop.close();
}

for (const file of written) console.log(`wrote ${file}`);
