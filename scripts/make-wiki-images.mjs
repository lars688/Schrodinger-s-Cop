// Makes the screenshots and the example gate output the wiki shows, into wiki/images/ and
// wiki/examples/.
//
//   node scripts/make-wiki-images.mjs
//
// It records a made-up shop three times with the real extension, as a team would over time:
//
//   1. "Release 1.4": the shop as it is.
//   2. "Release 1.5": two vendors fixed (now PQ), one old vendor removed, a new review
//      widget added on the products page.
//   3. "Office network": release 1.5 again, but every certificate is issued by mitmproxy,
//      as when a debugging proxy terminates TLS between the browser and the site.
//
// Then it exports a gate bundle from recording 1 and runs the gate runner against
// release 1.4 (pass) and release 1.5 (fail), the way a pipeline would.
//
// Everything is served on this machine. Each host name maps to a local relay port that
// forwards to the server of its current TLS configuration, so a host can move from
// classical to PQ between two recordings. Nothing is sent to the internet.

import https from 'node:https';
import net from 'node:net';
import crypto from 'node:crypto';
import tls from 'node:tls';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { makeCert } from '../test/helpers/make-cert.mjs';
import { launchExtension, sleep, until, ROOT } from '../test/helpers/browser.mjs';
import { writeExport } from '../test/helpers/journeys.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const imagesDir = path.join(here, '..', 'wiki', 'images');
const examplesDir = path.join(here, '..', 'wiki', 'examples');
const GATE_BIN = path.join(ROOT, 'gate', 'bin', 'schrodingers-cop-gate.mjs');
const PANEL = { width: 420, height: 720 };

// ---- the shop over time -----------------------------------------------------------------

const SITES = [
  { hosts: ['www.acme-shop.test', 'api.acme-shop.test'], issuer: 'Harbour Web CA 2' },
  { hosts: ['assets.swiftedge.test'], issuer: 'Tern Secure CA G1' },
  { hosts: ['static.fastcdn.test'], issuer: 'Corvid Issuing CA 4' },
  { hosts: ['embed.chatvendor.test'], issuer: 'Alder Web CA R3' },
  { hosts: ['collect.metrics.test'], issuer: 'Mossback Server CA' },
  { hosts: ['img.photohost.test'], issuer: 'Pelikan Web CA 1' },
  { hosts: ['pay.cardgate.test'], issuer: 'Lindeberg Issuing CA' },
  { hosts: ['legacy.oldvendor.test'], issuer: 'Old Quay RSA CA', keyType: 'rsa' },
  { hosts: ['reviews.widgetly.test'], issuer: 'Fjord Trust CA 2' },
];

/** TLS configuration of each host, per release. */
const RELEASES = {
  '1.4': {
    'www.acme-shop.test': 'pq', 'api.acme-shop.test': 'pq', 'assets.swiftedge.test': 'pq',
    'static.fastcdn.test': 'classical', 'embed.chatvendor.test': 'classical', 'collect.metrics.test': 'classical',
    'img.photohost.test': 'classical', 'pay.cardgate.test': 'classical', 'legacy.oldvendor.test': 'old',
    'reviews.widgetly.test': 'classical',
  },
};
RELEASES['1.5'] = { ...RELEASES['1.4'], 'static.fastcdn.test': 'pq', 'pay.cardgate.test': 'pq' };

const TLS_OPTIONS = {
  pq: { ecdhCurve: 'X25519MLKEM768:X25519', minVersion: 'TLSv1.3' },
  classical: { ecdhCurve: 'X25519', minVersion: 'TLSv1.3' },
  old: { maxVersion: 'TLSv1.2' },
};

const now = { release: '1.4', mitm: false };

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
  const v15 = now.release === '1.5';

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
${v15 ? '<script src="https://reviews.widgetly.test/stars.js"></script>' : ''}
<script src="/products.js"></script>`), {
        ...session,
        'content-security-policy': "default-src 'self'; script-src 'self' https://reviews.widgetly.test; img-src 'self' https://img.photohost.test; connect-src https://api.acme-shop.test; object-src 'none'; base-uri 'none'",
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
${v15 ? '' : '<script src="https://legacy.oldvendor.test/legacy-lib.js"></script>'}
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

/** One HTTPS server per TLS configuration, one relay port per host name. */
async function startShop() {
  const sockets = new Set();
  const track = (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); };
  const listen = (server) => new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });

  // Two certificates per site: its own, and one "issued" by mitmproxy.
  const certs = new Map();
  const spki = [];
  for (const site of SITES) {
    const own = makeCert({ hosts: site.hosts, keyType: site.keyType, commonName: site.hosts[0], issuerName: site.issuer, days: 80 });
    const mitm = makeCert({ hosts: site.hosts, commonName: site.hosts[0], issuerName: 'mitmproxy', days: 365 });
    spki.push(own.spkiHash, mitm.spkiHash);
    for (const host of site.hosts) certs.set(host, { own, mitm });
  }
  const contexts = new Map();
  const contextFor = (kind, host) => {
    const key = `${kind}|${host}|${now.mitm}`;
    if (!contexts.has(key)) {
      const cert = certs.get(host)[now.mitm ? 'mitm' : 'own'];
      contexts.set(key, tls.createSecureContext({ key: cert.key, cert: cert.cert, ...TLS_OPTIONS[kind] }));
    }
    return contexts.get(key);
  };

  const servers = [];
  const tlsServers = [];
  const ports = {};
  const anyCert = certs.get('www.acme-shop.test').own;
  for (const [kind, options] of Object.entries(TLS_OPTIONS)) {
    const server = https.createServer({
      key: anyCert.key, cert: anyCert.cert, ...options,
      SNICallback: (name, done) => done(null, certs.has(name) ? contextFor(kind, name) : undefined),
    }, serveShop);
    server.on('tlsClientError', () => {});
    server.on('secureConnection', track);
    ports[kind] = await listen(server);
    servers.push(server);
    tlsServers.push(server);
  }

  const rules = [];
  for (const host of certs.keys()) {
    const relay = net.createServer((client) => {
      track(client);
      const upstream = net.connect(ports[RELEASES[now.release][host]], '127.0.0.1');
      track(upstream);
      client.pipe(upstream).pipe(client);
      const end = () => { client.destroy(); upstream.destroy(); };
      client.on('error', end);
      upstream.on('error', end);
    });
    rules.push(`MAP ${host} 127.0.0.1:${await listen(relay)}`);
    servers.push(relay);
  }

  return {
    origin: 'https://www.acme-shop.test',
    browserArgs: [
      `--host-resolver-rules=${[...rules, 'MAP * ~NOTFOUND'].join(', ')}`,
      `--ignore-certificate-errors-spki-list=${spki.join(',')}`,
      '--lang=en-GB',
      '--disable-lcd-text',
    ],
    /** Move the shop to another release or network; open connections are dropped. */
    set(state) {
      Object.assign(now, state);
      for (const s of sockets) s.destroy();
      // New ticket keys, so that the browser cannot resume a session of the old network
      // and keep its certificate.
      contexts.clear();
      for (const server of tlsServers) server.setTicketKeys(crypto.randomBytes(48));
    },
    async close() {
      for (const s of sockets) s.destroy();
      await Promise.all(servers.map((s) => new Promise((resolve) => s.close(resolve))));
    },
  };
}

// ---- the gate runner, as a pipeline starts it -------------------------------------------

function gate(args, browserArgs) {
  return new Promise((resolve) => {
    const extra = [...browserArgs.flatMap((a) => ['--chromium-arg', a]), '--no-cname-check'];
    const child = spawn(process.execPath, [GATE_BIN, ...args, ...extra], { env: { ...process.env, SCC_INPUT_1_NAME: 'Wiki Demo' } });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

// ---- summary.md as a picture, the way a pipeline's job summary page shows it -----------

const esc = (t) => t.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const inline = (t) => esc(t).replace(/`([^`]+)`/g, '<code>$1</code>').replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');

/** Just enough Markdown for summary.md: headings, lists, tables, quotes, rules, paragraphs. */
function markdown(md) {
  const out = [];
  const lines = md.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim()) continue;
    const heading = /^(#{1,3}) (.*)$/.exec(line);
    if (heading) { out.push(`<h${heading[1].length}>${inline(heading[2])}</h${heading[1].length}>`); continue; }
    if (line.startsWith('- ')) {
      const items = [];
      while (i < lines.length && lines[i].startsWith('- ')) items.push(`<li>${inline(lines[i++].slice(2))}</li>`);
      i--;
      out.push(`<ul>${items.join('')}</ul>`);
      continue;
    }
    if (line.startsWith('|')) {
      const rows = [];
      while (i < lines.length && lines[i].startsWith('|')) rows.push(lines[i++]);
      i--;
      const cells = (r) => r.slice(1, -1).split(' | ').map((c) => c.trim());
      const [head, , ...body] = rows;
      out.push(`<table><tr>${cells(head).map((c) => `<th>${inline(c)}</th>`).join('')}</tr>${body.map((r) => `<tr>${cells(r).map((c) => `<td>${inline(c)}</td>`).join('')}</tr>`).join('')}</table>`);
      continue;
    }
    if (line.startsWith('> ')) { out.push(`<blockquote>${inline(line.slice(2))}</blockquote>`); continue; }
    if (line === '---') { out.push('<hr>'); continue; }
    out.push(`<p>${inline(line)}</p>`);
  }
  return out.join('\n');
}

async function renderSummary(context, md, file) {
  const page = await context.newPage();
  await page.setViewportSize({ width: 1000, height: 400 });
  await page.setContent(`<!doctype html><html lang="en"><head><meta charset="utf-8"><style>
    body { margin: 0; padding: 24px; background: #f3f4f6; font: 14px/1.5 'Segoe UI', system-ui, sans-serif; color: #1f2430; }
    .card { background: #fff; border: 1px solid #d0d7de; border-radius: 8px; padding: 8px 28px 20px; }
    .bar { font-size: 12px; color: #57606a; border-bottom: 1px solid #d0d7de; margin: 0 -28px 12px; padding: 8px 28px; }
    h1 { font-size: 22px; margin: 12px 0; } h2 { font-size: 17px; margin: 20px 0 8px; border-bottom: 1px solid #d8dee4; padding-bottom: 4px; }
    ul { padding-left: 22px; margin: 6px 0; } table { border-collapse: collapse; margin: 8px 0; font-size: 13px; }
    th, td { border: 1px solid #d0d7de; padding: 5px 10px; text-align: left; vertical-align: top; } th { background: #f6f8fa; }
    blockquote { margin: 8px 0; padding: 0 12px; color: #57606a; border-left: 4px solid #d0d7de; }
    hr { border: 0; border-top: 1px solid #d0d7de; margin: 16px 0; } p { margin: 6px 0; } code { font-family: Consolas, monospace; }
  </style></head><body><div class="card"><div class="bar">Job summary · schrodingers-cop-gate · summary.md</div>${markdown(md)}</div></body></html>`);
  const height = await page.evaluate(() => document.documentElement.scrollHeight);
  await page.setViewportSize({ width: 1000, height });
  await page.screenshot({ path: file, type: 'png' });
  await page.close();
}

// ---- run --------------------------------------------------------------------------------

fs.mkdirSync(imagesDir, { recursive: true });
fs.mkdirSync(examplesDir, { recursive: true });
const written = [];

const shop = await startShop();
const ext = await launchExtension({ args: shop.browserArgs });
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'scc-wiki-'));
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

  /**
   * The panel as the user sees it; with fit, as tall as its content (scrolled to the top);
   * with downTo, from the top as far as it takes to show that element whole.
   */
  const shot = async (name, { fit = false, downTo = null } = {}) => {
    if (fit) {
      await panel.evaluate(() => window.scrollTo(0, 0));
      const content = await panel.evaluate(() => document.documentElement.scrollHeight);
      await panel.setViewportSize({ width: PANEL.width, height: Math.min(1600, content) });
    }
    if (downTo) {
      await panel.evaluate(() => window.scrollTo(0, 0));
      const end = await downTo.evaluate((el) => Math.ceil(el.getBoundingClientRect().bottom + window.scrollY) + 12);
      await panel.setViewportSize({ width: PANEL.width, height: end });
    }
    await sleep(300);
    const file = path.join(imagesDir, `${name}.png`);
    await panel.screenshot({ path: file, type: 'png' });
    written.push(file);
    if (fit || downTo) await panel.setViewportSize(PANEL);
  };
  const summaryCard = panel.locator('.summary-card');
  const toTop = (locator, gap = 10) => locator.evaluate((el, space) => {
    const bar = document.querySelector('[role="tablist"]').getBoundingClientRect().bottom;
    window.scrollBy(0, el.getBoundingClientRect().top - bar - space);
  }, gap);
  const tab = async (name) => {
    await panel.getByRole('tab', { name }).click();
    await sleep(400);
  };

  /** One recording of the shop through the panel, as a user makes it. */
  const recordShop = async (name, notes, { live = false } = {}) => {
    await tab('Record');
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
    if (live) await shot('live-recording');
    await panel.getByRole('button', { name: 'Stop recording' }).click();
    await panel.locator('.summary-card').waitFor();
    await ext.call('rename', { id, name, notes });
    await site.click('#nav-home');
    await site.waitForLoadState('load');
    return id;
  };

  // 1. Release 1.4
  shop.set({ release: '1.4', mitm: false });
  const first = await recordShop('Release 1.4', 'Baseline before the vendor work.', { live: true });
  await panel.evaluate(() => window.scrollTo(0, 0));
  await shot('result-release-1.4', { downTo: summaryCard });

  // The export dialog with the gate bundle chosen.
  await panel.locator('summary', { hasText: 'Advanced' }).click();
  await panel.getByRole('button', { name: 'More export formats…' }).click();
  const dialog = panel.locator('dialog[open]');
  await dialog.waitFor();
  await dialog.getByLabel('Format', { exact: true }).selectOption('gate-bundle');
  await sleep(1200);
  await shot('export-gate-bundle');
  await dialog.getByRole('button', { name: 'Close' }).click();

  // 2. Release 1.5
  shop.set({ release: '1.5', mitm: false });
  const second = await recordShop('Release 1.5', 'Fastcdn and Cardgate now offer hybrid key exchange. Oldvendor removed, review widget added.');
  await panel.evaluate(() => window.scrollTo(0, 0));
  await shot('result-release-1.5', { downTo: summaryCard });

  // 3. Release 1.5 behind a debugging proxy
  shop.set({ release: '1.5', mitm: true });
  await recordShop('Office network', 'Same release, recorded from a network with an inspecting proxy.');
  await panel.evaluate(() => window.scrollTo(0, 0));
  await shot('result-intercepted', { downTo: summaryCard });

  // History: the three snapshots in time.
  await tab('History');
  await panel.locator('.rec-row').first().waitFor();
  await panel.evaluate(() => window.scrollTo(0, 0));
  await shot('history');

  // Compare release 1.4 with release 1.5.
  await tab('Compare');
  const selects = panel.locator('.compare select');
  await selects.nth(1).selectOption(first);
  await selects.nth(2).selectOption(second);
  await panel.getByRole('button', { name: 'Compare', exact: true }).click();
  await panel.locator('.compare-out h3').waitFor();
  await shot('compare', { fit: true });

  // Settings › Trusted TLS interception.
  await tab('Settings');
  const trust = panel.locator('.trust h4');
  await trust.waitFor();
  await toTop(panel.locator('h3', { hasText: /^Advanced$/ }), 10);
  await shot('settings-trusted-interception');

  // One intercepted endpoint, opened from the history.
  await tab('History');
  await panel.locator('.rec-row').first().click();
  await panel.locator('.summary-card [data-tile="endpoints"]').click();
  const firstRow = panel.locator('.ep:visible').first();
  await firstRow.waitFor();
  await firstRow.locator('.ep-head').click();
  await toTop(firstRow, 12);
  await shot('endpoint-intercepted');

  // The gate: a bundle from release 1.4, then a pipeline run against each release.
  const exported = await ext.call('export', { id: first, kind: 'gate-bundle', options: { environment: 'production' } });
  const bundle = await writeExport(exported, path.join(work, 'bundle'));
  const files = fs.readdirSync(bundle, { recursive: true }).map((f) => String(f).split(path.sep).join('/')).sort();
  fs.writeFileSync(path.join(examplesDir, 'gate-bundle-files.txt'), `${files.join('\n')}\n`);
  written.push(path.join(examplesDir, 'gate-bundle-files.txt'));

  const preflight = ['--preflight-endpoint', 'https://api.acme-shop.test/'];
  const runs = [
    { name: 'pass', release: '1.4' },
    { name: 'fail', release: '1.5' },
  ];
  for (const run of runs) {
    shop.set({ release: run.release, mitm: false });
    const out = path.join(work, `out-${run.name}`);
    const result = await gate(['run', '--bundle', bundle, '--env', 'production', '--base-url', shop.origin, '--out', out, ...preflight], shop.browserArgs);
    console.log(`gate ${run.name}: exit ${result.status}\n${result.stdout}${result.stderr}`);
    for (const file of ['summary.md', 'diff.json']) {
      const target = path.join(examplesDir, `gate-${run.name}-${file}`);
      fs.copyFileSync(path.join(out, file), target);
      written.push(target);
    }
    const target = path.join(examplesDir, `gate-${run.name}-console.txt`);
    // The output folder is a temporary one on this machine: show it as a pipeline names it.
    fs.writeFileSync(target, `exit code ${result.status}\n${result.stdout.replaceAll(out, 'gate-out')}`);
    written.push(target);
    const picture = path.join(imagesDir, `gate-${run.name}-summary.png`);
    await renderSummary(ext.context, fs.readFileSync(path.join(out, 'summary.md'), 'utf8'), picture);
    written.push(picture);
  }
} finally {
  await ext.close();
  await shop.close();
  fs.rmSync(work, { recursive: true, force: true });
}

for (const file of written) console.log(`wrote ${path.relative(ROOT, file)}`);
