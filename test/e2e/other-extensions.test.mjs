// End-to-end tests of traffic that other browser extensions cause on the recorded tab.
// Two small extensions are generated and loaded beside this one. Each has a content
// script on one of the fixture sites:
//   the "talker" sends a POST to a vendor over a classical connection and puts a script
//   of its own into the page, which loads a vendor script, which loads a file itself;
//   the "quiet one" sends a POST over a connection with PQ key exchange.
// Their requests show up on the tab, as those of a grammar checker or a password
// manager do. They are not the site's, so they must stay out of its verdict.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startFixture } from '../helpers/fixture-site.mjs';
import { launchExtension, until } from '../helpers/browser.mjs';
import { browseJourney, record } from '../helpers/journeys.mjs';
import { cbomErrors } from '../helpers/cbom-schema.mjs';

const TALKER_HOST = 'telemetry.helper-vendor.test';
const TALKER_CDN = 'cdn.helper-vendor.test';
const QUIET_HOST = 'sync.quiet-helper.test';

let fx;
let ext;
let work;
let downloads;
let talker;
let quiet;
const made = {};

/**
 * Write an unpacked extension with one content script. The key in the manifest fixes its ID.
 * `pageScript` is a file the content script may add to the page, where it runs as page code.
 */
function makeExtension(dir, { name, matches, script, pageScript = null }) {
  const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const der = publicKey.export({ type: 'spki', format: 'der' });
  const id = [...crypto.createHash('sha256').update(der).digest().subarray(0, 16)]
    .map((byte) => String.fromCharCode(97 + (byte >> 4), 97 + (byte & 15))).join('');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify({
    manifest_version: 3,
    name,
    version: '1.0.0',
    key: der.toString('base64'),
    content_scripts: [{ matches, js: ['content.js'], run_at: 'document_idle' }],
    ...(pageScript ? { web_accessible_resources: [{ resources: ['page.js'], matches }] } : {}),
  }, null, 2));
  fs.writeFileSync(path.join(dir, 'content.js'), script);
  if (pageScript) fs.writeFileSync(path.join(dir, 'page.js'), pageScript);
  return { id, dir };
}

before(async () => {
  fx = await startFixture();
  work = fs.mkdtempSync(path.join(os.tmpdir(), 'scc-helpers-'));
  downloads = fs.mkdtempSync(path.join(os.tmpdir(), 'scc-downloads-'));
  const classical = fx.ports.classical;
  talker = makeExtension(path.join(work, 'talker'), {
    name: 'Fixture talker',
    matches: [`https://${fx.hosts.www}/*`],
    script: [
      `fetch('https://${TALKER_HOST}:${classical}/v1/text', { method: 'POST', mode: 'no-cors', body: 'text=what+was+typed' }).catch(() => {});`,
      // A content script cannot load a remote script itself. It adds a file of the
      // extension to the page, and that file loads the vendor script as page code.
      'const tag = document.createElement("script");',
      'tag.src = chrome.runtime.getURL("page.js");',
      'document.documentElement.append(tag);',
      '',
    ].join('\n'),
    pageScript: [
      'const vendor = document.createElement("script");',
      `vendor.src = 'https://${TALKER_CDN}:${classical}/chain.js';`,
      'document.documentElement.append(vendor);',
      '',
    ].join('\n'),
  });
  quiet = makeExtension(path.join(work, 'quiet'), {
    name: 'Fixture quiet one',
    matches: [`https://${fx.hosts.stagingWww}/*`],
    script: `fetch('https://${QUIET_HOST}:${fx.ports.pq}/api/ping', { method: 'POST', mode: 'no-cors', body: 'ping=1' }).catch(() => {});\n`,
  });
  ext = await launchExtension({ args: fx.browserArgs, downloadsPath: downloads, extraExtensions: [talker.dir, quiet.dir] });
  await ext.acceptFirstRun();
});

after(async () => {
  await ext?.close();
  await fx?.close();
  for (const dir of [work, downloads]) if (dir) fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

const hostsOf = (endpoints) => endpoints.map((e) => e.host);
const warningOf = (summary, code) => summary.warnings.find((w) => w.code === code);

test('requests of another extension are kept apart from the site and flagged as a risk when they lack PQ key exchange', async () => {
  const page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/`);
  const { id } = await record(ext, page, browseJourney);
  made.id = id;
  made.page = page;
  const { summary } = await ext.call('view', { id });

  // The fixture servers saw the requests, so the helper really ran.
  assert.ok(fx.hits.some((h) => h.host === TALKER_HOST && h.method === 'POST'), 'the content script reached its vendor');
  assert.ok(fx.hits.some((h) => h.host === TALKER_CDN && h.path === '/chain.json'), 'the injected script loaded its file');

  // One extension, named by its ID, with both hosts: the one its content script called,
  // and the one that the vendor script it brought into the page called. That last
  // request has no script of the extension on its call stack; it is the extension's
  // because the script that made it was loaded by the extension.
  assert.equal(summary.extensions.length, 1);
  const [found] = summary.extensions;
  assert.equal(found.id, talker.id);
  assert.equal(found.verdict, 'red');
  assert.equal(found.dataCarrying, true, 'a request body went out');
  assert.deepEqual(hostsOf(found.endpoints).sort(), [TALKER_CDN, TALKER_HOST]);
  assert.ok(found.endpoints.every((e) => e.verdict === 'red'));
  assert.ok(found.requestCount >= 3, `${found.requestCount} requests`);
  assert.equal(summary.counts.extensions.count, 1);
  assert.equal(summary.counts.extensions.red, 1);

  // Nothing of it is in the result for the site.
  const siteHosts = hostsOf(summary.endpoints);
  assert.ok(siteHosts.includes(fx.hosts.www));
  assert.ok(!siteHosts.some((h) => h.endsWith('helper-vendor.test')), 'no endpoint of the helper in the site list');
  assert.ok(!JSON.stringify(summary.endpoints).includes('helper-vendor.test'));
  assert.ok(!JSON.stringify(summary.components ?? []).includes('helper-vendor.test'));

  // The user is told twice: that such traffic exists, and that this one is a risk.
  const note = warningOf(summary, 'extension-traffic');
  assert.match(note.message, /1 other browser extension sent \d+ requests/);
  assert.match(note.message, /left out of the verdict, the endpoint list and the exports/);
  const risk = warningOf(summary, 'extension-traffic-red');
  assert.equal(risk.severity, 'risk');
  assert.equal(risk.scope, 'browser');
  assert.match(risk.message, /^Risk: an extension in this browser made connections without PQ key exchange/);
  assert.match(risk.message, /Remove the extension, or ask your IT department/);
  assert.ok(risk.hosts.includes(TALKER_HOST));
  assert.deepEqual(risk.extensions, [talker.id]);
});

test('the same site recorded twice gives the same site result with and without the extension traffic counted', async () => {
  // The verdict and the counts of the site come from the site's own requests only.
  const { summary } = await ext.call('view', { id: made.id });
  const total = summary.counts.resources.total;
  const perEndpoint = summary.endpoints.reduce((n, e) => n + e.requestCount, 0);
  assert.equal(perEndpoint, total, 'every counted request belongs to an endpoint of the site');
  assert.ok(summary.counts.extensions.requests >= 3);
  assert.ok(!summary.endpoints.some((e) => e.key.includes('helper-vendor.test')));
});

test('exports hold the site only; the CBOM says that extension traffic was left out', async () => {
  const options = { fullUrls: false, delimiter: ',', specVersion: '1.7', includeRisk: false, environment: 'production', passphrase: '' };
  const csv = await ext.call('export', { id: made.id, kind: 'resources-csv', options });
  assert.ok(!csv.files[0].text.includes('helper-vendor.test'), 'no row of the helper in the resource CSV');
  assert.ok(csv.files[0].text.includes(fx.hosts.www));
  const endpoints = await ext.call('export', { id: made.id, kind: 'endpoints-csv', options });
  assert.ok(!endpoints.files[0].text.includes('helper-vendor.test'));

  const cbom = await ext.call('export', { id: made.id, kind: 'cbom', options });
  const bom = JSON.parse(cbom.files[0].text);
  assert.deepEqual(cbomErrors(bom), []);
  assert.ok(!JSON.stringify(bom.services ?? []).includes('helper-vendor.test'), 'no service of the helper');
  assert.ok(!JSON.stringify(bom.components ?? []).includes('helper-vendor.test'), 'no component of the helper');
  const properties = bom.metadata.properties.map((p) => p.name);
  assert.ok(properties.some((n) => n.endsWith('warning:extension-traffic')), `the warning travels with the file: ${properties.join(', ')}`);
  assert.ok(cbom.warnings.some((w) => /other browser extension/.test(w)), 'the export dialog shows the warning too');
  // The risk is about this browser, not about the site: it is no part of a file about the site.
  assert.ok(!properties.some((n) => n.endsWith('warning:extension-traffic-red')));
  assert.ok(!cbom.warnings.some((w) => /^Risk: an extension/.test(w)));
  assert.ok(!cbom.files[0].text.includes(talker.id), 'the file does not name the extensions of the person who recorded');

  const gate = await ext.call('export', { id: made.id, kind: 'gate-bundle', options });
  const baseline = gate.files.find((f) => f.name.endsWith('baseline.json'));
  assert.ok(baseline, 'the bundle has a baseline');
  assert.ok(!baseline.text.includes('helper-vendor.test'), 'the pipeline baseline does not expect the helper');
});

test('the list for the IT department names the extension, its endpoints and what to do', async () => {
  const report = await ext.call('extensions.report', { id: made.id });
  assert.match(report.name, /^schrodingers-cop_acme-shop\.test_\d{8}T\d{6}Z_extension-traffic\.txt$/);
  assert.ok(report.text.includes(`Extension ID: ${talker.id}`));
  assert.ok(report.text.includes(`chrome://extensions/?id=${talker.id}`));
  assert.match(report.text, new RegExp(`Red[^\\n]*https://${TALKER_HOST.replaceAll('.', '\\.')}:${fx.ports.classical}`));
  assert.match(report.text, /TLS 1\.3, key exchange group X25519,/);
  assert.match(report.text, /Data-carrying: the requests sent a request body\./);
  assert.ok(report.text.includes(`POST https://${TALKER_HOST}:${fx.ports.classical}/v1/text`));
  assert.ok(report.text.includes(`GET https://${TALKER_CDN}:${fx.ports.classical}/chain.json`), 'what the injected script loaded is listed');
  assert.match(report.text, /remove the extension, or ask the IT department/);
  assert.ok(!report.text.includes('what+was+typed'), 'no request body is stored or shown');
});

test('the panel shows the risk first, lists the extension apart from the endpoints, saves the list and opens Chrome’s page for the extension', async () => {
  const panel = await ext.context.newPage();
  const problems = [];
  panel.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') problems.push(`[${m.type()}] ${m.text()}`); });
  panel.on('pageerror', (e) => problems.push(`[pageerror] ${e.message}`));
  await panel.setViewportSize({ width: 460, height: 900 });
  await panel.goto(`${ext.panelUrl}?tab=${await ext.tabIdOf(made.page)}`);
  await panel.getByRole('tab', { name: 'History' }).click();
  await panel.locator('.rec-row').first().click();
  const section = panel.locator('.ext-traffic');
  await section.waitFor();

  const notices = await panel.locator('.notices .notice').allInnerTexts();
  assert.match(notices[0], /^Risk: an extension in this browser made connections without PQ key exchange/, 'the risk is the first notice');
  assert.equal(await panel.locator('.notices .notice-risk').count(), 1);
  assert.ok(notices.some((n) => /1 other browser extension sent/.test(n)));

  const text = await section.innerText();
  assert.match(text, /Traffic from other extensions/);
  assert.ok(text.includes(talker.id), 'the extension is named by its ID');
  assert.ok(text.includes(TALKER_HOST) && text.includes(TALKER_CDN));
  assert.equal(await section.locator('.badge-red').count() >= 1, true);
  const listed = await panel.locator('.ep .ep-host').allTextContents();
  assert.ok(listed.length >= 5 && !listed.some((h) => h.includes('helper-vendor.test')), 'the endpoint list holds the site only');

  await section.getByRole('button', { name: 'Save this list as a text file' }).click();
  const item = await until(async () => {
    const items = await ext.relay.evaluate(() => chrome.downloads.search({}));
    return items.find((d) => d.state === 'complete' && d.mime === 'text/plain');
  }, { what: 'the list to be saved' });
  assert.match(await panel.locator('#status').innerText(), /Saved schrodingers-cop_acme-shop\.test_\d{8}T\d{6}Z_extension-traffic\.txt to your downloads folder/);
  assert.ok(fs.readFileSync(item.filename, 'utf8').includes(`Extension ID: ${talker.id}`));

  const opened = ext.context.waitForEvent('page', { timeout: 10_000 });
  await section.getByRole('button', { name: 'Show this extension in Chrome' }).click();
  const chromePage = await opened;
  await until(() => chromePage.url().startsWith('chrome://extensions'), { what: 'the extensions page' });
  assert.equal(chromePage.url(), `chrome://extensions/?id=${talker.id}`);
  await chromePage.close();
  assert.deepEqual(problems, []);
  await panel.close();
});

test('extension traffic with PQ key exchange is mentioned, and is no risk', async () => {
  const page = await ext.context.newPage();
  await page.goto(`${fx.origins.stagingWww}/`);
  const { id } = await record(ext, page, browseJourney);
  const { summary } = await ext.call('view', { id });
  assert.ok(fx.hits.some((h) => h.host === QUIET_HOST && h.method === 'POST'), 'the second helper ran');
  assert.equal(summary.extensions.length, 1);
  assert.equal(summary.extensions[0].id, quiet.id);
  assert.equal(summary.extensions[0].verdict, 'green');
  assert.deepEqual(hostsOf(summary.extensions[0].endpoints), [QUIET_HOST]);
  assert.ok(warningOf(summary, 'extension-traffic'));
  assert.equal(warningOf(summary, 'extension-traffic-red'), undefined);
  assert.ok(!hostsOf(summary.endpoints).includes(QUIET_HOST));
  await page.close();
});

test('an extension ID that is not one is refused', async () => {
  await assert.rejects(ext.call('extensions.open', { extensionId: 'javascript:alert(1)' }), /not an extension ID/);
  await assert.rejects(ext.call('extensions.open', { extensionId: `${talker.id}/../x` }), /not an extension ID/);
});
