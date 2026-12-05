// End-to-end tests of the side panel, driven the way a person would drive it
// (UI-01 to UI-08, LC-02 to LC-06, HIS-03, EXP-11, ACC-01, DIS-01, SEC-06).
// The panel page is opened in a tab with ?tab=<id>, which is how a test or a pop-out
// tells it which tab to record; in the side panel it uses the tab it sits beside.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startFixture } from '../helpers/fixture-site.mjs';
import { FIXTURE_TRUST, launchExtension, sleep, until } from '../helpers/browser.mjs';
import { record } from '../helpers/journeys.mjs';
import { cbomErrors } from '../helpers/cbom-schema.mjs';
import { lowContrast as measureContrast } from '../helpers/contrast.mjs';

let fx;
let ext;
let page;
let panel;
let downloads;
const problems = [];
const TABS = ['Record', 'History', 'Compare', 'Settings'];

before(async () => {
  fx = await startFixture();
  downloads = fs.mkdtempSync(path.join(os.tmpdir(), 'scc-downloads-'));
  ext = await launchExtension({ args: fx.browserArgs, downloadsPath: downloads });
  page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/`);
  panel = await ext.context.newPage();
  await panel.setViewportSize({ width: 460, height: 900 });
  panel.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') problems.push(`[${m.type()}] ${m.text()}`); });
  panel.on('pageerror', (e) => problems.push(`[pageerror] ${e.message}`));
  await panel.goto(`${ext.panelUrl}?tab=${await ext.tabIdOf(page)}`);
});

after(async () => {
  await ext?.close();
  await fx?.close();
  if (downloads) fs.rmSync(downloads, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

const endpointRow = (host) => panel.locator('.ep', { has: panel.locator('.ep-head', { hasText: host }) });
const visibleHosts = () => panel.locator('.ep:visible .ep-host').allTextContents();

/** The table of states as numbers, one row per state. A dash (a state that does not apply to the column) counts as zero. */
function bucketNumbers() {
  return panel.locator('table.buckets').evaluate((table) => {
    const number = (cell) => (cell.classList.contains('none') ? 0 : Number(cell.textContent));
    const rows = [...table.querySelectorAll('tbody tr')];
    return {
      states: rows.map((row) => row.dataset.state),
      labels: rows.map((row) => row.cells[0].textContent.trim()),
      endpoints: rows.map((row) => number(row.cells[1])),
      requests: rows.map((row) => number(row.cells[2])),
      totalEndpoints: Number(table.querySelector('[data-total="endpoints"]').textContent),
      totalRequests: Number(table.querySelector('[data-total="requests"]').textContent),
    };
  });
}

/** Controls a keyboard or screen reader user would meet without a name. */
function unnamedControls() {
  return panel.evaluate(() => {
    const out = [];
    for (const el of document.querySelectorAll('button, a[href], input, select, textarea, summary, [role="tab"]')) {
      if (!el.checkVisibility?.() || el.type === 'hidden' || el.type === 'file') continue;
      const labelled = el.getAttribute('aria-labelledby')?.split(/\s+/).map((id) => document.getElementById(id)?.textContent ?? '').join(' ').trim();
      const name = el.getAttribute('aria-label') || labelled || [...(el.labels ?? [])].map((l) => l.textContent).join(' ').trim() || el.textContent.trim() || el.title || el.placeholder;
      if (!name) out.push(`${el.tagName.toLowerCase()}${el.name ? `[name=${el.name}]` : ''}${el.className ? `.${String(el.className).replace(/\s+/g, '.')}` : ''}`);
    }
    return out;
  });
}

/** Visible text below the contrast WCAG 2.2 AA asks for, in the panel. */
function lowContrast() {
  return measureContrast(panel);
}

/** Open every tab, unfold what it holds, and collect low-contrast text. */
async function contrastProblems(scheme) {
  await panel.emulateMedia({ colorScheme: scheme });
  const found = [];
  let checked = 0;
  for (const name of TABS) {
    await panel.getByRole('tab', { name }).click();
    await panel.getByRole('tabpanel', { name }).waitFor();
    // Everything that can be unfolded is unfolded: endpoints, resources, editors.
    for (let pass = 0; pass < 3; pass++) {
      await panel.evaluate(() => { for (const d of document.querySelectorAll('details:not([open])')) d.open = true; });
      await sleep(250);
    }
    const [low, n] = await lowContrast();
    checked += n;
    found.push(...low.map((line) => `${scheme}, ${name}: ${line}`));
  }
  return { found, checked };
}

test('first run: the notice explains the debugger permission, and nothing can start before it is confirmed (LC-03, DIS-01)', async () => {
  await panel.waitForSelector('.first-run');
  const text = (await panel.locator('.first-run').innerText()).toLowerCase();
  for (const phrase of ['debugger permission', 'started debugging the browser', 'reloads the tab', 'request and response bodies', 'cookie values', 'on this device only', 'no telemetry', 'entitled', 'confidential']) {
    assert.ok(text.includes(phrase), `the notice mentions "${phrase}"`);
  }
  assert.equal(await panel.getByRole('button', { name: 'Start recording this tab' }).count(), 0);
  const confirm = panel.getByRole('button', { name: 'Confirm and enable recording' });
  assert.equal(await confirm.isDisabled(), true);
  await panel.getByLabel('Check address').fill(`${fx.origins.check}/cdn-cgi/trace`);
  await panel.getByLabel(/I have read this/).check();
  await confirm.click();
  await panel.waitForSelector('.idle');
  assert.deepEqual(await unnamedControls(), []);
  // The tests below read the details of a recording; summary-first.test.mjs covers the summary.
  await ext.call('settings.set', { patch: { alwaysShowDetails: true, ...FIXTURE_TRUST } });
});

test('off state: one explicit start action, no recording indicator (LC-01, LC-02)', async () => {
  assert.equal(await panel.locator('.recording-bar').isHidden(), true);
  assert.equal(await panel.getByRole('button', { name: 'Start recording this tab' }).count(), 1);
  const idle = await panel.locator('.idle').innerText();
  assert.match(idle, /Recording is off\. No debugger is attached/);
  assert.match(idle, /Its domain becomes the target domain/);
  assert.equal((await ext.call('state')).active, null);
});

test('the panel does not repeat the name and the icon that Chrome shows above it', async () => {
  // One heading for screen readers, nothing on screen: Chrome draws the name and the icon.
  assert.equal(await panel.locator('h1').count(), 1);
  const box = await panel.locator('h1').boundingBox();
  assert.ok(box.width <= 1 && box.height <= 1, 'the heading takes no room on screen');
  assert.equal(await panel.locator('header img, header svg.logo, header .brand').count(), 0);
  const visible = await panel.locator('header').innerText();
  assert.ok(!/Schr\u00f6dinger/.test(visible.replace(/\s+/g, ' ').replace('Schr\u00f6dinger\u2019s Cop', '')), 'the name is not shown a second time');
  assert.equal(await panel.title(), 'Schr\u00f6dinger\u2019s Cop');
});

test('before a recording the panel says in four steps that the site has to be used to be checked', async () => {
  assert.equal(await panel.getByRole('heading', { name: 'How to record a site' }).count(), 1);
  const steps = await panel.locator('ol.how li').allInnerTexts();
  assert.equal(steps.length, 4);
  assert.match(steps[0], /^Open the site/);
  assert.match(steps[1], /^Start the recording/);
  assert.match(steps[2], /^Use the site\. Only what you open and use while the recording runs is checked/);
  assert.match(steps[2], /A page you do not open is not checked/);
  assert.match(steps[3], /^Stop/);
});

test('start: the indicator shows the domain and the elapsed time, and results fill in live (LC-05, UI-01, UI-04)', async () => {
  await panel.getByRole('button', { name: 'Start recording this tab' }).click();
  const bar = panel.locator('.recording-bar');
  await bar.waitFor({ state: 'visible' });
  assert.match(await bar.innerText(), /acme-shop\.test/);
  const timer = panel.getByRole('timer');
  const t1 = await timer.innerText();
  await sleep(1300);
  assert.notEqual(await timer.innerText(), t1, 'the elapsed time runs');

  await until(async () => (await panel.locator('.ep').count()) >= 9, { what: 'endpoints in the list' });
  await sleep(1200);
  // The page verdict leads (work package 3); the verdict of the endpoints follows it.
  assert.equal(await panel.locator('.headline').innerText(), 'Red: Broken chain');
  assert.match(await panel.locator('.page-headline').innerText(), /^Weakest link: \S+ (runs code in the page|receives page data)/);
  assert.match(await panel.locator('.endpoint-verdict').innerText(), /^Endpoints Red: \d+ endpoints without PQ key exchange$/);
  assert.equal((await panel.locator('.target strong').innerText()).trim(), 'acme-shop.test');
  // Every state has its row, also the empty ones, and each column adds up to its total.
  const buckets = await bucketNumbers();
  assert.deepEqual(buckets.states, ['red', 'inconsistent', 'intercepted', 'not-observed', 'unknown', 'green', 'not-network']);
  assert.deepEqual(buckets.labels, ['Red', 'Inconsistent', 'Intercepted', 'Not observed', 'Unknown', 'Green', 'Not a network request']);
  const add = (numbers) => numbers.reduce((a, b) => a + b, 0);
  assert.equal(add(buckets.endpoints), buckets.totalEndpoints, 'the endpoint states add up to the endpoint total');
  assert.equal(add(buckets.requests), buckets.totalRequests, 'the request states add up to the request total');
  assert.equal(buckets.totalEndpoints, await panel.locator('.ep').count(), 'the endpoint total is the number of rows in the list');
  assert.ok(buckets.totalRequests > buckets.totalEndpoints);
  // Endpoints by role, each counted once, in place of the old count of red data-carrying ones.
  const byRole = await panel.locator('.counts [data-counts]').evaluateAll((els) => Object.fromEntries(els.map((el) => [el.dataset.counts, el.textContent])));
  assert.match(byRole.roles, /^Endpoints by role [0-9]+ runs? code, [0-9]+ receives? data, [0-9]+ framed, [0-9]+ passive$/);
  assert.match(byRole['red-roles'], /^Red endpoints by role [0-9]+ runs? code, [0-9]+ receives? data, [0-9]+ framed, [0-9]+ passive$/);
  const numbers = (text) => (text.match(/[0-9]+/g) ?? []).map(Number).reduce((a, b) => a + b, 0);
  assert.equal(numbers(byRole.roles), buckets.totalEndpoints, 'the roles add up to the endpoint total');
  assert.ok(!(await panel.locator('.counts').innerText()).includes('data-carrying'));
  assert.match(await panel.locator('.evidence-quality').innerText(), /^Evidence quality\s+Clean/);

  // While it records, the panel says it is analysing, how many endpoints it found and what to do.
  const live = panel.locator('.live-card');
  assert.match(await live.innerText(), /Analysing/i);
  assert.equal(await live.locator('.live-title').innerText(), 'acme-shop.test');
  assert.match(await live.innerText(), /Only what you open is checked/);
  assert.equal(Number(await live.locator('.live-num').innerText()), buckets.totalEndpoints, 'the live count is the number of endpoints');
  assert.equal(await live.locator('.live-stats div', { hasText: 'Pages' }).locator('dd').innerText(), '1');

  // Live update with no interaction in the panel.
  const requestTotal = panel.locator('table.buckets [data-total="requests"]');
  const requestsBefore = await requestTotal.innerText();
  await page.click('#offers');
  await page.waitForSelector('#offers-out li');
  await until(async () => (await requestTotal.innerText()) !== requestsBefore, { what: 'the request count to change by itself' });

  // A new page adds to the count, and endpoints first seen there are named.
  await page.click('#nav-products');
  await page.waitForSelector('#add');
  await until(async () => (await live.locator('.live-stats div', { hasText: 'Pages' }).locator('dd').innerText()) === '2', { what: 'the page count to follow the navigation' });
});

test('an unknown endpoint says on its row why it is unknown, and the legend explains every state', async () => {
  const rows = panel.locator('.ep', { has: panel.locator('.badge-unknown') });
  const n = await rows.count();
  assert.ok(n >= 1, 'the fixture has endpoints without evidence');
  const reasons = await panel.locator('.ep .ep-why').allInnerTexts();
  assert.equal(reasons.length, n, 'every unknown row carries its reason');
  for (const reason of reasons) assert.match(reason, /^Why unknown: \S/);
  assert.ok(reasons.some((r) => /WebSocket, for which Chrome reports no TLS details/.test(r)), reasons.join(' | '));
  assert.equal(await panel.locator('.ep:not(:has(.badge-unknown)) .ep-why').count(), 0, 'red and green rows carry none');

  const legend = panel.locator('details', { has: panel.locator('summary', { hasText: 'What the states mean' }) });
  assert.equal(await legend.count(), 1);
  await legend.locator('summary').click();
  const text = await legend.innerText();
  for (const word of ['Red', 'Inconsistent', 'Intercepted', 'Not observed', 'Unknown', 'Green']) assert.ok(text.includes(word), `the legend explains ${word}`);
  assert.match(text, /Only Red and Inconsistent count as red, and only Green counts as green/);
  await legend.locator('summary').click();
});

test('endpoints are listed reds first, and a verdict is text, icon and colour (UI-02, UI-06, UI-08)', async () => {
  const classes = await panel.locator('.ep-head .badge').evaluateAll((els) => els.map((el) => [...el.classList].find((c) => c.startsWith('badge-'))));
  const rank = { 'badge-red': 0, 'badge-unknown': 1, 'badge-green': 2 };
  assert.deepEqual(classes.map((c) => rank[c]), classes.map((c) => rank[c]).sort((a, b) => a - b));
  assert.ok(classes.includes('badge-red') && classes.includes('badge-green') && classes.includes('badge-unknown'));
  const badges = await panel.locator('.ep-head .badge').evaluateAll((els) => els.map((el) => ({ text: el.textContent.trim(), icon: Boolean(el.querySelector('svg')), colour: getComputedStyle(el).color })));
  for (const b of badges) {
    assert.ok(['Red', 'Unknown', 'Green'].includes(b.text), `badge text ${b.text}`);
    assert.ok(b.icon, 'badge has an icon');
  }
  assert.equal(new Set(badges.map((b) => b.colour)).size, 3, 'the three verdicts differ in colour');
  const shapes = await panel.locator('.ep-head .badge svg').evaluateAll((els) => [...new Set(els.map((el) => el.innerHTML))]);
  assert.equal(shapes.length, 3, 'the three verdict icons differ in shape, not only in colour');
  // The red endpoint that received data is first. It shows its roles and its data tier.
  assert.match(await panel.locator('.ep-head').first().innerText(), /google-analytics/);
  assert.deepEqual(await panel.locator('.ep-head').first().locator('.tag-role').allInnerTexts(), ['Runs code', 'Receives data']);
  assert.equal(await panel.locator('.ep-head').first().locator('.tag-tier').innerText(), 'Data: medium');
  assert.equal(await panel.locator('.ep-head', { hasText: 'Data-carrying' }).count(), 0, 'the chip the roles replaced is gone');
  assert.equal(await panel.locator('.ep:not(:has(.ep-head .tag-role))').count(), 0, 'every endpoint shows at least one role');
});

test('expanding an endpoint shows the rule, the observed values, the component chain and the TLS evidence (UI-03, CLS-02)', async () => {
  const row = endpointRow('google-analytics');
  await row.locator('.ep-head').click();
  assert.equal(await row.locator('.ep-head').getAttribute('aria-expanded'), 'true');
  await row.locator('.resources').waitFor();
  const text = await row.locator('.ep-body').innerText();
  for (const expected of ['R-KEX-CLASSICAL', 'X25519', 'TLS 1.3', 'Google Analytics', 'Google', 'Third party', 'Fixture Issuing CA B']) {
    assert.ok(text.includes(expected), `the expanded endpoint shows ${expected}`);
  }
  assert.match(text, /Classical key exchange/i, 'the flag is spelled out');
  await row.locator('.res summary').first().click();
  const chain = await row.locator('.chain').first().innerText();
  assert.match(chain, /Google Tag Manager/);
  assert.match(chain, /acme-shop\.test/);

  // A green endpoint is labelled "PQ key exchange observed".
  const green = endpointRow('www.acme-shop.test');
  await green.locator('.ep-head').click();
  await green.locator('.resources').waitFor();
  const greenText = await green.locator('.ep-body').innerText();
  assert.match(greenText, /PQ key exchange observed/);
  assert.match(greenText, /X25519MLKEM768/);
  assert.match(greenText, /R-PQ-KEX/);
  await green.locator('.ep-head').click();
  assert.equal(await green.locator('.ep-head').getAttribute('aria-expanded'), 'false');
  await row.locator('.ep-head').click();
});

test('filters by verdict, party, category, component and text (UI-05)', async () => {
  const filters = panel.getByRole('form', { name: 'Filter endpoints' });
  const all = (await visibleHosts()).length;
  await filters.getByLabel(/^Red \(\d+\)$/).uncheck();
  assert.equal(await panel.locator('.ep:visible .badge-red').count(), 0);
  assert.ok((await visibleHosts()).length < all);
  await filters.getByLabel(/^Red \(\d+\)$/).check();

  await filters.getByLabel('Party').selectOption('first');
  const first = await visibleHosts();
  assert.ok(first.length >= 2 && first.every((h) => h.includes('acme-shop.test')), first.join(', '));
  await filters.getByLabel('Party').selectOption('');

  await filters.getByLabel('Category').selectOption('analytics');
  assert.deepEqual((await visibleHosts()).map((h) => h.replace(/:\d+$/, '').trim()), ['www.google-analytics.com']);
  await filters.getByLabel('Category').selectOption('');

  await filters.getByLabel('Component').selectOption({ label: 'Google Tag Manager (Google)' });
  const viaGtm = await visibleHosts();
  assert.ok(viaGtm.some((h) => h.includes('google-analytics')), viaGtm.join(', '));
  assert.ok(viaGtm.length < all);
  await filters.getByLabel('Component').selectOption('');

  await filters.getByLabel('Search').fill('fastcdn');
  assert.deepEqual((await visibleHosts()).map((h) => h.replace(/:\d+$/, '').trim()), ['static.fastcdn.test']);
  await filters.getByLabel('Search').fill('');
  assert.equal((await visibleHosts()).length, all);
});

test('a label is shown as text, never run as markup, and never changes the verdict (SEC-06, ATT-06)', async () => {
  const row = endpointRow('static.fastcdn.test');
  await row.locator('.ep-head').click();
  await row.locator('.resources').waitFor();
  assert.match(await row.locator('.ep-head').innerText(), /unattributed/i);
  const hostile = '<img src=x onerror="window.__sccXss=1">Fast CDN';
  await row.locator('summary', { hasText: 'Label this endpoint' }).click();
  await row.getByLabel('Vendor').fill(hostile);
  await row.getByLabel('Contact').fill('security@fastcdn.test');
  await row.getByRole('button', { name: 'Save label' }).click();
  await until(async () => (await row.locator('.ep-head').innerText()).includes('Fast CDN'), { what: 'the label on the row' });
  assert.ok((await row.locator('.ep-head').innerText()).includes('<img src=x'), 'the markup is shown as text');
  assert.equal(await panel.locator('img[src="x"]').count(), 0);
  assert.equal(await panel.evaluate(() => window.__sccXss), undefined);
  assert.equal(await row.locator('.ep-head .badge-red').count(), 1);

  await row.getByRole('button', { name: 'Show contact pack' }).click();
  await row.locator('.pack').waitFor();
  const pack = await row.locator('.pack').inputValue();
  assert.match(pack, /X25519MLKEM768/);
  assert.match(pack, /R-KEX-CLASSICAL/);
  if (!(await row.getByRole('button', { name: 'Remove label' }).isVisible())) await row.locator('summary', { hasText: 'Your label for this endpoint' }).click();
  await row.getByRole('button', { name: 'Remove label' }).click();
  await until(async () => /unattributed/i.test(await row.locator('.ep-head').innerText()), { what: 'the label to go' });
});

test('stop: the indicator goes, the stop reason is shown (LC-06, LC-08)', async () => {
  await panel.getByRole('button', { name: 'Stop', exact: true }).click();
  await panel.locator('.recording-bar').waitFor({ state: 'hidden' });
  await panel.locator('.stop-reason').waitFor();
  assert.match(await panel.locator('.stop-reason').innerText(), /Stop reason\s+user/);
  assert.match(await panel.locator('.coverage').innerText(), /Coverage\s+\d+ pages? opened, \d+ journey steps?\. Only what was opened and used during the recording is checked/);
  assert.equal((await ext.call('state')).active, null);
  assert.equal(await panel.getByRole('button', { name: 'Start recording this tab' }).count(), 1, 'a new recording can be started');
  // With a result on screen the steps fold away, so that the result is near the top.
  const how = panel.locator('details', { has: panel.locator('summary', { hasText: 'How to record a site' }) });
  assert.equal(await how.count(), 1);
  assert.equal(await how.evaluate((el) => el.open), false);
  assert.equal(await how.locator('ol.how li').count(), 4);
});

test('export: choose the format and save, with no preview needed; the file is named by domain and local start time (EXP-10, EXP-11)', async () => {
  await panel.getByRole('button', { name: 'More export formats\u2026' }).click();
  const dialog = panel.locator('dialog[open]');
  await dialog.waitFor();
  assert.deepEqual(await unnamedControls(), []);
  const save = dialog.getByRole('button', { name: 'Save', exact: true });
  const summary = dialog.locator('.export-summary');
  assert.equal(await save.isDisabled(), false, 'saving needs no preview');
  assert.equal(await dialog.getByLabel('Include full URLs with query strings').isDisabled(), true, 'this recording holds no full URLs');

  // What will be written, its warnings and its limits are shown without asking.
  await summary.locator('.export-file').waitFor();
  assert.match(await summary.locator('.export-file').innerText(), /^Save writes acme-shop\.test_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}_cbom\.cdx\.json \([\d.,]+ [kKMB]+\) to your downloads folder\.$/);
  assert.match(await summary.innerText(), /One client, one network path, one moment/);
  assert.equal(await dialog.locator('.preview-text').count(), 0, 'no preview is shown unless it is asked for');
  await save.click();

  // Under automation the browser stores the file under a generated name; the name the
  // panel asked for is the one it announces.
  const item = await until(async () => {
    const items = await ext.relay.evaluate(() => chrome.downloads.search({}));
    return items.find((d) => d.state === 'complete' && d.byExtensionId === ext.extensionId && d.mime === 'application/json');
  }, { what: 'the download to complete' });
  assert.match(await panel.locator('#status').innerText(), /Saved acme-shop\.test_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}_cbom\.cdx\.json to your downloads folder/);
  const saved = JSON.parse(fs.readFileSync(item.filename, 'utf8'));
  assert.deepEqual(cbomErrors(saved), []);

  await dialog.waitFor({ state: 'hidden' });

  // The preview is there for whoever wants to look first (EXP-11), and it follows the options.
  await panel.getByRole('button', { name: 'More export formats\u2026' }).click();
  await dialog.waitFor();
  const preview = dialog.getByRole('button', { name: 'Preview', exact: true });
  assert.equal(await preview.getAttribute('aria-expanded'), 'false');
  await preview.click();
  await dialog.locator('.preview-text').waitFor();
  const shown = await dialog.locator('.preview-text').innerText();
  assert.match(shown, /"bomFormat": "CycloneDX"/);
  assert.match(shown, /"specVersion": "1\.7"/);
  const hide = dialog.getByRole('button', { name: 'Hide preview' });
  assert.equal(await hide.getAttribute('aria-expanded'), 'true');

  // The CSV kinds offer the delimiter; a changed option changes what Save writes.
  await dialog.getByLabel('Format', { exact: true }).selectOption('resources-csv');
  assert.equal(await dialog.getByLabel('Delimiter').isVisible(), true);
  await until(async () => /_resources\.csv/.test(await summary.innerText()), { what: 'the summary to name the CSV file' });
  await dialog.getByLabel('Delimiter').selectOption(';');
  await until(async () => (await dialog.locator('.preview-text').innerText()).split('\n')[0].includes(';'), { what: 'the preview to follow the delimiter' });
  assert.ok(!(await dialog.locator('.preview-text').innerText()).includes('secret-token-123'));
  assert.equal(await save.isDisabled(), false);
  await hide.click();
  assert.equal(await dialog.locator('.preview-text').count(), 0);

  // Saving right after a change writes the file for the options on screen, not an older one.
  await dialog.getByLabel('Format', { exact: true }).selectOption('endpoints-csv');
  await save.click();
  const csvItem = await until(async () => {
    const items = await ext.relay.evaluate(() => chrome.downloads.search({}));
    return items.find((d) => d.state === 'complete' && d.byExtensionId === ext.extensionId && d.mime === 'text/csv');
  }, { what: 'the CSV download to complete' });
  assert.match(await panel.locator('#status').innerText(), /Saved acme-shop\.test_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}_endpoints\.csv to your downloads folder/);
  const csv = fs.readFileSync(csvItem.filename, 'utf8');
  assert.ok(csv.split('\n')[0].includes(';'), 'the delimiter chosen before the format change is used');
  assert.ok(csv.includes('www.acme-shop.test'));
  await dialog.waitFor({ state: 'hidden' });
});

test('history lists recordings by domain, newest first, with storage used; name and notes can be set (HIS-03 to HIS-06)', async () => {
  // A second recording, with one more third-party script, for the comparison below.
  fx.variant.production.extraScript = true;
  try {
    await page.goto(`${fx.origins.www}/`);
    await record(ext, page, null);
  } finally {
    fx.variant.production.extraScript = false;
  }
  await panel.getByRole('tab', { name: 'History' }).click();
  await panel.locator('.recordings').waitFor();
  assert.deepEqual(await panel.locator('.domain').allTextContents(), ['acme-shop.test']);
  assert.equal(await panel.locator('.rec-row').count(), 2);
  assert.match(await panel.locator('.storage').innerText(), /\d/);
  const times = await panel.locator('.rec-row time').evaluateAll((els) => els.map((el) => el.getAttribute('datetime')));
  assert.deepEqual(times, [...times].sort().reverse(), 'newest first');
  for (const t of times) assert.match(t, /[+-]\d\d:\d\d$/, 'ISO 8601 with UTC offset');

  await panel.locator('.rec-row').last().click();
  await panel.locator('.results .headline').waitFor();
  await panel.getByRole('button', { name: 'Name and notes…' }).click();
  const dialog = panel.locator('dialog[open]');
  await dialog.getByLabel('Name').fill('Shop, first pass');
  await dialog.getByLabel('Notes').fill('Recorded on the fixture.');
  await dialog.getByRole('button', { name: 'Save' }).click();
  await panel.locator('.rec-name').waitFor();
  assert.equal(await panel.locator('.rec-name').innerText(), 'Shop, first pass');
  await panel.getByRole('button', { name: /All recordings/ }).click();
  await panel.locator('.recordings').waitFor();
  assert.match(await panel.locator('.rec-row').last().innerText(), /Shop, first pass/);
  assert.deepEqual(await unnamedControls(), []);
});

test('a recording made with an earlier schema is shown with the current model, and the panel says so (improvement brief, section 2)', async () => {
  // Turn the newest stored recording into what an earlier build left behind: no schema
  // number and none of the facts schema 2 added. Its stored verdict and counts stay.
  const newest = (await ext.call('list'))[0];
  const toList = async () => {
    await panel.getByRole('tab', { name: 'History' }).click();
    const back = panel.getByRole('button', { name: /All recordings/ });
    if (await back.isVisible()) await back.click();
    await panel.locator('.recordings').waitFor();
  };
  const original = await ext.relay.evaluate(async (id) => {
    const store = await import('/shared/storage.js');
    const meta = await store.getMeta(id);
    const { schema, capture, evidenceQuality, ...old } = meta;
    await store.putMeta(old);
    return meta;
  }, newest.id);
  try {
    assert.equal((await ext.call('list'))[0].schema, 1, 'a recording without a number is schema 1');
    await toList();
    await panel.locator('.rec-row').first().click();
    await panel.locator('.results .headline').waitFor();
    const notices = await panel.locator('.notice').allInnerTexts();
    const note = notices.find((text) => /made with schema 1/.test(text));
    assert.ok(note, `the panel says which schema the recording has: ${notices.join(' | ')}`);
    const e = original.counts.endpoints;
    assert.ok(note.includes(`As recorded: Red, with ${e.red} red, ${e.unknown} unknown and ${e.green} green of ${e.total} endpoints.`), note);
    assert.match(note, /shown with the current model/);
    assert.match(note, /Nothing stored was changed/);
    assert.match(note, /That schema did not capture roles, data tiers or integrity attributes/);
    // No role is derived for it: every endpoint says so, and the chip that schema had is back.
    const heads = await panel.locator('.results .ep-head').allInnerTexts();
    assert.ok(heads.length >= 9 && heads.every((head) => head.includes('Role not recorded')), heads.join(' | '));
    assert.equal(await panel.locator('.results .ep-head .tag-role').count(), 0);
    assert.ok(heads.some((head) => head.includes('Data-carrying')));
    assert.match(await panel.locator('.results .counts').innerText(), /[0-9]+ red data-carrying/);

    // The states follow from the stored evidence, so the table adds up for it as well.
    const buckets = await bucketNumbers();
    const add = (numbers) => numbers.reduce((a, b) => a + b, 0);
    assert.equal(add(buckets.endpoints), buckets.totalEndpoints);
    assert.equal(add(buckets.requests), buckets.totalRequests);
    assert.equal(buckets.totalRequests, original.counts.resources.total, 'the request total is the one it was recorded with');

    // What schema 1 did not capture is named as such, not filled in.
    const about = panel.locator('details', { has: panel.locator('summary', { hasText: 'Versions and limits' }) });
    await about.locator('summary').click();
    const text = (await about.innerText()).replace(/\s+/g, ' ');
    assert.match(text, /Schema 1 /);
    assert.match(text, /Cache while recording not recorded/);
    await about.locator('summary').click();
  } finally {
    await ext.relay.evaluate(async (meta) => { await (await import('/shared/storage.js')).putMeta(meta); }, original);
    // Open the other recording, so that the worker drops its copy of the changed one.
    await toList();
    await panel.locator('.rec-row').last().click();
    await panel.locator('.results .headline').waitFor();
    await toList();
  }
  assert.equal((await ext.call('list'))[0].schema, 4, 'the stored recording is as it was');
});

test('compare: exactly the endpoint that differs is reported (CMP-01, CMP-02)', async () => {
  await panel.getByRole('tab', { name: 'Compare' }).click();
  await panel.locator('.compare').waitFor();
  assert.deepEqual(await unnamedControls(), []);
  await panel.getByRole('button', { name: 'Compare', exact: true }).click();
  await panel.locator('.compare-out .summary-line').waitFor();
  const out = await panel.locator('.compare-out').innerText();
  assert.match(out, /widgets\.newvendor\.test/);
  assert.match(await panel.locator('.compare-out .summary-line').innerText(), /1 added/);
  assert.match(await panel.locator('.compare-out .summary-line').innerText(), /0 removed/);
  assert.equal(await panel.getByRole('button', { name: 'Export comparison as CSV' }).count(), 1);
  assert.equal(await panel.getByRole('button', { name: 'Export comparison as JSON' }).count(), 1);
});

test('settings are kept, and the about section states what green means (HIS-07, REL-02, UI-08)', async () => {
  await panel.getByRole('tab', { name: 'Settings' }).click();
  await panel.locator('.settings').waitFor();
  assert.deepEqual(await unnamedControls(), []);
  const retention = panel.getByLabel('Delete recordings after this many days');
  assert.equal(await retention.inputValue(), '90', 'the default retention is 90 days');
  await retention.fill('30');
  await retention.blur();
  await until(async () => (await ext.call('state')).settings.retentionDays === 30, { what: 'the setting to be stored' });
  // The cache is off while recording unless the user says otherwise.
  const cache = panel.getByLabel('Disable cache while recording');
  assert.equal(await cache.isChecked(), true, 'on by default');
  assert.equal((await ext.call('state')).settings.disableCacheWhileRecording, true);
  await cache.uncheck();
  await until(async () => (await ext.call('state')).settings.disableCacheWhileRecording === false, { what: 'the cache setting to be stored' });
  await cache.check();
  await until(async () => (await ext.call('state')).settings.disableCacheWhileRecording === true, { what: 'the cache setting to be switched back on' });
  const text = await panel.locator('.settings').innerText();
  assert.match(text, /Green means “PQ key exchange observed”/);
  for (const label of ['Rule set', 'Catalogue', 'PQ allowlist', 'Extension']) assert.ok(text.includes(label), `about lists the ${label} version`);
  assert.match(text, /X25519MLKEM768/);
});

test('keyboard: the tabs move with the arrow keys and every tab panel is reachable (ACC-01)', async () => {
  await panel.getByRole('tab', { name: 'Record' }).focus();
  const selected = () => panel.evaluate(() => [document.activeElement?.textContent.trim(), document.activeElement?.getAttribute('aria-selected')]);
  for (const name of ['History', 'Compare', 'Settings', 'Record']) {
    await panel.keyboard.press('ArrowRight');
    assert.deepEqual(await selected(), [name, 'true']);
  }
  await panel.keyboard.press('ArrowLeft');
  assert.deepEqual(await selected(), ['Settings', 'true']);
  await panel.keyboard.press('Home');
  assert.deepEqual(await selected(), ['Record', 'true']);
  const tabs = await panel.getByRole('tab').evaluateAll((els) => els.map((el) => ({ name: el.textContent.trim(), controls: el.getAttribute('aria-controls'), tabindex: el.tabIndex })));
  assert.deepEqual(tabs.map((t) => t.name), TABS);
  assert.deepEqual(tabs.map((t) => t.tabindex), [0, -1, -1, -1], 'one tab stop for the tab list');
  assert.ok(await panel.getByRole('tabpanel').count() >= 1);
  // The start button is reachable and operable from the keyboard alone.
  await panel.getByRole('button', { name: 'Start recording this tab' }).focus();
  assert.equal(await panel.evaluate(() => getComputedStyle(document.activeElement).outlineStyle !== 'none' || document.activeElement.matches(':focus-visible')), true, 'focus is visible');
  assert.ok(await panel.locator('#status[aria-live]').count(), 'status messages go to a live region');
});

test('the phrase "quantum safe" appears nowhere in the panel (UI-08)', async () => {
  for (const name of TABS) {
    await panel.getByRole('tab', { name }).click();
    await sleep(250);
    const text = (await panel.locator('body').innerText()).toLowerCase();
    assert.ok(!/quantum[\s-]?safe|quantum[\s-]?proof|quantum[\s-]?secure/.test(text), `tab ${name}`);
  }
});

test('text contrast meets WCAG 2.2 AA on every tab, in the light and the dark scheme (ACC-01)', async () => {
  // The measurement itself first: grey on white has to be reported.
  await panel.evaluate(() => {
    const probe = document.createElement('p');
    probe.id = 'contrast-probe';
    probe.textContent = 'contrast probe';
    probe.style.color = '#999999';
    probe.style.backgroundColor = '#ffffff';
    document.body.append(probe);
  });
  const [reported] = await lowContrast();
  assert.equal(reported.filter((line) => line.includes('contrast probe')).length, 1, 'the check finds text at 2.85:1');
  await panel.evaluate(() => document.getElementById('contrast-probe').remove());

  for (const scheme of ['light', 'dark']) {
    const { found, checked } = await contrastProblems(scheme);
    assert.ok(checked > 150, `${scheme}: ${checked} pieces of text measured`);
    assert.deepEqual(found, []);
  }
  await panel.emulateMedia({ colorScheme: 'light' });
});

test('the panel works in dark mode and logged no error or warning', async () => {
  await panel.emulateMedia({ colorScheme: 'dark' });
  await panel.getByRole('tab', { name: 'History' }).click();
  await panel.locator('.recordings').waitFor();
  const colours = await panel.evaluate(() => [getComputedStyle(document.body).backgroundColor, getComputedStyle(document.body).color]);
  assert.notEqual(colours[0], colours[1]);
  assert.notEqual(colours[0], 'rgb(255, 255, 255)', 'the background follows the dark scheme');
  await panel.emulateMedia({ colorScheme: 'light' });
  assert.deepEqual(problems, []);
});

test('delete all data: after a confirmation the panel is back at the first-run notice (HIS-06, PRV-04)', async () => {
  await panel.getByRole('tab', { name: 'Settings' }).click();
  await panel.getByRole('button', { name: 'Delete all data' }).click();
  const dialog = panel.locator('dialog[open]');
  await dialog.waitFor();
  assert.match(await dialog.innerText(), /cannot be undone/i);
  await dialog.getByRole('button', { name: 'Delete all data' }).click();
  await until(async () => (await ext.call('state')).consent === null, { what: 'the data to be deleted' });
  assert.deepEqual(await ext.call('list'), []);

  await panel.getByRole('tab', { name: 'History' }).click();
  await panel.getByText('No recording is stored.').waitFor();
  await panel.getByRole('tab', { name: 'Record' }).click();
  await panel.waitForSelector('.first-run');
  assert.equal(await panel.getByRole('button', { name: 'Start recording this tab' }).count(), 0);
  assert.deepEqual(problems, []);
});
