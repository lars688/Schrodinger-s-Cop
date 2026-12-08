// End-to-end tests of the summary-first panel: while recording only the live count shows;
// after Stop the outcome, the red endpoint count and the CSP count lead, with CBOM and
// SBOM one click away. The details and the recording file are folded away until asked for.
// A dial shows the endpoints by state, and the counts under it open the list.
// WCAG 2.2 AA: contrast in both schemes, reflow at 320 px, 24 px targets, keyboard.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startFixture } from '../helpers/fixture-site.mjs';
import { launchExtension, sleep, until } from '../helpers/browser.mjs';
import { lowContrast } from '../helpers/contrast.mjs';
import { cbomErrors } from '../helpers/cbom-schema.mjs';
import { gaugeModel } from '../../extension/panel/gauge.js';

let fx;
let ext;
let page;
let panel;
let downloads;
const problems = [];
let amberId = null;

before(async () => {
  fx = await startFixture();
  downloads = fs.mkdtempSync(path.join(os.tmpdir(), 'scc-downloads-'));
  ext = await launchExtension({ args: fx.browserArgs, downloadsPath: downloads });
  await ext.acceptFirstRun({ summaryFirst: true });
  page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/plain`);
  panel = await ext.context.newPage();
  await panel.setViewportSize({ width: 460, height: 900 });
  panel.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') problems.push(`[${m.type()}] ${m.text()}`); });
  panel.on('pageerror', (e) => problems.push(`[pageerror] ${e.message}`));
  await panel.goto(`${ext.panelUrl}?tab=${await ext.tabIdOf(page)}`);
  await panel.waitForSelector('.idle');
});

after(async () => {
  await ext?.close();
  await fx?.close();
  if (downloads) fs.rmSync(downloads, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

/** Start from the panel, let the page load, check the live card, stop. */
async function recordFromPanel(pathname) {
  await page.goto(`${fx.origins.www}${pathname}`);
  await page.waitForLoadState('load');
  await panel.getByRole('tab', { name: 'Record' }).click();
  await panel.getByRole('button', { name: 'Start recording this tab' }).click();
  await panel.locator('.live-card').waitFor();
  const id = (await ext.call('state')).active.id;
  await until(async () => (await ext.call('view', { id })).events.some((e) => e.type === 'navigation'), { what: 'the reload after the start' });
  await page.waitForLoadState('load');
  await sleep(1500);
  const view = await ext.settledView(id);
  await until(async () => Number(await panel.locator('.live-num').innerText()) === view.summary.endpoints.length, { what: 'the live count to catch up' });
  await panel.getByRole('button', { name: 'Stop recording' }).click();
  await panel.locator('.summary-card').waitFor();
  return { id, view: await ext.call('view', { id }) };
}

/** Saved downloads of the extension, newest last. */
async function savedFiles() {
  const items = await ext.relay.evaluate(() => chrome.downloads.search({ orderBy: ['startTime'] }));
  return items.filter((d) => d.state === 'complete' && d.byExtensionId === ext.extensionId);
}

test('while recording, the panel shows only that it is analysing and how many endpoints it found', async () => {
  await page.goto(`${fx.origins.www}/amber-test`);
  await page.waitForLoadState('load');
  await panel.getByRole('button', { name: 'Start recording this tab' }).click();
  const live = panel.locator('.live-card');
  await live.waitFor();
  assert.match(await live.innerText(), /Analysing/i);
  const active = (await ext.call('state')).active;
  amberId = active.id;
  assert.equal(await live.getByRole('heading', { level: 2 }).innerText(), active.targetDomain);
  // The details are folded: no endpoint row, no table, nothing else competes with the count.
  const disclosure = panel.getByRole('button', { name: /Live details/ });
  assert.equal(await disclosure.getAttribute('aria-expanded'), 'false');
  assert.equal(await panel.locator('.ep:visible, table.buckets:visible').count(), 0);
  assert.equal(await panel.locator('.summary-card').count(), 0, 'no summary while it runs');
  const id = amberId;
  await until(async () => Number(await panel.locator('.live-num').innerText()) >= 2, { what: 'the live count' });
  // The disclosure opens the live details and closes them again.
  await disclosure.click();
  assert.equal(await disclosure.getAttribute('aria-expanded'), 'true');
  await panel.locator('.ep').first().waitFor();
  await disclosure.click();
  assert.equal(await panel.locator('.ep:visible').count(), 0);
  await ext.settledView(id);
  await panel.getByRole('button', { name: 'Stop recording' }).click();
  await panel.locator('.summary-card').waitFor();
});

test('after Stop: Failed, the number of red endpoints and of pages with a bad CSP, and nothing else unfolded', async () => {
  const view = await ext.call('view', { id: amberId });
  const card = panel.locator('.summary-card');
  assert.equal(await card.getAttribute('data-outcome'), 'failed');
  assert.equal(await card.getByRole('heading', { level: 2 }).innerText(), 'Failed');
  assert.equal(view.summary.outcome.outcome, 'failed');

  const endpoints = card.locator('[data-tile="endpoints"]');
  assert.match(await endpoints.innerText(), new RegExp(`^Red endpoints\\s+${view.summary.outcome.red}\\s+of ${view.summary.outcome.total}`));
  const pages = view.summary.csp.counts.pages;
  assert.equal(pages.total, 1);
  const csp = card.locator('[data-tile="csp"]');
  const tileText = await csp.innerText();
  if (pages.bad) assert.match(tileText, /^Pages? with a bad CSP\s+1\s+of 1 page/);
  else assert.match(tileText, /^Pages? with a good CSP\s+1\s+of 1 page/);

  // Why: the page verdict and its weakest link as facts, in the words of the core library.
  const facts = Object.fromEntries(await card.locator('.verdict-fact').evaluateAll((els) => els.map((el) => [el.querySelector('dt').textContent, el.querySelector('dd').textContent])));
  const pv = view.summary.pageVerdict;
  assert.equal(facts['Page verdict'], `${pv.verdict[0].toUpperCase()}${pv.verdict.slice(1)}: ${pv.title}`);
  assert.equal(facts['Weakest link'], pv.weakest.host);
  assert.ok(facts.Observed.endsWith(pv.weakest.rule), `what was observed ends with the rule that made it red: ${facts.Observed}`);

  // How a CSP is judged is one click away on the card itself.
  await card.locator('summary', { hasText: 'How this is judged' }).click();
  assert.match(await card.locator('.judged-list').innerText(), /Bad CSP per page of the site: no enforced policy/);

  // The details stay folded but findable; Advanced is closed.
  assert.equal(await panel.getByRole('button', { name: /^Details/ }).getAttribute('aria-expanded'), 'false');
  assert.equal(await panel.locator('.details-region').getAttribute('hidden'), 'until-found');
  assert.equal(await panel.locator('.ep:visible').count(), 0);
  assert.equal(await panel.locator('details.advanced').evaluate((d) => d.open), false);
  assert.equal(await panel.getByRole('button', { name: 'Save recording file' }).isVisible(), false);
});

test('a tile opens the details at what it counts, with the focus there', async () => {
  const card = panel.locator('.summary-card');
  await card.locator('[data-tile="endpoints"]').click();
  assert.equal(await panel.getByRole('button', { name: /^Details/ }).getAttribute('aria-expanded'), 'true');
  assert.equal(await panel.evaluate(() => document.activeElement?.textContent), 'Endpoint list');
  const states = await panel.locator('.ep:visible').evaluateAll((els) => els.map((el) => [...el.classList].find((c) => c.startsWith('ep-state-'))));
  assert.ok(states.length >= 1);
  assert.ok(states.every((s) => s === 'ep-state-red' || s === 'ep-state-inconsistent'), states.join());

  await card.locator('[data-tile="csp"]').click();
  assert.equal(await panel.evaluate(() => document.activeElement?.textContent), 'Content Security Policy');
  assert.equal(await panel.locator('details.csp-section').evaluate((d) => d.open), true);
  assert.equal(await panel.locator('.csp-row').count(), 1, 'one row for the page');
  const row = panel.locator('.csp-row').first();
  const tone = await row.getAttribute('data-tone');
  const { pages } = (await ext.call('view', { id: amberId })).summary.csp.counts;
  assert.equal(tone, pages.bad ? 'red' : 'green');
  assert.equal(await row.locator('.badge-csp').count(), 1, 'the page shows its grade');
  // Red and grey rows open to say why; a green row does not open.
  if (tone === 'red') {
    assert.equal(await row.evaluate((el) => el.localName), 'details');
    await row.locator(':scope > summary').click();
    assert.match(await row.locator('.csp-why').innerText(), /^Why red: /);
  } else {
    assert.equal(await row.evaluate((el) => el.localName), 'div');
  }
  const order = await panel.locator('.csp-row').evaluateAll((els) => els.map((el) => ({ red: 0, grey: 1, green: 2 })[el.dataset.tone]));
  assert.deepEqual(order, [...order].sort((a, b) => a - b), 'red, then grey, then green');

  // Close the details again with the keyboard.
  const disclosure = panel.getByRole('button', { name: /^Details/ });
  await disclosure.focus();
  await panel.keyboard.press('Enter');
  assert.equal(await disclosure.getAttribute('aria-expanded'), 'false');
});

test('the dial shows the endpoints by state, red first, and each count opens the list at its endpoints', async () => {
  const { outcome } = (await ext.call('view', { id: amberId })).summary;
  const card = panel.locator('.summary-card');
  const dial = card.locator('svg.gauge');
  assert.equal(await dial.getAttribute('aria-hidden'), 'true', 'the dial repeats the outcome and the counts; it is not read out');
  // One part of the arc per state that has endpoints, and the needle on the colour that decides.
  const model = gaugeModel(outcome);
  const parts = await dial.locator('.gauge-part').evaluateAll((els) => els.map((el) => [...el.classList].find((c) => c.startsWith('gauge-part-')).slice('gauge-part-'.length)));
  assert.deepEqual(parts, model.parts.map((p) => p.kind));
  assert.equal(parts[0], 'red');
  assert.equal(Number(await dial.getAttribute('data-angle')), Math.round(model.angle * 100) / 100);
  assert.equal(await card.locator('.meter, .distribution').count(), 0, 'the shares are drawn once, by the dial');

  // The counts under the outcome are the legend of the arc, in its order. Red and Green are always there.
  const chips = await card.locator('.count-chips [data-chip]').evaluateAll((els) => els.map((el) => [el.dataset.chip, el.localName, Number(el.querySelector('.count-chip-num').textContent)]));
  assert.deepEqual(chips.map(([kind]) => kind), ['red', ...(outcome.intercepted ? ['intercepted'] : []), ...(outcome.unjudged ? ['unjudged'] : []), 'green']);
  for (const [kind, tag, n] of chips) {
    assert.equal(n, outcome[kind], kind);
    assert.equal(tag, n ? 'button' : 'span', `${kind}: a count is a button only when there is something to show`);
  }
  const statesShown = () => panel.locator('.ep:visible').evaluateAll((els) => els.map((el) => [...el.classList].find((c) => c.startsWith('ep-state-'))));
  if (outcome.green) {
    await card.getByRole('button', { name: new RegExp(`^Green ${outcome.green} endpoints?, show in the list$`) }).click();
    const green = await statesShown();
    assert.ok(green.length === outcome.green && green.every((s) => s === 'ep-state-green'), green.join());
  }
  await card.getByRole('button', { name: new RegExp(`^Red ${outcome.red} endpoints?, show in the list$`) }).click();
  assert.equal(await panel.getByRole('button', { name: /^Details/ }).getAttribute('aria-expanded'), 'true');
  assert.equal(await panel.evaluate(() => document.activeElement?.textContent), 'Endpoint list');
  const red = await statesShown();
  assert.ok(red.length === outcome.red && red.every((s) => s === 'ep-state-red' || s === 'ep-state-inconsistent'), red.join());
  await panel.getByRole('button', { name: /^Details/ }).click();
  assert.equal(await panel.locator('.ep:visible').count(), 0);
});

test('Export CBOM and Export SBOM save at once, valid CycloneDX 1.7, and say which file was written', async () => {
  const before = (await savedFiles()).length;
  const card = panel.locator('.summary-card');
  await card.getByRole('button', { name: 'Export CBOM' }).click();
  await until(async () => (await savedFiles()).length === before + 1, { what: 'the CBOM download' });
  await until(async () => /_cbom\.cdx\.json/.test(await card.locator('.export-done').innerText()), { what: 'the file name on the card' });
  assert.match(await panel.locator('#status').innerText(), /Saved \S+_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}_cbom\.cdx\.json to your downloads folder/);
  const cbom = JSON.parse(fs.readFileSync((await savedFiles()).at(-1).filename, 'utf8'));
  assert.deepEqual(cbomErrors(cbom), []);
  assert.ok(cbom.services.length >= 2);

  await card.getByRole('button', { name: 'Export SBOM' }).click();
  await until(async () => (await savedFiles()).length === before + 2, { what: 'the SBOM download' });
  await until(async () => /_sbom\.cdx\.json/.test(await card.locator('.export-done').innerText()), { what: 'the SBOM file name on the card' });
  const sbom = JSON.parse(fs.readFileSync((await savedFiles()).at(-1).filename, 'utf8'));
  assert.deepEqual(cbomErrors(sbom), []);
  const urls = sbom.components.map((c) => c.properties.find((p) => p.name === 'schrodingers-cop:url').value);
  assert.ok(urls.some((u) => u.endsWith('/amber.js')), urls.join(' '));
  assert.ok(sbom.components.every((c) => !c.version && !c.hashes), 'no version or hash: bodies are never stored');
  assert.match(sbom.metadata.properties.find((p) => p.name === 'schrodingers-cop:versions-and-hashes').value, /never stored/);
  assert.ok(!JSON.stringify(sbom).includes('FIXTURESECRET'));
});

test('Advanced holds the recording file and the other formats', async () => {
  const before = (await savedFiles()).length;
  await panel.locator('details.advanced > summary').click();
  await panel.getByRole('button', { name: 'Save recording file' }).click();
  await until(async () => (await savedFiles()).length === before + 1, { what: 'the recording file' });
  // Under automation the file gets a generated name; the panel announces the one it asked for.
  await until(async () => /Saved \S+_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}_recording\.json/.test(await panel.locator('#status').innerText()), { what: 'the announcement of the recording file' });
  const native = JSON.parse(fs.readFileSync((await savedFiles()).at(-1).filename, 'utf8'));
  assert.equal(native.meta.id, amberId);
  assert.equal(native.urls, 'redacted');
  await panel.getByRole('button', { name: 'More export formats…' }).click();
  const dialog = panel.locator('dialog[open]');
  await dialog.waitFor();
  const kinds = await dialog.getByLabel('Format', { exact: true }).locator('option').allTextContents();
  assert.ok(kinds.includes('Frontend SBOM (CycloneDX JSON)'));
  await dialog.getByRole('button', { name: 'Close' }).click();
  await panel.locator('details.advanced > summary').click();
});

test('a site where every endpoint is green: Passed, with the green endpoint and good CSP counts', async () => {
  const { view } = await recordFromPanel('/plain');
  const card = panel.locator('.summary-card');
  const o = view.summary.outcome;
  assert.equal(o.outcome, 'passed', JSON.stringify(view.summary.counts.states));
  assert.equal(await card.getByRole('heading', { level: 2 }).innerText(), 'Passed');
  assert.match(await card.locator('[data-tile="endpoints"]').innerText(), new RegExp(`^Green endpoints\\s+${o.green}\\s+of ${o.total}`));
  await card.locator('[data-tile="endpoints"]').click();
  const states = await panel.locator('.ep:visible').evaluateAll((els) => els.map((el) => [...el.classList].find((c) => c.startsWith('ep-state-'))));
  assert.ok(states.length >= 1 && states.every((s) => s === 'ep-state-green'), states.join());
  await panel.getByRole('button', { name: /^Details/ }).click();
});

test('interception by a product or proxy that is not trusted: Needs investigation in yellow; trusting it in Settings › Advanced judges the handshakes', async () => {
  // The fixture's own CA signs seven unrelated vendor hosts: a suspected proxy, once it is not trusted.
  await ext.call('settings.set', { patch: { trustedInterceptionIssuers: [] } });
  const { id, view } = await recordFromPanel('/roles-test');
  const o = view.summary.outcome;
  assert.equal(o.outcome, 'investigate', JSON.stringify(view.summary.counts.states));
  assert.equal(o.red, 0);
  assert.ok(o.intercepted >= 3, `${o.intercepted} intercepted`);
  const card = panel.locator('.summary-card');
  assert.equal(await card.getAttribute('data-outcome'), 'investigate');
  assert.equal(await card.getByRole('heading', { level: 2 }).innerText(), 'Needs investigation');
  assert.match(await card.locator('.outcome-why').innerText(), /^Terminated TLS: the issuer “Fixture Issuing CA B”\..*Settings › Advanced/);
  const tile = card.locator('[data-tile="endpoints"]');
  assert.equal(await tile.getAttribute('data-tone'), 'warn');
  assert.match(await tile.innerText(), new RegExp(`^Intercepted endpoints\\s+${o.intercepted}\\s+of ${o.total}\\s+Behind the issuer “Fixture Issuing CA B”, not on your trusted list`));

  // Yellow passes contrast in both schemes.
  for (const scheme of ['light', 'dark']) {
    await panel.emulateMedia({ colorScheme: scheme });
    await sleep(150);
    assert.deepEqual((await lowContrast(panel))[0], [], scheme);
  }
  await panel.emulateMedia({ colorScheme: 'light' });

  // The tile opens the list at the intercepted endpoints, each saying why and what to do.
  await tile.click();
  const rows = panel.locator('.ep:visible');
  assert.equal(await rows.count(), o.intercepted);
  assert.ok((await rows.evaluateAll((els) => els.map((el) => el.classList.contains('ep-state-intercepted')))).every(Boolean));
  assert.match(await rows.first().locator('.ep-why').innerText(), /^Why intercepted: one private issuer, “Fixture Issuing CA B”.*trust the issuer under Settings › Advanced\.$/);
  assert.equal(await rows.first().locator('.badge.state-intercepted').innerText(), 'Intercepted');

  // Settings › Advanced: antivirus and gateways are trusted by default, debugging proxies are not.
  await panel.getByRole('tab', { name: 'Settings' }).click();
  await panel.getByRole('heading', { name: 'Trusted TLS interception' }).waitFor();
  assert.equal(await panel.getByLabel('Zscaler', { exact: true }).isChecked(), true);
  assert.equal(await panel.getByLabel('Bitdefender', { exact: true }).isChecked(), true);
  assert.equal(await panel.getByLabel('BitSight', { exact: true }).isChecked(), true);
  assert.equal(await panel.getByLabel('mitmproxy', { exact: true }).isChecked(), false);
  await panel.getByLabel('Zscaler', { exact: true }).uncheck();
  await until(async () => !(await ext.call('state')).settings.trustedInterceptionProducts.includes('Zscaler'), { what: 'Zscaler to leave the list' });
  await panel.getByRole('button', { name: 'Restore the default list' }).click();
  await until(async () => (await ext.call('state')).settings.trustedInterceptionProducts.includes('Zscaler'), { what: 'the default list to return' });
  assert.equal(await panel.getByLabel('Zscaler', { exact: true }).isChecked(), true);

  // Trusting the issuer: the same recording is judged by its handshakes, and is red.
  const issuers = panel.getByLabel('Other trusted certificate issuers');
  await issuers.fill('fixture issuing ca');
  await issuers.blur();
  await until(async () => (await ext.call('state')).settings.trustedInterceptionIssuers[0] === 'fixture issuing ca', { what: 'the issuer to be saved' });
  const after = await ext.call('view', { id });
  assert.equal(after.summary.outcome.outcome, 'failed');
  assert.equal(after.summary.outcome.intercepted, 0);
  assert.equal(after.summary.outcome.red + after.summary.outcome.green, o.total);
  await panel.getByRole('tab', { name: 'Record' }).click();
  await until(async () => (await panel.locator('.summary-card').getAttribute('data-outcome')) === 'failed', { what: 'the summary to follow the list' });
  await panel.locator('[data-tile="endpoints"]').click();
  assert.match(await panel.locator('.ep:visible .tag-via').first().innerText(), /^Via Fixture Issuing CA B \(trusted\)$/);
});

test('WCAG 2.2 AA: contrast in both schemes, 24 px targets, reflow at 320 px, no heading inside a summary', async () => {
  for (const scheme of ['light', 'dark']) {
    await panel.emulateMedia({ colorScheme: scheme });
    await sleep(150);
    const [low] = await lowContrast(panel);
    assert.deepEqual(low, [], scheme);
  }
  await panel.emulateMedia({ colorScheme: 'light' });

  // Target size (2.5.8): every visible control is at least 24 by 24 CSS pixels, apart from
  // links and controls inside a sentence, which the criterion exempts.
  const small = await panel.evaluate(() => [...document.querySelectorAll('button, summary, select, input:not([type="hidden"])')]
    .filter((el) => el.checkVisibility() && !el.closest('p'))
    .map((el) => ({ el, r: el.getBoundingClientRect() }))
    .filter(({ el, r }) => (r.height < 24 || r.width < 24) && !(el.type === 'checkbox' && el.closest('label, .field-inline')))
    .map(({ el, r }) => `${el.tagName.toLowerCase()}.${el.className} ${Math.round(r.width)}x${Math.round(r.height)}`));
  assert.deepEqual(small, []);

  // Reflow (1.4.10): at 320 px nothing scrolls sideways.
  await panel.setViewportSize({ width: 320, height: 700 });
  await sleep(200);
  const overflow = await panel.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  assert.ok(overflow <= 0, `the summary scrolls sideways by ${overflow} px at 320 px`);
  await panel.setViewportSize({ width: 460, height: 900 });

  assert.equal(await panel.locator('summary h1, summary h2, summary h3, summary h4, summary h5, summary h6').count(), 0);
});

test('the summary-first panel logged no error or warning', () => {
  assert.deepEqual(problems, []);
});
