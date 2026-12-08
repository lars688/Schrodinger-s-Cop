// End-to-end tests of the summary-first panel: while recording only the live count shows;
// after Stop the outcome, the red endpoint count and the CSP count lead, with CBOM and
// SBOM one click away. The details and the recording file are folded away until asked for.
// A dial shows the endpoints by state, and the counts under it open the list.
// A third number appears only when a certificate is under a CA key with a block date.
// Red endpoints without encryption or with a certificate problem get a line on the red tile
// and a tag on their rows; the outcome and the states do not move. A filter narrows the list
// to them, their fix options start with the reason, and the exports say which they are.
// The card follows a re-evaluation with a newer policy pack.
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
let caKeyId = null;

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

const getMeta = (id) => ext.relay.evaluate(async (i) => (await import('/shared/storage.js')).getMeta(i), id);
const putMeta = (meta) => ext.relay.evaluate(async (m) => { await (await import('/shared/storage.js')).putMeta(m); }, meta);
// The worker keeps the last recording it assembled; saving the settings drops that copy.
const dropWorkerCache = () => ext.call('settings.set', { patch: {} });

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

  assert.equal(await card.locator('.tile').count(), 2, 'two numbers; no third without a certificate that has a block date');
  assert.equal(await card.locator('[data-tile="ca-key"]').count(), 0);
  // The red endpoint here is encrypted, with a classical key exchange: no line about
  // unprotected endpoints in the red tile.
  assert.equal(view.summary.counts.unprotectedNow.total, 0);
  assert.equal(await endpoints.locator('.tile-unprotected').count(), 0);
  assert.doesNotMatch(await endpoints.innerText(), /unprotected/i);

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

test('unprotected now: a line on the red tile and a tag on the rows, in the one red, with the outcome and the states as they were', async () => {
  // The front page of the shop loads an image over http and one from a host whose certificate the browser rejects.
  const { id, view } = await recordFromPanel('/');
  const { summary } = view;
  const o = summary.outcome;
  const byHost = (host) => summary.endpoints.find((e) => e.host === host);
  const isRed = (e) => e.state === 'red' || e.state === 'inconsistent';

  // As before: each is Red under the rule that fired, the states are the six there were, and the outcome is read from them alone.
  assert.deepEqual([byHost(fx.hosts.plain).state, byHost(fx.hosts.plain).verdict, byHost(fx.hosts.plain).ruleIds], ['red', 'red', ['R-CLEARTEXT']]);
  assert.deepEqual([byHost(fx.hosts.badcert).state, byHost(fx.hosts.badcert).verdict, byHost(fx.hosts.badcert).ruleIds], ['red', 'red', ['R-CERT']]);
  assert.deepEqual(Object.keys(summary.counts.states), ['total', 'red', 'inconsistent', 'intercepted', 'not-observed', 'unknown', 'green']);
  const red = summary.endpoints.filter(isRed);
  assert.equal(o.outcome, 'failed');
  assert.equal(o.red, red.length);
  assert.equal(o.red, summary.counts.states.red + summary.counts.states.inconsistent);
  assert.equal(o.red + o.intercepted + o.unjudged + o.green, summary.endpoints.length, 'every endpoint in one state, none in a new one');
  const clear = red.filter((e) => e.ruleIds.includes('R-CLEARTEXT'));
  const cert = red.filter((e) => e.ruleIds.includes('R-CERT'));
  const unprotected = new Set([...clear, ...cert].map((e) => e.key));
  assert.ok(clear.length >= 1 && cert.length >= 1 && red.length > unprotected.size, 'red for both reasons, and red for the key exchange alone');
  assert.deepEqual(summary.counts.unprotectedNow, { 'total': unprotected.size, 'R-CLEARTEXT': clear.length, 'R-CERT': cert.length });

  // The card: the same outcome, dial, counts and two tiles. The red tile gains one line, with a shape, a word and its total.
  const card = panel.locator('.summary-card');
  assert.equal(await card.getAttribute('data-outcome'), 'failed');
  assert.equal(await card.getByRole('heading', { level: 2 }).innerText(), 'Failed');
  assert.deepEqual(await card.locator('svg.gauge .gauge-part').evaluateAll((els) => els.map((el) => [...el.classList].find((c) => c.startsWith('gauge-part-')).slice('gauge-part-'.length))), gaugeModel(o).parts.map((p) => p.kind));
  assert.deepEqual(await card.locator('.count-chips [data-chip]').evaluateAll((els) => els.map((el) => el.dataset.chip)), ['red', ...(o.unjudged ? ['unjudged'] : []), 'green'], 'no count of its own beside Red');
  assert.deepEqual(await card.locator('.tile').evaluateAll((els) => els.map((el) => el.dataset.tile)), ['endpoints', 'csp'], 'no tile of its own');
  const tile = card.locator('[data-tile="endpoints"]');
  assert.equal(await tile.getAttribute('data-tone'), 'bad');
  const line = `${unprotected.size} of ${o.red} unprotected now: ${clear.length} without encryption · ${cert.length} with a certificate problem`;
  assert.match(await tile.innerText(), new RegExp(`^Red endpoints\\s+${o.red}\\s+of ${o.total}\\s+No PQ key exchange, or not on every connection\\s+${line}\\s+Review red endpoints$`));
  const lineEl = tile.locator('.tile-unprotected');
  assert.equal(await lineEl.count(), 1);
  assert.equal(await lineEl.locator('svg.icon-unprotected').count(), 1, 'an open padlock before the words');
  await card.locator('summary', { hasText: 'How this is judged' }).click();
  assert.match(await card.locator('.judged-list').innerText(), /Unprotected now per red endpoint: reached without encryption \(R-CLEARTEXT\) or over a connection with a certificate problem \(R-CERT\)\..*add no state and no colour, and never change the outcome\./);
  await card.locator('summary', { hasText: 'How this is judged' }).click();

  // The tile opens the red endpoints. Every row says Red as before; the unprotected ones carry the tag as well.
  await tile.click();
  assert.equal(await panel.evaluate(() => document.activeElement?.textContent), 'Endpoint list');
  const rows = panel.locator('.ep:visible');
  assert.equal(await rows.count(), o.red);
  const shown = await rows.evaluateAll((els) => els.map((el) => {
    const tag = el.querySelector('.ep-head .tag-unprotected');
    const badge = el.querySelector('.ep-head .badge');
    return {
      host: el.querySelector('.ep-host strong').textContent.replace(/:\d+$/, ''),
      state: [...el.classList].find((c) => c.startsWith('ep-state-')),
      badge: badge.textContent.trim(),
      badgeColour: getComputedStyle(badge).color,
      stripe: getComputedStyle(el).borderInlineStartColor,
      tag: tag ? tag.textContent.trim() : null,
      rule: tag?.dataset.unprotected ?? null,
      why: tag?.title ?? null,
      padlock: Boolean(tag?.querySelector('svg.icon-unprotected')),
      tagColour: tag ? getComputedStyle(tag).color : null,
    };
  }));
  assert.deepEqual(shown.map((r) => [r.state, r.badge]), red.map((e) => [`ep-state-${e.state}`, e.state === 'red' ? 'Red' : 'Inconsistent']));
  assert.deepEqual(shown.map((r) => [r.host, r.tag, r.rule, r.padlock]),
    red.map((e) => (unprotected.has(e.key) ? [e.host, 'Unprotected now', e.ruleIds.includes('R-CLEARTEXT') ? 'R-CLEARTEXT' : 'R-CERT', true] : [e.host, null, null, false])));
  assert.match(shown.find((r) => r.rule === 'R-CLEARTEXT').why, /^No encryption: /);
  assert.match(shown.find((r) => r.rule === 'R-CERT').why, /^Certificate problem: /);
  // Red is one colour: the badge and the stripe of an unprotected row are those of any red row, and the tag is in that red.
  assert.equal(new Set(shown.map((r) => r.badgeColour)).size, 1);
  assert.equal(new Set(shown.map((r) => r.stripe)).size, 1);
  assert.deepEqual([...new Set(shown.filter((r) => r.tag).map((r) => r.tagColour))], [shown[0].badgeColour]);

  // The order is that of UI-02: red endpoints that carried data first. Where it ranks two alike, the unprotected one comes first.
  const rank = (e) => (e.dataCarrying ? 0 : 2) + (unprotected.has(e.key) ? 0 : 1);
  assert.deepEqual(red.map(rank), red.map(rank).sort((a, b) => a - b));
  assert.ok(red.some((e) => e.dataCarrying && !unprotected.has(e.key)) && red.findIndex((e) => e.dataCarrying) < red.findIndex((e) => unprotected.has(e.key)),
    'a red endpoint that carried data still stands before an unprotected one that carried none');

  // WCAG 2.2 AA with the line and the tags on screen: contrast in both schemes, and no sideways scroll at 320 px.
  for (const scheme of ['light', 'dark']) {
    await panel.emulateMedia({ colorScheme: scheme });
    await sleep(150);
    assert.deepEqual((await lowContrast(panel))[0], [], scheme);
  }
  await panel.emulateMedia({ colorScheme: 'light' });
  await panel.setViewportSize({ width: 320, height: 700 });
  await sleep(200);
  const overflow = await panel.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  assert.ok(overflow <= 0, `the panel scrolls sideways by ${overflow} px at 320 px`);
  await panel.setViewportSize({ width: 460, height: 900 });

  // An open row says why in words, for a reader who has no pointer to hover with.
  const row = rows.filter({ has: panel.locator('.tag-unprotected[data-unprotected="R-CLEARTEXT"]') }).first();
  await row.locator('.ep-head').click();
  const why = row.locator('.ep-body p[data-unprotected="R-CLEARTEXT"]');
  await why.waitFor();
  assert.match(await why.innerText(), /^Unprotected now\s+No encryption: the address is http or ws, so nothing protects what this endpoint carries today\.$/);
  // What to do starts with the reason: https before any key exchange.
  const opened = (await row.locator('.ep-host strong').innerText()).replace(/:\d+$/, '');
  const openedEp = red.find((e) => e.host === opened && e.ruleIds.includes('R-CLEARTEXT'));
  assert.equal(openedEp.fixes[0], openedEp.party === 'first' ? 'serve-https' : 'use-https');
  await row.locator('.block-fixes').waitFor();
  assert.deepEqual(await row.locator('.block-fixes li').evaluateAll((els) => els.map((el) => el.dataset.fix)), openedEp.fixes);
  assert.match(await row.locator('.block-fixes li').first().innerText(), /https/);
  for (const e of red) assert.equal(e.fixes.some((fix) => ['serve-https', 'use-https', 'fix-certificate', 'ask-vendor-fix-certificate'].includes(fix)), unprotected.has(e.key), e.host);
  await row.locator('.ep-head').click();

  // A filter of its own narrows the list to them; a count by state shows every endpoint in that state again.
  const protection = panel.getByLabel('Protection');
  assert.equal(await protection.inputValue(), '');
  assert.deepEqual(await protection.locator('option').allInnerTexts(), ['All', `Unprotected now (${unprotected.size})`]);
  await protection.selectOption('now');
  assert.equal(await rows.count(), unprotected.size);
  assert.equal(await panel.locator('.ep:visible .ep-head .tag-unprotected').count(), unprotected.size, 'every row left has the tag');
  assert.deepEqual(await rows.evaluateAll((els) => els.map((el) => el.querySelector('.ep-host strong').textContent.replace(/:\d+$/, ''))), red.filter((e) => unprotected.has(e.key)).map((e) => e.host));
  await card.getByRole('button', { name: new RegExp(`^Red ${o.red} endpoints?, show in the list$`) }).click();
  assert.equal(await protection.inputValue(), '');
  assert.equal(await rows.count(), o.red);

  // The legend of the states explains the words, after the six states.
  const legend = panel.locator('details', { has: panel.locator('summary', { hasText: 'What the states mean' }) });
  await legend.locator('summary').click();
  assert.match(await legend.locator('.legend-unprotected').innerText(), /^Unprotected now\s+Reached without encryption \(R-CLEARTEXT\) or over a connection with a certificate problem \(R-CERT\)\./);
  await legend.locator('summary').click();

  // The exports say which they are: a last column with the rule, and fix options that start with the reason.
  const lines = (await ext.call('export', { id, kind: 'endpoints-csv', options: {} })).files[0].text.replace(/^\uFEFF/, '').trimEnd().split('\r\n');
  assert.match(lines[0], /,ca_key_status,ca_key,ca_key_rule,unprotected_now$/);
  const lineOf = (e) => lines.find((l) => l.split(',')[6] === e.host && l.split(',')[7] === String(e.port));
  assert.match(lineOf(clear[0]), /,R-CLEARTEXT$/);
  assert.match(lineOf(cert[0]), /,R-CERT$/);
  const encrypted = red.find((e) => !unprotected.has(e.key));
  assert.match(lineOf(encrypted), /,$/, 'empty for a red endpoint that is encrypted');
  assert.match(lines.join('\n'), /sensitive/i);
  const asks = (await ext.call('export', { id, kind: 'vendor-asks', options: {} })).files[0].text;
  assert.match(asks.split('\r\n')[0], /,notice,cert_flags,ca_key,unprotected_now$/);
  if (red.some((e) => unprotected.has(e.key) && e.party !== 'first')) assert.match(asks, /use-https|ask-vendor-fix-certificate/);
  assert.match(asks, /sensitive/i);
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

test('a certificate under a CA key with a block date: a third number, the same outcome, and the list at those endpoints', async () => {
  const baseline = (await ext.call('view', { id: amberId })).summary;
  fx.useDatedCaVendorCertificate(true);
  let recorded;
  try {
    recorded = await recordFromPanel('/amber-test');
  } finally {
    fx.useDatedCaVendorCertificate(false);
  }
  const { id, view } = recorded;
  caKeyId = id;
  const { summary } = view;
  const caKey = summary.counts.agility.caKey;
  assert.equal(caKey.affected, 1, JSON.stringify(caKey));
  // The fixture serves a leaf and no CA certificate, so the page itself cannot be read: it is counted as not read, never as clear.
  assert.deepEqual([caKey.clear, caKey.notRead, caKey.total], [0, 1, 2]);
  assert.equal(caKey.rule.product, 'Chrome');
  const flagged = summary.endpoints.filter((e) => e.certFlags.includes('R-CERT-CA-KEY'));
  assert.deepEqual(flagged.map((e) => [e.host, e.agility.caKey.status, e.agility.caKey.basis]), [[fx.hosts.images, 'affected', 'issuer-name']]);

  // The certificate moved no colour: outcome, states and page verdict are those of the first recording of this page.
  assert.deepEqual(summary.counts.states, baseline.counts.states);
  assert.equal(summary.outcome.outcome, baseline.outcome.outcome);
  assert.equal(summary.pageVerdict.verdict, baseline.pageVerdict.verdict);
  assert.deepEqual(summary.endpoints.map((e) => [e.host, e.state, e.ruleIds.join(' ')]), baseline.endpoints.map((e) => [e.host, e.state, e.ruleIds.join(' ')]));

  // The third tile: a shape, a word and a number with its total; the vendor and the date come from the policy pack.
  const card = panel.locator('.summary-card');
  assert.equal(await card.getAttribute('data-outcome'), baseline.outcome.outcome);
  assert.deepEqual(await card.locator('.tile').evaluateAll((els) => els.map((el) => el.dataset.tile)), ['endpoints', 'csp', 'ca-key'], 'after the two numbers, never before them');
  const tile = card.locator('[data-tile="ca-key"]');
  assert.equal(await tile.evaluate((el) => el.localName), 'button');
  assert.equal(await tile.getAttribute('data-tone'), 'warn');
  assert.equal(await tile.locator('svg.icon').count(), 2, 'an icon beside the number, and the arrow');
  assert.match(await tile.innerText(), new RegExp(`^Certificate with a block date\\s+1\\s+of ${caKey.total}\\s+Chrome plans to block it from 15 March 2027, \\d+ days after this recording · 1 matched by issuer name(?: · \\d+ not read)?\\s+Review certificates$`));

  // Where it stands: beside the two when the panel has room, under them when it has not.
  // In both, the tiles of a row share all of its width: no empty place beside a tile.
  const tileRows = () => card.locator('.tiles').evaluate((row) => {
    const style = getComputedStyle(row);
    const inner = row.getBoundingClientRect().width - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
    const boxes = [...row.querySelectorAll('.tile')].map((el) => ({ kind: el.dataset.tile, box: el.getBoundingClientRect() }));
    const tops = [...new Set(boxes.map((b) => Math.round(b.box.top)))];
    return tops.map((top) => {
      const inRow = boxes.filter((b) => Math.round(b.box.top) === top);
      const used = inRow.reduce((sum, b) => sum + b.box.width, 0) + parseFloat(style.columnGap) * (inRow.length - 1);
      return { kinds: inRow.map((b) => b.kind), widths: inRow.map((b) => Math.round(b.box.width)), free: Math.round(inner - used) };
    });
  });
  const narrow = await tileRows();
  assert.deepEqual(narrow.map((r) => r.kinds), [['endpoints', 'csp'], ['ca-key']], 'under the two in a narrow panel');
  assert.ok(narrow.every((r) => Math.abs(r.free) <= 1), JSON.stringify(narrow));
  await panel.setViewportSize({ width: 800, height: 900 });
  const wide = await tileRows();
  assert.deepEqual(wide.map((r) => r.kinds), [['endpoints', 'csp', 'ca-key']], 'beside the two in a wide panel');
  assert.ok(Math.abs(wide[0].free) <= 1, JSON.stringify(wide));
  assert.ok(Math.max(...wide[0].widths) - Math.min(...wide[0].widths) <= 1, `equal widths: ${wide[0].widths}`);
  await panel.setViewportSize({ width: 460, height: 900 });

  await card.locator('summary', { hasText: 'How this is judged' }).click();
  assert.match(await card.locator('.judged-list').innerText(), /Certificate with a block date per endpoint: .*It never changes the colour of an endpoint or the outcome\./);
  await card.locator('summary', { hasText: 'How this is judged' }).click();

  // The tile opens the list at the flagged endpoints, in every state, with the focus on the list.
  await tile.click();
  assert.equal(await panel.getByRole('button', { name: /^Details/ }).getAttribute('aria-expanded'), 'true');
  assert.equal(await panel.evaluate(() => document.activeElement?.textContent), 'Endpoint list');
  const rows = panel.locator('.ep:visible');
  assert.equal(await rows.count(), 1);
  assert.match(await rows.first().innerText(), new RegExp(fx.hosts.images.replaceAll('.', '\\.')));
  assert.equal(await rows.first().locator('.tag-cert[data-cert-flag="R-CERT-CA-KEY"]').count(), 1, 'a tag in black on white: no state colour');
  const select = panel.getByLabel('Certificate flag');
  assert.equal(await select.inputValue(), 'R-CERT-CA-KEY');
  assert.match(await panel.locator('#status').innerText(), /Showing endpoints flagged R-CERT-CA-KEY/);

  // The endpoint says which key, how it was read, what was announced, what the rule covers and where it is written.
  await rows.first().locator('.ep-head').click();
  const facts = panel.locator('dl[data-ca-key="affected"]');
  await facts.waitFor();
  const text = await facts.innerText();
  assert.match(text, /Issued under WE1 \(ECDSA P-256\), matched by issuer name\. Chrome plans to block a certificate under such a CA key from 15 March 2027/);
  assert.match(text, /The chain is not available for this endpoint\. The policy pack holds the key of a CA certificate with this name\./);
  assert.match(text, /Chrome Root Store/);
  assert.match(text, /Chrome Root Program, announcement of 4 December 2026/);
  assert.equal(await panel.locator('.ep:visible [data-fix="ask-vendor-certificate"]').count(), 1);

  // A count by state shows every endpoint in that state again, whatever its certificate.
  await card.getByRole('button', { name: new RegExp(`^Red ${summary.outcome.red} endpoints?, show in the list$`) }).click();
  assert.equal(await select.inputValue(), '');
  assert.equal(await panel.locator('.ep:visible').count(), summary.outcome.red);
  await tile.click();
  assert.equal(await panel.locator('.ep:visible').count(), 1);

  // The exports carry it, with the sensitivity notice.
  const endpointsCsv = (await ext.call('export', { id, kind: 'endpoints-csv', options: {} })).files[0].text;
  assert.match(endpointsCsv, /ca_key_status,ca_key,ca_key_rule/);
  assert.match(endpointsCsv, /affected,"WE1 \(ECDSA P-256\), matched by issuer name",Chrome Root Program: disallowed from 2027-03-15/);
  const asks = (await ext.call('export', { id, kind: 'vendor-asks', options: {} })).files[0].text;
  assert.match(asks, /R-CERT-CA-KEY/);
  assert.match(asks, /ask-vendor-certificate/);
  assert.match(asks, /sensitive/i, 'the vendor ask list carries the sensitivity notice');
});

test('WCAG 2.2 AA: contrast in both schemes, 24 px targets, reflow at 320 px, no heading inside a summary', async () => {
  assert.equal(await panel.locator('.summary-card [data-tile="ca-key"]').count(), 1, 'checked with the third tile on the card');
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

test('the summary card follows a re-evaluation: a block date a newer policy pack brings shows as the third number at once', async () => {
  // As if the recording had been stamped with a pack from before the rule: no trust program and no CA key in its excerpt.
  const original = await getMeta(caKeyId);
  const { trustPrograms, caKeys, ...olderPack } = original.cryptoPolicy.pack;
  assert.ok(trustPrograms.length && caKeys.length, 'the stamp of the recording holds the rule and the key it used');
  const older = structuredClone(original);
  older.cryptoPolicy = { ...older.cryptoPolicy, packVersion: '2026.01.0', evaluatedAt: '2026-01-02T00:00:00.000Z', pack: { ...olderPack, packVersion: '2026.01.0' } };
  await putMeta(older);
  await dropWorkerCache();
  const before = (await ext.call('view', { id: caKeyId })).summary;
  assert.equal(before.counts.agility.caKey, null, 'read with the older excerpt: no reading');

  await panel.getByRole('tab', { name: 'History' }).click();
  const back = panel.getByRole('button', { name: /All recordings/ });
  if (await back.isVisible()) await back.click();
  await panel.locator('.rec-row').first().click();
  const results = panel.locator('.results:visible');
  const card = results.locator('.summary-card');
  await card.waitFor();
  const tiles = () => card.locator('.tile').evaluateAll((els) => els.map((el) => el.dataset.tile));
  await until(async () => (await results.locator('.policy-evaluated').getAttribute('data-pack-version')) === '2026.01.0', { what: 'the older stamp in the view' });
  assert.deepEqual(await tiles(), ['endpoints', 'csp'], 'no third number under the older pack');
  const outcome = await card.getAttribute('data-outcome');

  // Re-evaluate in the details. Every colour stays, so only the CA key count can tell the card to redraw.
  await results.getByRole('button', { name: /^Details/ }).click();
  await results.locator('.policy-outdated').getByRole('button', { name: 'Re-evaluate' }).click();
  await until(async () => (await results.locator('.policy-outdated').count()) === 0, { what: 'the notice to go' });
  const after = (await ext.call('view', { id: caKeyId })).summary;
  assert.equal(after.counts.agility.caKey.affected, 1);
  assert.deepEqual(after.outcome, before.outcome, 'the outcome did not move');
  assert.deepEqual(after.endpoints.map((e) => [e.host, e.state]), before.endpoints.map((e) => [e.host, e.state]));
  assert.deepEqual(await tiles(), ['endpoints', 'csp', 'ca-key'], 'the third number is there without reopening the recording');
  assert.equal(await card.getAttribute('data-outcome'), outcome);
  assert.match(await card.locator('[data-tile="ca-key"]').innerText(), /^Certificate with a block date\s+1\s+of /);
});

test('the summary-first panel logged no error or warning', () => {
  assert.deepEqual(problems, []);
});
