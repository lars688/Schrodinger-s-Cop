// End-to-end tests of work package 3 of the improvement brief: the chain and the page
// verdict. The extension records two pages of the fixture from the panel: /amber-test,
// where only an image comes from a classical host, and /plain, where everything is on the
// PQ server. The page /roles-test, with its Red verdict and its findings, is in roles.test.
//
// Acceptance (brief, WP3): changing only a passive endpoint to red yields Amber.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startFixture } from '../helpers/fixture-site.mjs';
import { launchExtension, sleep, until } from '../helpers/browser.mjs';
import { lowContrast } from '../helpers/contrast.mjs';

let fx;
let ext;
let page;
let panel;
const problems = [];
const recordings = {};

/** Record a page of the fixture from the panel, as a person would: start, wait, stop. */
async function recordFromPanel(pathname, { shelfLife } = {}) {
  await page.goto(`${fx.origins.www}${pathname}`);
  await page.waitForLoadState('load');
  await panel.getByRole('tab', { name: 'Record' }).click();
  if (shelfLife) {
    // The question of work package 4 can be answered before the start.
    const idle = panel.locator('.idle');
    await idle.locator('summary', { hasText: 'Options for this recording' }).click();
    await idle.getByLabel('How long must the data in this journey stay confidential?').selectOption(shelfLife);
  }
  await panel.getByRole('button', { name: 'Start recording this tab' }).click();
  await panel.locator('.recording-bar').waitFor({ state: 'visible' });
  const id = (await ext.call('state')).active.id;
  await until(async () => (await ext.call('view', { id })).events.some((e) => e.type === 'navigation'), { what: 'the reload after the start' });
  await page.waitForLoadState('load');
  await sleep(1500);
  await ext.settledView(id);
  await panel.getByRole('button', { name: 'Stop', exact: true }).click();
  await panel.locator('.stop-reason').waitFor();
  return { id, view: await ext.call('view', { id }) };
}

const endpointRow = (host) => panel.locator('.ep', { has: panel.locator('.ep-head', { hasText: host }) });

/** Unfold everything on the Record tab and measure the contrast of its text in one colour scheme. */
async function contrastOfResults(scheme) {
  await panel.emulateMedia({ colorScheme: scheme });
  await panel.evaluate(() => { for (const d of document.querySelectorAll('.results details:not([open])')) d.open = true; });
  await sleep(250);
  const [low, checked] = await lowContrast(panel);
  return { low: low.map((line) => `${scheme}: ${line}`), checked };
}

before(async () => {
  fx = await startFixture();
  ext = await launchExtension({ args: fx.browserArgs });
  await ext.acceptFirstRun();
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
});

test('acceptance: a page where only a passive endpoint is red is Amber, and its red endpoint count stays in view', async () => {
  const { id, view } = await recordFromPanel('/amber-test');
  recordings.amber = id;
  assert.equal(await page.locator('#state').innerText(), 'done', 'the first-party script ran');
  const byHost = Object.fromEntries(view.summary.endpoints.map((e) => [e.host, e]));
  assert.deepEqual(Object.keys(byHost).sort(), [fx.hosts.images, fx.hosts.www].sort());
  assert.ok(byHost[fx.hosts.www].pageRoles.includes('executes'));
  assert.ok(byHost[fx.hosts.www].pageRoles.includes('receives-data'), 'the page sent its session cookie');
  assert.equal(byHost[fx.hosts.www].verdict, 'green');
  assert.deepEqual(byHost[fx.hosts.images].pageRoles, ['passive']);
  assert.equal(byHost[fx.hosts.images].verdict, 'red');

  const pv = view.summary.pageVerdict;
  assert.equal(pv.verdict, 'amber');
  assert.equal(pv.title, 'Weak passive links');
  assert.deepEqual([pv.weakest.host, pv.weakest.role, pv.weakest.rule], [fx.hosts.images, 'passive', 'R-KEX-CLASSICAL']);
  assert.equal(pv.text, `No endpoint that runs code or receives data is red, but 1 endpoint is. Weakest link: ${fx.hosts.images} serves passive content to the page with the classical key exchange group X25519 (R-KEX-CLASSICAL).`);
  assert.deepEqual(pv.counts, { links: 1, redLinks: 0, redOthers: 1, greyLinks: 0, red: 1, endpoints: 2 });
  assert.deepEqual(view.summary.findings, [], 'a passive endpoint raises no finding');
  assert.deepEqual(view.summary.counts.findings, { 'EXPOSURE-HNDL': 0, 'INTEGRITY-FUTURE': 0 });
  assert.equal(view.meta.pageVerdict, 'amber');

  // The panel: Amber leads, and the red count is right under it (decision D2).
  const results = panel.locator('.results');
  assert.equal(await results.locator('.headline').innerText(), 'Amber: Weak passive links');
  assert.equal(await results.locator('.headline').getAttribute('data-page-verdict'), 'amber');
  assert.match(await results.locator('.verdict').getAttribute('class'), /verdict-amber/);
  assert.equal(await results.locator('.page-headline').innerText(), pv.text);
  assert.equal(await results.locator('.endpoint-verdict').innerText(), 'Endpoints Red: 1 endpoint without PQ key exchange');
  assert.equal(await results.locator('details.findings summary').innerText(), 'Findings: none');
  assert.equal(await results.locator('.ep .tag-weakest').count(), 1);
  assert.equal(await endpointRow(fx.hosts.images).locator('.ep-head .tag-weakest').count(), 1);
  assert.equal(await results.locator('.ep .tag-finding').count(), 0);

  // The image was loaded by the page itself.
  const images = endpointRow(fx.hosts.images);
  await images.locator('.ep-head').click();
  await images.locator('.resources').waitFor();
  assert.deepEqual(await images.locator('.loaded-by li').allInnerTexts(), [`${fx.hosts.www} → this endpoint · 1 request`]);
  assert.equal(await images.locator('.block-findings').count(), 0);
  await images.locator('.ep-head').click();
});

test('a page where everything that runs code or receives data negotiated PQ key exchange is Green, with the limits said', async () => {
  const { id, view } = await recordFromPanel('/plain', { shelfLife: 'over-10' });
  recordings.green = id;
  assert.equal(view.meta.shelfLife, 'over-10', 'the shelf life chosen before the start is stored with the recording');
  assert.equal(await panel.locator('.results details.findings select.shelf-life').inputValue(), 'over-10');
  assert.deepEqual(view.summary.priority.counts, { P1: 0, P2: 0, P3: 0 }, 'no finding, so no priority');
  const pv = view.summary.pageVerdict;
  assert.equal(pv.verdict, 'green');
  assert.equal(pv.title, 'Chain holds');
  assert.equal(pv.weakest, null);
  assert.ok(pv.text.endsWith('This covers key exchange only, for one browser on one network path at one moment.'), pv.text);
  const results = panel.locator('.results');
  assert.equal(await results.locator('.headline').innerText(), 'Green: Chain holds');
  assert.equal(await results.locator('.page-headline').innerText(), pv.text);
  assert.equal(await results.locator('.endpoint-verdict').innerText(), 'Endpoints Green: PQ key exchange observed on every endpoint');
  assert.equal(await results.locator('details.findings summary').innerText(), 'Findings: none');
  assert.equal(await results.locator('.ep .tag-weakest').count(), 0);
});

test('the history names the page verdict of each recording', async () => {
  await panel.getByRole('tab', { name: 'History' }).click();
  const back = panel.getByRole('button', { name: /All recordings/ });
  if (await back.isVisible()) await back.click();
  await panel.locator('.recordings').waitFor();
  const rows = (await panel.locator('.rec-row .rec-sub').allInnerTexts()).map((t) => t.trim());
  assert.equal(rows.length, 2);
  assert.ok(rows.some((t) => t.startsWith('Green: Chain holds')), rows.join(' | '));
  assert.ok(rows.some((t) => t.startsWith('Amber: Weak passive links')), rows.join(' | '));
});

test('the Amber and Green headers, the findings and the legend meet WCAG 2.2 AA contrast in light and dark', async () => {
  const found = [];
  let checked = 0;
  for (const which of ['amber', 'green']) {
    await panel.getByRole('tab', { name: 'History' }).click();
    const back = panel.getByRole('button', { name: /All recordings/ });
    if (await back.isVisible()) await back.click();
    await panel.locator('.recordings').waitFor();
    await panel.locator('.rec-row', { hasText: which === 'amber' ? 'Amber: Weak passive links' : 'Green: Chain holds' }).click();
    await panel.locator('.results .headline').waitFor();
    assert.equal(await panel.locator('.results .headline').getAttribute('data-page-verdict'), which);
    for (const scheme of ['light', 'dark']) {
      const { low, checked: n } = await contrastOfResults(scheme);
      checked += n;
      found.push(...low.map((line) => `${which}, ${line}`));
    }
  }
  await panel.emulateMedia({ colorScheme: 'light' });
  assert.ok(checked > 40, `text was measured (${checked} elements)`);
  assert.deepEqual(found, []);
});

test('work package 5: the endpoint detail shows certificate and signature agility, and the expiry flag follows the setting without changing a colour', async () => {
  const openAmber = async () => {
    await panel.getByRole('tab', { name: 'History' }).click();
    const back = panel.getByRole('button', { name: /All recordings/ });
    if (await back.isVisible()) await back.click();
    await panel.locator('.recordings').waitFor();
    await panel.locator('.rec-row', { hasText: 'Amber: Weak passive links' }).click();
    await panel.locator('.results .headline').waitFor();
  };
  await openAmber();
  const images = endpointRow(fx.hosts.images);
  await images.locator('.ep-head').click();
  const block = images.locator('.block-agility');
  await block.waitFor();
  const text = await block.innerText();
  // The fixture certificates live 31 days, from a day before the recording.
  assert.match(text, /Leaf lifetime\s+31 days\. Probably renewed automatically: 100 days or less\./);
  assert.match(text, /Remaining\s+(29|30) days when the recording ended/);
  assert.match(text, /Lifetime cap\s+200 days for a certificate issued then; 100 days from 2027-03-15/);
  assert.match(text, /Handshake signature\s+\w+ \(classical\)/);
  assert.match(text, /Chain (as served|not available for this endpoint)/);
  assert.equal(await images.locator('.tag-cert').count(), 0, 'no flag with 7 days');
  try {
    await panel.getByRole('tab', { name: 'Settings' }).click();
    const days = panel.getByLabel('Days before expiry that flag R-CERT-EXPIRING');
    assert.equal(await days.inputValue(), '7');
    await days.fill('60');
    await days.press('Tab');
    await until(async () => (await ext.call('state')).settings?.certExpiringDays === 60, { what: 'the setting' });
    await openAmber();
    const row = endpointRow(fx.hosts.images);
    await row.locator('.ep-head .tag-cert[data-cert-flag="R-CERT-EXPIRING"]').waitFor();
    assert.equal(await panel.locator('.results .headline').innerText(), 'Amber: Weak passive links', 'the page verdict is unchanged');
    const view = await ext.call('view', { id: recordings.amber });
    const ep = view.summary.endpoints.find((e) => e.host === fx.hosts.images);
    assert.equal(ep.verdict, 'red');
    assert.deepEqual(ep.certFlags, ['R-CERT-EXPIRING']);
  } finally {
    await ext.call('settings.set', { patch: { certExpiringDays: 7 } });
  }
});

test('work package 6: the policies of the page are shown per document, the image host is an unmanaged weak link, and no nonce is stored', async () => {
  await panel.getByRole('tab', { name: 'History' }).click();
  const back = panel.getByRole('button', { name: /All recordings/ });
  if (await back.isVisible()) await back.click();
  await panel.locator('.recordings').waitFor();
  await panel.locator('.rec-row', { hasText: 'Amber: Weak passive links' }).click();
  await panel.locator('.results .headline').waitFor();
  const view = await ext.call('view', { id: recordings.amber });
  assert.equal(view.meta.capture.csp, true);
  const csp = view.summary.csp;
  assert.equal(csp.recorded, true);
  const [doc] = csp.documents;
  assert.deepEqual(doc.policies.map((p) => [p.disposition, p.source]), [['enforce', 'header'], ['enforce', 'meta']]);
  assert.equal(doc.policies[0].directives['script-src'][0], "'self'");
  assert.match(doc.policies[0].directives['script-src'][1], /^'nonce-/, 'the nonce source is kept, its value replaced');
  assert.ok(!JSON.stringify(view).includes('FIXTURENONCE42'), 'the nonce is not stored');
  assert.ok(!JSON.stringify(view).includes('FIXTURESECRET'), 'the report query is not stored');
  assert.deepEqual(doc.latent.map((l) => l.source), ['https://unused-latent.test']);
  const images = view.summary.endpoints.find((e) => e.host === fx.hosts.images);
  assert.equal(images.csp.status, 'broadly-allowed');
  assert.equal(images.csp.link, 'unmanaged-weak-link');
  assert.equal(images.verdict, 'red', 'the colour is the same as without a policy');
  assert.equal(await panel.locator('.results .headline').innerText(), 'Amber: Weak passive links');

  const section = panel.locator('.results details.csp-section');
  assert.equal(doc.counted, true, 'the page of the site is counted');
  assert.ok(['good', 'bad'].includes(doc.grade));
  assert.equal(await section.locator(':scope > summary').innerText(), `Content Security Policy: 1 of 1 page ${doc.grade} · 1 of 1 document with a policy · 1 unmanaged weak link · 1 latent host`);
  assert.equal(await endpointRow(fx.hosts.images).locator('.ep-head .tag-csp').innerText(), 'Unmanaged weak link');
  const row = endpointRow(fx.hosts.images);
  if ((await row.locator('.ep-head').getAttribute('aria-expanded')) !== 'true') await row.locator('.ep-head').click();
  const block = row.locator('.block-csp');
  await block.waitFor();
  assert.match(await block.innerText(), /broadly-allowed\. Broadly allowed/);
  assert.match(await block.innerText(), /Directive\s+img-src/);
});

test('the panel logged no error or warning', () => {
  assert.deepEqual(problems, []);
});
