// End-to-end tests of WP10, the cryptographic policy pack, in the panel: acceptance 4
// (a status is read under a profile at a projection date, chosen per recording view, and it
// never changes a colour) and acceptance 7 (a recording keeps the pack it was stamped with
// until the user re-evaluates it).
//
// The extension records /amber-test of the fixture: the page itself on the PQ server
// (X25519MLKEM768) and an image from a classical host (X25519). The browser is started with
// a profile folder of its own, so that a setting can be checked after a real restart.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startFixture } from '../helpers/fixture-site.mjs';
import { launchExtension, sleep, until } from '../helpers/browser.mjs';
import { POLICY_PACK_VERSION, RULESET } from '../../extension/core/index.js';

let fx;
let ext;
let page;
let panel;
let profileDir;
let recordingId;
const problems = [];

const FORBIDDEN = /complian(t|ce)|quantum[- ]?(safe|secure|proof)/i;

async function openPanel() {
  page = await ext.context.newPage();
  await page.goto(`${fx.origins.www}/plain`);
  panel = await ext.context.newPage();
  await panel.setViewportSize({ width: 460, height: 900 });
  panel.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') problems.push(`[${m.type()}] ${m.text()}`); });
  panel.on('pageerror', (e) => problems.push(`[pageerror] ${e.message}`));
  await panel.goto(`${ext.panelUrl}?tab=${await ext.tabIdOf(page)}`);
}

/** Record a page of the fixture from the panel, as a person would: start, wait, stop. */
async function recordFromPanel(pathname) {
  await page.goto(`${fx.origins.www}${pathname}`);
  await page.waitForLoadState('load');
  await panel.getByRole('tab', { name: 'Record' }).click();
  await panel.getByRole('button', { name: 'Start recording this tab' }).click();
  await panel.locator('.recording-bar').waitFor({ state: 'visible' });
  const id = (await ext.call('state')).active.id;
  await until(async () => (await ext.call('view', { id })).events.some((e) => e.type === 'navigation'), { what: 'the reload after the start' });
  await page.waitForLoadState('load');
  await sleep(1500);
  await ext.settledView(id);
  await panel.getByRole('button', { name: 'Stop', exact: true }).click();
  await panel.locator('.stop-reason').waitFor();
  return id;
}

/** Open the stored recording from the history. */
async function openRecording() {
  await panel.getByRole('tab', { name: 'History' }).click();
  const back = panel.getByRole('button', { name: /All recordings/ });
  if (await back.isVisible()) await back.click();
  await panel.locator('.recordings').waitFor();
  await panel.locator('.rec-row').first().click();
  await panel.locator('.results .policy-bar').waitFor();
}

const endpointRow = (host) => panel.locator('.results .ep', { has: panel.locator('.ep-head', { hasText: host }) });

/** Expand the row of a host, if it is not, and return its policy block. */
async function policyBlockOf(host) {
  const row = endpointRow(host);
  if ((await row.locator('.ep-head').getAttribute('aria-expanded')) !== 'true') await row.locator('.ep-head').click();
  const block = row.locator('.block-policy');
  await block.waitFor();
  return block;
}

/** Everything a status must not change: colours, states, rule IDs, the row heads and their order. */
async function colours(id) {
  const view = await ext.call('view', { id });
  return {
    endpoints: view.summary.endpoints.map((e) => [e.key, e.verdict, e.state, e.ruleIds.join(','), e.priority, e.findings.join(',')]),
    verdict: view.summary.verdict,
    pageVerdict: view.summary.pageVerdict?.verdict ?? null,
    heads: await panel.locator('.results .ep-head').allInnerTexts(),
    rowClasses: await panel.locator('.results .ep').evaluateAll((els) => els.map((el) => el.className.replace(/\s*open\b/, ''))),
    badgeColours: await panel.locator('.results .ep-head .badge').evaluateAll((els) => els.map((el) => getComputedStyle(el).color)),
    header: await panel.locator('.results .headline').innerText(),
  };
}

const loadStored = (id) => ext.relay.evaluate(async (i) => (await import('/shared/storage.js')).loadRecording(i), id);
const putResources = (id, resources) => ext.relay.evaluate(async ([i, r]) => { await (await import('/shared/storage.js')).putBatch(i, { resources: r }); }, [id, resources]);
const getMeta = (id) => ext.relay.evaluate(async (i) => (await import('/shared/storage.js')).getMeta(i), id);
const putMeta = (meta) => ext.relay.evaluate(async (m) => { await (await import('/shared/storage.js')).putMeta(m); }, meta);
// The worker keeps the last recording it assembled; saving the settings drops that copy.
const dropWorkerCache = () => ext.call('settings.set', { patch: {} });

before(async () => {
  fx = await startFixture();
  profileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'scc-e2e-policy-'));
  ext = await launchExtension({ args: fx.browserArgs, userDataDir: profileDir });
  await ext.acceptFirstRun();
  await openPanel();
  await panel.waitForSelector('.idle');
});

after(async () => {
  await ext?.close();
  await fx?.close();
  if (profileDir) fs.rmSync(profileDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

test('a fresh install reads statuses under NIST IR 8547 on 2031-01-01, and the recording view says so', async () => {
  const state = await ext.call('state');
  assert.equal(state.settings.policyProfile, 'nist-ir-8547');
  assert.equal(state.settings.projectionDateDefault, '2031-01-01');
  assert.equal(state.settings.projectionDate, '');
  assert.equal(state.policy.packVersion, POLICY_PACK_VERSION);
  assert.equal(state.policy.defaultProfile, 'nist-ir-8547');
  assert.deepEqual(state.policy.profiles.map((p) => p.id), ['nist-ir-8547', 'eu-roadmap']);

  recordingId = await recordFromPanel('/amber-test');
  const view = await ext.call('view', { id: recordingId });
  // The panel gets which pack and when, never the excerpt.
  assert.deepEqual(Object.keys(view.meta.cryptoPolicy).sort(), ['evaluatedAt', 'packVersion']);
  assert.equal(view.meta.cryptoPolicy.packVersion, POLICY_PACK_VERSION);
  assert.equal(view.summary.cryptoPolicy.profileId, 'nist-ir-8547');
  assert.equal(view.summary.cryptoPolicy.asOfDate, '2031-01-01');
  const images = view.summary.endpoints.find((e) => e.host === fx.hosts.images);
  const www = view.summary.endpoints.find((e) => e.host === fx.hosts.www);
  assert.equal(images.verdict, 'red');
  assert.equal(images.policy.kex, 'deprecated');
  assert.equal(www.verdict, 'green');
  assert.equal(www.policy.kex, 'acceptable');

  const bar = panel.locator('.results .policy-bar');
  assert.equal(await bar.locator('select.policy-profile').inputValue(), 'nist-ir-8547');
  assert.equal(await bar.locator('input.policy-date').inputValue(), '2031-01-01');
  assert.match(await bar.locator('.policy-evaluated').innerText(), new RegExp(`^Evaluated with policy pack ${POLICY_PACK_VERSION.replace(/\./g, '\\.')} on \\d{4}-\\d{2}-\\d{2}\\. Re-evaluate$`));
  assert.equal(await bar.locator('.policy-outdated').count(), 0, 'the stamp is the bundled pack');

  const block = await policyBlockOf(fx.hosts.images);
  const kex = block.locator('li[data-policy-kind="kex"]');
  assert.equal(await kex.getAttribute('data-policy-status'), 'deprecated');
  assert.match(await kex.innerText(), /^Key exchange X25519 \(Classical\)\. Status under NIST IR 8547 on 2031-01-01: Deprecated\. Source: NIST IR 8547 §/);
  assert.match(await block.locator('li[data-policy-kind="signature"]').innerText(), /^Server signature \S+ \(\w[^)]*\)\. Status under NIST IR 8547 on 2031-01-01: \w/);

  // The versions table names the pack.
  const about = panel.locator('.results details', { has: panel.locator('summary', { hasText: 'Versions and limits' }) });
  await about.locator('summary').click();
  assert.match((await about.innerText()).replace(/\s+/g, ' '), new RegExp(`Policy pack ${POLICY_PACK_VERSION.replace(/\./g, '\\.')}, evaluated \\d{4}-\\d{2}-\\d{2}`));
  await about.locator('summary').click();
});

test('acceptance 4: switching the profile or the date changes status text only, never a colour, a rule ID or the order', async () => {
  const before = await colours(recordingId);
  const kex = (await policyBlockOf(fx.hosts.images)).locator('li[data-policy-kind="kex"]');
  const bar = panel.locator('.results .policy-bar');

  await bar.locator('select.policy-profile').selectOption('eu-roadmap');
  await until(async () => (await ext.call('state')).settings.policyProfile === 'eu-roadmap', { what: 'the profile to be saved' });
  await until(async () => (await kex.getAttribute('data-policy-status').catch(() => null)) === 'disallowed', { what: 'the status under the EU roadmap' });
  assert.match(await kex.innerText(), /Status under EU coordinated PQC roadmap \(high-risk use cases\) on 2031-01-01: Disallowed\. Source: EU PQC roadmap, Part 1 §4\.1/);
  assert.deepEqual(await colours(recordingId), before);

  await bar.locator('input.policy-date').fill('2026-12-01');
  await until(async () => (await ext.call('state')).settings.projectionDate === '2026-12-01', { what: 'the date to be saved' });
  await until(async () => (await kex.getAttribute('data-policy-status').catch(() => null)) === 'not-assessed', { what: 'the status at the earlier date' });
  assert.match(await kex.innerText(), /on 2026-12-01: Not assessed/);
  assert.equal(await bar.locator('input.policy-date').inputValue(), '2026-12-01');
  assert.equal(await bar.locator('select.policy-profile').inputValue(), 'eu-roadmap');
  const view = await ext.call('view', { id: recordingId });
  assert.equal(view.summary.cryptoPolicy.profileId, 'eu-roadmap');
  assert.equal(view.summary.cryptoPolicy.asOfDate, '2026-12-01');
  assert.equal(view.summary.endpoints.find((e) => e.host === fx.hosts.images).policy.kex, 'not-assessed');
  assert.deepEqual(await colours(recordingId), before);
  // The setting is read by the recording, not stored in it.
  assert.equal((await getMeta(recordingId)).cryptoPolicy.packVersion, POLICY_PACK_VERSION);

  // No wording that claims more than a status. (The certificate block shows Chrome's own
  // Certificate Transparency value, which is not a policy statement, so it is left out.)
  const text = [await panel.locator('.results .policy-bar').innerText(), ...(await panel.locator('.results .block-policy').allInnerTexts())].join('\n');
  assert.doesNotMatch(text, FORBIDDEN);
});

test('the chosen date and profile persist across a browser restart, and Reset to default goes back to 2031-01-01', async () => {
  await ext.close(); // the profile folder is ours, so it is kept
  ext = await launchExtension({ args: fx.browserArgs, userDataDir: profileDir });
  const state = await ext.call('state');
  assert.equal(state.consent?.accepted, true, 'the same profile');
  assert.equal(state.settings.projectionDate, '2026-12-01');
  assert.equal(state.settings.policyProfile, 'eu-roadmap');
  await openPanel();
  await openRecording();
  const bar = panel.locator('.results .policy-bar');
  assert.equal(await bar.locator('input.policy-date').inputValue(), '2026-12-01');
  assert.equal(await bar.locator('select.policy-profile').inputValue(), 'eu-roadmap');

  await bar.getByRole('button', { name: 'Reset to default' }).click();
  await until(async () => (await ext.call('state')).settings.projectionDate === '', { what: 'the date to be reset' });
  await until(async () => (await bar.locator('input.policy-date').inputValue()) === '2031-01-01', { what: 'the default date in the view' });
  await bar.locator('select.policy-profile').selectOption('nist-ir-8547');
  await until(async () => (await ext.call('view', { id: recordingId })).summary.cryptoPolicy.profileId === 'nist-ir-8547', { what: 'the default profile' });

  // The settings page shows the pack and the defaults, in the same words.
  await panel.getByRole('tab', { name: 'Settings' }).click();
  const section = panel.locator('.settings .policy-settings');
  await section.waitFor();
  assert.match(await section.innerText(), new RegExp(`Policy pack\\s+${POLICY_PACK_VERSION.replace(/\./g, '\\.')}`));
  assert.equal(await section.getByLabel('Profile').inputValue(), 'nist-ir-8547');
  assert.equal(await section.getByLabel('Default projection date').inputValue(), '2031-01-01');
  assert.match(await section.innerText(), /never changes a colour/);
  assert.doesNotMatch(await section.innerText(), FORBIDDEN);
});

test('a stopped recording without a stamp is stamped when it is opened, and nothing else stored changes', async () => {
  const stamped = await getMeta(recordingId);
  const { cryptoPolicy, ...bare } = stamped;
  await putMeta(bare);
  await dropWorkerCache();
  try {
    const view = await ext.call('view', { id: recordingId });
    assert.equal(view.meta.cryptoPolicy.packVersion, POLICY_PACK_VERSION);
    const after = await getMeta(recordingId);
    assert.equal(after.cryptoPolicy.packVersion, POLICY_PACK_VERSION);
    assert.ok(after.cryptoPolicy.pack?.excerpt, 'the excerpt is stored');
    const { cryptoPolicy: added, ...rest } = after;
    assert.deepEqual(rest, bare, 'only the stamp was added');
  } finally {
    await putMeta(stamped);
    await dropWorkerCache();
  }
});

test('acceptance 7: a recording stamped with an older pack keeps it, says a newer one is bundled, and Re-evaluate replaces the stamp', async () => {
  const endpointsOf = async () => (await ext.call('view', { id: recordingId })).summary.endpoints.map((e) => [e.key, e.verdict, e.state, e.ruleIds.join(',')]);
  const baseline = await endpointsOf();
  const original = await getMeta(recordingId);
  // As if an older rule set had judged the image request differently: its stored verdict
  // fields say green. Re-evaluating must judge it again and write that back.
  const stored = await loadStored(recordingId);
  const image = stored.resources.find((r) => r.url.includes(fx.hosts.images));
  assert.equal(image.verdict, 'red');
  const originalRuleId = image.ruleId;
  await putResources(recordingId, [{ ...image, verdict: 'green', ruleId: 'R-PQ-KEX' }]);
  const older = structuredClone(original);
  older.cryptoPolicy = { ...older.cryptoPolicy, packVersion: '2026.01.0', evaluatedAt: '2026-01-02T00:00:00.000Z', pack: { ...older.cryptoPolicy.pack, packVersion: '2026.01.0' } };
  older.versions = { ...older.versions, ruleSet: 'older-rules' };
  await putMeta(older);
  await dropWorkerCache();

  await panel.getByRole('tab', { name: 'History' }).click();
  await openRecording();
  const bar = panel.locator('.results .policy-bar');
  await until(async () => /2026\.01\.0/.test(await bar.locator('.policy-evaluated').innerText()), { what: 'the older stamp in the view' });
  assert.match(await bar.locator('.policy-evaluated').innerText(), /^Evaluated with policy pack 2026\.01\.0 on 2026-01-02\.$/);
  const outdated = bar.locator('.policy-outdated');
  assert.equal((await outdated.innerText()).replace(/\s+/g, ' ').trim(),`A newer policy pack (${POLICY_PACK_VERSION}) is bundled. Re-evaluate to apply it. Re-evaluate`);
  const view = await ext.call('view', { id: recordingId });
  assert.equal(view.meta.cryptoPolicy.packVersion, '2026.01.0');
  assert.equal(view.summary.cryptoPolicy.packVersion, '2026.01.0', 'read with the stamped excerpt');
  assert.notDeepEqual(await endpointsOf(), baseline, 'the tampered verdict shows until re-evaluation');

  await outdated.getByRole('button', { name: 'Re-evaluate' }).click();
  await until(async () => (await bar.locator('.policy-outdated').count()) === 0, { what: 'the notice to go' });
  const meta = await getMeta(recordingId);
  assert.equal(meta.cryptoPolicy.packVersion, POLICY_PACK_VERSION);
  assert.equal(meta.cryptoPolicy.pack.packVersion, POLICY_PACK_VERSION);
  assert.ok(meta.cryptoPolicy.evaluatedAt > older.cryptoPolicy.evaluatedAt);
  assert.equal(meta.versions.ruleSet, RULESET.version, 'today\'s rules');
  assert.equal(meta.versions.pqAllowlist, RULESET.pqAllowlist.version);
  assert.equal(meta.ruleSet.version, RULESET.version);
  const now = await ext.call('view', { id: recordingId });
  assert.equal(now.summary.cryptoPolicy.packVersion, POLICY_PACK_VERSION);
  assert.match(await bar.locator('.policy-evaluated').innerText(), new RegExp(`^Evaluated with policy pack ${POLICY_PACK_VERSION.replace(/\./g, '\\.')} on \\d{4}-\\d{2}-\\d{2}\\. Re-evaluate$`));
  // Every request was judged again and written back; the summary in the history follows.
  const again = (await loadStored(recordingId)).resources.find((r) => r.id === image.id);
  assert.deepEqual([again.verdict, again.ruleId], ['red', originalRuleId]);
  assert.deepEqual(await endpointsOf(), baseline);
  assert.equal(meta.verdict, original.verdict);
  assert.deepEqual(meta.counts, original.counts);
});

test('a running recording cannot be re-evaluated', async () => {
  await page.goto(`${fx.origins.www}/plain`);
  const info = await ext.call('start', { tabId: await ext.tabIdOf(page) });
  try {
    await assert.rejects(ext.call('re-evaluate', { id: info.id }), /still running/);
    const live = await ext.call('view', { id: info.id });
    assert.equal(live.policy.stamp, null, 'stamped when it stops');
    assert.equal(live.summary.cryptoPolicy.packVersion, POLICY_PACK_VERSION);
  } finally {
    await ext.call('stop');
  }
});

test('the panel logged no error or warning', () => {
  assert.deepEqual(problems, []);
});
