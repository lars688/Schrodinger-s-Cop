// The journeys the end-to-end tests walk through the fixture shop, as a user would.

import { sleep, until } from './browser.mjs';

/** Home, offers, products, basket: no typed input and no form submission. */
export async function browseJourney(page) {
  await page.click('#offers');
  await page.waitForSelector('#offers-out li');
  await page.click('#nav-products');
  await page.waitForSelector('#add');
  await page.click('#add');
  await page.waitForFunction(() => document.getElementById('basket-state').textContent.includes('1 item'));
  await page.mouse.wheel(0, 900);
  await sleep(400);
}

/** The full journey: browse, then check out with typed data and a form submission. */
export async function checkoutJourney(page, typed = { name: 'Ada Lovelace-SECRET1', email: 'ada-SECRET2@example.org', password: 'hunter2-SECRET3' }) {
  await browseJourney(page);
  await page.click('text=Go to checkout');
  await page.waitForSelector('form');
  await page.getByLabel('Name').click();
  await page.keyboard.type(typed.name);
  await page.getByLabel('Email').click();
  await page.keyboard.type(typed.email);
  await page.getByLabel('Password').click();
  await page.keyboard.type(typed.password);
  await page.getByLabel('Gift wrap').check();
  await page.getByRole('button', { name: 'Place order' }).click();
  await page.waitForSelector('#done');
  await sleep(500);
}

/**
 * Record one journey with the extension and return the stored metadata.
 * @param {object} ext from launchExtension
 * @param {import('playwright').Page} page already on the start URL
 * @param {(page: import('playwright').Page) => Promise<void>} walk
 */
export async function record(ext, page, walk, startOptions = {}) {
  const { tabId, ...info } = await startRecording(ext, page, startOptions);
  await sleep(1200);
  if (walk) await walk(page);
  await ext.settledView(info.id);
  const meta = await ext.call('stop');
  return { id: info.id, meta, tabId };
}

/**
 * Start a recording on the page's tab and wait until the reload that the start
 * triggers has committed and loaded, so the next step cannot race it.
 */
export async function startRecording(ext, page, startOptions = {}) {
  const tabId = await ext.tabIdOf(page);
  const info = await ext.call('start', { tabId, ...startOptions });
  await until(async () => (await ext.call('view', { id: info.id })).events.some((e) => e.type === 'navigation'), { what: 'the reload after the start' });
  await page.waitForLoadState('load');
  return { ...info, tabId };
}

/** Stop a recording a failed test left running, so the next test starts clean. */
export async function ensureIdle(ext) {
  const state = await ext.call('state');
  if (state.active && !state.protection?.locked) await ext.call('stop');
}

/** Write the files of an export result under a folder; returns the folder of the first file. */
export async function writeExport(result, dir) {
  const fs = await import('node:fs');
  const path = await import('node:path');
  let top = dir;
  for (const file of result.files) {
    const target = path.join(dir, ...file.name.split('/'));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, file.text, 'utf8');
    if (file.name.includes('/')) top = path.join(dir, file.name.split('/')[0]);
  }
  return top;
}
