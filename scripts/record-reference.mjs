// Record a live page with the extension and save the native recording file, to build a
// reference fixture with scripts/make-fixture.mjs.
//
//   node scripts/record-reference.mjs <https://url> <out.json> [--wait-ms 6000]
//
// The browser loads the extension, accepts the first-run screen without the preflight
// check, opens the address, starts a recording (which reloads the tab), scrolls to the end
// of the page so lazy content loads, waits, stops and exports the recording unencrypted.
// The raw file holds addresses with paths: keep it out of the repository and run
// make-fixture.mjs on it.

import { writeFileSync } from 'node:fs';
import { launchExtension, sleep, until } from '../test/helpers/browser.mjs';

const [url, out, ...rest] = process.argv.slice(2);
if (!url || !out || !/^https:\/\//.test(url)) {
  console.error('usage: node scripts/record-reference.mjs <https://url> <out.json> [--wait-ms 6000]');
  process.exit(2);
}
const waitAt = rest.indexOf('--wait-ms');
const waitMs = waitAt >= 0 ? Number(rest[waitAt + 1]) : 6000;

const ext = await launchExtension();
try {
  await ext.acceptFirstRun();
  const page = await ext.context.newPage();
  await page.goto(url, { waitUntil: 'load' });
  const { id } = await ext.call('start', { tabId: await ext.tabIdOf(page), name: `Reference recording of ${new URL(url).host}` });
  await until(async () => (await ext.call('view', { id })).events.some((e) => e.type === 'navigation'), { what: 'the reload after the start', timeout: 30_000 });
  await page.waitForLoadState('load');
  // Scroll in steps, so that lazily loaded images and frames are requested.
  for (let i = 0; i < 12; i += 1) {
    await page.mouse.wheel(0, 1200);
    await sleep(300);
  }
  await sleep(waitMs);
  await ext.settledView(id, { quietMs: 1500, timeout: 30_000 });
  await ext.call('stop');
  const view = await ext.call('view', { id });
  const result = await ext.call('export', { id, kind: 'native', options: {} });
  writeFileSync(out, result.files[0].text);
  const c = view.summary.counts;
  console.log(`${out}: ${c.resources.total} requests, ${c.states.total} endpoints, verdict ${view.summary.verdict}, page verdict ${view.summary.pageVerdict?.verdict ?? 'none'}`);
} finally {
  await ext.close();
}
