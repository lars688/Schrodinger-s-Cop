#!/usr/bin/env node
// Measures what a recording adds to page load time (PER-01: no more than 10 %).
//
// The fixture shop is loaded many times in one tab, alternating between "recording"
// and "not recording". In both states the HTTP cache is off, because a recording
// switches it off (LC-04); what is compared is the cost of observing, not of caching.
// Time is navigation start to the end of the load event, as the page itself reports it.
//
//   node scripts/measure-overhead.mjs [rounds] [latency in ms]
//
// A local fixture answers in a few milliseconds, so a fixed cost per load shows as a
// larger share here than on a real site, where network latency dominates the load. The
// second argument adds that latency to every request of the page (browser-side network
// emulation), which gives a figure closer to a real site.

import { startFixture } from '../test/helpers/fixture-site.mjs';
import { launchExtension, sleep } from '../test/helpers/browser.mjs';
import { startRecording } from '../test/helpers/journeys.mjs';

const rounds = Math.max(3, Number(process.argv[2]) || 12);
const latency = Math.max(0, Number(process.argv[3]) || 0);
const LOADS_PER_ROUND = 5;

const median = (values) => { const s = [...values].sort((a, b) => a - b); const m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
const mean = (values) => values.reduce((a, b) => a + b, 0) / values.length;

async function loadTime(page, url) {
  await page.goto(url, { waitUntil: 'load' });
  // The load event has fired; loadEventEnd is set a moment later.
  await page.waitForFunction(() => performance.getEntriesByType('navigation')[0]?.loadEventEnd > 0);
  return page.evaluate(() => { const n = performance.getEntriesByType('navigation')[0]; return n.loadEventEnd - n.startTime; });
}

const fx = await startFixture();
const ext = await launchExtension({ args: fx.browserArgs });
try {
  await ext.acceptFirstRun();
  const page = await ext.context.newPage();
  const cdp = await ext.context.newCDPSession(page);
  await cdp.send('Network.enable');
  await cdp.send('Network.setCacheDisabled', { cacheDisabled: true });
  if (latency) await cdp.send('Network.emulateNetworkConditions', { offline: false, latency, downloadThroughput: -1, uploadThroughput: -1 });
  const url = `${fx.origins.www}/`;
  for (let i = 0; i < 5; i++) await loadTime(page, url); // warm-up: connections, code caches

  const off = [];
  const on = [];
  for (let round = 0; round < rounds; round++) {
    for (let i = 0; i < LOADS_PER_ROUND; i++) off.push(await loadTime(page, url));
    await startRecording(ext, page);
    await sleep(300);
    for (let i = 0; i < LOADS_PER_ROUND; i++) on.push(await loadTime(page, url));
    await ext.call('stop');
    await sleep(200);
  }
  for (const meta of await ext.call('list')) await ext.call('delete', { id: meta.id });

  const overhead = (a, b) => `${(((b - a) / a) * 100).toFixed(1)} %`;
  console.log(`Loads per state: ${off.length} (${rounds} rounds of ${LOADS_PER_ROUND}), about 25 requests to 11 endpoints per load, ${latency ? `${latency} ms added latency per request` : 'no added latency'}`);
  console.log(`Not recording: median ${median(off).toFixed(1)} ms, mean ${mean(off).toFixed(1)} ms`);
  console.log(`Recording:     median ${median(on).toFixed(1)} ms, mean ${mean(on).toFixed(1)} ms`);
  console.log(`Overhead:      median ${overhead(median(off), median(on))}, mean ${overhead(mean(off), mean(on))} (${(median(on) - median(off)).toFixed(1)} ms per load at the median)`);
} finally {
  await ext.close();
  await fx.close();
}
