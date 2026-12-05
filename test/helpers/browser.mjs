// Starts Chromium with the unpacked extension and gives the tests a way to talk to
// its background worker the same way the side panel does: from an extension page.

import { chromium } from 'playwright';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * The setting that trusts the fixture site's certificate authorities, see acceptFirstRun:
 * its own CAs, and the second CA the comparison test re-issues the vendor hosts with.
 */
export const FIXTURE_TRUST = Object.freeze({ trustedInterceptionIssuers: ['Fixture Issuing CA', 'Other Root R9'] });

export const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const EXTENSION_DIR = path.join(ROOT, 'extension');

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Poll until `fn` returns something truthy. */
export async function until(fn, { timeout = 10_000, every = 100, what = 'condition' } = {}) {
  const deadline = Date.now() + timeout;
  let last;
  for (;;) {
    try { last = await fn(); } catch (error) { last = undefined; if (Date.now() > deadline) throw error; }
    if (last) return last;
    if (Date.now() > deadline) throw new Error(`Timed out waiting for ${what}`);
    await sleep(every);
  }
}

/**
 * @param {object} options
 * @param {string[]} [options.args] extra Chromium arguments (the fixture's browserArgs)
 * @param {boolean} [options.headless]
 * @param {string} [options.userDataDir] reuse a profile; it is then not deleted on close
 * @param {string} [options.downloadsPath]
 * @param {string[]} [options.extraExtensions] folders of other unpacked extensions to load beside this one
 */
export async function launchExtension({ args = [], headless = true, userDataDir = null, downloadsPath = undefined, extraExtensions = [] } = {}) {
  const ownProfile = !userDataDir;
  const profile = userDataDir ?? fs.mkdtempSync(path.join(os.tmpdir(), 'scc-e2e-'));
  const context = await chromium.launchPersistentContext(profile, {
    channel: 'chromium',
    headless,
    acceptDownloads: true,
    downloadsPath,
    viewport: { width: 1100, height: 800 },
    args: [
      `--disable-extensions-except=${[EXTENSION_DIR, ...extraExtensions].join(',')}`,
      `--load-extension=${[EXTENSION_DIR, ...extraExtensions].join(',')}`,
      ...args,
    ],
  });

  // Other extensions loaded for a test have no worker, or a worker of their own: ours is
  // the one that serves the panel.
  const ours = (w) => w.url().endsWith('/background/service-worker.js');
  let worker = context.serviceWorkers().find(ours);
  if (!worker) worker = await context.waitForEvent('serviceworker', { predicate: ours, timeout: 15_000 });
  const extensionId = new URL(worker.url()).host;
  const panelUrl = `chrome-extension://${extensionId}/panel/panel.html`;

  // A bare extension page that only relays messages; the panel itself is tested separately.
  const relay = await context.newPage();
  await relay.goto(`chrome-extension://${extensionId}/manifest.json`);

  async function call(type, payload = {}) {
    const response = await relay.evaluate(([t, p]) => chrome.runtime.sendMessage({ type: t, payload: p }), [type, payload]);
    if (!response) throw new Error(`No answer to "${type}"`);
    if (!response.ok) throw Object.assign(new Error(response.error?.message ?? 'failed'), { code: response.error?.code ?? null });
    return response.result;
  }

  /** The chrome.tabs id of a Playwright page. */
  async function tabIdOf(page) {
    const session = await context.newCDPSession(page);
    const { targetInfo } = await session.send('Target.getTargetInfo');
    await session.detach();
    const targets = await relay.evaluate(() => chrome.debugger.getTargets());
    const match = targets.find((t) => t.id === targetInfo.targetId);
    if (!match?.tabId) throw new Error('The page has no tab id.');
    return match.tabId;
  }

  /**
   * Accept the first-run notice. The tests written before the summary-first panel read the
   * details, so they start with “Always show details” on; pass summaryFirst to keep the default.
   */
  async function acceptFirstRun({ summaryFirst = false, trustFixtureCa = true, ...options } = {}) {
    if (!summaryFirst) await call('settings.set', { patch: { alwaysShowDetails: true } });
    // The fixture site's own certificate authority signs unrelated vendor hosts, which is what
    // a proxy looks like. The tests trust it, as a user trusts a company or test CA; the
    // interception tests switch this off.
    if (trustFixtureCa) await call('settings.set', { patch: FIXTURE_TRUST });
    return call('consent.accept', { preflightEnabled: false, ...options });
  }

  /** The assembled view of a recording, once the worker has caught up with the page. */
  async function settledView(id, { quietMs = 700, timeout = 10_000 } = {}) {
    let last = -1;
    let stableSince = Date.now();
    const deadline = Date.now() + timeout;
    for (;;) {
      const view = await call('view', { id });
      const n = view.summary.counts.resources.total;
      if (n !== last) { last = n; stableSince = Date.now(); }
      if (Date.now() - stableSince >= quietMs || Date.now() > deadline) return view;
      await sleep(150);
    }
  }

  return {
    context, worker, extensionId, panelUrl, relay, profile, call, tabIdOf, acceptFirstRun, settledView,
    async close() {
      await context.close().catch(() => {});
      if (ownProfile) fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
    },
  };
}
