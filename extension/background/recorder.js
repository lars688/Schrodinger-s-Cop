// Recording lifecycle (section 6.1 "Recording lifecycle", LC-01 to LC-14).
//
// One RecordingManager lives in the background worker. While no recording is
// active it holds no debugger session, installs no script and stores no page data.

import {
  CaptureController, CaptureSession, STOP_REASON, applyLabels, applyPriority, assembleRecording, priorityMappingFromSettings, priorityMappingText, buildInventory, clamp, createGuard, createMeta,
  endpointDetail, finishMeta, inventoryOptions, isWithinDomain, isoWithOffset, matchesHostPattern, parseUrl, readIntegrityMessage, redactUrl, registrableDomain,
  sanitiseStep, summaryOf, describeStep, stepRisk, journeyStats, pagesOpened, RULESET, MIN_CHROME_VERSION, POLICY_PACK_VERSION,
} from '../core/index.js';
import * as store from '../shared/storage.js';
import { DebuggerChannel, explainAttachError } from './debugger-channel.js';
import { lookupTabs, runPreflight } from './lookup.js';
import {
  OBSERVER_SOURCE, OBSERVER_STOP_SOURCE, RECORDER_BINDING, RECORDER_SOURCE, RECORDER_SOURCE_NO_TRACE, RECORDER_STOP_SOURCE, RECORDER_WORLD,
} from './page-recorder.js';

const FLUSH_MS = 400;
const LIVE_MS = 700;
const SHARED_WORKER_POLL_MS = 2500;
const MAX_TRACE_POINTS = 20_000;
const MAX_EVENTS = 5000;

export class StartError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'StartError';
    this.code = code;
  }
}

async function chromeVersion() {
  try {
    const data = await navigator.userAgentData.getHighEntropyValues(['fullVersionList']);
    const entry = data.fullVersionList.find((b) => /^(Google Chrome|Chromium)$/.test(b.brand)) ?? data.fullVersionList.find((b) => !/not.?a.?brand/i.test(b.brand));
    if (entry) return `${entry.brand} ${entry.version}`;
  } catch { /* fall through */ }
  const m = /Chrome\/([\d.]+)/.exec(navigator.userAgent);
  return m ? `Chrome ${m[1]}` : 'unknown';
}

function majorOf(version) {
  const m = /(\d+)\./.exec(version);
  return m ? Number(m[1]) : 0;
}

/**
 * What the settings change in how a recording is read: the policy profile and projection
 * date (WP10), and the trusted interception products and issuers.
 */
export function policyOptions(settings) {
  return { policyProfile: settings.policyProfile, asOfDate: settings.projectionDate || settings.projectionDateDefault, trustedInterception: trustedInterceptionOf(settings) };
}

/** The trusted interception list of the settings, as the inventory takes it. */
export function trustedInterceptionOf(settings) {
  return { products: settings?.trustedInterceptionProducts ?? null, issuers: settings?.trustedInterceptionIssuers ?? [] };
}

/**
 * The summary of an inventory for the panel, with the policy reading (WP10): per endpoint
 * the worst status per kind, and for the recording the profile, the date and the pack it
 * was read with. Statuses only: nothing here is or changes a colour.
 */
export function summaryWithPolicy(inventory) {
  const summary = summaryOf(inventory);
  const byKey = new Map(inventory.endpoints.map((e) => [e.key, e.policy ?? null]));
  for (const ep of summary.endpoints) ep.policy = byKey.get(ep.key) ?? null;
  summary.cryptoPolicy = inventory.cryptoPolicy ?? null;
  return summary;
}

/**
 * The policy part of a view (WP10): the pack the recording was stamped with, the pack
 * bundled with this build, and the profile and dates the settings hold.
 */
export function policyView(meta, settings) {
  return {
    stamp: meta?.cryptoPolicy ? { packVersion: meta.cryptoPolicy.packVersion ?? null, evaluatedAt: meta.cryptoPolicy.evaluatedAt ?? null } : null,
    bundledPackVersion: POLICY_PACK_VERSION,
    sourcePackVersion: meta?.sourcePackVersion ?? null,
    settings: { policyProfile: settings.policyProfile, projectionDate: settings.projectionDate, projectionDateDefault: settings.projectionDateDefault },
  };
}

export class RecordingManager {
  /**
   * @param {{notify: (type: string, payload?: object) => void}} options
   */
  constructor({ notify }) {
    this.notify = notify;
    /** @type {object|null} */
    this.active = null;
    this.starting = false;
    this.writeChain = Promise.resolve();
  }

  // ---- queries -------------------------------------------------------------------

  isActive() {
    return Boolean(this.active);
  }

  activeInfo() {
    const a = this.active;
    if (!a) return null;
    return {
      id: a.meta.id,
      tabId: a.tabId,
      targetDomain: a.meta.targetDomain,
      startedAt: a.meta.startedAt,
      startedAtMs: a.meta.startedAtMs,
      fullUrls: a.meta.fullUrls,
      excursionHosts: a.meta.excursionHosts,
      preflight: a.meta.preflight,
      sourceRecordingId: a.meta.sourceRecordingId,
      requests: a.capture.resources.size,
      steps: a.steps.length,
      limitReached: a.capture.limitReached,
    };
  }

  /** Inventory of the active recording, rebuilt at most once per change. */
  async activeInventory() {
    const a = this.active;
    if (!a) return null;
    // The shelf life and the priority mapping can change while the recording runs.
    const settings = await store.getSettings();
    const mapping = priorityMappingFromSettings(settings);
    const policy = policyOptions(settings);
    const version = `${a.version}|${a.meta.shelfLife}|${priorityMappingText(mapping)}|${settings.certExpiringDays}|${policy.policyProfile}|${policy.asOfDate}|${JSON.stringify(policy.trustedInterception)}`;
    if (!a.inventory || a.inventoryVersion !== version) {
      const labels = await store.getLabels();
      const base = buildInventory({ ...inventoryOptions(a.meta), certExpiringDays: settings.certExpiringDays, ...policy, resources: a.capture.resources.values(), certs: a.capture.certs });
      a.inventory = applyPriority(applyLabels(base, labels), { shelfLife: a.meta.shelfLife, mapping });
      a.inventoryVersion = version;
    }
    return a.inventory;
  }

  async activeView() {
    const a = this.active;
    if (!a) return null;
    const inventory = await this.activeInventory();
    const settings = await store.getSettings();
    return {
      meta: { ...a.meta, ruleSet: undefined },
      live: true,
      summary: summaryWithPolicy(inventory),
      policy: policyView(a.meta, settings),
      journey: this.journeyView(a.steps),
      coverage: { pages: pagesOpened(a.events) },
      events: a.events.slice(-200),
      replay: a.replay?.publicState() ?? null,
    };
  }

  journeyView(steps, patterns) {
    return {
      stats: journeyStats(steps, patterns),
      steps: steps.slice(-400).map((s) => ({
        seq: s.scc?.seq, type: s.type, t: s.scc?.t ?? 0, description: describeStep(s, { redact: true }),
        input: s.type === 'change', risk: stepRisk(s, patterns).risk, frame: Boolean(s.scc?.frameUrl),
      })),
    };
  }

  async activeDetail(endpointKey, options) {
    const a = this.active;
    if (!a) return null;
    return endpointDetail(await this.activeInventory(), a.capture.resources, endpointKey, options);
  }

  /** The active recording as storage would hand it over, for exports made while recording. */
  async activeRecording() {
    const a = this.active;
    if (!a) return null;
    return assembleRecording({
      meta: a.meta, resources: [...a.capture.resources.values()], certs: [...a.capture.certs.values()], steps: a.steps, events: a.events, pointerTrace: a.trace,
    }, { labels: await store.getLabels(), ...policyOptions(await store.getSettings()) });
  }

  // ---- start ---------------------------------------------------------------------

  /**
   * Start a recording on a tab: the one explicit start action (LC-02).
   * @param {object} options
   * @param {number} options.tabId
   * @param {boolean} [options.fullUrls] keep query strings for this recording (PRV-02)
   * @param {string[]} [options.excursionHosts] hosts the top-level page may visit without stopping (LC-11)
   * @param {string} [options.name]
   * @param {string} [options.shelfLife] how long the data of the journey must stay confidential (work package 4)
   * @param {{sourceRecordingId: string, targetDomain: string, startUrl: string, create?: (active: object) => object}} [options.replay]
   *   `create` builds the replay engine before the first navigation, so it sees that page load.
   */
  async start(options) {
    if (this.active || this.starting) throw new StartError('busy', 'A recording is already running. Stop it before you start another.');
    this.starting = true;
    try {
      return await this.startInner(options);
    } finally {
      this.starting = false;
    }
  }

  async startInner({ tabId, fullUrls = false, excursionHosts = [], name = '', shelfLife, replay = null }) {
    const consent = await store.getConsent();
    if (!consent?.accepted) throw new StartError('needs-consent', 'Read and confirm the first-run notice before the first recording.');
    const protection = await store.protectionState();
    if (protection.locked) throw new StartError('locked', 'Stored recordings are locked. Enter the passphrase first.');

    const version = await chromeVersion();
    if (majorOf(version) && majorOf(version) < MIN_CHROME_VERSION) {
      throw new StartError('old-browser', `This build needs Chrome ${MIN_CHROME_VERSION} or newer; this is ${version}.`);
    }

    let tab;
    try { tab = await chrome.tabs.get(tabId); } catch { throw new StartError('no-tab', 'The tab is gone.'); }
    if (tab.incognito) throw new StartError('incognito', 'Incognito windows are not recorded.');

    // The page address is read here, at the start action, and not before.
    const targets = await chrome.debugger.getTargets();
    const target = targets.find((t) => t.tabId === tabId && t.type === 'page');
    const pageUrl = parseUrl(target?.url ?? '');
    let startUrl;
    let targetDomain;
    if (replay) {
      // A replay takes the tab over. It does not start on a page of another site: what
      // that page still has in flight would be recorded as if the target site had asked
      // for it, and the journey recorder would be placed in that page.
      const inDomain = pageUrl && /^https?:$/.test(pageUrl.protocol) && isWithinDomain(pageUrl.hostname, replay.targetDomain);
      if (!inDomain && target?.url !== 'about:blank') {
        throw new StartError('wrong-tab', `A replay starts on a page of ${replay.targetDomain} or on an empty tab (about:blank). Open one in this tab first.`);
      }
      startUrl = replay.startUrl;
      targetDomain = replay.targetDomain;
    } else {
      if (!pageUrl || !/^https?:$/.test(pageUrl.protocol)) {
        throw new StartError('not-recordable', 'Open the site you want to record in this tab first. Only http and https pages can be recorded.');
      }
      startUrl = pageUrl.href;
      targetDomain = registrableDomain(pageUrl.hostname);
    }

    const settings = await store.getSettings();
    const startedAtMs = Date.now();
    const cacheDisabled = settings.disableCacheWhileRecording !== false;
    const cleanExcursions = [...new Set((excursionHosts ?? []).map((h) => String(h).trim().toLowerCase()).filter((h) => /^[a-z0-9*.-]{1,253}$/.test(h)))].slice(0, 20);
    let meta = createMeta({
      targetDomain,
      startUrl: fullUrls ? startUrl : redactUrl(startUrl),
      startedAtMs,
      fullUrls,
      excursionHosts: cleanExcursions,
      name: clamp(name, 120),
      shelfLife,
      chromeVersion: version,
      extensionVersion: chrome.runtime.getManifest().version,
      ruleSet: RULESET,
      preflight: settings.preflightEnabled ? { status: 'pending', endpoint: settings.preflightEndpoint, group: '', protocol: '', checkedAt: '', detail: null } : { status: 'disabled', endpoint: settings.preflightEndpoint, group: '', protocol: '', checkedAt: '', detail: null },
      sourceRecordingId: replay?.sourceRecordingId ?? null,
      cacheDisabled,
      integrityObserved: true,
      cspObserved: true,
      tiers: { lowQueryParamsData: settings.tierLowQueryParamsData, lowQueryParamsOther: settings.tierLowQueryParamsOther },
    });
    meta.tabId = tabId;
    meta.tabTarget = target?.id ?? null;

    const recorderSource = settings.recordPointerTrace ? RECORDER_SOURCE : RECORDER_SOURCE_NO_TRACE;
    const guard = createGuard('capture', {
      recorderSource,
      recorderStopSource: RECORDER_STOP_SOURCE,
      observerSource: OBSERVER_SOURCE,
      observerStopSource: OBSERVER_STOP_SOURCE,
      worldName: RECORDER_WORLD,
      bindingName: RECORDER_BINDING,
      allowNavigation: (u) => isWithinDomain(u.hostname, targetDomain),
    });
    const channel = new DebuggerChannel({ tabId, guard });

    try {
      await channel.attach();
    } catch (error) {
      // Nothing was recorded and nothing is stored (LC-13).
      const explained = explainAttachError(error);
      throw new StartError(explained.policy ? 'policy-blocked' : 'attach-failed', explained.message);
    }

    const capture = new CaptureSession({ startedAt: startedAtMs, fullUrls, ruleSet: meta.ruleSet, maxResources: settings.maxRequests });
    const a = {
      meta, tabId, guard, channel, capture, settings, recorderSource,
      controller: null,
      steps: [], stepSeq: 0, dirtySteps: new Set(),
      events: [], eventSeq: 0, dirtyEvents: [],
      trace: [], traceDirty: false,
      version: 0, inventory: null, inventoryVersion: -1,
      flushTimer: 0, liveTimer: 0, workerTimer: 0, stateDirty: true,
      stopping: false, replay: null, sawFirstNavigation: false,
      recorderStopped: null,
    };
    a.controller = new CaptureController({
      capture,
      disableCache: cacheDisabled,
      send: (method, params, session) => channel.send(method, params, session),
      onSession: ({ sessionId, type }) => {
        a.stateDirty = true;
        // Child frames in other processes get the journey recorder too.
        if (type === 'iframe' || type === 'page') this.installRecorder(a, sessionId).catch(() => {});
      },
    });
    capture.on('mainFrameNavigated', (e) => this.onMainFrameNavigated(a, e));
    capture.on('mainFrameViewChanged', (e) => this.onMainFrameViewChanged(a, e));
    capture.on('popup', (e) => this.onPopup(a, e));
    capture.on('limit', () => this.stop(STOP_REASON.LIMIT_REACHED, `The ceiling of ${settings.maxRequests} requests was reached.`));

    this.active = a;
    try {
      if (replay?.create) a.replay = replay.create(a);
      await store.putMeta(meta);
      await a.controller.start();
      await this.installRecorder(a, '');
      const metrics = await channel.send('Page.getLayoutMetrics', {}).catch(() => null);
      const vp = metrics?.cssVisualViewport ?? metrics?.visualViewport;
      if (vp?.clientWidth) this.addStep(a, { type: 'setViewport', width: vp.clientWidth, height: vp.clientHeight, deviceScaleFactor: 1, ts: startedAtMs });
      this.addStep(a, { type: 'navigate', url: startUrl, ts: startedAtMs });
      this.addEvent(a, 'started', { host: parseUrl(startUrl)?.hostname ?? null, detail: replay ? 'Replay of an earlier recording.' : null });
      if (replay) await channel.send('Page.navigate', { url: startUrl });
      // With the cache left on by choice, the first load uses it like every later one.
      else await channel.send('Page.reload', { ignoreCache: cacheDisabled });
    } catch (error) {
      await this.stop(STOP_REASON.ERROR, `Start failed: ${error.message}`);
      throw new StartError('start-failed', `The recording could not start: ${error.message}`);
    }

    chrome.action.setBadgeBackgroundColor({ color: '#b3261e' }).catch(() => {});
    chrome.action.setBadgeText({ text: 'REC' }).catch(() => {});
    chrome.action.setTitle({ title: `Schrödinger’s Cop: recording ${targetDomain}` }).catch(() => {});
    a.workerTimer = setInterval(() => this.pollSharedWorkers(a).catch(() => {}), SHARED_WORKER_POLL_MS);

    if (settings.preflightEnabled) {
      runPreflight(settings, meta.ruleSet).then((result) => {
        if (this.active !== a) return;
        a.meta = { ...a.meta, preflight: result };
        a.version += 1;
        this.queue(() => store.putMeta(a.meta));
        this.addEvent(a, 'preflight', { host: parseUrl(result.endpoint)?.hostname ?? null, detail: result.status === 'pq-ok' ? `PQ negotiated (${result.group})` : result.status === 'no-pq' ? `PQ not negotiated (${result.group || 'no group'})` : `Check failed: ${result.detail ?? ''}` });
        this.scheduleLive(a);
      }).catch(() => {});
    }

    this.notify('state');
    this.scheduleFlush(a);
    return this.activeInfo();
  }

  async installRecorder(a, session) {
    await a.channel.send('Runtime.enable', {}, session);
    await a.channel.send('Runtime.addBinding', {}, session);
    await a.channel.send('Page.addScriptToEvaluateOnNewDocument', { source: a.recorderSource }, session);
    // The integrity observer, in the same world and on the same binding.
    await a.channel.send('Page.addScriptToEvaluateOnNewDocument', { source: OBSERVER_SOURCE }, session);
  }

  // ---- events from the debugger ----------------------------------------------------

  /** @returns {boolean} true when the event belonged to the active recording */
  onDebuggerEvent(source, method, params) {
    const a = this.active;
    if (!a) return false;
    if (source.tabId !== undefined && lookupTabs.has(source.tabId)) return false;
    const session = a.channel.sessionOf(source);
    if (session === null) return false;
    if (!a.guard.event(method, params)) return true; // ours, and dropped on purpose
    if (a.stopping) {
      // While stopping, the only thing still heard is the recorder confirming its removal.
      if (a.recorderStopped && method === 'Runtime.bindingCalled') this.onBinding(a, params);
      return true;
    }
    if (method === 'Runtime.bindingCalled') {
      this.onBinding(a, params);
      return true;
    }
    if (session === '' && method === 'Page.loadEventFired') a.replay?.onLoad();
    if (a.controller.handleEvent(session, method, params)) {
      a.version += 1;
      if (method.startsWith('Target.')) a.stateDirty = true;
      this.scheduleFlush(a);
      this.scheduleLive(a);
    }
    return true;
  }

  onDebuggerDetach(source, reason) {
    const a = this.active;
    if (!a) return;
    if (source.targetId && a.channel.extraTargets.has(source.targetId)) {
      a.channel.forgetTarget(source.targetId);
      a.capture.unregisterSession(`tw:${source.targetId}`);
      return;
    }
    if (source.tabId !== a.tabId || a.stopping) return;
    a.channel.attached = false;
    if (reason === 'canceled_by_user') {
      this.stop(STOP_REASON.DEBUGGER_CANCELLED, 'The debugging banner was dismissed with Cancel.');
    } else if (reason === 'replaced_with_devtools') {
      this.stop(STOP_REASON.DEVTOOLS_OPENED, 'Another debugger took over the tab.');
    } else {
      // "target_closed": the tab closed, or it moved to a page that cannot be debugged.
      chrome.tabs.get(a.tabId).then(
        () => this.stop(STOP_REASON.LEFT_DOMAIN, 'The tab moved to a page that cannot be recorded.'),
        () => this.tabGone(a),
      );
    }
  }

  onTabRemoved(tabId, removeInfo) {
    const a = this.active;
    if (!a || a.tabId !== tabId || a.stopping) return;
    a.channel.attached = false;
    this.tabGone(a, removeInfo ?? {});
  }

  /**
   * The recorded tab is gone. Say whether only the tab went or the browser with it:
   * when the last window closes, the stop reason is "browser closed".
   */
  tabGone(a, removeInfo = null) {
    if (removeInfo) a.goneInfo = removeInfo;
    if (a.goneTimer !== undefined) return;
    // The debugger reports the loss first; tabs.onRemoved follows with the window detail.
    a.goneTimer = setTimeout(async () => {
      let reason = STOP_REASON.TAB_CLOSED;
      let detail = null;
      if (a.goneInfo?.isWindowClosing) {
        const others = await chrome.windows.getAll({ windowTypes: ['normal'] })
          .then((windows) => windows.filter((w) => w.id !== a.goneInfo.windowId).length, () => 0);
        if (others) detail = 'The window of the tab was closed.';
        else { reason = STOP_REASON.BROWSER_CLOSED; detail = 'The last browser window was closed.'; }
      }
      this.stop(reason, detail);
    }, removeInfo ? 0 : 150);
  }

  /** A single-page application showed another view under a new address, without loading a document. */
  onMainFrameViewChanged(a, { url }) {
    const u = parseUrl(url);
    if (!u || !/^https?:$/.test(u.protocol) || !isWithinDomain(u.hostname, a.meta.targetDomain)) return;
    const page = redactUrl(url);
    if (page === a.lastPage) return; // only the query string or the fragment changed
    a.lastPage = page;
    this.addEvent(a, 'view', { host: u.hostname, url: a.meta.fullUrls ? url : page });
  }

  onMainFrameNavigated(a, { url, loaderId }) {
    const u = parseUrl(url);
    if (!u) return;
    if (u.protocol === 'about:' || u.protocol === 'chrome-error:') return; // blank and error pages are not a destination
    const host = u.hostname;
    const inside = /^https?:$/.test(u.protocol) && isWithinDomain(host, a.meta.targetDomain);
    const excursion = /^https?:$/.test(u.protocol) && a.meta.excursionHosts.some((p) => matchesHostPattern(host, p));
    if (!inside && !excursion) {
      // The document the tab went to belongs to the other site, not to this recording.
      const recorded = (r) => isWithinDomain(r.host, a.meta.targetDomain) || a.meta.excursionHosts.some((p) => matchesHostPattern(r.host, p));
      const removed = a.capture.discardDeparture(loaderId, recorded);
      if (removed.resources.length) this.queue(() => store.deleteResources(a.meta.id, removed.resources));
      if (removed.certs.length) this.queue(() => store.deleteCerts(a.meta.id, removed.certs));
      this.stop(STOP_REASON.LEFT_DOMAIN, `The top-level page went to ${host || u.protocol}.`);
      return;
    }
    this.addEvent(a, excursion && !inside ? 'excursion' : 'navigation', { host, url: a.meta.fullUrls ? url : redactUrl(url) });
    a.lastPage = redactUrl(url);

    a.replay?.onNavigated(url);
    // Journey: a navigation right after a click or a key press belongs to that step.
    // The first navigation is the reload or the replay start, which is already a step.
    if (!a.sawFirstNavigation) { a.sawFirstNavigation = true; return; }
    const last = a.steps[a.steps.length - 1];
    const now = Date.now();
    if (last && ['click', 'doubleClick', 'keyDown'].includes(last.type) && now - (a.lastStepAt ?? 0) < 2500 && !last.assertedEvents) {
      last.assertedEvents = [{ type: 'navigation', url: clamp(url, 4096), title: '' }];
      a.dirtySteps.add(last.scc.seq);
    } else if (last && last.type === 'navigate' && now - (a.lastStepAt ?? 0) < 1500) {
      last.url = clamp(url, 4096); // a redirect chain ends here
      a.dirtySteps.add(last.scc.seq);
    } else {
      this.addStep(a, { type: 'navigate', url, ts: now });
    }
    this.scheduleFlush(a);
  }

  onPopup(a, { url, userGesture }) {
    const u = parseUrl(url);
    this.addEvent(a, 'popup', {
      host: u?.hostname ?? null,
      url: url ? (a.meta.fullUrls ? clamp(url, 4096) : redactUrl(url)) : undefined,
      detail: `A new tab or popup was opened${userGesture ? '' : ' without a user gesture'}. It is not recorded.`,
    });
  }

  onBinding(a, params) {
    let payload;
    try { payload = JSON.parse(String(params.payload ?? '').slice(0, 200_000)); } catch { return; }
    if (!payload || typeof payload !== 'object') return;
    if (a.stopping) {
      if (payload.kind === 'stopped') a.recorderStopped?.(Number(payload.listeners) || 0);
      return;
    }
    if (payload.kind === 'integrity') {
      // Which script and stylesheet elements carry an integrity attribute.
      if (a.capture.noteIntegrity(readIntegrityMessage(payload))) {
        a.version += 1;
        this.scheduleFlush(a);
        this.scheduleLive(a);
      }
    } else if (payload.kind === 'step') {
      this.addStep(a, payload.step);
    } else if (payload.kind === 'submit') {
      const last = a.steps[a.steps.length - 1];
      if (last && ['click', 'keyDown'].includes(last.type) && Date.now() - (a.lastStepAt ?? 0) < 1500 && !last.scc.submit) {
        last.scc.submit = true;
        a.dirtySteps.add(last.scc.seq);
        this.scheduleFlush(a);
      }
    } else if (payload.kind === 'trace' && a.settings.recordPointerTrace && Array.isArray(payload.points)) {
      for (const p of payload.points.slice(0, 200)) {
        if (!Array.isArray(p) || p.length < 3 || !p.every((n) => Number.isFinite(n))) continue;
        if (a.trace.length >= MAX_TRACE_POINTS) break;
        a.trace.push([Math.max(0, Math.round(p[0] - a.meta.startedAtMs)), Math.round(p[1]), Math.round(p[2])]);
        a.traceDirty = true;
      }
      this.scheduleFlush(a);
    } else if (payload.kind === 'stopped') {
      a.recorderStopped?.(Number(payload.listeners) || 0);
    }
  }

  // ---- journey and event log --------------------------------------------------------

  addStep(a, raw) {
    if (a.stopping) return null;
    const last = a.steps[a.steps.length - 1];
    // Scrolling arrives in bursts; keep the final position of a burst.
    const coalesce = raw?.type === 'scroll' && last?.type === 'scroll';
    const seq = coalesce ? last.scc.seq : a.stepSeq + 1;
    const step = sanitiseStep(raw, { seq, startedAt: a.meta.startedAtMs });
    if (!step) return null;
    if (coalesce) {
      a.steps[a.steps.length - 1] = step;
    } else {
      if (a.steps.length >= a.settings.maxSteps) {
        this.stop(STOP_REASON.LIMIT_REACHED, `The ceiling of ${a.settings.maxSteps} journey steps was reached.`);
        return null;
      }
      a.stepSeq = seq;
      a.steps.push(step);
    }
    a.lastStepAt = Date.now();
    a.dirtySteps.add(seq);
    a.replay?.onRecordedStep(step);
    this.scheduleFlush(a);
    this.scheduleLive(a);
    return step;
  }

  addEvent(a, type, { host = null, url, detail = null } = {}) {
    if (a.events.length >= MAX_EVENTS) return;
    const now = Date.now();
    const event = { seq: ++a.eventSeq, type, at: isoWithOffset(now), t: Math.max(0, now - a.meta.startedAtMs), host, url, detail: detail ? clamp(detail, 300) : null };
    a.events.push(event);
    a.dirtyEvents.push(event);
    this.scheduleFlush(a);
  }

  // ---- shared workers (best effort) --------------------------------------------------

  async pollSharedWorkers(a) {
    if (this.active !== a || a.stopping) return;
    const targets = await chrome.debugger.getTargets();
    for (const t of targets) {
      // Chrome lists shared workers and service workers alike, as "worker". Workers that
      // are already attached below the tab (dedicated and service workers) are known.
      if (t.type !== 'worker' || a.channel.extraTargets.has(t.id) || a.controller.targets.has(t.id) || a.workersLeftAlone?.has(t.id)) continue;
      const u = parseUrl(t.url);
      // Only workers of the target domain: a shared worker of another site may serve other tabs.
      if (!u || !isWithinDomain(u.hostname, a.meta.targetDomain)) continue;
      // Another client on the worker (DevTools, a test driver) does not rule ours out,
      // so the attempt is made either way; a worker that refuses is left alone after three.
      a.workerRefusals ??= new Map();
      if ((a.workerRefusals.get(t.id) ?? 0) >= 3) continue;
      try {
        if (await a.channel.attachTarget(t.id)) {
          const info = await a.channel.send('Target.getTargetInfo', {}, `tw:${t.id}`).catch(() => null);
          if (info?.targetInfo?.type !== 'shared_worker') {
            // A service worker is recorded below the tab it serves; one that serves no
            // frame of this tab is not part of the recording.
            (a.workersLeftAlone ??= new Set()).add(t.id);
            await a.channel.detachTarget(t.id);
            continue;
          }
          a.controller.adopt(`tw:${t.id}`, { type: 'shared_worker', url: t.url, targetId: t.id });
          a.stateDirty = true;
        }
      } catch {
        // The worker went away, or cannot be debugged.
        a.workerRefusals.set(t.id, (a.workerRefusals.get(t.id) ?? 0) + 1);
      }
    }
  }

  // ---- persistence (PER-03) -----------------------------------------------------------

  queue(task) {
    this.writeChain = this.writeChain.then(task).catch((error) => { console.warn('storage write failed', error?.message ?? error); });
    return this.writeChain;
  }

  scheduleFlush(a) {
    if (a.flushTimer) return;
    a.flushTimer = setTimeout(() => { a.flushTimer = 0; this.flush(a); }, FLUSH_MS);
  }

  flush(a) {
    const { resources, certs } = a.capture.takeDirty();
    const steps = [];
    for (const seq of a.dirtySteps) {
      const step = a.steps.find((s) => s.scc.seq === seq);
      if (step) steps.push(step);
    }
    a.dirtySteps.clear();
    const events = a.dirtyEvents.splice(0);
    const blobs = {};
    if (a.traceDirty) { blobs.pointerTrace = a.trace; a.traceDirty = false; }
    if (a.stateDirty) {
      blobs.state = {
        // Stored without query strings, as every other address is: a restarted worker
        // needs the kind of each session, and the address only to name a worker script.
        sessions: [...a.controller.sessions.entries()].map(([sid, info]) => [sid, { ...info, url: redactUrl(info.url ?? '') }]),
        frames: [...a.capture.frames.entries()].slice(-500),
        mainFrameId: a.capture.mainFrameId,
        extraTargets: [...a.channel.extraTargets],
        recorderSource: a.recorderSource === RECORDER_SOURCE ? 'trace' : 'plain',
      };
      a.stateDirty = false;
    }
    if (!resources.length && !certs.length && !steps.length && !events.length && !Object.keys(blobs).length) return this.writeChain;
    const id = a.meta.id;
    // Snapshot now; the capture keeps changing these objects.
    const batch = JSON.parse(JSON.stringify({ resources, certs, steps, events, blobs }));
    return this.queue(() => store.putBatch(id, batch));
  }

  scheduleLive(a) {
    if (a.liveTimer) return;
    a.liveTimer = setTimeout(() => { a.liveTimer = 0; if (this.active === a) this.notify('live', { id: a.meta.id }); }, LIVE_MS);
  }

  // ---- stop ------------------------------------------------------------------------

  /**
   * Stop the active recording. Safe to call more than once; the first reason wins.
   * @returns {Promise<object|null>} the stored metadata
   */
  async stop(reason = STOP_REASON.USER, detail = null) {
    const a = this.active;
    if (!a) return null;
    if (a.stopping) return a.stopPromise;
    a.stopping = true;
    a.stopPromise = this.stopInner(a, reason, detail);
    return a.stopPromise;
  }

  async stopInner(a, reason, detail) {
    clearTimeout(a.flushTimer);
    clearTimeout(a.liveTimer);
    clearInterval(a.workerTimer);
    a.flushTimer = 0;
    const replayReport = a.replay?.finish(reason) ?? null;

    // Take the recorder out of the documents that are still open, then let go of the tab.
    if (a.channel.attached) {
      try {
        const stopped = new Promise((resolve) => { a.recorderStopped = resolve; setTimeout(resolve, 400, -1); });
        const sessions = ['', ...[...a.controller.sessions.entries()].filter(([, s]) => s.type === 'iframe' || s.type === 'page').map(([sid]) => sid)];
        await Promise.all(sessions.map((sid) => a.channel.send('Page.addScriptToEvaluateOnNewDocument', { source: OBSERVER_STOP_SOURCE }, sid).catch(() => null)));
        await Promise.all(sessions.map((sid) => a.channel.send('Page.addScriptToEvaluateOnNewDocument', { source: RECORDER_STOP_SOURCE }, sid).catch(() => null)));
        a.recorderRemoved = await stopped;
      } catch { /* the tab is gone */ }
      a.recorderStopped = null;
    }
    await a.channel.detach();

    a.capture.finalize();
    const stoppedAtMs = Date.now();
    const eventNow = { seq: ++a.eventSeq, type: 'stopped', at: isoWithOffset(stoppedAtMs), t: Math.max(0, stoppedAtMs - a.meta.startedAtMs), host: null, detail: clamp(`${reason}${detail ? `: ${detail}` : ''}`, 300) };
    a.events.push(eventNow);
    a.dirtyEvents.push(eventNow);
    if (a.recorderRemoved >= 0 && a.recorderRemoved !== undefined) {
      const e = { seq: ++a.eventSeq, type: 'recorder-removed', at: eventNow.at, t: eventNow.t, host: null, detail: `The journey recorder removed its ${a.recorderRemoved} listener(s) from the page.` };
      a.events.push(e);
      a.dirtyEvents.push(e);
    }
    a.stateDirty = false;
    this.flush(a);

    const inventory = buildInventory({ ...inventoryOptions(a.meta), trustedInterception: trustedInterceptionOf(await store.getSettings()), resources: a.capture.resources.values(), certs: a.capture.certs });
    let meta = finishMeta(a.meta, { reason, detail, stoppedAtMs, inventory });
    if (meta.preflight?.status === 'pending') meta.preflight = { ...meta.preflight, status: 'error', detail: 'The recording stopped before the check finished.' };
    if (replayReport) meta.replay = replayReport;
    meta.journey = journeyStats(a.steps, a.settings.riskPatterns);
    meta.tabId = null;
    meta.tabTarget = null;
    await this.queue(() => store.putMeta(meta));
    await this.queue(() => store.putBatch(meta.id, { blobs: { state: null } }));

    this.active = null;
    chrome.action.setBadgeText({ text: '' }).catch(() => {});
    chrome.action.setTitle({ title: 'Schrödinger’s Cop' }).catch(() => {});
    this.notify('stopped', { id: meta.id, reason, detail });
    this.notify('state');
    return meta;
  }

  // ---- after a restart of the background worker (REL-01) --------------------------------

  /**
   * Look for a recording that was running when the worker last stopped. Resume it when
   * the debugger is still attached; otherwise close it with a truthful stop reason.
   * @param {{sameSession: boolean}} context false after a browser start and after a reload
   *   or update of the extension; true when only the worker restarted
   */
  async recover({ sameSession }) {
    if (this.active) return;
    let rows;
    try { rows = await store.listMetaRows(); } catch { return; }
    await this.finalisePending(rows);
    const interrupted = rows.filter((r) => r.status === 'recording');
    if (!interrupted.length) return;
    let targets = null;
    for (const row of interrupted) {
      const resumed = sameSession && !this.active && row.tabId !== null && await this.tryResume(row).catch(() => false);
      if (resumed) continue;
      let reason = STOP_REASON.ERROR;
      let detail = 'The background worker restarted and the debugging session was gone.';
      if (!sameSession) {
        // The recorded tab outlives a reload of the extension, but not the browser.
        // Only target IDs are compared; no address is read.
        targets ??= await chrome.debugger.getTargets().catch(() => []);
        if (row.tabTarget && targets.some((t) => t.id === row.tabTarget)) {
          detail = 'The extension was reloaded or updated during the recording.';
        } else {
          reason = STOP_REASON.BROWSER_CLOSED;
          detail = 'The browser closed during the recording. The recording was closed at the next start.';
        }
      }
      try {
        await this.finaliseInterrupted(row.id, reason, detail);
      } catch (error) {
        // Storage is locked after a browser start. The reason is kept in clear text and
        // the recording is closed with it as soon as the passphrase is entered.
        if (error?.code === 'locked') await store.markInterrupted(row.id, { reason, detail }).catch(() => {});
      }
    }
  }

  /**
   * Close recordings that were cut off while storage was locked. Runs at start and
   * right after an unlock.
   * @param {object[]} [rows] clear-text rows, when the caller has them already
   */
  async finalisePending(rows) {
    let list = rows;
    if (!list) { try { list = await store.listMetaRows(); } catch { return; } }
    for (const row of list) {
      if (row.status !== 'interrupted' || !row.pendingStop) continue;
      await this.finaliseInterrupted(row.id, row.pendingStop.reason, row.pendingStop.detail).catch(() => {});
    }
  }

  async tryResume(row) {
    const stored = await store.loadRecording(row.id);
    if (!stored) return false;
    const state = await store.getBlob(row.id, 'state');
    const meta = stored.meta;
    const settings = await store.getSettings();
    const recorderSource = state?.recorderSource === 'plain' ? RECORDER_SOURCE_NO_TRACE : RECORDER_SOURCE;
    const guard = createGuard('capture', {
      recorderSource, recorderStopSource: RECORDER_STOP_SOURCE, observerSource: OBSERVER_SOURCE, observerStopSource: OBSERVER_STOP_SOURCE,
      worldName: RECORDER_WORLD, bindingName: RECORDER_BINDING,
      allowNavigation: (u) => isWithinDomain(u.hostname, meta.targetDomain),
    });
    const channel = new DebuggerChannel({ tabId: row.tabId, guard });
    channel.assumeAttached();
    // Only our own session answers; a tab we are no longer attached to rejects the command.
    try { await channel.send('Page.getFrameTree', {}); } catch { return false; }

    const capture = new CaptureSession({ startedAt: meta.startedAtMs, fullUrls: meta.fullUrls, ruleSet: meta.ruleSet, maxResources: settings.maxRequests });
    capture.restore({ resources: stored.resources, certs: stored.certs, frames: state?.frames ?? [], mainFrameId: state?.mainFrameId ?? null });
    const a = {
      meta, tabId: row.tabId, guard, channel, capture, settings, recorderSource,
      controller: null,
      steps: stored.steps.sort((x, y) => x.scc.seq - y.scc.seq), stepSeq: Math.max(0, ...stored.steps.map((s) => s.scc.seq)), dirtySteps: new Set(),
      events: stored.events.sort((x, y) => x.seq - y.seq), eventSeq: Math.max(0, ...stored.events.map((e) => e.seq)), dirtyEvents: [],
      trace: stored.pointerTrace ?? [], traceDirty: false,
      version: 1, inventory: null, inventoryVersion: -1,
      flushTimer: 0, liveTimer: 0, workerTimer: 0, stateDirty: false,
      stopping: false, replay: null, sawFirstNavigation: true, recorderStopped: null,
    };
    a.controller = new CaptureController({ capture, disableCache: meta.capture?.cacheDisabled !== false, send: (method, params, session) => channel.send(method, params, session), onSession: ({ sessionId, type }) => { a.stateDirty = true; if (type === 'iframe' || type === 'page') this.installRecorder(a, sessionId).catch(() => {}); } });
    for (const [sid, info] of state?.sessions ?? []) {
      a.controller.sessions.set(sid, info);
      capture.registerSession(sid, info);
    }
    for (const targetId of state?.extraTargets ?? []) channel.extraTargets.add(targetId);
    capture.on('mainFrameNavigated', (e) => this.onMainFrameNavigated(a, e));
    capture.on('mainFrameViewChanged', (e) => this.onMainFrameViewChanged(a, e));
    capture.on('popup', (e) => this.onPopup(a, e));
    capture.on('limit', () => this.stop(STOP_REASON.LIMIT_REACHED, `The ceiling of ${settings.maxRequests} requests was reached.`));
    this.active = a;
    this.addEvent(a, 'resumed', { detail: 'The background worker restarted. Requests in flight at that moment have no evidence.' });
    a.workerTimer = setInterval(() => this.pollSharedWorkers(a).catch(() => {}), SHARED_WORKER_POLL_MS);
    chrome.action.setBadgeBackgroundColor({ color: '#b3261e' }).catch(() => {});
    chrome.action.setBadgeText({ text: 'REC' }).catch(() => {});
    this.flush(a);
    this.notify('state');
    return true;
  }

  async finaliseInterrupted(id, reason, detail) {
    const stored = await store.loadRecording(id);
    if (!stored) return;
    // Requests that never completed are closed as pending.
    const capture = new CaptureSession({ startedAt: stored.meta.startedAtMs, fullUrls: stored.meta.fullUrls, ruleSet: stored.meta.ruleSet });
    capture.restore({ resources: stored.resources, certs: stored.certs });
    const { resources } = capture.takeDirty();
    const inventory = buildInventory({ ...inventoryOptions(stored.meta), trustedInterception: trustedInterceptionOf(await store.getSettings()), resources: capture.resources.values(), certs: capture.certs });
    const lastSeen = Math.max(stored.meta.startedAtMs, ...stored.resources.map((r) => stored.meta.startedAtMs + (r.t ?? 0)));
    const meta = finishMeta(stored.meta, {
      reason,
      detail,
      stoppedAtMs: lastSeen,
      inventory,
    });
    if (meta.preflight?.status === 'pending') meta.preflight = { ...meta.preflight, status: 'error', detail: 'The recording stopped before the check finished.' };
    meta.journey = journeyStats(stored.steps, []);
    meta.tabId = null;
    meta.tabTarget = null;
    await store.putBatch(id, { resources: JSON.parse(JSON.stringify(resources)), blobs: { state: null } });
    await store.putMeta(meta);
    this.notify('state');
  }
}
