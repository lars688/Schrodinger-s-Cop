// Background worker: owns the debugger session, the classification of what it sees
// and the local store (section 5.4). It answers the side panel and nothing else:
// messages from web pages or other extensions are not accepted, and it makes no
// network request of its own (SEC-04) apart from the two lookups in lookup.js.

import {
  PRODUCT_NAME, CORE_VERSION, RULESET, CATALOGUE, STOP_REASON, assembleRecording, buildGateBundle, bundleFolderName, cbomJson,
  clamp, compareRecordings, comparisonFileName, comparisonRows, contactPack, endpointCsv, endpointDetail, exportFileName, exportNative,
  importNative, journeyStats, describeStep, stepRisk, replayPreflight, resourceCsv, toCsv, toPlaywright, toRecorderFlow,
  uuid, CBOM_MAPPERS, LIMITS_STATEMENT, isInputStep, extensionReport, pagesOpened, priorityMappingFromSettings, shelfLifeOf,
  SENSITIVITY_NOTICE, VENDOR_ASK_HEADER, organisationSummaryOf, vendorAskRows,
  POLICY_PACK_VERSION, DEFAULT_POLICY_PROFILE, DEFAULT_PROJECTION_DATE, policyProfiles, restampMeta, reevaluateRecording, sbomJson,
} from '../core/index.js';
import * as store from '../shared/storage.js';
import { decryptFile, encryptFile, isEncryptedFile } from '../shared/crypto.js';
import { RecordingManager, StartError, policyOptions, policyView, summaryWithPolicy, trustedInterceptionOf } from './recorder.js';
import { ReplayEngine } from './replay.js';
import { lookupSecurityTxt, runPreflight } from './lookup.js';

const ports = new Set();
function notify(type, payload = {}) {
  for (const port of ports) {
    try { port.postMessage({ type, ...payload }); } catch { ports.delete(port); }
  }
}

const manager = new RecordingManager({ notify });

// ---- lifecycle of the worker ----------------------------------------------------

chrome.runtime.onInstalled.addListener(() => {
  chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
});
chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});

// Events that arrive while a restarted worker is still finding its recording are kept
// and handled in order once it has, so the requests that woke the worker are not lost.
let booted = false;
const backlog = [];
function whenBooted(handle) {
  if (booted) handle();
  else if (backlog.length < 20_000) backlog.push(handle);
}

/**
 * True when this browser session has seen the worker before, so only the worker
 * restarted. Session storage is emptied by a browser start and by a reload or update of
 * the extension, which makes the answer independent of event timing.
 */
const sameSession = chrome.storage.session.get('workerSeen')
  .then((value) => Boolean(value.workerSeen), () => false)
  .then(async (seen) => { await chrome.storage.session.set({ workerSeen: true }).catch(() => {}); return seen; });

const ready = (async () => {
  try {
    // Storage is brought into order first (see storage.js): rows that belong to no
    // recording are deleted, rows that a version before the device key stored unencrypted
    // are encrypted, and a switch of passphrase protection that was cut off is finished.
    // Each on its own, so that one failure does not hold up the other.
    await store.removeOrphanRows()
      .then(({ removed }) => { if (removed) console.warn(`storage: removed ${removed} row(s) that belonged to no recording`); })
      .catch((error) => console.warn('storage', error?.message ?? error));
    await store.encryptStoredRows().catch((error) => console.warn('storage', error?.message ?? error));
    await manager.recover({ sameSession: await sameSession });
  } finally {
    booted = true;
    for (const handle of backlog.splice(0)) {
      try { handle(); } catch (error) { console.warn('event', error?.message ?? error); }
    }
  }
  if (!manager.isActive()) chrome.action.setBadgeText({ text: '' }).catch(() => {});
  await prune();
})().catch((error) => console.warn('startup', error?.message ?? error));

let lastPrune = 0;
async function prune() {
  if (Date.now() - lastPrune < 3_600_000) return;
  lastPrune = Date.now();
  const settings = await store.getSettings();
  const removed = await store.pruneOld(settings.retentionDays).catch(() => 0);
  if (removed) { dropCache(); notify('history'); }
}

chrome.debugger.onEvent.addListener((source, method, params) => {
  whenBooted(() => manager.onDebuggerEvent(source, method, params));
});
chrome.debugger.onDetach.addListener((source, reason) => {
  whenBooted(() => manager.onDebuggerDetach(source, reason));
});
chrome.tabs.onRemoved.addListener((tabId, removeInfo) => {
  whenBooted(() => manager.onTabRemoved(tabId, removeInfo));
});

chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== 'panel' || port.sender?.id !== chrome.runtime.id) { port.disconnect(); return; }
  ports.add(port);
  port.onDisconnect.addListener(() => ports.delete(port));
});

// ---- stored recordings ------------------------------------------------------------

/** The last stored recording that was opened, so paging through it does not reload it. */
let cache = null;
// Counts the writes that drop the cache. A load that started before a write must not put
// what it read back into the cache when it ends: the panel refreshes on every push, so a
// load and a write (a label, the shelf life, a setting) often overlap.
let cacheEpoch = 0;

function dropCache() {
  cache = null;
  cacheEpoch += 1;
}

async function loadAssembled(id) {
  if (manager.active?.meta.id === id) return manager.activeRecording();
  if (cache?.id === id) return cache.recording;
  const epoch = cacheEpoch;
  const stored = await loadStored(id);
  stored.events.sort((a, b) => a.seq - b.seq);
  stored.resources.sort((a, b) => a.id - b.id);
  const recording = assembleRecording(stored, await assembleOptions());
  if (epoch === cacheEpoch) cache = { id, recording };
  return recording;
}

/**
 * A stored recording, with its steps in order. A stopped recording made before the policy
 * pack existed is stamped with the pack bundled now when it is first opened (WP10). That
 * adds meta.cryptoPolicy and changes nothing else that is stored.
 */
async function loadStored(id) {
  const stored = await store.loadRecording(id);
  if (!stored) throw Object.assign(new Error('That recording no longer exists.'), { code: 'not-found' });
  stored.steps.sort((a, b) => (a.scc?.seq ?? 0) - (b.scc?.seq ?? 0));
  if (stored.meta.status === 'stopped' && !stored.meta.cryptoPolicy) {
    const { cryptoPolicy } = restampMeta(stored.meta, stored);
    stored.meta = { ...stored.meta, cryptoPolicy };
    // Add the stamp to the meta as stored now, so that a change made meanwhile (a label,
    // the shelf life, a rename) is not written back over.
    try {
      const current = await store.getMeta(id);
      if (current && !current.cryptoPolicy) await store.putMeta({ ...current, cryptoPolicy });
    } catch (error) {
      console.warn('policy stamp', error?.message ?? error);
    }
  }
  return stored;
}

/**
 * What the settings decide about a stored recording when it is opened: labels, priority
 * mapping, days for R-CERT-EXPIRING, and the policy profile and projection date (WP10).
 */
async function assembleOptions() {
  const settings = await store.getSettings();
  return { labels: await store.getLabels(), priorityMapping: priorityMappingFromSettings(settings), certExpiringDays: settings.certExpiringDays, ...policyOptions(settings) };
}

function publicMeta(meta) {
  const { ruleSet, cryptoPolicy, ...rest } = meta;
  // The pack excerpt stays in the worker: the panel needs which pack, and when.
  if (cryptoPolicy) rest.cryptoPolicy = { packVersion: cryptoPolicy.packVersion ?? null, evaluatedAt: cryptoPolicy.evaluatedAt ?? null };
  return rest;
}

function journeyView(steps, patterns) {
  return {
    stats: journeyStats(steps, patterns),
    steps: steps.slice(0, 600).map((s) => ({
      seq: s.scc?.seq, type: s.type, t: s.scc?.t ?? 0, description: describeStep(s, { redact: true }),
      input: isInputStep(s), risk: stepRisk(s, patterns).risk, reasons: stepRisk(s, patterns).reasons, frame: Boolean(s.scc?.frameUrl),
    })),
  };
}

// ---- exports ----------------------------------------------------------------------

const MIME = { json: 'application/json', csv: 'text/csv', ts: 'text/plain', md: 'text/markdown', txt: 'text/plain' };

async function buildExport(id, kind, options = {}) {
  const recording = await loadAssembled(id);
  const { meta } = recording;
  const settings = await store.getSettings();
  // Full URLs leave the device only on request, and only when this recording holds them (EXP-04).
  const fullUrls = Boolean(options.fullUrls) && Boolean(meta.fullUrls);
  const delimiter = options.delimiter === ';' || options.delimiter === ',' ? options.delimiter : settings.csvDelimiter;
  const riskPatterns = settings.riskPatterns;
  const warnings = [];
  if (meta.status === 'recording') warnings.push('This recording is still running. The export shows what has been seen so far.');
  if (fullUrls) warnings.push('Full URLs are included. Query strings can hold tokens and personal data; check before you share the file.');
  // What concerns the browser of the user, not the site, is shown in the panel and stays out of files.
  for (const w of recording.inventory.warnings) if (w.scope !== 'browser') warnings.push(w.message);
  let files;

  switch (kind) {
    case 'cbom': {
      const specVersion = Object.hasOwn(CBOM_MAPPERS, options.specVersion) ? options.specVersion : settings.cbomSpecVersion;
      files = [{ name: exportFileName(meta, 'cbom', 'json'), text: cbomJson(recording, { fullUrls, specVersion }) }];
      break;
    }
    case 'sbom':
      // Summary-first redesign: every script, stylesheet and framed document the journey loaded.
      files = [{ name: exportFileName(meta, 'sbom', 'json'), text: sbomJson(recording, { fullUrls }) }];
      warnings.push('No component has a version or a hash: response bodies are never stored.');
      break;
    case 'resources-csv':
      files = [{ name: exportFileName(meta, 'resources', 'csv'), text: resourceCsv(recording, { fullUrls, delimiter }) }];
      break;
    case 'endpoints-csv':
      files = [{ name: exportFileName(meta, 'endpoints', 'csv'), text: endpointCsv(recording, { delimiter }) }];
      break;
    case 'vendor-asks':
      // Work package 7: hostnames, roles, rule IDs and counts per organisation. No payload.
      files = [{ name: exportFileName(meta, 'vendor-asks', 'csv'), text: toCsv(VENDOR_ASK_HEADER, vendorAskRows(recording.inventory, SENSITIVITY_NOTICE), { delimiter }) }];
      break;
    case 'native': {
      let text = `${JSON.stringify(exportNative(recording, { fullUrls }))}\n`;
      let name = exportFileName(meta, 'recording', 'json');
      if (options.passphrase) {
        text = await encryptFile(text, options.passphrase);
        name = exportFileName(meta, 'recording-encrypted', 'json');
      } else {
        warnings.push('The file is not encrypted. It lists where data travels over weak connections; treat it as confidential.');
      }
      files = [{ name, text }];
      break;
    }
    case 'recorder':
      files = [{ name: exportFileName(meta, 'journey-recorder', 'json'), text: `${JSON.stringify(toRecorderFlow(meta.name || `Journey on ${meta.targetDomain}`, recording.steps, { redactUrls: !fullUrls, includeRisk: Boolean(options.includeRisk), riskPatterns }), null, 2)}\n` }];
      if (!options.includeRisk) warnings.push('Steps with side-effect risk are left out.');
      break;
    case 'playwright': {
      const result = toPlaywright(recording, { includeRisk: Boolean(options.includeRisk), fullUrls, riskPatterns, firstPartyOrigins: firstPartyOriginsOf(recording) });
      const folder = bundleFolderName(meta).replace('-gate_', '-playwright_');
      files = result.files.map((f) => ({ name: `${folder}/${f.name}`, text: f.text }));
      warnings.push(...result.plan.warnings);
      break;
    }
    case 'gate-bundle': {
      const bundle = buildGateBundle(recording, { environment: clamp(options.environment || 'production', 40), includeRisk: Boolean(options.includeRisk), fullUrls, riskPatterns, trustedInterception: trustedInterceptionOf(settings) });
      const folder = bundleFolderName(meta);
      files = bundle.files.map((f) => ({ name: `${folder}/${f.name}`, text: f.text }));
      warnings.push(...bundle.plan.warnings);
      warnings.push(`The baseline is for the environment “${bundle.environment}”. Approve it by committing it; the gate runner never changes it.`);
      break;
    }
    default:
      throw new Error('Unknown export kind.');
  }

  return {
    files: files.map((f) => {
      const ext = f.name.split('.').pop();
      return { ...f, mime: MIME[ext] ?? 'text/plain', bytes: new TextEncoder().encode(f.text).length };
    }),
    warnings: [...new Set(warnings)],
    limits: LIMITS_STATEMENT,
  };
}

function firstPartyOriginsOf(recording) {
  const out = [];
  for (const ep of recording.inventory.endpoints) {
    if (ep.party !== 'first' || !/^https?$/.test(ep.scheme)) continue;
    const standard = (ep.scheme === 'https' && ep.port === 443) || (ep.scheme === 'http' && ep.port === 80);
    out.push(`${ep.scheme}://${ep.host}${standard ? '' : `:${ep.port}`}`);
  }
  return out;
}

async function buildComparison(aId, bId, foldHashes) {
  const [first, second] = await Promise.all([loadAssembledFresh(aId), loadAssembledFresh(bId)]);
  if (first.meta.targetDomain !== second.meta.targetDomain) {
    throw new Error(`Only recordings of the same target domain can be compared (${first.meta.targetDomain} and ${second.meta.targetDomain}).`);
  }
  // Earlier recording first, so "added" reads as "new since".
  const ordered = first.meta.startedAtMs <= second.meta.startedAtMs ? [first, second] : [second, first];
  return { diff: compareRecordings(ordered[0], ordered[1], { foldHashes }), first: ordered[0], second: ordered[1] };
}

async function loadAssembledFresh(id) {
  if (manager.active?.meta.id === id) return manager.activeRecording();
  if (cache?.id === id) return cache.recording;
  return assembleRecording(await loadStored(id), await assembleOptions());
}

// ---- message handlers ----------------------------------------------------------------

async function activeTabId() {
  const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  const tab = tabs.find((t) => t.id !== undefined);
  if (!tab) throw new StartError('no-tab', 'No tab is in front. Click the page you want to record, then start again.');
  return tab.id;
}

const handlers = {
  async ping() {
    return { ok: true };
  },

  async state() {
    await ready;
    prune().catch(() => {});
    const [consent, settings, protection, usage] = await Promise.all([store.getConsent(), store.getSettings(), store.protectionState(), store.storageUsage()]);
    return {
      product: PRODUCT_NAME,
      versions: { extension: chrome.runtime.getManifest().version, core: CORE_VERSION, ruleSet: RULESET.version, pqAllowlist: RULESET.pqAllowlist.version, catalogue: CATALOGUE.version },
      pqAllowlist: RULESET.pqAllowlist.groups.map((g) => g.name),
      consent, settings, protection, usage,
      active: manager.activeInfo(),
      cbomVersions: Object.keys(CBOM_MAPPERS),
      // The policy pack (WP10): its version, its profiles and its defaults.
      policy: { packVersion: POLICY_PACK_VERSION, profiles: policyProfiles(), defaultProfile: DEFAULT_POLICY_PROFILE, defaultProjectionDate: DEFAULT_PROJECTION_DATE },
    };
  },

  async 'consent.accept'({ preflightEnabled, preflightEndpoint }) {
    const patch = { preflightEnabled: preflightEnabled !== false };
    if (typeof preflightEndpoint === 'string' && preflightEndpoint) patch.preflightEndpoint = preflightEndpoint;
    await store.setSettings(patch);
    const consent = { accepted: true, at: new Date().toISOString(), version: 1 };
    await store.setConsent(consent);
    notify('state');
    return consent;
  },

  async start({ tabId, fullUrls, excursionHosts, name, shelfLife }) {
    await ready;
    const id = Number.isInteger(tabId) ? tabId : await activeTabId();
    return manager.start({ tabId: id, fullUrls: Boolean(fullUrls), excursionHosts: Array.isArray(excursionHosts) ? excursionHosts : [], name: typeof name === 'string' ? name : '', shelfLife: shelfLifeOf(shelfLife) });
  },

  async stop() {
    const meta = await manager.stop(STOP_REASON.USER);
    dropCache();
    return meta ? publicMeta(meta) : null;
  },

  async list() {
    await ready;
    const metas = await store.listMetas();
    return metas.map((m) => ({
      id: m.id, targetDomain: m.targetDomain, name: m.name, notes: m.notes, status: m.status,
      startedAt: m.startedAt, startedAtMs: m.startedAtMs, stoppedAt: m.stoppedAt, stoppedAtMs: m.stoppedAtMs,
      stopReason: m.stopReason, stopDetail: m.stopDetail, verdict: m.verdict, pageVerdict: m.pageVerdict ?? null, shelfLife: shelfLifeOf(m.shelfLife), counts: m.counts, journey: m.journey ?? null,
      organisations: Array.isArray(m.organisations) ? m.organisations : null,
      fullUrls: m.fullUrls, imported: Boolean(m.imported), sourceRecordingId: m.sourceRecordingId, replay: m.replay ?? null,
      versions: m.versions, preflight: m.preflight,
      schema: m.schema ?? 1, evidenceQuality: m.evidenceQuality ?? null,
    }));
  },

  async view({ id }) {
    await ready;
    if (manager.active?.meta.id === id) return manager.activeView();
    const recording = await loadAssembled(id);
    const settings = await store.getSettings();
    return {
      meta: publicMeta(recording.meta),
      live: false,
      summary: summaryWithPolicy(recording.inventory),
      policy: policyView(recording.meta, settings),
      journey: journeyView(recording.steps, settings.riskPatterns),
      coverage: { pages: pagesOpened(recording.events) },
      events: recording.events.slice(-300),
      replay: null,
    };
  },

  async detail({ id, endpointKey, offset = 0, limit = 100 }) {
    const options = { offset: Math.max(0, Number(offset) || 0), limit: Math.min(500, Math.max(1, Number(limit) || 100)) };
    if (manager.active?.meta.id === id) return manager.activeDetail(endpointKey, options);
    const recording = await loadAssembled(id);
    return endpointDetail(recording.inventory, recording.resources, endpointKey, options);
  },

  async rename({ id, name, notes }) {
    const meta = await store.getMeta(id);
    if (!meta) throw new Error('That recording no longer exists.');
    if (typeof name === 'string') meta.name = clamp(name.trim(), 120);
    if (typeof notes === 'string') meta.notes = clamp(notes, 2000);
    if (manager.active?.meta.id === id) manager.active.meta = { ...manager.active.meta, name: meta.name, notes: meta.notes };
    await store.putMeta(manager.active?.meta.id === id ? manager.active.meta : meta);
    dropCache();
    notify('history');
    return publicMeta(meta);
  },

  /** The shelf life of a recording (work package 4): set at the start or afterwards. It changes priorities only. */
  async 'shelfLife.set'({ id, shelfLife }) {
    const meta = await store.getMeta(id);
    if (!meta) throw new Error('That recording no longer exists.');
    meta.shelfLife = shelfLifeOf(shelfLife);
    if (manager.active?.meta.id === id) manager.active.meta = { ...manager.active.meta, shelfLife: meta.shelfLife };
    await store.putMeta(manager.active?.meta.id === id ? manager.active.meta : meta);
    dropCache();
    notify('history');
    return publicMeta(meta);
  },

  async delete({ id }) {
    if (manager.active?.meta.id === id) throw new Error('Stop the recording before you delete it.');
    await store.deleteRecording(id);
    dropCache();
    notify('history');
    return { deleted: 1 };
  },

  async deleteAll() {
    if (manager.isActive()) throw new Error('Stop the running recording first.');
    await store.deleteAllRecordings();
    dropCache();
    notify('history');
    return { deleted: 'all' };
  },

  /** Recordings, labels, settings, consent and protection: back to the state after install (HIS-06). */
  async eraseAll() {
    if (manager.isActive()) throw new Error('Stop the running recording first.');
    await store.eraseEverything();
    dropCache();
    notify('history');
    notify('state');
    return { erased: true };
  },

  async usage() {
    return store.storageUsage();
  },

  async export({ id, kind, options }) {
    return buildExport(id, kind, options ?? {});
  },

  async compare({ a, b, foldHashes }) {
    const settings = await store.getSettings();
    const { diff } = await buildComparison(a, b, foldHashes === undefined ? settings.foldHashedNames : Boolean(foldHashes));
    return diff;
  },

  async 'compare.export'({ a, b, foldHashes, format }) {
    const settings = await store.getSettings();
    const { diff, first, second } = await buildComparison(a, b, foldHashes === undefined ? settings.foldHashedNames : Boolean(foldHashes));
    if (format === 'json') {
      return { files: [{ name: comparisonFileName(first.meta, second.meta, 'json'), text: `${JSON.stringify(diff, null, 2)}\n`, mime: MIME.json }], warnings: diff.notes, limits: diff.limits };
    }
    const { header, rows } = comparisonRows(diff);
    return { files: [{ name: comparisonFileName(first.meta, second.meta, 'csv'), text: toCsv(header, rows, { delimiter: settings.csvDelimiter }), mime: MIME.csv }], warnings: diff.notes, limits: diff.limits };
  },

  async import({ text, passphrase }) {
    let body = String(text ?? '');
    if (body.length > 200_000_000) throw new Error('The file is too large to import.');
    if (isEncryptedFile(body)) {
      if (!passphrase) throw Object.assign(new Error('This file is encrypted. Enter its passphrase.'), { code: 'needs-passphrase' });
      body = await decryptFile(body, passphrase);
    }
    const imported = importNative(body);
    // An import never replaces a stored recording.
    if (await store.getMeta(imported.meta.id)) imported.meta.id = uuid();
    const recording = assembleRecording({ ...imported }, await assembleOptions());
    imported.meta.verdict = recording.inventory.verdict;
    imported.meta.pageVerdict = recording.inventory.pageVerdict?.verdict ?? null;
    imported.meta.evidenceQuality = recording.inventory.evidenceQuality;
    imported.meta.counts = recording.inventory.counts;
    imported.meta.organisations = organisationSummaryOf(recording.inventory);
    imported.meta.journey = journeyStats(imported.steps, []);
    imported.meta.importedAtMs = Date.now();
    await store.putMeta(imported.meta);
    await store.putBatch(imported.meta.id, {
      resources: imported.resources, certs: imported.certs, steps: imported.steps, events: imported.events,
      blobs: imported.pointerTrace.length ? { pointerTrace: imported.pointerTrace } : {},
    });
    dropCache();
    notify('history');
    return publicMeta(imported.meta);
  },

  async 'labels.get'() {
    return store.getLabels();
  },

  async 'labels.set'({ endpointKey, label }) {
    const labels = await store.setLabel(endpointKey, label);
    dropCache();
    if (manager.active) manager.active.inventoryVersion = -1;
    notify('labels');
    return labels;
  },

  async 'settings.set'({ patch }) {
    const settings = await store.setSettings(patch);
    // The priority mapping, the policy profile and the projection date are read when a
    // recording is assembled; the live recording compares them on its next view.
    dropCache();
    notify('state');
    return settings;
  },

  /**
   * Re-evaluate a stored recording (WP10): every request is judged again with today's rule
   * set and today's policy pack, and the stamp, the rule set and the stored summary follow.
   * Only the verdict fields of the requests change; the observed facts stay as captured.
   */
  async 're-evaluate'({ id }) {
    await ready;
    if (manager.active?.meta.id === id) throw new Error('This recording is still running. Stop it before you re-evaluate it.');
    const stored = await store.loadRecording(id);
    if (!stored) throw Object.assign(new Error('That recording no longer exists.'), { code: 'not-found' });
    if (stored.meta.status !== 'stopped') throw new Error('Only a stopped recording can be re-evaluated.');
    const { meta, resources } = reevaluateRecording(stored, { trustedInterception: trustedInterceptionOf(await store.getSettings()) });
    // The requests first (same keys, so they are replaced), then the meta with the new stamp.
    await store.putBatch(id, { resources });
    await store.putMeta(meta);
    dropCache();
    notify('history');
    return handlers.view({ id });
  },

  async contact({ id, endpointKey }) {
    const recording = await loadAssembled(id);
    return contactPack(recording.inventory, endpointKey, recording.meta);
  },

  /** What other extensions sent from the recorded page, as text to keep or to hand to an IT department. */
  async 'extensions.report'({ id }) {
    const recording = await loadAssembled(id);
    const report = extensionReport(recording.inventory, recording.resources, recording.meta);
    return report ? { name: exportFileName(recording.meta, 'extension-traffic', 'txt'), text: report.text } : null;
  },

  /** Chrome's own page about one extension: its name, what it may do and the Remove button. */
  async 'extensions.open'({ extensionId }) {
    if (typeof extensionId !== 'string' || !/^[a-p]{32}$/.test(extensionId)) throw new Error('That is not an extension ID.');
    await chrome.tabs.create({ url: `chrome://extensions/?id=${extensionId}` });
    return { opened: true };
  },

  /** A network request on the user's explicit request, for one host (UI-07, SEC-04). */
  async 'contact.lookup'({ host, port }) {
    return lookupSecurityTxt(host, { port });
  },

  async 'preflight.run'() {
    const settings = await store.getSettings();
    return runPreflight({ ...settings, preflightEnabled: true }, RULESET);
  },

  async 'replay.plan'({ id }) {
    const recording = await loadAssembled(id);
    const settings = await store.getSettings();
    const check = replayPreflight(recording.steps, recording.meta.targetDomain);
    return {
      ...check,
      targetDomain: recording.meta.targetDomain,
      journey: journeyView(recording.steps, settings.riskPatterns),
      busy: manager.isActive(),
    };
  },

  async 'replay.start'({ id, tabId, confirmed }) {
    await ready;
    if (confirmed !== true) throw new Error('A replay starts only after you confirm it.');
    const stored = await store.loadRecording(id);
    if (!stored) throw new Error('That recording no longer exists.');
    const steps = stored.steps.sort((a, b) => (a.scc?.seq ?? 0) - (b.scc?.seq ?? 0));
    const check = replayPreflight(steps, stored.meta.targetDomain);
    if (!check.ok) throw new StartError('replay-refused', check.reason);
    const settings = await store.getSettings();
    const target = Number.isInteger(tabId) ? tabId : await activeTabId();
    const info = await manager.start({
      tabId: target,
      fullUrls: stored.meta.fullUrls,
      excursionHosts: stored.meta.excursionHosts ?? [],
      name: clamp(`Replay of ${stored.meta.name || stored.meta.startedAt}`, 120),
      // The same journey carries the same data: the replay keeps the shelf life.
      shelfLife: shelfLifeOf(stored.meta.shelfLife),
      replay: {
        sourceRecordingId: stored.meta.id,
        targetDomain: stored.meta.targetDomain,
        startUrl: check.startUrl,
        create: (a) => new ReplayEngine({
          send: (method, params) => a.channel.send(method, params, ''),
          capture: a.capture,
          steps,
          sourceRecordingId: stored.meta.id,
          riskPatterns: settings.riskPatterns,
          onChange: () => notify('replay', { id: a.meta.id }),
        }),
      },
    });
    manager.active?.replay?.run();
    return info;
  },

  async 'replay.decide'({ action }) {
    const replay = manager.active?.replay;
    if (!replay) throw new Error('No replay is running.');
    return { accepted: replay.decide(String(action)) };
  },

  async 'protection.enable'({ passphrase }) {
    if (manager.isActive()) throw new Error('Stop the running recording first.');
    // Protection can be on even when this throws: see enableProtection in storage.js.
    try { await store.enableProtection(passphrase); } finally { dropCache(); notify('state'); }
    return store.protectionState();
  },

  async 'protection.unlock'({ passphrase }) {
    const ok = await store.unlock(passphrase);
    if (!ok) throw new Error('The passphrase is not correct.');
    // A recording that was cut off while storage was locked can be closed now (REL-01).
    await manager.finalisePending().catch(() => {});
    dropCache();
    notify('state');
    notify('history');
    return store.protectionState();
  },

  async 'protection.lock'() {
    if (manager.isActive()) throw new Error('Stop the running recording first.');
    await store.lock();
    dropCache();
    notify('state');
    return store.protectionState();
  },

  async 'protection.disable'({ passphrase }) {
    if (manager.isActive()) throw new Error('Stop the running recording first.');
    await store.disableProtection(passphrase);
    dropCache();
    notify('state');
    return store.protectionState();
  },
};

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Only pages of this extension may talk to the worker. There is no content script,
  // and no externally_connectable entry in the manifest.
  const ownPage = sender.id === chrome.runtime.id && typeof sender.url === 'string' && sender.url.startsWith(chrome.runtime.getURL(''));
  if (!ownPage || !message || typeof message.type !== 'string' || !Object.hasOwn(handlers, message.type)) return false;
  Promise.resolve()
    .then(() => handlers[message.type](message.payload ?? {}))
    .then((result) => sendResponse({ ok: true, result }))
    .catch((error) => sendResponse({ ok: false, error: { message: String(error?.message ?? error), code: error?.code ?? null } }));
  return true;
});
