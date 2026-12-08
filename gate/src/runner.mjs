// Gate runner (section 6.11): runs an exported journey with Playwright on Chromium,
// observes it over the DevTools Protocol with the shared core, and compares the
// result with the approved baseline of the environment.
//
// The runner makes no network call of its own. The browser it starts requests the
// journey's pages and, when the policy asks for it, the preflight address (GATE-14).

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import core from './core.mjs';
import { CdpConnection, browserEndpoint } from './cdp.mjs';
import { checkInfrastructure, createResolver } from './infrastructure.mjs';
import { compareRuns, createCollector, endpointsToBlock, pageOriginKeys, SIMULATION_OUTCOME } from './simulate.mjs';

const {
  CaptureController, CaptureSession, CORE_VERSION, OBSERVER_BINDING, OBSERVER_WORLD, OUTCOME, RULESET, STOP_REASON, VANTAGE, assembleRecording,
  buildBaseline, buildInventory, confirmFindings, createGuard, createMeta, endpointOf, evaluateGate, exposureOf, finishMeta, integrityObserverSource,
  integrityObserverStopSource, inventoryOptions, isPqGroup, normalisePolicy, parseUrl, readIntegrityPayload, registrableDomain,
  resolveRoles, upgradeBaseline, validateBaseline, validateRuleSet, withPriority,
  POLICY_PACK, POLICY_STATUS_ORDER, derivedAllowlist, normaliseProjectionDate, policyProfile, setActivePolicyPack, validatePack,
} = core;

/** Statuses --fail-on-status accepts; each fails on itself and anything worse. */
export const FAIL_ON_STATUSES = Object.freeze(['disallowed', 'deprecated']);

export const RUNNER_VERSION = '1.1.0';
export const MODES = Object.freeze(['pre-deploy', 'post-deploy', 'scheduled']);

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export class ConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ConfigError';
  }
}

/** A log line from a string the page had a say in: one line, no control characters (SEC-06). */
export function oneLine(value, max = 400) {
  return String(value ?? '').replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, ' ').slice(0, max);
}

/**
 * A path as the file system sees it, for comparing two paths: links resolved as far as the
 * path exists, and lower case where the file system ignores case.
 */
export function comparablePath(target) {
  let existing = path.resolve(target);
  const rest = [];
  for (;;) {
    try {
      existing = fs.realpathSync.native(existing);
      break;
    } catch {
      const parent = path.dirname(existing);
      if (parent === existing) break;
      rest.unshift(path.basename(existing));
      existing = parent;
    }
  }
  const full = path.join(existing, ...rest);
  return process.platform === 'win32' || process.platform === 'darwin' ? full.toLowerCase() : full;
}

function readJson(file, what) {
  let text;
  try { text = fs.readFileSync(file, 'utf8'); } catch { throw new ConfigError(`${what} not found: ${file}`); }
  try { return JSON.parse(text.replace(/^﻿/, '')); } catch (error) { throw new ConfigError(`${what} is not valid JSON (${file}): ${error.message}`); }
}

/**
 * The browser profile holds the session of the test account while the journey runs. It is
 * kept in the workspace (GATE-14): beside the output folder and not in it, so that it is
 * never uploaded with the artefacts. Where the folder above the output folder cannot be
 * written (a container with only the output folder mounted), the temporary folder of the
 * system is used. Only the user who runs the gate can read it, and it is removed when the
 * run ends.
 */
export function createProfileFolder(out) {
  const parent = path.dirname(path.resolve(out));
  try {
    fs.mkdirSync(parent, { recursive: true });
    return fs.mkdtempSync(path.join(parent, '.schrodingers-cop-gate-profile-'));
  } catch {
    return fs.mkdtempSync(path.join(os.tmpdir(), 'schrodingers-cop-gate-profile-'));
  }
}

/**
 * Read and check everything a run needs from the bundle. No browser is started here.
 * @param {object} options see cli.mjs
 */
export function loadConfiguration(options) {
  const bundle = path.resolve(options.bundle ?? '.');
  if (!fs.existsSync(path.join(bundle, 'journey.ts'))) throw new ConfigError(`No journey.ts in the bundle folder ${bundle}.`);
  if (!options.environment || !/^[A-Za-z0-9._-]{1,60}$/.test(options.environment)) throw new ConfigError('Name the environment with --env (letters, digits, dot, dash, underscore).');
  const mode = options.mode ?? 'pre-deploy';
  if (!MODES.includes(mode)) throw new ConfigError(`Unknown mode "${mode}". Use ${MODES.join(', ')}.`);

  const policyFile = path.resolve(options.policy ?? path.join(bundle, 'policy.json'));
  const { policy, problems } = normalisePolicy(fs.existsSync(policyFile) ? readJson(policyFile, 'The policy file') : undefined);
  if (problems.length) throw new ConfigError(`The policy file has problems:\n- ${problems.join('\n- ')}`);

  let ruleSet = RULESET;
  let ruleSetNote = null;
  const ruleSetFile = path.join(bundle, 'ruleset.json');
  if (fs.existsSync(ruleSetFile)) {
    const candidate = readJson(ruleSetFile, 'The rule set');
    const ruleProblems = validateRuleSet(candidate);
    if (ruleProblems.length) throw new ConfigError(`The rule set in the bundle has problems:\n- ${ruleProblems.join('\n- ')}`);
    ruleSet = candidate;
    // The bundle decides, because it is the reviewed text. A rule set that is not the one
    // built into this runner is said out loud in every summary, so a changed allowlist
    // cannot ride along unnoticed.
    if (JSON.stringify(candidate) !== JSON.stringify(RULESET)) {
      ruleSetNote = `The rule set in the bundle (version ${String(candidate.version).slice(0, 24)}, PQ allowlist ${String(candidate.pqAllowlist?.version).slice(0, 24)}: ${(candidate.pqAllowlist?.groups ?? []).map((g) => String(g.name).slice(0, 40)).join(', ')}) is not the rule set built into this runner (version ${RULESET.version}). Verdicts follow the bundle; review ruleset.json as you would any other change.`;
    }
  }
  // The policy pack (WP10). As with the rule set, a pack in the bundle decides, because it is
  // the reviewed text, and a pack that is not the runner's own is said out loud.
  let cryptoPack = POLICY_PACK;
  let packNote = null;
  const packFile = path.join(bundle, 'policy-pack.json');
  if (fs.existsSync(packFile)) {
    const candidate = readJson(packFile, 'The policy pack');
    const packProblems = validatePack(candidate);
    if (packProblems.length) throw new ConfigError(`The policy pack in the bundle has problems:\n- ${packProblems.join('\n- ')}`);
    if (JSON.stringify(candidate) !== JSON.stringify(POLICY_PACK)) {
      cryptoPack = candidate;
      packNote = `The policy pack in the bundle (version ${String(candidate.packVersion).slice(0, 24)}) is not the one built into this runner (version ${POLICY_PACK.packVersion}). Classes and statuses follow the bundle; review policy-pack.json as you would any other change.`;
      // Without a rule set of its own, the bundle's pack also gives the PQ allowlist.
      if (!fs.existsSync(ruleSetFile)) ruleSet = { ...ruleSet, pqAllowlist: derivedAllowlist(candidate) };
    }
  }
  const policyProfileId = options.profile ?? cryptoPack.defaultProfile;
  if (!policyProfile(policyProfileId, cryptoPack)) throw new ConfigError(`The profile "${oneLine(policyProfileId, 60)}" is not in the policy pack. Use one of: ${cryptoPack.profiles.map((p) => p.id).join(', ')}.`);
  const asOfDate = options.asOf === undefined ? cryptoPack.defaultProjectionDate : normaliseProjectionDate(options.asOf);
  if (!asOfDate) throw new ConfigError('--as-of needs a date as YYYY-MM-DD.');
  const failOnStatus = options.failOnStatus ?? null;
  if (failOnStatus !== null && !FAIL_ON_STATUSES.includes(failOnStatus)) throw new ConfigError(`--fail-on-status takes ${FAIL_ON_STATUSES.join(' or ')}.`);

  if (policy.classicalAuthenticationIsRed) ruleSet = { ...ruleSet, policy: { ...(ruleSet.policy ?? {}), classicalAuthenticationIsRed: true } };

  const env = policy.environments[options.environment] ?? {};
  const baseURL = options.baseURL ?? env.baseURL;
  const base = parseUrl(baseURL ?? '');
  if (!base || !/^https?:$/.test(base.protocol)) throw new ConfigError('Give the base URL of the environment with --base-url, or set it in policy.json under environments.');

  let baseline = null;
  let baselineFile = null;
  // Only run compares with a baseline. propose writes one for review; simulate never
  // touches one, so that a run with endpoints blocked on purpose cannot become one.
  if ((options.command ?? 'run') === 'run') {
    const candidates = [
      options.baseline && path.resolve(options.baseline),
      path.join(bundle, 'baselines', `${options.environment}.baseline.json`),
      env.baseline && path.join(bundle, 'baselines', `${env.baseline}.baseline.json`),
    ].filter(Boolean);
    baselineFile = candidates.find((f) => fs.existsSync(f)) ?? null;
    if (!baselineFile) {
      throw new ConfigError(`No approved baseline for the environment "${options.environment}". Run "schrodingers-cop-gate propose" there, review the proposed baseline and commit it as baselines/${options.environment}.baseline.json, or name another environment's baseline in policy.json (environments.${options.environment}.baseline).`);
    }
    baseline = readJson(baselineFile, 'The baseline');
    const baselineProblems = validateBaseline(baseline);
    if (baselineProblems.length) throw new ConfigError(`The baseline ${baselineFile} has problems:\n- ${baselineProblems.join('\n- ')}`);
    // A format 1 baseline loads as it is; the fields of format 2 read as "not recorded".
    baseline = upgradeBaseline(baseline);
  }

  // Nothing is written inside the bundle: not where approved baselines live, and not
  // where a "git add" of the bundle would pick up the artefacts, which are confidential.
  // Links are resolved, and letter case is ignored where the file system ignores it.
  const out = path.resolve(options.out ?? 'schrodingers-cop-gate-out');
  const inside = path.relative(comparablePath(bundle), comparablePath(out));
  if (inside === '' || (!inside.startsWith('..') && !path.isAbsolute(inside))) {
    throw new ConfigError(`The output folder ${out} is inside the bundle. Give --out a folder outside it, or run from the folder above the bundle: the runner writes nothing where the approved baselines and the script live.`);
  }

  const confirmations = options.confirmations ?? policy.confirmationRuns ?? 1;
  return {
    command: options.command ?? 'run',
    bundle, policy, policyFile, ruleSet, ruleSetNote, baseline, baselineFile,
    cryptoPack, packNote, policyProfile: policyProfileId, asOfDate, failOnStatus,
    environment: options.environment,
    baseURL: base.origin,
    mode,
    out,
    origins: { ...(env.roles ?? {}), ...(options.origins ?? {}) },
    confirmations: Math.min(5, Math.max(0, confirmations)),
    preflight: options.preflight === false ? { ...policy.preflight, enabled: false } : { ...policy.preflight, ...(options.preflightEndpoint ? { endpoint: options.preflightEndpoint } : {}) },
    // The CNAME check of work package 8: on unless the policy or the command line switches it off.
    cname: { enabled: options.cname !== false && policy.cnameCheck !== false, server: options.dnsServer ?? null },
    headed: Boolean(options.headed),
    timeout: options.timeout ?? 15_000,
    chromiumArgs: options.chromiumArgs ?? [],
    channel: options.channel,
    inputs: options.inputs,
    log: options.log ?? (() => {}),
  };
}

// ---- observation -------------------------------------------------------------------------

/**
 * Observe one Playwright page through a session of our own.
 *
 * With `integrity` the bundled integrity observer of the core is installed in an isolated
 * world of the page and of its frames. It is the one script this runner puts into a page:
 * it reports which script and stylesheet elements carry an integrity attribute, because
 * the protocol does not say so (improvement brief, work package 2).
 * @returns {Promise<{capture: object, controller: object, detach: () => Promise<void>}>}
 */
async function observe(connection, context, page, { ruleSet, startedAt, integrity = false }) {
  const probe = await context.newCDPSession(page);
  const { targetInfo } = await probe.send('Target.getTargetInfo');
  await probe.detach().catch(() => {});

  const observerSource = integrity ? integrityObserverSource(OBSERVER_BINDING) : null;
  const observerStopSource = integrity ? integrityObserverStopSource() : null;
  const guard = createGuard('gate', integrity ? { worldName: OBSERVER_WORLD, bindingName: OBSERVER_BINDING, observerSource, observerStopSource } : {});
  const attached = await connection.send('Target.attachToTarget', guard.command('Target.attachToTarget', { targetId: targetInfo.targetId }));
  const root = attached.sessionId;
  const capture = new CaptureSession({ startedAt, fullUrls: false, ruleSet });
  const send = (method, params, sessionId) => connection.send(method, guard.command(method, params), sessionId || root);
  /** The observer on one session: its binding first, then the script. */
  const install = (sessionId) => Promise.all([
    send('Runtime.enable', {}, sessionId),
    send('Runtime.addBinding', {}, sessionId),
    send('Page.addScriptToEvaluateOnNewDocument', { source: observerSource }, sessionId),
  ]).catch(() => {});
  const controller = new CaptureController({
    capture,
    send,
    // A frame in a process of its own has a session of its own, and gets the observer too.
    onSession: ({ sessionId, type }) => { if (integrity && (type === 'iframe' || type === 'page')) install(sessionId); },
  });
  const off = connection.onEvent((sessionId, method, params) => {
    const sid = sessionId === root ? '' : sessionId;
    if (sid !== '' && !controller.sessions.has(sid)) return; // not a session of this page
    if (!guard.event(method, params)) return;
    if (method === 'Runtime.bindingCalled') {
      capture.noteIntegrity(readIntegrityPayload(params.payload));
      return;
    }
    controller.handleEvent(sid, method, params);
  });
  await controller.start();
  if (integrity) await install('');
  return {
    capture,
    controller,
    async detach() {
      if (integrity) await send('Page.addScriptToEvaluateOnNewDocument', { source: observerStopSource }, '').catch(() => {});
      off();
      await connection.send('Target.detachFromTarget', guard.command('Target.detachFromTarget', { sessionId: root })).catch(() => {});
    },
  };
}

async function waitQuiet(capture, maxMs = 5000) {
  await sleep(120);
  const deadline = Date.now() + maxMs;
  while (Date.now() < deadline && !capture.isQuiet(500)) await sleep(100);
}

/** GATE-08: can this runner negotiate a PQ hybrid group at all? */
async function preflightCheck(connection, context, config) {
  const { endpoint, enabled } = config.preflight;
  const checkedAt = new Date().toISOString();
  if (!enabled) return { status: 'disabled', endpoint, group: '', protocol: '', checkedAt, detail: null };
  const target = parseUrl(endpoint);
  if (!target || target.protocol !== 'https:') return { status: 'error', endpoint, group: '', protocol: '', checkedAt, detail: 'The preflight address is not an https URL.' };
  const page = await context.newPage();
  let observed = null;
  try {
    observed = await observe(connection, context, page, { ruleSet: config.ruleSet, startedAt: Date.now() });
    await page.goto(target.href, { waitUntil: 'commit', timeout: config.timeout });
    await waitQuiet(observed.capture, 2000);
    const doc = [...observed.capture.resources.values()].reverse().find((r) => r.type === 'Document' && r.tls);
    if (!doc) return { status: 'error', endpoint, group: '', protocol: '', checkedAt, detail: 'The check address did not report a TLS handshake.' };
    const ok = isPqGroup(doc.tls.group, config.ruleSet);
    return { status: ok ? 'pq-ok' : 'no-pq', endpoint, group: doc.tls.group, protocol: doc.tls.protocol, checkedAt, detail: null };
  } catch (error) {
    return { status: 'error', endpoint, group: '', protocol: '', checkedAt, detail: String(error.message ?? error).split('\n')[0].slice(0, 200) };
  } finally {
    await observed?.detach();
    await page.close().catch(() => {});
  }
}

// ---- one run of the journey --------------------------------------------------------------

/**
 * Block the given endpoints in a browser context with Playwright's own routing (work
 * package 9). The observing connection stays passive: it neither blocks nor intercepts.
 * @param {Set<string>} keys endpoint keys, scheme://host:port
 */
async function blockEndpoints(context, keys) {
  const blocked = (url) => keys.has(endpointOf(url.href)?.key);
  await context.route(blocked, (route) => route.abort('blockedbyclient'));
  // WebSockets pass beside the request router; a blocked one is closed before it reaches the server.
  await context.routeWebSocket(blocked, (ws) => ws.close({ code: 1008, reason: 'Blocked by the simulation' }));
}

/**
 * One run of the journey.
 * @param {object} config see loadConfiguration
 * @param {object} playwright the playwright module
 * @param {number} attempt counts the runs of one command, for the module cache
 * @param {object} [options]
 * @param {Set<string>} [options.block] endpoints to block (simulate only)
 * @param {boolean} [options.collect] count failed requests, console errors and uncaught exceptions (simulate only)
 * @param {object} [options.preflight] the result of an earlier preflight in this command, reused instead of a new check
 */
async function runJourneyOnce(config, playwright, attempt, options = {}) {
  const { chromium } = playwright;
  const profile = createProfileFolder(config.out);
  const startedAtMs = Date.now();
  let context = null;
  let connection = null;
  const journeyState = { completed: 0, total: 0, skippedRisk: 0, error: null, failedStep: null };
  const collector = options.collect ? createCollector(options.block ?? new Set()) : null;
  try {
    const journeyModule = await import(`${pathToFileURL(path.join(config.bundle, 'journey.ts')).href}?run=${startedAtMs}-${attempt}`);
    const info = journeyModule.journeyInfo ?? {};
    journeyState.total = Number(info.steps) || 0;
    const skipRisk = config.mode !== 'pre-deploy';
    if (skipRisk) journeyState.skippedRisk = (info.riskStepsIncluded ?? []).length;

    context = await chromium.launchPersistentContext(profile, {
      channel: config.channel,
      headless: !config.headed,
      // A port of the browser's own choosing on the loopback interface; closed with the browser.
      args: ['--remote-debugging-port=0', ...config.chromiumArgs],
    });
    const chromiumVersion = context.browser()?.version() ?? '';
    connection = await CdpConnection.connect(await browserEndpoint(profile));

    const preflight = options.preflight ?? await preflightCheck(connection, context, config);
    if (!options.preflight) config.log(`preflight: ${preflight.status}${preflight.group ? ` (${oneLine(preflight.group, 60)})` : ''}`);
    if (preflight.status === 'no-pq' || preflight.status === 'error') {
      return { startedAtMs, chromiumVersion, preflight, journey: journeyState, recording: null, blocked: true };
    }
    if (options.block?.size) await blockEndpoints(context, options.block);
    if (collector) {
      // Page events through Playwright, for every page of the context. Console text is page
      // content: the collector keeps counts and one clamped first line.
      context.on('requestfailed', (request) => collector.requestFailed(request.url(), request.failure()?.errorText));
      context.on('console', (message) => collector.console(message.type(), message.text()));
      context.on('weberror', (webError) => collector.exception(webError.error()));
    }

    const page = context.pages()[0] ?? await context.newPage();
    const observed = await observe(connection, context, page, { ruleSet: config.ruleSet, startedAt: startedAtMs, integrity: true });
    const baselineRoles = config.baseline?.roles ?? info.recordedOrigins ?? {};
    const roles = resolveRoles(baselineRoles, { baseURL: config.baseURL, overrides: config.origins });

    try {
      await journeyModule.journey(page, {
        baseURL: config.baseURL,
        origins: roles,
        inputs: config.inputs,
        skipRisk,
        timeout: config.timeout,
        afterStep: async ({ step, description }) => {
          journeyState.completed += 1;
          config.log(`step ${step}: ${oneLine(description)}`);
          await waitQuiet(observed.capture);
        },
      });
      if (!journeyState.total) journeyState.total = journeyState.completed;
      if (skipRisk) journeyState.total = Math.max(journeyState.completed, journeyState.total - journeyState.skippedRisk);
    } catch (error) {
      journeyState.error = oneLine(String(error?.message ?? error).split('\n')[0]);
      journeyState.failedStep = journeyState.completed + 1;
      config.log(`journey stopped: ${journeyState.error}`);
    }
    await waitQuiet(observed.capture, 3000);
    await observed.detach();
    observed.capture.finalize();

    const targetDomain = registrableDomain(new URL(config.baseURL).hostname);
    const stoppedAtMs = Date.now();
    let meta = createMeta({
      targetDomain,
      startUrl: `${config.baseURL}/`,
      startedAtMs,
      fullUrls: false,
      name: `Gate run, ${config.environment}, ${config.mode}`,
      chromeVersion: chromiumVersion ? `Chromium ${chromiumVersion}` : '',
      extensionVersion: '',
      ruleSet: config.ruleSet,
      preflight,
      producer: 'gate-runner',
      integrityObserved: true,
    });
    // Where the reading was taken (improvement brief, section 5.3): the same rule engine as
    // the extension, from a pipeline runner instead of a person's browser.
    meta.vantage = VANTAGE.CI_RUNNER;
    const resources = [...observed.capture.resources.values()];
    const certs = [...observed.capture.certs.values()];
    const trustedInterception = config.policy?.trustedInterception;
    const inventory = buildInventory({ ...inventoryOptions(meta), trustedInterception, resources, certs });
    meta = finishMeta(meta, { reason: journeyState.error ? STOP_REASON.ERROR : STOP_REASON.USER, detail: journeyState.error ? `The journey stopped at step ${journeyState.failedStep}.` : 'The journey completed.', stoppedAtMs, inventory });
    meta.versions = { ...meta.versions, runner: RUNNER_VERSION };
    const recording = assembleRecording({ meta, resources, certs, steps: [], events: [], pointerTrace: [] }, { policyProfile: config.policyProfile, asOfDate: config.asOfDate, trustedInterception });
    return { startedAtMs, stoppedAtMs, chromiumVersion, preflight, journey: journeyState, recording, roles, blocked: false, events: collector?.summary() ?? null };
  } finally {
    connection?.close();
    await context?.close().catch(() => {});
    fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
}

// ---- the gate ------------------------------------------------------------------------------

/**
 * Run the gate. Returns the result object the artefacts are written from.
 * @param {ReturnType<typeof loadConfiguration>} config
 */
/**
 * Endpoints whose key exchange has the given status, or a worse one, under the profile of
 * the run (WP10, --fail-on-status). A status never changes a colour; this only fails the gate.
 */
export function policyStatusFailures(inventory, failOnStatus) {
  if (!failOnStatus || !inventory) return [];
  const limit = POLICY_STATUS_ORDER.indexOf(failOnStatus);
  return inventory.endpoints
    .filter((ep) => ep.policy?.kex && POLICY_STATUS_ORDER.indexOf(ep.policy.kex) <= limit && POLICY_STATUS_ORDER.indexOf(ep.policy.kex) >= 0)
    .map((ep) => ({ endpoint: ep.key, host: ep.host, status: ep.policy.kex }));
}

export async function runGate(config) {
  // One pack for the whole run: the bundle's, or the runner's own.
  setActivePolicyPack(config.cryptoPack);
  let playwright;
  try { playwright = await import('playwright'); } catch { throw new ConfigError('The playwright package is not installed next to the runner. Run "npm ci" in the runner folder.'); }
  const startedAt = new Date();
  const notes = [];
  const runs = [];
  const evaluations = [];
  let outcome = OUTCOME.PASS;
  let last = null;

  const propose = config.command === 'propose';
  const maxRuns = propose ? 1 : 1 + Math.max(0, config.confirmations - 1);
  const infra = { cache: new Map(), resolver: null, unresolved: new Set(), foreign: [] };
  /** The CNAME check for the first-party hosts of a run; each host is asked once per command. */
  const resolveInfrastructure = async (run) => {
    if (!config.cname.enabled || !run.recording) return [];
    infra.resolver ??= createResolver({ server: config.cname.server });
    const result = await checkInfrastructure(run.recording.inventory.endpoints, { targetDomain: run.recording.inventory.targetDomain, roles: run.roles, resolver: infra.resolver, cache: infra.cache });
    for (const host of result.unresolved) infra.unresolved.add(host);
    infra.foreign = result.foreign;
    return result.foreign;
  };
  const summarise = async (run) => buildBaseline(run.recording, { environment: config.environment, roles: run.roles, status: 'proposed', infrastructure: await resolveInfrastructure(run) });
  for (let attempt = 1; attempt <= maxRuns; attempt++) {
    last = await runJourneyOnce(config, playwright, attempt);
    runs.push(last);
    if (last.blocked) { outcome = OUTCOME.NO_PQ; break; }
    if (last.journey.error) { outcome = OUTCOME.JOURNEY_INCOMPLETE; break; }
    if (propose) { last.summary = await summarise(last); break; }
    const summary = await summarise(last);
    const evaluation = evaluateGate(config.baseline, summary, config.policy);
    evaluations.push(evaluation);
    last.summary = summary;
    if (!evaluation.failed) break;
    // A failing finding is confirmed by running again, so one flaky request does not fail the build (GATE-07).
    if (attempt < maxRuns) config.log(`run ${attempt} has failing findings; confirming with another run`);
  }

  let evaluation = null;
  if (evaluations.length) {
    evaluation = evaluations.length > 1 ? confirmFindings(evaluations) : { ...evaluations[0], runs: 1 };
    if (evaluations.length > 1 && evaluation.unconfirmed?.length) notes.push(`${evaluation.unconfirmed.length} finding(s) were seen in one run only and are reported as unconfirmed.`);
    if (outcome === OUTCOME.PASS && evaluation.failed) outcome = OUTCOME.GATE_FAILED;
  }
  if (outcome === OUTCOME.JOURNEY_INCOMPLETE) notes.push('The journey did not complete, so the run is not compared with the baseline as a pass. Findings below are from the part that ran.');
  if (outcome === OUTCOME.JOURNEY_INCOMPLETE && last.recording && config.baseline) {
    const summary = await summarise(last);
    last.summary = summary;
    evaluation = { ...evaluateGate(config.baseline, summary, config.policy), runs: 1, partial: true };
  }
  // The EXPOSURE-HNDL findings of the run with their priority from the policy's shelf life.
  const exposure = last.recording ? exposureOf(last.recording.inventory, config.policy) : null;
  evaluation = withPriority(evaluation, exposure);
  if (config.cname.enabled && infra.unresolved.size) {
    notes.push(`The CNAME check could not resolve ${infra.unresolved.size} first-party host name(s) (${[...infra.unresolved].slice(0, 5).join(', ')}${infra.unresolved.size > 5 ? ', …' : ''}). Nothing is said about their infrastructure.`);
  }
  if (!config.cname.enabled) notes.push('The CNAME check is switched off, so first-party hosts on another organisation’s infrastructure are not reported.');
  if (config.baseline?.upgradedFrom === 1) notes.push('The baseline is format 1. It holds no roles, states or infrastructure, so a red endpoint is judged by the roles it has in this run, and every first-party host on foreign infrastructure is reported. Commit a proposed baseline to record them.');
  if (config.policy.formatVersion === 1) notes.push('The policy is format 1. It judges every endpoint alike: a red endpoint that only serves passive content fails the gate as before, and the role-aware red findings take the action of new-red. Set formatVersion 2 to let passive and framed endpoints warn.');
  if (outcome === OUTCOME.NO_PQ) {
    notes.push(last.preflight.status === 'no-pq'
      ? `This runner did not negotiate a PQ hybrid group with ${last.preflight.endpoint} (it negotiated ${last.preflight.group || 'no group'}). The journey was not run: its verdicts would describe the runner, not the site.`
      : `The preflight check could not be completed (${last.preflight.detail ?? 'no detail'}). The journey was not run, because nothing confirms that this runner can negotiate PQ key exchange.`);
  }
  if (config.ruleSetNote) notes.push(config.ruleSetNote);
  if (config.packNote) notes.push(config.packNote);
  // WP10: statuses under the profile at the projection date; they fail the gate only on request.
  const cryptoPolicy = last.recording?.inventory.cryptoPolicy ?? null;
  const statusFailures = outcome === OUTCOME.PASS || outcome === OUTCOME.GATE_FAILED ? policyStatusFailures(last.recording?.inventory, config.failOnStatus) : [];
  if (statusFailures.length) {
    if (outcome === OUTCOME.PASS) outcome = OUTCOME.GATE_FAILED;
    notes.push(`${statusFailures.length} endpoint(s) have key exchange ${config.failOnStatus} or worse under ${cryptoPolicy?.profileLabel ?? config.policyProfile} on ${config.asOfDate} (--fail-on-status ${config.failOnStatus}): ${statusFailures.slice(0, 5).map((f) => f.host).join(', ')}${statusFailures.length > 5 ? ', …' : ''}.`);
  }
  if (config.mode !== 'pre-deploy') notes.push('Post-deployment mode: steps with side-effect risk were skipped.');
  if (!config.preflight.enabled) notes.push('The preflight check is switched off, so nothing confirms that this runner can negotiate PQ key exchange.');

  // A journey that stopped half way saw only part of the site: it proposes nothing.
  const proposed = last.recording && outcome !== OUTCOME.JOURNEY_INCOMPLETE
    ? (last.summary ?? await summarise(last))
    : null;
  const finishedAt = new Date();
  return {
    outcome,
    command: config.command,
    environment: config.environment,
    baseURL: config.baseURL,
    mode: config.mode,
    vantage: VANTAGE.CI_RUNNER,
    startedAt: startedAt.toISOString(),
    finishedAt: finishedAt.toISOString(),
    durationMs: finishedAt - startedAt,
    journey: last.journey,
    preflight: last.preflight,
    run: last.recording ? { verdict: last.recording.inventory.verdict, pageVerdict: last.recording.inventory.pageVerdict?.verdict ?? null, counts: last.recording.inventory.counts, recordingId: last.recording.meta.id } : null,
    policy: { formatVersion: config.policy.formatVersion, passiveNewEndpoint: config.policy.passiveNewEndpoint, shelfLife: config.policy.shelfLife },
    infrastructure: config.cname.enabled ? { checked: infra.cache.size, unresolved: [...infra.unresolved].sort(), foreign: infra.foreign.map(({ id, host, chain, target, organisation }) => ({ id, host, chain, target, organisation })) } : null,
    exposure,
    cryptoPolicy: cryptoPolicy ? {
      packVersion: cryptoPolicy.packVersion, profileId: cryptoPolicy.profileId, profileLabel: cryptoPolicy.profileLabel, asOfDate: cryptoPolicy.asOfDate,
      statusCounts: cryptoPolicy.statusCounts, failOnStatus: config.failOnStatus, failing: statusFailures,
    } : null,
    baseline: config.baseline ? { environment: config.baseline.environment, createdAt: config.baseline.createdAt, source: config.baseline.source, file: path.relative(config.bundle, config.baselineFile) || config.baselineFile } : null,
    evaluation,
    versions: {
      runner: RUNNER_VERSION, core: CORE_VERSION, ruleSet: config.ruleSet.version, pqAllowlist: config.ruleSet.pqAllowlist?.version ?? '',
      policyPack: config.cryptoPack.packVersion,
      catalogue: last.recording?.meta.versions.catalogue ?? '', chromium: last.chromiumVersion ?? '', playwright: playwrightVersion(),
    },
    notes,
    attempts: runs.length,
    // Not part of the JSON artefact; the artefact writer uses them.
    recording: last.recording,
    proposedBaseline: proposed,
  };
}

// ---- the simulation (work package 9) --------------------------------------------------------

/**
 * Simulate what breaks without the red links: run the journey once as it is, block the
 * Red and Inconsistent endpoints that run code in the page or receive data from it, run
 * it again, and compare. When the blocked run shows breakage and more than one endpoint
 * was blocked, each is blocked on its own in a further run, so the evidence names it.
 *
 * The result is a simulation. It is never a recording, never a proposed baseline and
 * never compared with one; the artefact writer gives it files of its own.
 * @param {ReturnType<typeof loadConfiguration>} config
 */
export async function runSimulation(config) {
  setActivePolicyPack(config.cryptoPack);
  let playwright;
  try { playwright = await import('playwright'); } catch { throw new ConfigError('The playwright package is not installed next to the runner. Run "npm ci" in the runner folder.'); }
  const startedAt = new Date();
  const notes = [];
  let attempt = 0;
  const finish = (fields) => {
    const finishedAt = new Date();
    if (config.ruleSetNote) notes.push(config.ruleSetNote);
    if (config.mode !== 'pre-deploy') notes.push('Post-deployment mode: steps with side-effect risk were skipped in every run.');
    if (!config.preflight.enabled) notes.push('The preflight check is switched off, so nothing confirms that this runner can negotiate PQ key exchange.');
    return {
      simulation: true,
      command: 'simulate',
      environment: config.environment,
      baseURL: config.baseURL,
      mode: config.mode,
      vantage: VANTAGE.CI_RUNNER,
      startedAt: startedAt.toISOString(),
      finishedAt: finishedAt.toISOString(),
      durationMs: finishedAt - startedAt,
      runs: attempt,
      notes,
      versions: { runner: RUNNER_VERSION, core: CORE_VERSION, ruleSet: config.ruleSet.version, pqAllowlist: config.ruleSet.pqAllowlist?.version ?? '', chromium: unblocked?.chromiumVersion ?? '', playwright: playwrightVersion() },
      ...fields,
    };
  };

  // The unblocked run: the comparison, and the source of the endpoints to block.
  attempt += 1;
  config.log('simulation: unblocked run');
  const unblocked = await runJourneyOnce(config, playwright, attempt, { collect: true });
  if (unblocked.blocked) return finish({ outcome: SIMULATION_OUTCOME.NO_PQ, preflight: unblocked.preflight, journey: unblocked.journey, unblocked: null, endpoints: [] });
  if (unblocked.journey.error) {
    notes.push('The journey did not complete without blocking, so there is nothing to compare a blocked run with.');
    return finish({ outcome: SIMULATION_OUTCOME.JOURNEY_INCOMPLETE, preflight: unblocked.preflight, journey: unblocked.journey, unblocked: { journey: unblocked.journey, events: unblocked.events }, endpoints: [] });
  }
  const targets = endpointsToBlock(unblocked.recording.inventory);
  const base = { preflight: unblocked.preflight, journey: unblocked.journey, unblocked: { journey: unblocked.journey, events: unblocked.events } };
  const own = pageOriginKeys(config.baseURL, unblocked.roles);
  const ownTargets = targets.filter((t) => own.has(t.endpoint));
  if (ownTargets.length) {
    // Blocking the page's own origin blocks the page: the journey would stop at once and
    // say nothing about the other endpoints.
    return finish({ ...base, outcome: SIMULATION_OUTCOME.PAGE_ORIGIN, pageOrigin: ownTargets.map((t) => t.endpoint), endpoints: targets.map((t) => ({ ...t, result: null })) });
  }
  if (!targets.length) return finish({ ...base, outcome: SIMULATION_OUTCOME.NOTHING_TO_BLOCK, endpoints: [] });

  const blockedRun = async (keys) => {
    attempt += 1;
    config.log(`simulation: run ${attempt}, blocking ${[...keys].join(', ')}`);
    const run = await runJourneyOnce(config, playwright, attempt, { collect: true, block: keys, preflight: unblocked.preflight });
    return { journey: run.journey, events: run.events };
  };
  const all = new Set(targets.map((t) => t.endpoint));
  const together = await blockedRun(all);
  const combined = compareRuns(base.unblocked, together);
  let endpoints;
  if (!combined.breaks || targets.length === 1) {
    endpoints = targets.map((t) => ({ ...t, result: compareRuns(base.unblocked, together, t.endpoint), blockedWith: [...all] }));
  } else {
    notes.push(`Blocking all ${targets.length} endpoints together showed breakage, so each was then blocked on its own to name the one that breaks.`);
    endpoints = [];
    for (const t of targets) {
      const alone = await blockedRun(new Set([t.endpoint]));
      endpoints.push({ ...t, result: compareRuns(base.unblocked, alone, t.endpoint), blockedWith: [t.endpoint] });
    }
  }
  return finish({ ...base, outcome: SIMULATION_OUTCOME.COMPLETED, together: { journey: together.journey, events: together.events, breaks: combined.breaks, signals: combined.signals }, endpoints });
}

function playwrightVersion() {
  try {
    const url = import.meta.resolve('playwright/package.json');
    return JSON.parse(fs.readFileSync(new URL(url), 'utf8')).version;
  } catch {
    return '';
  }
}
