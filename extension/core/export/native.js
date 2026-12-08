// Native recording file (EXP-08): export and import, so a colleague can compare or replay.
//
// Import treats the file as untrusted input (SEC-06). Every record is rebuilt from a
// whitelist of fields, strings are bounded, and derived data in the file is ignored:
// verdicts and the inventory are recomputed from the resources with the rule set
// stored in the file.

import { classifyResource, resourceFlags, RECORDING_VERDICT, VERDICT } from '../classify.js';
import { SENSITIVITY_NOTICE } from './csv.js';
import { RULESET } from '../data/ruleset.js';
import { POLICY_PACK, policyStamp } from '../crypto-policy.js';
import { INFRA_HEADERS_PRESENCE, INFRA_HEADERS_WITH_VALUE } from '../data/tls-names.js';
import { sanitiseStep } from '../journey.js';
import { evaluatePolicy, parsePolicy, serialisePolicy } from '../csp/index.js';
import { registrableDomain } from '../psl.js';
import { shelfLifeOf } from '../priority.js';
import { RECORDING_SCHEMA } from '../recording.js';
import { FRAME, normaliseTierThresholds } from '../roles.js';
import { clamp, endpointOf, redactUrl, schemeOf } from '../util.js';

export const NATIVE_FORMAT = 'schrodingers-cop-recording';
// The file version goes with the recording schema: 2 added the cache setting and the
// schema number to the meta, 3 the data facts, the frame and the integrity fact of each
// request, 4 the policy stamp (WP10: pack version and when it evaluated the recording; the
// pack excerpt stays on the device). Files of an earlier version are still imported, as
// recordings of their schema.
export const NATIVE_FORMAT_VERSION = 4;
const READABLE_FORMAT_VERSIONS = new Set([1, 2, 3, 4]);
const FRAME_VALUES = new Set(Object.values(FRAME));
const MAX_BODY_BYTES = Number.MAX_SAFE_INTEGER;
const MAX_IMPORT_RESOURCES = 100_000;
const MAX_IMPORT_STEPS = 20_000;

function redactStep(step) {
  const copy = JSON.parse(JSON.stringify(step));
  if (copy.type === 'navigate' && copy.url) copy.url = redactUrl(copy.url);
  if (copy.assertedEvents) copy.assertedEvents = copy.assertedEvents.map((e) => ({ ...e, url: e.url ? redactUrl(e.url) : e.url }));
  return copy;
}

/**
 * @param {{meta: object, resources: object[], certs: object[], steps: object[], events: object[], pointerTrace?: number[][]}} recording
 * @param {{fullUrls?: boolean}} [options] full URLs leave the device only on request (EXP-04)
 */
export function exportNative(recording, { fullUrls = false } = {}) {
  const meta = { ...recording.meta };
  // The stamp travels as information only; an importer evaluates with its own pack.
  if (meta.cryptoPolicy) meta.cryptoPolicy = { packVersion: meta.cryptoPolicy.packVersion, evaluatedAt: meta.cryptoPolicy.evaluatedAt };
  if (!fullUrls) {
    if (meta.startUrl) meta.startUrl = redactUrl(meta.startUrl);
    meta.fullUrls = false;
  }
  return {
    format: NATIVE_FORMAT,
    formatVersion: NATIVE_FORMAT_VERSION,
    exportedAt: new Date().toISOString(),
    urls: fullUrls ? 'full' : 'redacted',
    limits: 'One client, one network path, one moment. This file is confidential: it lists where data travels over weak connections.',
    notice: SENSITIVITY_NOTICE,
    meta,
    resources: recording.resources.map((r) => {
      if (fullUrls) return r;
      const { fullUrl, ...rest } = r;
      return rest;
    }),
    certs: recording.certs,
    steps: fullUrls ? recording.steps : recording.steps.map(redactStep),
    events: (recording.events ?? []).map((e) => (fullUrls || !e.url ? e : { ...e, url: redactUrl(e.url) })),
    pointerTrace: recording.pointerTrace ?? [],
  };
}

const str = (v, max = 255) => (typeof v === 'string' ? clamp(v, max) : '');
const strOrNull = (v, max = 255) => (typeof v === 'string' && v ? clamp(v, max) : null);
const intOrNull = (v) => (Number.isInteger(v) ? v : null);
const bool = (v) => v === true;

/**
 * @param {object} r a record from the file
 * @param {number} index
 * @param {number} schema the schema the file says it was made with
 */
function cleanResource(r, index, schema) {
  if (!r || typeof r !== 'object') return null;
  const id = Number.isInteger(r.id) && r.id > 0 ? r.id : index + 1;
  const url = str(r.url, 4096);
  const endpoint = endpointOf(url);
  const tls = r.tls && typeof r.tls === 'object' ? {
    protocol: str(r.tls.protocol, 24),
    keyExchange: str(r.tls.keyExchange, 48),
    group: str(r.tls.group, 64),
    cipher: str(r.tls.cipher, 64),
    mac: strOrNull(r.tls.mac, 32),
    sigScheme: intOrNull(r.tls.sigScheme),
    ech: bool(r.tls.ech),
    ...(r.tls.source === 'connection' ? { source: 'connection' } : {}),
  } : null;
  const init = r.initiator && typeof r.initiator === 'object' ? r.initiator : {};
  const out = {
    id,
    requestId: str(r.requestId, 64),
    hop: Number.isInteger(r.hop) ? r.hop : 0,
    url: redactUrl(url),
    scheme: schemeOf(url),
    host: endpoint?.host ?? '',
    port: endpoint?.port ?? 0,
    endpoint: endpoint?.key ?? null,
    method: str(r.method, 16) || 'GET',
    type: str(r.type, 32) || 'Other',
    at: str(r.at, 40),
    t: Number.isFinite(r.t) ? Math.max(0, Math.round(r.t)) : 0,
    session: str(r.session, 24) || 'other',
    frameId: strOrNull(r.frameId, 64),
    initiator: {
      type: str(init.type, 24) || 'other',
      link: str(init.link, 24) || 'other',
      url: redactUrl(str(init.url, 4096)),
      line: intOrNull(init.line),
      parent: Number.isInteger(init.parent) && init.parent > 0 ? init.parent : null,
      stack: Array.isArray(init.stack) ? init.stack.slice(0, 8).map((s) => redactUrl(str(s, 4096))) : [],
    },
    status: intOrNull(r.status),
    mimeType: strOrNull(r.mimeType, 100),
    remoteIp: strOrNull(r.remoteIp, 64),
    remotePort: intOrNull(r.remotePort),
    httpProtocol: strOrNull(r.httpProtocol, 24),
    fromDiskCache: bool(r.fromDiskCache),
    fromMemoryCache: bool(r.fromMemoryCache),
    fromPrefetchCache: bool(r.fromPrefetchCache),
    fromServiceWorker: bool(r.fromServiceWorker),
    connectionId: Number.isFinite(r.connectionId) ? r.connectionId : null,
    connectionReused: typeof r.connectionReused === 'boolean' ? r.connectionReused : null,
    failure: r.failure && typeof r.failure === 'object' ? {
      errorText: str(r.failure.errorText, 120),
      canceled: bool(r.failure.canceled),
      blockedReason: strOrNull(r.failure.blockedReason, 48),
      corsError: strOrNull(r.failure.corsError, 64),
    } : null,
    sens: { cookies: bool(r.sens?.cookies), auth: bool(r.sens?.auth), body: bool(r.sens?.body) },
    mixedContent: str(r.mixedContent, 24) || 'none',
    securityState: strOrNull(r.securityState, 24),
    tls,
    certKey: strOrNull(r.certKey, 32),
    headers: {},
    headerPresence: Array.isArray(r.headerPresence) ? INFRA_HEADERS_PRESENCE.filter((name) => r.headerPresence.includes(name)) : [],
    evidenceReason: strOrNull(r.evidenceReason, 40),
    verdict: VERDICT.UNKNOWN,
    ruleId: 'R-NOEVIDENCE',
    flags: [],
    done: true,
  };
  // The same allowlist as at capture: a file cannot bring the value of any other header in.
  if (r.headers && typeof r.headers === 'object') {
    for (const name of INFRA_HEADERS_WITH_VALUE) {
      if (typeof r.headers[name] === 'string') out.headers[name] = str(r.headers[name], 200);
    }
  }
  if (typeof r.fullUrl === 'string' && r.fullUrl) out.fullUrl = clamp(r.fullUrl, 4096);
  // Schema 3: counts, sizes and one of three words. A file of an earlier schema has
  // none of them, and its requests then show no role.
  if (schema >= 3) {
    if (r.facts && typeof r.facts === 'object' && FRAME_VALUES.has(r.frame)) {
      const bytes = r.facts.bodyBytes;
      const params = r.facts.queryParamCount;
      out.frame = r.frame;
      out.facts = {
        bodyBytes: Number.isInteger(bytes) && bytes >= 0 && bytes <= MAX_BODY_BYTES ? bytes : null,
        queryParamCount: Number.isInteger(params) && params >= 0 ? Math.min(params, 9999) : 0,
      };
    }
    out.documentUrl = redactUrl(str(r.documentUrl, 4096));
    out.loaderId = strOrNull(r.loaderId, 64);
    out.sri = typeof r.sri === 'boolean' ? r.sri : null;
    // Work package 6: a document's policies are parsed again from their text form, so a file
    // cannot bring in a nonce, a hash or a report query; the findings are worked out anew.
    if (r.type === 'Document' && r.csp && Array.isArray(r.csp.policies)) {
      const csp = { policies: [], findings: [] };
      for (const p of r.csp.policies.slice(0, 8)) {
        if (!p || typeof p !== 'object' || !p.directives || typeof p.directives !== 'object') continue;
        const disposition = p.disposition === 'report' ? 'report' : 'enforce';
        const source = p.source === 'meta' ? 'meta' : 'header';
        const directives = Object.fromEntries(Object.entries(p.directives).slice(0, 64)
          .filter(([, values]) => Array.isArray(values)).map(([name, values]) => [name, values.filter((v) => typeof v === 'string').slice(0, 256)]));
        const policy = parsePolicy(serialisePolicy({ directives }).slice(0, 16_384), { disposition, source });
        csp.policies.push(policy);
        for (const f of evaluatePolicy(policy)) if (csp.findings.length < 60) csp.findings.push({ ...f, policy: csp.policies.length - 1 });
      }
      out.csp = csp;
    }
  }
  return out;
}

function cleanCert(c) {
  if (!c || typeof c !== 'object' || typeof c.key !== 'string') return null;
  const chain = Array.isArray(c.chain) ? c.chain.slice(0, 8).map((l) => ({
    subject: str(l?.subject), issuer: str(l?.issuer), issuerOrganisation: strOrNull(l?.issuerOrganisation),
    notBefore: Number(l?.notBefore) || null, notAfter: Number(l?.notAfter) || null,
    publicKeyAlgorithm: str(l?.publicKeyAlgorithm, 64), publicKeyFamily: strOrNull(l?.publicKeyFamily, 32),
    publicKeyCurve: strOrNull(l?.publicKeyCurve, 32), publicKeyBits: intOrNull(l?.publicKeyBits),
    pqPublicKey: typeof l?.pqPublicKey === 'boolean' ? l.pqPublicKey : null,
    signatureAlgorithm: str(l?.signatureAlgorithm, 64), signatureFamily: strOrNull(l?.signatureFamily, 32),
    pqSignature: typeof l?.pqSignature === 'boolean' ? l.pqSignature : null,
    selfSigned: bool(l?.selfSigned),
  })) : null;
  return {
    key: str(c.key, 32),
    subject: str(c.subject),
    sanList: Array.isArray(c.sanList) ? c.sanList.slice(0, 500).map((s) => str(s)) : [],
    sanTruncated: bool(c.sanTruncated),
    issuer: str(c.issuer),
    validFrom: Number(c.validFrom) || 0,
    validTo: Number(c.validTo) || 0,
    ct: str(c.ct, 24) || 'unknown',
    chain,
  };
}

function cleanStep(step, seq, startedAtMs) {
  if (!step || typeof step !== 'object') return null;
  const scc = step.scc && typeof step.scc === 'object' ? step.scc : {};
  const selectors = step.type === 'customStep' ? step.parameters?.selectors : step.selectors;
  const ts = Date.parse(scc.at ?? '') || startedAtMs + (Number(scc.t) || 0);
  const clean = sanitiseStep({
    ...step,
    selectors,
    ts,
    pointer: scc.pointer,
    viewport: scc.viewport,
    scroll: scc.scroll,
    element: scc.element,
    submit: scc.submit,
    frameUrl: scc.frameUrl,
    inputKind: scc.inputKind,
  }, { seq, startedAt: startedAtMs });
  if (!clean) return null;
  if (Array.isArray(step.assertedEvents)) {
    clean.assertedEvents = step.assertedEvents.slice(0, 4).filter((e) => e?.type === 'navigation').map((e) => ({ type: 'navigation', url: str(e.url, 4096), title: '' }));
  }
  return clean;
}

/**
 * Parse and sanitise a native recording file.
 * @param {string|object} input file text or parsed JSON
 * @returns {{meta: object, resources: object[], certs: object[], steps: object[], events: object[], pointerTrace: number[][], ruleSet: object}}
 * @throws {Error} with a message fit to show the user when the file is not usable
 */
export function importNative(input) {
  let data = input;
  if (typeof input === 'string') {
    try { data = JSON.parse(input); } catch { throw new Error('The file is not valid JSON.'); }
  }
  if (!data || typeof data !== 'object' || data.format !== NATIVE_FORMAT) throw new Error('This is not a Schrödinger’s Cop recording file.');
  if (!READABLE_FORMAT_VERSIONS.has(data.formatVersion)) throw new Error(`Recording file version ${data.formatVersion} is not supported by this build.`);
  const m = data.meta;
  if (!m || typeof m !== 'object' || typeof m.targetDomain !== 'string' || !m.targetDomain) throw new Error('The recording file has no target domain.');
  if (!Array.isArray(data.resources)) throw new Error('The recording file has no resource list.');
  if (data.resources.length > MAX_IMPORT_RESOURCES) throw new Error('The recording file holds more requests than this build imports.');

  const targetDomain = registrableDomain(str(m.targetDomain).toLowerCase());
  // An imported recording is judged with the rule set of this build, never with the one
  // inside the file: that is somebody else's data, and a doctored allowlist would turn
  // classical endpoints green (SEC-06, UI-08). Its version is kept as information.
  const ruleSet = RULESET;
  const fileRules = m.ruleSet && typeof m.ruleSet === 'object' ? m.ruleSet : {};
  const sourceRuleSet = { version: str(fileRules.version ?? m.versions?.ruleSet, 24), pqAllowlist: str(fileRules.pqAllowlist?.version ?? m.versions?.pqAllowlist, 24) };
  const startedAtMs = Date.parse(m.startedAt ?? '') || Date.now();
  const stoppedAtMs = Date.parse(m.stoppedAt ?? '') || startedAtMs;

  const certs = (Array.isArray(data.certs) ? data.certs : []).map(cleanCert).filter(Boolean);
  const certIndex = new Map(certs.map((c) => [c.key, c]));

  // The schema the recording was made with decides what it can show; a file never
  // claims a newer schema than this build knows.
  const schema = Number.isInteger(m.schema) && m.schema >= 1 ? Math.min(m.schema, RECORDING_SCHEMA) : 1;
  const seen = new Set();
  const resources = [];
  data.resources.forEach((raw, i) => {
    const r = cleanResource(raw, i, schema);
    if (!r || seen.has(r.id)) return;
    seen.add(r.id);
    if (r.certKey && !certIndex.has(r.certKey)) r.certKey = null;
    const classification = classifyResource(r, ruleSet, r.certKey ? certIndex.get(r.certKey) : null);
    r.verdict = classification.verdict;
    r.ruleId = classification.ruleId;
    r.flags = resourceFlags(r, classification);
    if (classification.verdict !== VERDICT.UNKNOWN && classification.verdict !== VERDICT.EXCLUDED) r.evidenceReason = null;
    resources.push(r);
  });
  for (const r of resources) if (r.initiator.parent && (!seen.has(r.initiator.parent) || r.initiator.parent === r.id)) r.initiator.parent = null;

  const steps = (Array.isArray(data.steps) ? data.steps.slice(0, MAX_IMPORT_STEPS) : [])
    .map((s, i) => cleanStep(s, i + 1, startedAtMs)).filter(Boolean);

  const events = (Array.isArray(data.events) ? data.events.slice(0, 5000) : []).filter((e) => e && typeof e === 'object').map((e, i) => ({
    seq: i + 1, type: str(e.type, 32), at: str(e.at, 40), t: Number(e.t) || 0,
    host: strOrNull(e.host), url: e.url ? str(e.url, 4096) : undefined, detail: strOrNull(e.detail, 300),
  }));

  const pointerTrace = (Array.isArray(data.pointerTrace) ? data.pointerTrace.slice(0, 20_000) : [])
    .filter((p) => Array.isArray(p) && p.length >= 3 && p.every((n) => Number.isFinite(n))).map((p) => p.slice(0, 5).map(Math.round));

  const v = m.versions && typeof m.versions === 'object' ? m.versions : {};
  const meta = {
    schema,
    id: str(m.id, 64) || `imported-${startedAtMs}`,
    targetDomain,
    startedAt: str(m.startedAt, 40),
    stoppedAt: str(m.stoppedAt, 40),
    startedAtMs,
    stoppedAtMs,
    status: 'stopped',
    stopReason: str(m.stopReason, 32) || 'user',
    stopDetail: strOrNull(m.stopDetail, 300),
    name: str(m.name, 120),
    notes: str(m.notes, 2000),
    shelfLife: shelfLifeOf(m.shelfLife),
    fullUrls: resources.some((r) => r.fullUrl),
    excursionHosts: Array.isArray(m.excursionHosts) ? m.excursionHosts.slice(0, 20).map((h) => str(h).toLowerCase()) : [],
    startUrl: strOrNull(m.startUrl, 4096),
    sourceRecordingId: strOrNull(m.sourceRecordingId, 64),
    replay: m.replay && typeof m.replay === 'object' ? {
      completed: Number(m.replay.completed) || 0, skipped: Number(m.replay.skipped) || 0, manual: Number(m.replay.manual) || 0, total: Number(m.replay.total) || 0,
      finished: bool(m.replay.finished),
    } : null,
    preflight: m.preflight && typeof m.preflight === 'object' ? {
      status: str(m.preflight.status, 24), endpoint: str(m.preflight.endpoint, 255), group: str(m.preflight.group, 64),
      protocol: str(m.preflight.protocol, 24), checkedAt: str(m.preflight.checkedAt, 40), detail: strOrNull(m.preflight.detail, 300),
    } : null,
    versions: {
      chrome: str(v.chrome, 40), extension: str(v.extension, 24), core: str(v.core, 24),
      ruleSet: ruleSet.version, pqAllowlist: ruleSet.pqAllowlist?.version ?? '', catalogue: str(v.catalogue, 24), psl: str(v.psl, 40),
    },
    ruleSet,
    sourceRuleSet,
    // What the file says its author saw, kept as information: this build judges the
    // requests again and tells the user when it arrives at something else.
    sourceVerdict: Object.values(RECORDING_VERDICT).includes(m.verdict) ? m.verdict : null,
    // How the recording was made, when the file says so. A file of schema 1 does not,
    // and the panel then shows “not recorded”.
    capture: m.capture && typeof m.capture === 'object'
      ? { cacheDisabled: m.capture.cacheDisabled !== false, sri: schema >= 3 && m.capture.sri === true, csp: schema >= 3 && m.capture.csp === true }
      : undefined,
    // Data tier thresholds the recording was made with. They are numbers within bounds,
    // and the panel shows them; the facts they are applied to come from the same file.
    tiers: schema >= 3 && m.tiers && typeof m.tiers === 'object' ? normaliseTierThresholds(m.tiers) : undefined,
    imported: true,
    importedAt: new Date().toISOString(),
    producer: str(m.producer, 60) || undefined,
    // As with the rule set, the classes of the policy pack are this build's own (WP10): a
    // file could carry a doctored pack. The version it was evaluated with is kept as information.
    sourcePackVersion: strOrNull(m.cryptoPolicy?.packVersion, 24),
    cryptoPolicy: policyStamp(resources.filter((r) => r.tls).map((r) => ({ group: r.tls.group, sigScheme: r.tls.sigScheme, cipher: r.tls.cipher })), { pack: POLICY_PACK, issuers: certs.map((c) => c.issuer).filter(Boolean) }),
  };
  return { meta, resources, certs, steps, events, pointerTrace, ruleSet };
}
