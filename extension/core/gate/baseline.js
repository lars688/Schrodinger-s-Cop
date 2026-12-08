// Baseline: the approved endpoint summary a pipeline run is compared with (PW-05, PW-06, GATE-03).
// The same function builds the baseline exported by the extension and the proposed
// baseline written by the gate runner, so both describe a run in the same terms.
//
// Format 2 (work package 8) adds what the endpoint does in the page (state, roles, data
// tier, chain findings, certificate flags), the vantage of the source and, from the
// runner only, the first-party hosts that resolve to another organisation's
// infrastructure. A format 1 file still loads: the missing fields read as "not recorded".

import { caKeyBrief } from '../agility.js';
import { VERDICT } from '../classify.js';
import { STATE } from '../state.js';
import { byString, normaliseUrl, parseUrl } from '../util.js';
import { deriveRoles } from '../export/playwright.js';
import { LIMITS_STATEMENT, SENSITIVITY_NOTICE } from '../export/csv.js';

export const BASELINE_FORMAT = 'schrodingers-cop-baseline';
export const BASELINE_FORMAT_VERSION = 2;
/** Every format version this core reads. */
export const BASELINE_FORMAT_VERSIONS = Object.freeze([1, 2]);

/** Where a reading was taken (improvement brief, section 5.3). */
export const VANTAGE = Object.freeze({ EXTENSION: 'browser-extension', CI_RUNNER: 'ci-runner' });

/** The format of a simulation result (work package 9). Named here so that it can be refused as a baseline. */
export const SIMULATION_FORMAT = 'schrodingers-cop-gate-simulation';

/** The vantage of a recording: stored in its meta, or known from its producer. */
export function vantageOf(meta) {
  if (meta?.vantage === VANTAGE.EXTENSION || meta?.vantage === VANTAGE.CI_RUNNER) return meta.vantage;
  return meta?.producer === 'gate-runner' ? VANTAGE.CI_RUNNER : VANTAGE.EXTENSION;
}

/** Role of an origin, or null. */
export function roleOfOrigin(origin, roles) {
  for (const [role, value] of Object.entries(roles ?? {})) if (value === origin) return role;
  return null;
}

/** Identity of an endpoint for comparison across environments: its role, or its origin. */
export function endpointIdentity(endpointKey, roles) {
  const role = roleOfOrigin(originForm(endpointKey), roles);
  if (!role) return endpointKey;
  // A WebSocket endpoint shares the origin of its host, yet is an endpoint of its own.
  return /^wss?:/.test(endpointKey) ? `role:${role}|websocket` : `role:${role}`;
}

/** scheme://host:port (endpoint key) -> origin as a URL parser writes it. */
function originForm(endpointKey) {
  const u = parseUrl(endpointKey);
  if (!u) return endpointKey;
  const wsToHttp = { 'ws:': 'http:', 'wss:': 'https:' };
  return `${wsToHttp[u.protocol] ?? u.protocol}//${u.host}`;
}

function componentIdentity(url, roles) {
  const u = parseUrl(url);
  if (!u) return url;
  const folded = parseUrl(normaliseUrl(url, { foldHashes: true }));
  const path = folded ? folded.pathname : u.pathname;
  const role = roleOfOrigin(`${u.protocol}//${u.host}`, roles);
  return role ? `role:${role}${path}` : `${u.protocol}//${u.host}${path}`;
}

/**
 * First-party origins of a recording, for role naming.
 * @returns {string[]}
 */
export function firstPartyOrigins(inventory) {
  const out = new Set();
  for (const ep of inventory.endpoints) {
    if (ep.party !== 'first') continue;
    out.add(originForm(ep.key));
  }
  return [...out];
}

/**
 * Build a baseline document.
 *
 * @param {{meta: object, inventory: object}} recording
 * @param {object} options
 * @param {string} options.environment name of the environment the recording was made in
 * @param {Record<string,string>} [options.roles] role -> origin in that environment
 * @param {string} [options.createdAt]
 * @param {string} [options.status] 'approved' for an export the user chose, 'proposed' for a runner artefact
 * @param {object[]} [options.infrastructure] first-party hosts that resolve to another
 *   organisation (gate runner only; see gate/src/infrastructure.mjs)
 */
export function buildBaseline(recording, options = {}) {
  const { meta, inventory } = recording;
  const startOrigin = parseUrl(meta.startUrl ?? '') ? `${parseUrl(meta.startUrl).protocol}//${parseUrl(meta.startUrl).host}` : '';
  const roles = options.roles ?? deriveRoles(firstPartyOrigins(inventory), startOrigin, inventory.targetDomain);
  const certs = inventory.certs ?? {};

  const endpoints = inventory.endpoints.map((ep) => {
    const role = roleOfOrigin(originForm(ep.key), roles);
    return {
      id: endpointIdentity(ep.key, roles),
      endpoint: ep.key,
      role,
      party: ep.party,
      category: ep.category,
      organisation: ep.organisation,
      verdict: ep.verdict,
      ruleIds: [...ep.ruleIds],
      dataCarrying: Boolean(ep.dataCarrying),
      flags: [...ep.flags],
      tlsProtocols: [...new Set(ep.connections.map((c) => c.tlsProtocol).filter(Boolean))].sort(),
      groups: [...new Set(ep.connections.map((c) => c.group).filter(Boolean))].sort(),
      certIssuers: [...new Set(ep.certKeys.map((k) => certs[k]?.issuer).filter(Boolean))].sort(),
      requestCount: ep.requestCount,
      // Format 2. Null where the recording did not capture the facts.
      state: ep.state ?? null,
      pageRoles: Array.isArray(ep.pageRoles) ? [...ep.pageRoles] : null,
      dataTier: ep.dataTier ?? null,
      weakRule: ep.weakRule ?? null,
      chainFindings: [...(ep.findings ?? [])],
      certFlags: [...(ep.certFlags ?? [])].sort(),
      // Only for an endpoint whose certificate is under a CA key with a block date.
      ...(caKeyBrief(ep.agility?.caKey) ? { caKey: caKeyBrief(ep.agility.caKey) } : {}),
    };
  }).sort((a, b) => byString(a.id, b.id));

  const components = inventory.components
    .filter((c) => c.requestCount > 0 || c.party === 'third')
    .map((c) => ({
      id: componentIdentity(c.url, roles),
      url: c.url,
      party: c.party,
      product: c.product,
      vendor: c.vendor,
    }));
  const seen = new Set();
  const uniqueComponents = components.filter((c) => (seen.has(c.id) ? false : seen.add(c.id))).sort((a, b) => byString(a.id, b.id));

  return {
    format: BASELINE_FORMAT,
    formatVersion: BASELINE_FORMAT_VERSION,
    status: options.status ?? 'approved',
    environment: String(options.environment ?? 'default'),
    createdAt: options.createdAt ?? new Date().toISOString(),
    source: {
      recordingId: meta.id,
      recordedAt: meta.startedAt ?? null,
      targetDomain: inventory.targetDomain,
      producer: meta.producer ?? 'extension',
      vantage: vantageOf(meta),
      name: meta.name ?? '',
    },
    versions: {
      ruleSet: inventory.ruleSetVersion,
      pqAllowlist: inventory.pqAllowlistVersion,
      policyPack: inventory.packVersion ?? null,
      catalogue: inventory.catalogueVersion,
    },
    recordingVerdict: inventory.verdict,
    pageVerdict: inventory.pageVerdict?.verdict ?? null,
    roles,
    endpoints,
    components: uniqueComponents,
    // Only the runner resolves host names (decision D5); a baseline from the extension has none.
    infrastructure: (options.infrastructure ?? []).map(infrastructureEntry).sort((a, b) => byString(a.id, b.id)),
    limits: LIMITS_STATEMENT,
    notice: SENSITIVITY_NOTICE,
  };
}

/** One host that resolves to another organisation, as a baseline keeps it: names only. */
function infrastructureEntry(entry) {
  return {
    id: String(entry.id ?? entry.host),
    host: String(entry.host),
    target: String(entry.target ?? ''),
    organisation: String(entry.organisation ?? ''),
  };
}

/** The colour-level state of a baseline endpoint, for a format 1 file that has none. */
function stateOfVerdict(verdict) {
  if (verdict === VERDICT.RED) return STATE.RED;
  if (verdict === VERDICT.GREEN) return STATE.GREEN;
  return STATE.UNKNOWN;
}

/**
 * A baseline in the current shape. A format 1 file gets the fields of format 2 with the
 * value "not recorded" (null or empty); its state is read from its verdict. The file is
 * not changed, and nothing in it is judged again.
 */
export function upgradeBaseline(baseline) {
  if (!baseline || baseline.formatVersion !== 1) return baseline;
  return {
    ...baseline,
    upgradedFrom: 1,
    source: { ...(baseline.source ?? {}), vantage: vantageOf(baseline.source) },
    pageVerdict: null,
    endpoints: (baseline.endpoints ?? []).map((e) => ({
      ...e, state: stateOfVerdict(e.verdict), pageRoles: null, dataTier: null, weakRule: null, chainFindings: [], certFlags: [],
    })),
    infrastructure: [],
  };
}

/**
 * Check a baseline file before it is used.
 * @returns {string[]} problems; empty when usable
 */
export function validateBaseline(candidate) {
  const problems = [];
  if (!candidate || typeof candidate !== 'object') return ['The baseline is not an object.'];
  // A simulation blocked endpoints on purpose; what it saw is never an approved state (work package 9).
  if (candidate.format === SIMULATION_FORMAT) return ['This is the result of a simulation. A simulation is never used as a baseline.'];
  if (candidate.format !== BASELINE_FORMAT) problems.push(`format must be "${BASELINE_FORMAT}".`);
  if (!BASELINE_FORMAT_VERSIONS.includes(candidate.formatVersion)) problems.push(`formatVersion ${candidate.formatVersion} is not supported.`);
  if (typeof candidate.environment !== 'string' || !candidate.environment) problems.push('environment is missing.');
  if (!candidate.roles || typeof candidate.roles !== 'object') problems.push('roles is missing.');
  if (!Array.isArray(candidate.endpoints)) problems.push('endpoints is missing.');
  const verdicts = new Set([VERDICT.RED, VERDICT.GREEN, VERDICT.UNKNOWN]);
  for (const ep of candidate.endpoints ?? []) {
    if (!ep || typeof ep.id !== 'string' || typeof ep.endpoint !== 'string') { problems.push('An endpoint has no id.'); break; }
    if (!verdicts.has(ep.verdict)) { problems.push(`Endpoint ${ep.id} has an unknown verdict.`); break; }
    if (ep.pageRoles != null && !Array.isArray(ep.pageRoles)) { problems.push(`Endpoint ${ep.id}: pageRoles is not a list.`); break; }
    if (ep.certFlags != null && !Array.isArray(ep.certFlags)) { problems.push(`Endpoint ${ep.id}: certFlags is not a list.`); break; }
  }
  if (candidate.components !== undefined && !Array.isArray(candidate.components)) problems.push('components is not a list.');
  if (candidate.infrastructure !== undefined && !Array.isArray(candidate.infrastructure)) problems.push('infrastructure is not a list.');
  return problems;
}
