// Recording assembly: the one place where stored records become the object that
// the panel, the exports, the comparison and the gate all read.

import { RULESET } from './data/ruleset.js';
import { CATALOGUE } from './data/catalogue.js';
import { PSL_VERSION } from './psl.js';
import { applyLabels, buildInventory } from './inventory.js';
import { applyPriority, shelfLifeOf } from './priority.js';
import { organisationSummaryOf } from './ownership.js';
import { normaliseTierThresholds } from './roles.js';
import { isoWithOffset, uuid } from './util.js';
import { CORE_VERSION } from './version.js';
import { activePolicyPack, policyStamp, stampedPack, withPolicyPack } from './crypto-policy.js';
import { VERDICT, classifyResource, resourceFlags } from './classify.js';

/**
 * Schema number of a recording's stored records. A recording without one is schema 1.
 *   1  the first release: verdict, rule ID and evidence per request
 *   2  adds the cache setting of the recording and its evidence quality; the view
 *      derives request and endpoint states from the stored evidence
 *   3  adds per request the size of the body, the number of query parameters, where
 *      it was made (top-level document, same-origin or cross-origin frame), the
 *      address and loader of its document, and whether the element that loaded a
 *      script or stylesheet had an integrity attribute; adds the data tier thresholds
 *      of the recording; the view derives roles and data tiers from them
 *   4  adds the policy stamp (WP10): the version of the policy pack that evaluated the
 *      recording, when, and the excerpt of that pack the recording is read with until
 *      the user re-evaluates it. A recording without one is stamped when first opened.
 * A later schema only adds fields. What an older recording lacks is shown as
 * “not recorded”, and its stored verdicts are never rewritten.
 */
export const RECORDING_SCHEMA = 4;

/** Schema number of a stored recording. */
export function schemaOf(meta) {
  return Number.isInteger(meta?.schema) && meta.schema > 0 ? meta.schema : 1;
}

/** Stop reasons (LC-07). */
export const STOP_REASON = Object.freeze({
  USER: 'user',
  LEFT_DOMAIN: 'left domain',
  TAB_CLOSED: 'tab closed',
  DEBUGGER_CANCELLED: 'debugger cancelled',
  DEVTOOLS_OPENED: 'DevTools opened',
  POLICY_BLOCKED: 'policy blocked',
  BROWSER_CLOSED: 'browser closed',
  LIMIT_REACHED: 'limit reached',
  ERROR: 'error',
});

export const STOP_REASON_TEXT = Object.freeze({
  'user': 'Stopped by you.',
  'left domain': 'The top-level page left the target domain.',
  'tab closed': 'The recorded tab was closed.',
  'debugger cancelled': 'The debugging session was cancelled from the banner.',
  'DevTools opened': 'Another debugger took over the tab.',
  'policy blocked': 'An enterprise policy or the browser refused the debugging session.',
  'browser closed': 'The browser was closed while the recording ran.',
  'limit reached': 'The recording reached its ceiling on requests or steps.',
  'error': 'The recording ended after an error.',
});

/**
 * Metadata of a new recording (HIS-01, HIS-02).
 * @param {object} input
 */
export function createMeta(input) {
  const startedAtMs = input.startedAtMs ?? Date.now();
  const ruleSet = input.ruleSet ?? RULESET;
  return {
    schema: RECORDING_SCHEMA,
    id: input.id ?? uuid(),
    targetDomain: String(input.targetDomain).toLowerCase(),
    startUrl: input.startUrl ?? null,
    startedAt: isoWithOffset(startedAtMs),
    startedAtMs,
    stoppedAt: null,
    stoppedAtMs: null,
    status: 'recording',
    stopReason: null,
    stopDetail: null,
    name: input.name ?? '',
    notes: input.notes ?? '',
    // How long the data in this journey must stay confidential (work package 4). The
    // user answers it, at the start or afterwards; it sets priority, never a colour.
    shelfLife: shelfLifeOf(input.shelfLife),
    fullUrls: Boolean(input.fullUrls),
    excursionHosts: [...(input.excursionHosts ?? [])],
    sourceRecordingId: input.sourceRecordingId ?? null,
    replay: null,
    preflight: input.preflight ?? null,
    versions: {
      chrome: input.chromeVersion ?? '',
      extension: input.extensionVersion ?? '',
      core: CORE_VERSION,
      ruleSet: ruleSet.version,
      pqAllowlist: ruleSet.pqAllowlist?.version ?? '',
      catalogue: (input.catalogue ?? CATALOGUE).version,
      psl: PSL_VERSION,
    },
    ruleSet,
    producer: input.producer ?? 'extension',
    // How the recording was captured. With the cache on, a request answered from it
    // shows no handshake and is counted as Not observed. `sri` says that the integrity
    // observer ran; without it nothing is known about integrity attributes.
    capture: { cacheDisabled: input.cacheDisabled !== false, sri: input.integrityObserved === true, csp: input.cspObserved === true },
    // Data tier thresholds, kept with the recording so that it is always read with
    // the numbers it was made with.
    tiers: normaliseTierThresholds(input.tiers),
    verdict: 'incomplete',
    evidenceQuality: null,
    counts: null,
  };
}

/** The stamp of an inventory: what its connections negotiated and who issued its certificates. */
function stampOf(inventory, options) {
  const issuers = inventory.endpoints.flatMap((e) => (e.agility?.leaves ?? []).map((l) => l.issuer)).filter(Boolean);
  return policyStamp(inventory.endpoints.flatMap((e) => e.connections), { ...options, issuers });
}

/** Mark a recording as stopped and store its verdict and counts (HIS-01). */
export function finishMeta(meta, { reason, detail = null, stoppedAtMs = Date.now(), inventory = null } = {}) {
  const next = { ...meta, status: 'stopped', stopReason: reason, stopDetail: detail, stoppedAt: isoWithOffset(stoppedAtMs), stoppedAtMs };
  if (inventory) {
    next.verdict = inventory.verdict;
    // The page verdict (work package 3), for the history list. Null when the recording
    // did not capture roles; absent in a recording stopped before it existed.
    next.pageVerdict = inventory.pageVerdict?.verdict ?? null;
    next.evidenceQuality = inventory.evidenceQuality ?? null;
    next.counts = inventory.counts;
    // Weak third parties by organisation, for the history view by organisation (work
    // package 7). Hostnames and roles only. Absent in a recording stopped before it existed.
    next.organisations = organisationSummaryOf(inventory);
    // The policy pack that evaluated it (WP10), so it reads the same until re-evaluated.
    next.cryptoPolicy = stampOf(inventory, { evaluatedAtMs: stoppedAtMs });
  }
  return next;
}

/**
 * A stamp for a stored recording from the pack bundled now. Two uses:
 *   - a recording that has no stamp yet is stamped when first opened; its stored rule set
 *     stays, so it reads as it did;
 *   - re-evaluating (refreshRules) also adopts the rule set of this build, so the recording
 *     is judged with today's rules and today's pack.
 * Returns the new meta and rewrites no request; reevaluateRecording also judges the
 * requests again.
 */
export function restampMeta(meta, stored, { atMs = Date.now(), refreshRules = false } = {}) {
  const next = refreshRules
    ? { ...meta, ruleSet: RULESET, versions: { ...(meta.versions ?? {}), ruleSet: RULESET.version, pqAllowlist: RULESET.pqAllowlist?.version ?? '' } }
    : { ...meta };
  const pack = activePolicyPack();
  const inventory = withPolicyPack(pack, () => buildInventory({ ...inventoryOptions(next), resources: stored.resources, certs: stored.certs ?? [] }));
  next.cryptoPolicy = stampOf(inventory, { evaluatedAtMs: atMs, pack });
  return next;
}

/**
 * Re-evaluate a stored recording on the user's request (WP10 acceptance 7): every request
 * is judged again with this build's rule set and policy pack, and the stored summary
 * (verdict, counts, organisations) and the stamp follow. Only the verdict fields of the
 * requests change; the observed facts stay as they were captured.
 *
 * @param {{meta: object, resources: object[], certs?: object[]}} stored
 * @returns {{meta: object, resources: object[]}}
 */
export function reevaluateRecording(stored, { atMs = Date.now(), trustedInterception } = {}) {
  const pack = activePolicyPack();
  return withPolicyPack(pack, () => {
    const certs = stored.certs ?? [];
    const certIndex = new Map(certs.map((c) => [c.key, c]));
    const resources = (stored.resources ?? []).map((r) => {
      const classification = classifyResource(r, RULESET, r.certKey ? certIndex.get(r.certKey) ?? null : null);
      const next = { ...r, verdict: classification.verdict, ruleId: classification.ruleId, flags: resourceFlags(r, classification) };
      if (classification.verdict !== VERDICT.UNKNOWN && classification.verdict !== VERDICT.EXCLUDED) next.evidenceReason = null;
      return next;
    });
    let meta = restampMeta(stored.meta, { resources, certs }, { atMs, refreshRules: true });
    if (meta.status === 'stopped') {
      const inventory = buildInventory({ ...inventoryOptions(meta), trustedInterception, resources, certs });
      const summary = finishMeta(meta, { reason: meta.stopReason, detail: meta.stopDetail ?? null, stoppedAtMs: meta.stoppedAtMs ?? atMs, inventory });
      meta = { ...summary, cryptoPolicy: meta.cryptoPolicy };
    }
    return { meta, resources };
  });
}

/** What buildInventory takes from the metadata of a recording. */
export function inventoryOptions(meta) {
  return {
    targetDomain: meta.targetDomain,
    excursionHosts: meta.excursionHosts ?? [],
    ruleSet: meta.ruleSet ?? RULESET,
    preflight: meta.preflight ?? null,
    tiers: meta.tiers ?? null,
    integrityObserved: meta.capture?.sri === true,
    // Content Security Policy (work package 6): read from recordings that captured it.
    cspObserved: meta.capture?.csp === true,
    // Remaining days of a certificate count from the end of the recording (work package 5);
    // a recording that never stopped counts from its start, so a stored one reads the same each time.
    atMs: meta.stoppedAtMs ?? meta.startedAtMs ?? undefined,
    // Roles exist from schema 3 on. An older recording shows “not recorded”.
    roleFacts: schemaOf(meta) >= 3,
  };
}

/**
 * Build the recording object from stored records. A recording stamped with a policy pack
 * is read with the excerpt of that pack, so a newer pack changes nothing until the user
 * re-evaluates it; one without a stamp is read with the pack in force (the bundled one).
 * @param {{meta: object, resources: object[], certs?: object[], steps?: object[], events?: object[], pointerTrace?: number[][]}} stored
 * @param {{labels?: object, catalogue?: object, priorityMapping?: object, certExpiringDays?: number, policyProfile?: string, asOfDate?: string, trustedInterception?: {products: string[], issuers: string[]}}} [options]
 *   the priority mapping, the days for R-CERT-EXPIRING, the profile, the projection date and
 *   the trusted interception products come from the settings; without them the defaults apply
 */
export function assembleRecording(stored, options = {}) {
  const meta = stored.meta;
  const stamped = stampedPack(meta.cryptoPolicy);
  const pack = stamped ?? activePolicyPack();
  const base = withPolicyPack(pack, () => buildInventory({
    ...inventoryOptions(meta),
    certExpiringDays: options.certExpiringDays,
    policyProfile: options.policyProfile,
    asOfDate: options.asOfDate,
    trustedInterception: options.trustedInterception,
    resources: stored.resources,
    certs: stored.certs ?? [],
    catalogue: options.catalogue,
  }));
  const inventory = applyPriority(applyLabels(base, options.labels), { shelfLife: meta.shelfLife, mapping: options.priorityMapping });
  return {
    meta,
    inventory,
    // The pack this recording is read with; the exports read it too.
    policyPack: pack,
    policyStamped: Boolean(stamped),
    resources: stored.resources,
    certs: stored.certs ?? [],
    steps: stored.steps ?? [],
    events: stored.events ?? [],
    pointerTrace: stored.pointerTrace ?? [],
  };
}
