// Gate evaluation: compare a run with the approved baseline and apply the policy
// (GATE-03 to GATE-08). Pure functions; the runner does the input and output.
//
// Work package 8 makes the comparison aware of what an endpoint does in the page. A red
// endpoint that runs code in the page or receives data from it breaks the chain, so it
// fails the gate; one that only serves passive content or a framed document raises the
// page to Amber at most, so it warns. The six finding types of format 1 keep their names
// and their meaning.

import { CA_KEY_BASIS_TEXT } from '../agility.js';
import { FLAG, VERDICT } from '../classify.js';
import { longDate } from '../crypto-policy.js';
import { applyPriority, normalisePriorityMapping, PRIORITIES, SHELF_LIFE, SHELF_LIVES } from '../priority.js';
import { registrableDomain } from '../psl.js';
import { ROLE } from '../roles.js';
import { STATE } from '../state.js';
import { byString, matchesHostPattern, parseUrl } from '../util.js';
import { CHAIN_FINDING, roleClause } from '../verdict.js';

/** The flags that say why an endpoint is red. */
const RED_REASONS = [FLAG.CLEARTEXT, FLAG.CERT_ERROR, FLAG.TLS_OLD, FLAG.KEX_CLASSICAL];
const redReasons = (endpoint) => (endpoint.flags ?? []).filter((f) => RED_REASONS.includes(f));
const schemeOfKey = (key) => (parseUrl(key)?.protocol ?? '').replace(':', '');

/** Host name of an endpoint key, without the port. */
function hostOfKey(key) {
  return parseUrl(key)?.hostname ?? String(key);
}

export const POLICY_FORMAT = 'schrodingers-cop-policy';
export const POLICY_FORMAT_VERSION = 2;
/** Every policy format version this core reads. */
export const POLICY_FORMAT_VERSIONS = Object.freeze([1, 2]);

export const FINDING = Object.freeze({
  NEW_ENDPOINT: 'new-endpoint',
  NEW_RED: 'new-red',
  LOST_EVIDENCE: 'lost-evidence',
  REMOVED_ENDPOINT: 'removed-endpoint',
  NEW_COMPONENT: 'new-component',
  CHANGED_ISSUER: 'changed-issuer',
  // Format 2 (work package 8).
  NEW_RED_ACTIVE: 'new-red-active',
  TURNED_RED_ACTIVE: 'turned-red-active',
  NEW_RED_PASSIVE: 'new-red-passive',
  CERT_EXPIRING: 'cert-expiring',
  FOREIGN_INFRASTRUCTURE: 'foreign-infrastructure',
  CERT_CA_KEY: 'cert-ca-key',
});

export const FINDING_TEXT = Object.freeze({
  'new-endpoint': 'New endpoint',
  'new-red': 'New red',
  'lost-evidence': 'Lost evidence',
  'removed-endpoint': 'Removed endpoint',
  'new-component': 'New component',
  'changed-issuer': 'Changed certificate issuer',
  'new-red-active': 'New red link',
  'turned-red-active': 'Link turned red',
  'new-red-passive': 'New red, passive or framed',
  'cert-expiring': 'Certificate expiring',
  'foreign-infrastructure': 'First party on foreign infrastructure',
  'cert-ca-key': 'CA key with a block date',
});

/**
 * The three red types that know the role. They take the place of `new-red` for an endpoint
 * whose roles were recorded; `new-red` remains for one whose roles were not.
 */
export const ROLE_AWARE_RED = Object.freeze([FINDING.NEW_RED_ACTIVE, FINDING.TURNED_RED_ACTIVE, FINDING.NEW_RED_PASSIVE]);

/** The certificate flag the optional `cert-expiring` finding reads (work package 5). */
export const CERT_EXPIRING_FLAG = 'R-CERT-EXPIRING';
/** The certificate flag the `cert-ca-key` finding reads: a CA key a browser plans to block. */
export const CERT_CA_KEY_FLAG = 'R-CERT-CA-KEY';

export const ACTIONS = Object.freeze(['fail', 'warn', 'ignore']);
const ACTION_RANK = Object.freeze({ fail: 0, warn: 1, ignore: 2 });

/** Exit codes of the gate runner (GATE-08). A broken journey is never reported as a pass. */
export const EXIT = Object.freeze({
  PASS: 0,
  GATE_FAILED: 1,
  JOURNEY_INCOMPLETE: 2,
  NO_PQ: 3,
  ERROR: 4,
});

export const OUTCOME = Object.freeze({
  PASS: 'pass',
  GATE_FAILED: 'gate-failed',
  JOURNEY_INCOMPLETE: 'journey-incomplete',
  NO_PQ: 'runner-cannot-negotiate-pq',
  ERROR: 'error',
});

export const OUTCOME_TEXT = Object.freeze({
  'pass': 'Pass',
  'gate-failed': 'Gate failed',
  'journey-incomplete': 'Journey could not complete',
  'runner-cannot-negotiate-pq': 'Runner cannot negotiate PQ',
  'error': 'Runner error',
});

export function exitCodeFor(outcome) {
  switch (outcome) {
    case OUTCOME.PASS: return EXIT.PASS;
    case OUTCOME.GATE_FAILED: return EXIT.GATE_FAILED;
    case OUTCOME.JOURNEY_INCOMPLETE: return EXIT.JOURNEY_INCOMPLETE;
    case OUTCOME.NO_PQ: return EXIT.NO_PQ;
    default: return EXIT.ERROR;
  }
}

/**
 * Default policy (GATE-04, work package 8): new endpoints and new red links fail, a red
 * passive or framed endpoint warns, the rest warn, and the certificate check is off.
 */
export function defaultPolicy() {
  return {
    format: POLICY_FORMAT,
    formatVersion: POLICY_FORMAT_VERSION,
    findings: {
      'new-endpoint': 'fail',
      'new-red': 'fail',
      'lost-evidence': 'warn',
      'removed-endpoint': 'warn',
      'new-component': 'warn',
      'changed-issuer': 'warn',
      'new-red-active': 'fail',
      'turned-red-active': 'fail',
      'new-red-passive': 'warn',
      // Off by default. Set warn or fail to judge certificates that expire soon.
      'cert-expiring': 'ignore',
      'foreign-infrastructure': 'warn',
      // A certificate under a CA key that a browser plans to block from a set date. It is
      // about the certificate, not the key exchange, so it warns; set fail to stop on it.
      'cert-ca-key': 'warn',
    },
    // The strongest action a new-endpoint finding can have when the endpoint only serves
    // passive content or a framed document. Such an endpoint raises the page to Amber at
    // most, so by default a new one warns. Set fail to judge it like any other.
    passiveNewEndpoint: 'warn',
    // How long the data in the journey must stay confidential. It sets the priority of
    // each EXPOSURE-HNDL finding in the report (work package 4); it never changes an action.
    shelfLife: SHELF_LIFE.NOT_SET,
    // Host patterns for third parties that rotate hosts (GATE-06). An endpoint that
    // matches a pattern is compared as a group, so a rotated host is not a new endpoint.
    allowlist: [],
    // Repeat a failing run before failing the gate, to tell a real change from a
    // third party that loads only now and then (GATE-07). 0 switches this off.
    confirmationRuns: 1,
    // Origins of first-party roles per environment (GATE-05).
    environments: {},
    // Check that the runner's browser and network path can negotiate a PQ group
    // before the journey runs. Set endpoint to a host your organisation runs.
    preflight: { enabled: true, endpoint: 'https://cloudflare.com/cdn-cgi/trace' },
    // Ask the system resolver for the CNAME records of the first-party host names of the
    // run, to find hosts that are first party by name and third party by infrastructure.
    cnameCheck: true,
    riskPatterns: [],
    classicalAuthenticationIsRed: false,
  };
}

/**
 * Merge a policy file over the defaults and report what is wrong with it.
 *
 * A format 1 file decides as it did: a new passive endpoint is judged like any other
 * (`passiveNewEndpoint` fail), and the role-aware red types take the action of `new-red`. In format 2, a
 * file that sets `new-red` and not a role-aware type passes its action down to that type.
 * @returns {{policy: object, problems: string[]}}
 */
export function normalisePolicy(candidate) {
  const policy = defaultPolicy();
  const problems = [];
  if (candidate === undefined || candidate === null) return { policy, problems };
  if (typeof candidate !== 'object') return { policy, problems: ['The policy is not an object.'] };
  if (candidate.format !== POLICY_FORMAT) problems.push(`format must be "${POLICY_FORMAT}".`);
  const version = candidate.formatVersion ?? POLICY_FORMAT_VERSION;
  if (!POLICY_FORMAT_VERSIONS.includes(version)) problems.push(`formatVersion ${candidate.formatVersion} is not supported.`);
  else policy.formatVersion = version;
  if (version === 1) policy.passiveNewEndpoint = 'fail';
  const explicit = candidate.findings && typeof candidate.findings === 'object' ? candidate.findings : {};
  for (const [type, action] of Object.entries(explicit)) {
    if (!Object.hasOwn(policy.findings, type)) { problems.push(`Unknown finding type "${type}".`); continue; }
    if (!ACTIONS.includes(action)) { problems.push(`Finding type "${type}" has action "${action}"; use fail, warn or ignore.`); continue; }
    policy.findings[type] = action;
  }
  // The role-aware types are kinds of new red. A format 1 policy knows only `new-red`, so
  // they always take its action there; a format 2 policy passes it down when it sets
  // `new-red` and leaves a role-aware type out.
  if (version === 1 || ACTIONS.includes(explicit[FINDING.NEW_RED])) {
    for (const type of ROLE_AWARE_RED) if (!Object.hasOwn(explicit, type)) policy.findings[type] = policy.findings[FINDING.NEW_RED];
  }
  if (candidate.passiveNewEndpoint !== undefined) {
    if (!ACTIONS.includes(candidate.passiveNewEndpoint)) problems.push('passiveNewEndpoint must be fail, warn or ignore.');
    else policy.passiveNewEndpoint = candidate.passiveNewEndpoint;
  }
  if (candidate.shelfLife !== undefined) {
    if (!SHELF_LIVES.includes(candidate.shelfLife)) problems.push(`shelfLife must be one of ${SHELF_LIVES.join(', ')}.`);
    else policy.shelfLife = candidate.shelfLife;
  }
  if (candidate.priorityMapping !== undefined) {
    const m = candidate.priorityMapping;
    const bad = !m || typeof m !== 'object' || Array.isArray(m)
      || Object.entries(m).some(([k, v]) => (k === 'highRaises' ? typeof v !== 'boolean' : !SHELF_LIVES.includes(k) || !PRIORITIES.includes(v)));
    if (bad) problems.push(`priorityMapping maps ${SHELF_LIVES.join(', ')} to ${PRIORITIES.join(', ')}, and highRaises to true or false.`);
    else policy.priorityMapping = normalisePriorityMapping(m);
  }
  if (candidate.cnameCheck !== undefined) {
    if (typeof candidate.cnameCheck !== 'boolean') problems.push('cnameCheck must be true or false.');
    else policy.cnameCheck = candidate.cnameCheck;
  }
  if (candidate.allowlist !== undefined) {
    if (!Array.isArray(candidate.allowlist)) problems.push('allowlist is not a list.');
    else {
      policy.allowlist = [];
      for (const entry of candidate.allowlist) {
        const hosts = Array.isArray(entry?.hosts) ? entry.hosts.filter((h) => typeof h === 'string' && h) : (typeof entry === 'string' ? [entry] : []);
        if (!hosts.length) { problems.push('An allowlist entry has no host pattern.'); continue; }
        policy.allowlist.push({ hosts, reason: typeof entry?.reason === 'string' ? entry.reason : '' });
      }
    }
  }
  if (candidate.confirmationRuns !== undefined) {
    if (!Number.isInteger(candidate.confirmationRuns) || candidate.confirmationRuns < 0 || candidate.confirmationRuns > 5) problems.push('confirmationRuns must be a whole number from 0 to 5.');
    else policy.confirmationRuns = candidate.confirmationRuns;
  }
  if (candidate.environments && typeof candidate.environments === 'object') {
    for (const [name, env] of Object.entries(candidate.environments)) {
      const roles = {};
      for (const [role, origin] of Object.entries(env?.roles ?? {})) if (typeof origin === 'string') roles[role] = origin;
      policy.environments[name] = { roles, baseURL: typeof env?.baseURL === 'string' ? env.baseURL : undefined };
      // An environment without a baseline of its own can be judged against another one's, through the role mapping.
      if (typeof env?.baseline === 'string' && /^[A-Za-z0-9._-]{1,60}$/.test(env.baseline)) policy.environments[name].baseline = env.baseline;
    }
  }
  if (candidate.preflight && typeof candidate.preflight === 'object') {
    policy.preflight = {
      enabled: candidate.preflight.enabled !== false,
      endpoint: typeof candidate.preflight.endpoint === 'string' && candidate.preflight.endpoint ? candidate.preflight.endpoint : policy.preflight.endpoint,
    };
  }
  if (Array.isArray(candidate.riskPatterns)) policy.riskPatterns = candidate.riskPatterns.filter((p) => typeof p === 'string');
  if (candidate.classicalAuthenticationIsRed === true) policy.classicalAuthenticationIsRed = true;
  // The interception products and issuers whose handshakes are judged like any other. Left
  // out, the default list of the core applies (antivirus and security gateways).
  if (candidate.trustedInterception !== undefined) {
    const t = candidate.trustedInterception;
    const list = (v) => Array.isArray(v) && v.every((x) => typeof x === 'string');
    if (!t || typeof t !== 'object' || (t.products !== undefined && !list(t.products)) || (t.issuers !== undefined && !list(t.issuers))) {
      problems.push('trustedInterception has products and issuers, each a list of names.');
    } else {
      policy.trustedInterception = { products: t.products ? [...t.products] : null, issuers: t.issuers ? [...t.issuers] : [] };
    }
  }
  return { policy, problems };
}

function allowlistPattern(host, policy) {
  for (const entry of policy.allowlist ?? []) {
    for (const pattern of entry.hosts) if (matchesHostPattern(host, pattern)) return pattern;
  }
  return null;
}

// ---- roles ---------------------------------------------------------------------------------

/**
 * What an endpoint does in the page, for the gate: `active` when it runs code or receives
 * data (a link of the chain), `passive` when it only serves passive content or a framed
 * document (decision D3: a framed endpoint raises the page to Amber only), and null when
 * its roles were not recorded.
 */
export function roleClassOf(endpoint) {
  const roles = endpoint?.pageRoles;
  if (!Array.isArray(roles) || !roles.length) return null;
  return roles.includes(ROLE.EXECUTES) || roles.includes(ROLE.RECEIVES_DATA) ? 'active' : 'passive';
}

/** Red or Inconsistent: the two states that count as red (decision D1). */
function isRed(endpoint) {
  return endpoint.verdict === VERDICT.RED;
}

function stateWord(endpoint) {
  return endpoint.state === STATE.INCONSISTENT ? 'Inconsistent' : 'red';
}

/**
 * One finding with its action from the policy. A new endpoint that only serves passive
 * content or a framed document is held at `passiveNewEndpoint`. Every other action is
 * the one the policy gives the type: a policy that asks for a failure gets it.
 * @param {object} [subject] the endpoint the finding is about
 */
function finding(type, policy, fields, subject = null) {
  let action = policy.findings[type] ?? 'warn';
  const ceiling = policy.passiveNewEndpoint ?? 'fail';
  const capped = type === FINDING.NEW_ENDPOINT && subject && roleClassOf(subject) === 'passive' && ACTION_RANK[action] < ACTION_RANK[ceiling];
  if (capped) action = ceiling;
  const roleFields = subject && Array.isArray(subject.pageRoles) ? { roles: [...subject.pageRoles], tier: subject.dataTier ?? null } : {};
  const out = { type, action, ...roleFields, ...fields };
  if (capped) {
    out.capped = true;
    out.message = `${out.message} Held at ${ceiling}: the endpoint only serves passive content or a framed document (passiveNewEndpoint).`;
  }
  return out;
}

/**
 * The red finding for one run endpoint: `new-red` when its roles were not recorded, else
 * the role-aware type. `isNew` says that the baseline does not approve the endpoint.
 */
function redFinding(e, before, isNew, policy, fields, why) {
  const cls = roleClassOf(e);
  if (cls === null) {
    return finding(FINDING.NEW_RED, policy, { ...fields, message: `${e.endpoint} is red (${e.ruleIds.join(', ')}); ${why}.` }, e);
  }
  const type = cls === 'passive' ? FINDING.NEW_RED_PASSIVE : isNew ? FINDING.NEW_RED_ACTIVE : FINDING.TURNED_RED_ACTIVE;
  return finding(type, policy, {
    ...fields, state: e.state ?? null,
    message: `${e.endpoint} ${roleClause(e)} and is ${stateWord(e)} (${e.ruleIds.join(', ')}); ${why}.`,
  }, e);
}

/** What the run recorded about the CA key of an endpoint, in words. */
function caKeyClause(k) {
  if (!k || typeof k !== 'object') return 'a CA key that a browser vendor set a block date for';
  const how = CA_KEY_BASIS_TEXT[k.basis] ? `, ${CA_KEY_BASIS_TEXT[k.basis]}` : '';
  const when = k.inForce ? `${k.product} set ${longDate(k.from)} as the date from which it blocks such a certificate` : `${k.product} plans to block such a certificate from ${longDate(k.from)}`;
  return `${k.keys}${how}; ${when}`;
}

/**
 * Compare a run with a baseline.
 *
 * @param {object} baseline approved baseline (see gate/baseline.js), format 1 or 2
 * @param {object} run baseline-shaped summary of the run
 * @param {object} policy normalised policy
 * @returns {{findings: object[], counts: {fail: number, warn: number, ignore: number}, failed: boolean, compared: object}}
 */
export function evaluateGate(baseline, run, policy) {
  const findings = [];
  const baseById = new Map(baseline.endpoints.map((e) => [e.id, e]));
  const runById = new Map(run.endpoints.map((e) => [e.id, e]));

  // Group view for rotating third parties: pattern -> endpoints on either side.
  const baseGroups = new Map();
  for (const e of baseline.endpoints) {
    const pattern = allowlistPattern(hostOfKey(e.endpoint), policy);
    if (!pattern) continue;
    if (!baseGroups.has(pattern)) baseGroups.set(pattern, []);
    baseGroups.get(pattern).push(e);
  }
  const runPatterns = new Set();

  for (const e of run.endpoints) {
    const before = baseById.get(e.id);
    const host = hostOfKey(e.endpoint);
    const pattern = allowlistPattern(host, policy);
    if (pattern) runPatterns.add(pattern);

    if ((e.certFlags ?? []).includes(CERT_EXPIRING_FLAG)) {
      findings.push(finding(FINDING.CERT_EXPIRING, policy, {
        id: e.id, endpoint: e.endpoint, flags: [...e.certFlags],
        message: `${e.endpoint} presented a certificate that expires soon (${CERT_EXPIRING_FLAG}).`,
      }, e));
    }
    if ((e.certFlags ?? []).includes(CERT_CA_KEY_FLAG)) {
      findings.push(finding(FINDING.CERT_CA_KEY, policy, {
        id: e.id, endpoint: e.endpoint, flags: [...e.certFlags], blockFrom: e.caKey?.from ?? null,
        message: `${e.endpoint} presented a certificate issued under ${caKeyClause(e.caKey)} (${CERT_CA_KEY_FLAG}).`,
      }, e));
    }

    if (!before) {
      const group = pattern ? (baseGroups.get(pattern) ?? []) : null;
      if (pattern) {
        // Approved by pattern: not a new endpoint. The pattern approves the host name,
        // not a weaker connection: a red one still counts when the approved endpoints
        // of the pattern were not red for the same reason, or not on that scheme.
        if (isRed(e)) {
          const approvedRed = group.filter((g) => g.verdict === VERDICT.RED);
          const approvedReasons = new Set(approvedRed.flatMap(redReasons));
          const newReasons = redReasons(e).filter((r) => !approvedReasons.has(r));
          const newScheme = !approvedRed.some((g) => schemeOfKey(g.endpoint) === schemeOfKey(e.endpoint));
          if (!approvedRed.length || newReasons.length || newScheme) {
            const why = !approvedRed.length ? `the baseline has no red endpoint for the allowlisted pattern ${pattern}`
              : newReasons.length ? `the endpoints approved for the allowlisted pattern ${pattern} are not red for that reason (${newReasons.join(', ')})`
                : `the endpoints approved for the allowlisted pattern ${pattern} do not use ${schemeOfKey(e.endpoint)}`;
            findings.push(redFinding(e, null, true, policy, {
              id: e.id, endpoint: e.endpoint, from: group.length ? (approvedRed.length ? 'red for another reason' : 'not red') : 'absent', to: e.verdict, ruleIds: e.ruleIds, dataCarrying: e.dataCarrying,
            }, why));
          }
        }
        continue;
      }
      findings.push(finding(FINDING.NEW_ENDPOINT, policy, {
        id: e.id, endpoint: e.endpoint, to: e.verdict, ruleIds: e.ruleIds, party: e.party, organisation: e.organisation, dataCarrying: e.dataCarrying,
        message: `${e.endpoint} is not in the baseline (${e.party} party, ${e.organisation}, verdict ${e.verdict}).`,
      }, e));
      // A new endpoint that is red is also a new red, so a policy can treat the two apart.
      if (isRed(e)) {
        findings.push(redFinding(e, null, true, policy, {
          id: e.id, endpoint: e.endpoint, from: 'absent', to: e.verdict, ruleIds: e.ruleIds, dataCarrying: e.dataCarrying,
        }, 'the baseline does not have this endpoint'));
      }
      continue;
    }

    if (isRed(e) && before.verdict !== VERDICT.RED) {
      findings.push(redFinding(e, before, false, policy, {
        id: e.id, endpoint: e.endpoint, from: before.verdict, to: e.verdict, ruleIds: e.ruleIds, dataCarrying: e.dataCarrying,
      }, `the baseline has it as ${before.verdict}`));
    } else if (isRed(e) && roleClassOf(e) === 'active' && roleClassOf(before) === 'passive') {
      // Red in the baseline, but approved as a passive endpoint. Now it runs code in the page
      // or receives data from it: a red link the baseline never approved.
      findings.push(finding(FINDING.TURNED_RED_ACTIVE, policy, {
        id: e.id, endpoint: e.endpoint, from: `${before.verdict}, ${before.pageRoles.join(' ')}`, to: e.verdict, state: e.state ?? null, ruleIds: e.ruleIds, dataCarrying: e.dataCarrying,
        message: `${e.endpoint} ${roleClause(e)} and is ${stateWord(e)} (${e.ruleIds.join(', ')}); the baseline approved it as red only for passive or framed content.`,
      }, e));
    } else if (e.verdict === VERDICT.UNKNOWN && before.verdict !== VERDICT.UNKNOWN) {
      findings.push(finding(FINDING.LOST_EVIDENCE, policy, {
        id: e.id, endpoint: e.endpoint, from: before.verdict, to: e.verdict,
        message: `${e.endpoint} gave no TLS evidence in this run; the baseline has it as ${before.verdict}.`,
      }, e));
    }

    const issuersBefore = before.certIssuers ?? [];
    const issuersNow = e.certIssuers ?? [];
    if (issuersBefore.length && issuersNow.length && !issuersNow.some((i) => issuersBefore.includes(i))) {
      findings.push(finding(FINDING.CHANGED_ISSUER, policy, {
        id: e.id, endpoint: e.endpoint, from: issuersBefore.join(' | '), to: issuersNow.join(' | '),
        message: `${e.endpoint} presents a certificate from ${issuersNow.join(' | ')}; the baseline has ${issuersBefore.join(' | ')}.`,
      }, e));
    }
  }

  for (const e of baseline.endpoints) {
    if (runById.has(e.id)) continue;
    const pattern = allowlistPattern(hostOfKey(e.endpoint), policy);
    if (pattern && runPatterns.has(pattern)) continue; // rotated, not removed
    findings.push(finding(FINDING.REMOVED_ENDPOINT, policy, {
      id: e.id, endpoint: e.endpoint, from: e.verdict,
      message: `${e.endpoint} is in the baseline and was not contacted in this run.`,
    }, e));
  }

  const baseComponents = new Set((baseline.components ?? []).map((c) => c.id));
  for (const c of run.components ?? []) {
    if (baseComponents.has(c.id)) continue;
    findings.push(finding(FINDING.NEW_COMPONENT, policy, {
      id: c.id, component: c.url, product: c.product ?? null, vendor: c.vendor ?? null, party: c.party,
      message: `${c.url} is a component the baseline does not list${c.product ? ` (${c.product}, ${c.vendor})` : ''}.`,
    }));
  }

  // First party by name, third party by infrastructure. A host the baseline lists with the
  // same organisation is approved; the extension never resolves names, so its baselines list none.
  const approvedInfra = new Set((baseline.infrastructure ?? []).map((i) => `${i.id}|${i.organisation}`));
  for (const i of run.infrastructure ?? []) {
    if (approvedInfra.has(`${i.id}|${i.organisation}`)) continue;
    findings.push(finding(FINDING.FOREIGN_INFRASTRUCTURE, policy, {
      id: `infrastructure:${i.id}`, host: i.host, target: i.target, organisation: i.organisation,
      message: `${i.host} is a first-party name, but it resolves through ${i.target} to the infrastructure of ${i.organisation}.`,
    }));
  }

  const order = ACTION_RANK;
  findings.sort((a, b) => order[a.action] - order[b.action] || byString(a.type, b.type) || byString(a.id, b.id));
  const counts = { fail: 0, warn: 0, ignore: 0 };
  for (const f of findings) counts[f.action] += 1;

  return {
    findings,
    counts,
    failed: counts.fail > 0,
    compared: {
      baselineEndpoints: baseline.endpoints.length,
      runEndpoints: run.endpoints.length,
      baselineComponents: (baseline.components ?? []).length,
      runComponents: (run.components ?? []).length,
    },
  };
}

/**
 * What makes two findings of different runs the same finding. A third party that
 * changes its host name from load to load, or that is red in one run and without
 * evidence in the next, is still the same new endpoint: those are matched by
 * registrable domain, and never by verdict.
 */
const BY_DOMAIN = new Set([FINDING.NEW_ENDPOINT, FINDING.NEW_RED, FINDING.NEW_RED_ACTIVE, FINDING.NEW_RED_PASSIVE]);
function findingKey(f) {
  if (BY_DOMAIN.has(f.type) && f.endpoint) {
    const host = hostOfKey(f.endpoint);
    return `${f.type}|${registrableDomain(host) || host}`;
  }
  return `${f.type}|${f.id}`;
}

/**
 * Keep only the failing findings that every confirmation run repeats (GATE-07).
 * Warnings come from the first run unchanged.
 *
 * @param {Array<{findings: object[]}>} evaluations first run first
 * @returns {{findings: object[], counts: object, failed: boolean, unconfirmed: object[], runs: number}}
 */
export function confirmFindings(evaluations) {
  const [first, ...rest] = evaluations;
  const unconfirmed = [];
  const findings = [];
  for (const f of first.findings) {
    if (f.action !== 'fail') { findings.push(f); continue; }
    const repeated = rest.every((e) => e.findings.some((g) => g.action === 'fail' && findingKey(g) === findingKey(f)));
    if (repeated) findings.push({ ...f, confirmedIn: evaluations.length });
    else {
      unconfirmed.push(f);
      findings.push({ ...f, action: 'warn', unconfirmed: true, message: `${f.message} Seen in the first run only; not repeated in ${rest.length} confirmation run(s).` });
    }
  }
  const counts = { fail: 0, warn: 0, ignore: 0 };
  for (const f of findings) counts[f.action] += 1;
  return { findings, counts, failed: counts.fail > 0, unconfirmed, runs: evaluations.length, compared: first.compared };
}

// ---- priority ------------------------------------------------------------------------------

/**
 * The EXPOSURE-HNDL findings of a run with their priority, from the shelf life and the
 * mapping of the policy (work package 4). Priority shows urgency only: it never changes an
 * action, a colour or a verdict.
 * @param {object} inventory the inventory of the run
 * @param {object} policy normalised policy
 * @returns {{shelfLife: string, mapping: object, findings: object[]}}
 */
export function exposureOf(inventory, policy) {
  const prioritised = applyPriority(inventory, { shelfLife: policy.shelfLife, mapping: policy.priorityMapping });
  return {
    shelfLife: prioritised.priority.shelfLife,
    mapping: prioritised.priority.mapping,
    findings: prioritised.findings
      .filter((f) => f.id === CHAIN_FINDING.EXPOSURE_HNDL)
      .map((f) => ({ endpoint: f.endpoint, host: f.host, state: f.state, rule: f.rule, tier: f.tier, priority: f.priority, priorityReason: f.priorityReason })),
  };
}

/** Gate findings with the priority of the exposure finding of their endpoint, where there is one. */
export function withPriority(evaluation, exposure) {
  if (!evaluation || !exposure?.findings?.length) return evaluation;
  const byEndpoint = new Map(exposure.findings.map((f) => [f.endpoint, f.priority]));
  const mark = (f) => (f.endpoint && byEndpoint.get(f.endpoint) ? { ...f, priority: byEndpoint.get(f.endpoint) } : f);
  return { ...evaluation, findings: evaluation.findings.map(mark), unconfirmed: evaluation.unconfirmed?.map(mark) };
}
