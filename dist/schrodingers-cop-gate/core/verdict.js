// Page verdict, weakest link and findings (improvement brief, sections 3.4 and 3.5,
// work package 3).
//
// The colour of an endpoint comes from its key exchange alone (section 3.3). The page
// verdict reads those colours through the roles of work package 2: a red endpoint that
// runs code in the page or receives data from it breaks the chain; a red endpoint that
// only serves passive content or a framed document does not, and the page is Amber.
// Nothing here changes the colour of an endpoint or a request.
//
// Two threats stay apart (section 1): EXPOSURE-HNDL is about data that can be recorded
// today and decrypted later (harvest now, decrypt later); INTEGRITY-FUTURE is about code
// that a future attacker could replace. Subresource Integrity matters only to the second.

import { ROLE, TIER } from './roles.js';
import { STATE, STATE_LABEL, UNKNOWN_REASON_TEXT, unknownReasonOf } from './state.js';

export const PAGE_VERDICT = Object.freeze({ RED: 'red', AMBER: 'amber', GREY: 'grey', GREEN: 'green' });
export const PAGE_VERDICTS = Object.freeze([PAGE_VERDICT.RED, PAGE_VERDICT.AMBER, PAGE_VERDICT.GREY, PAGE_VERDICT.GREEN]);

export const PAGE_VERDICT_LABEL = Object.freeze({ red: 'Red', amber: 'Amber', grey: 'Grey', green: 'Green' });

export const PAGE_VERDICT_TITLE = Object.freeze({
  red: 'Broken chain',
  amber: 'Weak passive links',
  grey: 'Evidence incomplete',
  green: 'Chain holds',
});

export const PAGE_VERDICT_EXPLANATION = Object.freeze({
  red: 'At least one endpoint that runs code in the page or receives data from it is Red or Inconsistent.',
  amber: 'Only endpoints that serve passive content or a framed document are Red or Inconsistent. They are still red, and they are counted.',
  grey: 'No endpoint is red, but at least one endpoint that runs code or receives data could not be judged: it is Intercepted, Not observed or Unknown.',
  green: 'Every endpoint that runs code in the page or receives data from it negotiated PQ key exchange. This covers key exchange only, for one browser on one network path at one moment.',
});

export const CHAIN_FINDING = Object.freeze({ EXPOSURE_HNDL: 'EXPOSURE-HNDL', INTEGRITY_FUTURE: 'INTEGRITY-FUTURE' });
export const CHAIN_FINDINGS = Object.freeze([CHAIN_FINDING.EXPOSURE_HNDL, CHAIN_FINDING.INTEGRITY_FUTURE]);

export const CHAIN_FINDING_EXPLANATION = Object.freeze({
  'EXPOSURE-HNDL': 'An endpoint that receives data from the page is Red or Inconsistent. What it receives can be recorded today and decrypted once a cryptographically relevant quantum computer exists (harvest now, decrypt later).',
  'INTEGRITY-FUTURE': 'An endpoint that runs code in the page is Red or Inconsistent, and not every script from it is pinned with Subresource Integrity. Its code reaches the page with nothing but classical cryptography to vouch for it. Subresource Integrity lets the browser refuse a changed script; it protects the script, not the document that holds the hash.',
});

/**
 * Red rules from the weakest link to the least weak one. The brief names the last three
 * (section 3.4). Cleartext and a certificate problem come before them: nothing, or
 * nothing trustworthy, protects such a connection. Classical authentication without a
 * key exchange problem is red only when the rule set says so, and comes last.
 */
export const WEAK_RULE_ORDER = Object.freeze(['R-CLEARTEXT', 'R-CERT', 'R-TLS-OLD', 'R-KEX-CLASSICAL', 'R-KEX-MIXED', 'R-AUTH-CLASSICAL']);

const RED_STATES = new Set([STATE.RED, STATE.INCONSISTENT]);
const GREY_STATES = new Set([STATE.INTERCEPTED, STATE.NOT_OBSERVED, STATE.UNKNOWN]);
const KEX_RULES = new Set(['R-TLS-OLD', 'R-KEX-CLASSICAL']);
const TIER_ORDER = [TIER.HIGH, TIER.MEDIUM, TIER.LOW, TIER.NONE];

export const isRedState = (state) => RED_STATES.has(state);
export const isGreyState = (state) => GREY_STATES.has(state);

// ---- unprotected now: a word within red -------------------------------------------------
//
// Every red endpoint lacks PQ key exchange. Most of them are still encrypted, with a
// classical key exchange: what they carry can be recorded today and decrypted later. A
// few have no encryption at all, or a certificate the browser did not accept: nothing,
// or nothing trustworthy, protects what they carry today. Those get a word of their own.
// It is not a state and not a colour: the endpoint is Red or Inconsistent as before, and
// the outcome, the page verdict and the findings do not read it.

/** The red rules that say “unprotected today”: the first two of WEAK_RULE_ORDER. */
export const UNPROTECTED_RULES = Object.freeze(['R-CLEARTEXT', 'R-CERT']);

export const UNPROTECTED_LABEL = 'Unprotected now';

/** Why, per rule: as a sentence for the row, and as a few words for a count. */
export const UNPROTECTED_REASON = Object.freeze({
  'R-CLEARTEXT': 'No encryption: the address is http or ws, so nothing protects what this endpoint carries today.',
  'R-CERT': 'Certificate problem: the browser rejected the certificate, or did not report the connection as secure, so nothing trustworthy protects what this endpoint carries today.',
});
const UNPROTECTED_SHORT = Object.freeze({
  'R-CLEARTEXT': ['no encryption', 'without encryption'],
  'R-CERT': ['a certificate problem', 'with a certificate problem'],
});

/** What the words mean, to follow them in a legend. */
export const UNPROTECTED_EXPLANATION = 'Reached without encryption (R-CLEARTEXT) or over a connection with a certificate problem (R-CERT). The other red endpoints are encrypted with a classical key exchange: what they carry can be recorded today and decrypted later. Here nothing, or nothing trustworthy, protects it today. The endpoint is counted among the red ones as before: the words add no state and no colour, and never change the outcome.';

/**
 * The rule that makes a red endpoint unprotected today, or null. Read from the state and
 * the rule IDs the endpoint already has. An endpoint that is not red has none: behind an
 * interception product that is not trusted, for one, nothing is said about the endpoint.
 * @param {{state?: string, ruleIds?: string[]}} ep
 * @returns {string|null}
 */
export function unprotectedRuleOf(ep) {
  if (!ep || !isRedState(ep.state)) return null;
  return UNPROTECTED_RULES.find((id) => ep.ruleIds?.includes(id)) ?? null;
}

/** True when a red endpoint had no encryption or a certificate problem. */
export const isUnprotectedNow = (ep) => unprotectedRuleOf(ep) !== null;

/**
 * Endpoints that are unprotected today, in all and by rule. Each is counted once, under
 * the first of its rules.
 * @param {object[]} endpoints
 * @returns {{total: number, 'R-CLEARTEXT': number, 'R-CERT': number}}
 */
export function unprotectedCounts(endpoints) {
  const counts = { total: 0, ...Object.fromEntries(UNPROTECTED_RULES.map((id) => [id, 0])) };
  for (const ep of endpoints ?? []) {
    const rule = unprotectedRuleOf(ep);
    if (!rule) continue;
    counts.total += 1;
    counts[rule] += 1;
  }
  return counts;
}

/**
 * The count in words, with its total: “1 of 6 unprotected now: no encryption”, or
 * “2 of 6 unprotected now: 1 without encryption · 1 with a certificate problem”. Empty
 * when there is none.
 * @param {{total?: number}|null|undefined} counts result of unprotectedCounts
 * @param {number} red the number of red endpoints the count is a part of
 */
export function unprotectedCountText(counts, red) {
  const total = counts?.total ?? 0;
  if (!total) return '';
  const kinds = UNPROTECTED_RULES.filter((id) => counts[id] > 0);
  const why = kinds.length === 1 ? UNPROTECTED_SHORT[kinds[0]][0] : kinds.map((id) => `${counts[id]} ${UNPROTECTED_SHORT[id][1]}`).join(' · ');
  return `${total} of ${red} ${UNPROTECTED_LABEL.toLowerCase()}${why ? `: ${why}` : ''}`;
}

/** True when the endpoint runs code in the page or receives data from it: a link of the chain. */
export function isChainLink(ep) {
  return Boolean(ep?.pageRoles?.includes(ROLE.EXECUTES) || ep?.pageRoles?.includes(ROLE.RECEIVES_DATA));
}

/**
 * The rule that makes a red endpoint weak: the weakest of the rules its red requests
 * fired. An Inconsistent endpoint is named by R-KEX-MIXED instead of its classical
 * side, unless one of its requests was weaker still (cleartext, certificate problem).
 * @param {string} state endpoint state
 * @param {Iterable<string>} redRuleIds rule IDs of the red requests of the endpoint
 * @returns {string|null}
 */
export function weakRuleOf(state, redRuleIds) {
  if (!isRedState(state)) return null;
  let rules = [...new Set(redRuleIds)];
  if (state === STATE.INCONSISTENT) rules = [...rules.filter((id) => !KEX_RULES.has(id)), 'R-KEX-MIXED'];
  if (!rules.length) return null;
  const rank = (id) => { const i = WEAK_RULE_ORDER.indexOf(id); return i === -1 ? WEAK_RULE_ORDER.length : i; };
  return rules.sort((a, b) => rank(a) - rank(b) || (a < b ? -1 : a > b ? 1 : 0))[0];
}

/** The role an endpoint is ranked and named by: the first of its roles. Null without roles. */
export function linkRoleOf(ep) {
  return ep?.pageRoles?.[0] ?? null;
}

/** True when every request through which the endpoint runs code is a script with an integrity attribute. */
export function codeIsPinned(ep) {
  const p = ep?.codePinned;
  return Boolean(p && p.total > 0 && p.pinned === p.total);
}

/**
 * Rank of an endpoint as a link of the chain; the lowest is the weakest (section 3.4):
 * by role (runs code, then receives data from the high to the low tier, then framed,
 * then passive), then by rule, then by request count. Two additions, both only to order
 * endpoints the brief ranks alike: framed endpoints are ordered by data tier as well, so
 * that a framed payment form comes before a framed video (decision D3); and among
 * endpoints that run code, one whose scripts are not all pinned comes before one whose
 * scripts all are.
 */
function rankOf(ep) {
  const role = linkRoleOf(ep);
  const group = role === ROLE.EXECUTES ? 0 : role === ROLE.RECEIVES_DATA ? 1 : role === ROLE.FRAMES ? 2 : role === ROLE.PASSIVE ? 3 : 4;
  const tier = group === 1 || group === 2 ? Math.max(0, TIER_ORDER.indexOf(ep.dataTier)) : 0;
  const ruleIndex = WEAK_RULE_ORDER.indexOf(ep.weakRule ?? '');
  const rule = ruleIndex === -1 ? WEAK_RULE_ORDER.length : ruleIndex;
  const pinned = group === 0 && codeIsPinned(ep) ? 1 : 0;
  return [group, tier, rule, pinned, -(ep.requestCount ?? 0)];
}

/** Compare two endpoints as links of the chain, weakest first. */
export function compareLinks(a, b) {
  const x = rankOf(a);
  const y = rankOf(b);
  for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return x[i] - y[i];
  return a.key < b.key ? -1 : a.key > b.key ? 1 : 0;
}

// ---- wording ----------------------------------------------------------------------------

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** What the endpoint does in the page, as the predicate of a sentence. */
export function roleClause(ep) {
  switch (linkRoleOf(ep)) {
    case ROLE.EXECUTES: return ep.pageRoles.includes(ROLE.RECEIVES_DATA) ? `runs code in the page and receives page data (data tier ${ep.dataTier})` : 'runs code in the page';
    case ROLE.RECEIVES_DATA: return `receives page data (data tier ${ep.dataTier})`;
    case ROLE.FRAMES: return ep.dataTier && ep.dataTier !== TIER.NONE ? `is framed in the page and receives data inside the frame (data tier ${ep.dataTier})` : 'is framed in the page';
    case ROLE.PASSIVE: return 'serves passive content to the page';
    default: return 'was reached from the page';
  }
}

/** How the connection of a red endpoint is weak, from its rule and its connections. */
export function weaknessClause(ep) {
  const red = (ep.connections ?? []).filter((c) => c.verdict === 'red');
  switch (ep.weakRule) {
    case 'R-CLEARTEXT': return 'without encryption';
    case 'R-CERT': return 'over a connection with a certificate problem';
    case 'R-TLS-OLD': {
      const versions = [...new Set(red.map((c) => c.tlsProtocol).filter((p) => p && p !== 'TLS 1.3' && p !== 'QUIC'))].sort();
      return `over ${versions[0] ?? 'TLS below 1.3'}`;
    }
    case 'R-KEX-CLASSICAL': {
      const groups = [...new Set(red.map((c) => c.group).filter(Boolean))].sort();
      return groups.length ? `with the classical key exchange group ${groups.join(', ')}` : 'with classical key exchange';
    }
    case 'R-KEX-MIXED': return 'with classical key exchange on some of its connections';
    case 'R-AUTH-CLASSICAL': return 'with classical authentication';
    default: return ep.weakRule ? `under rule ${ep.weakRule}` : 'without PQ key exchange';
  }
}

/** One endpoint as the weakest link, in words: host, role and rule. */
function linkSentence(ep) {
  return `${ep.host} ${roleClause(ep)} ${weaknessClause(ep)} (${ep.weakRule}).`;
}

/** Why a grey endpoint could not be judged, in words. */
function greySentence(ep) {
  const [code] = Object.entries(ep.evidenceReasons ?? {}).sort((a, b) => b[1] - a[1])[0] ?? [];
  const reason = ep.state === STATE.UNKNOWN && code ? UNKNOWN_REASON_TEXT[unknownReasonOf(code)] : null;
  return `${ep.host} ${roleClause(ep)}; ${STATE_LABEL[ep.state] ?? ep.state} (${ep.ruleIds?.[0] ?? 'R-NOEVIDENCE'})${reason ? `: ${reason}` : ''}.`;
}

function weakest(endpoints) {
  return [...endpoints].sort(compareLinks)[0] ?? null;
}

function linkOf(ep) {
  return ep ? { key: ep.key, host: ep.host, role: linkRoleOf(ep), roles: ep.pageRoles, tier: ep.dataTier, state: ep.state, rule: ep.weakRule ?? ep.ruleIds?.[0] ?? null } : null;
}

/**
 * Page verdict of a recording (section 3.4). The first line that applies decides:
 * Red, then Amber, then Grey, then Green.
 *
 * @param {object[]} endpoints endpoints of the inventory, with roles, state and weak rule
 * @param {{rolesRecorded: boolean}} options false when the recording did not capture the
 *   facts the roles come from: there is then no page verdict, and null is returned
 * @returns {null|{verdict: string, title: string, text: string, weakest: object|null, counts: object}}
 */
export function pageVerdictOf(endpoints, { rolesRecorded = true } = {}) {
  if (!rolesRecorded) return null;
  const links = endpoints.filter(isChainLink);
  const redLinks = links.filter((e) => isRedState(e.state));
  const redOthers = endpoints.filter((e) => isRedState(e.state) && !isChainLink(e));
  const greyLinks = links.filter((e) => isGreyState(e.state));
  const counts = {
    links: links.length,
    redLinks: redLinks.length,
    redOthers: redOthers.length,
    greyLinks: greyLinks.length,
    red: redLinks.length + redOthers.length,
    endpoints: endpoints.length,
  };
  const greyNote = greyLinks.length ? ` ${plural(greyLinks.length, 'endpoint')} that ${greyLinks.length === 1 ? 'runs code or receives data' : 'run code or receive data'} could not be judged.` : '';

  if (redLinks.length) {
    const link = weakest(redLinks);
    const others = redLinks.filter((e) => e !== link);
    const data = others.filter((e) => e.pageRoles.includes(ROLE.RECEIVES_DATA)).length;
    const code = others.filter((e) => e.pageRoles.includes(ROLE.EXECUTES)).length;
    const more = [
      data ? ` Page data also leaves over connections without PQ key exchange to ${plural(data, 'other endpoint')}.` : '',
      code ? ` Code also reaches the page from ${plural(code, 'other endpoint')} without PQ key exchange.` : '',
    ].join('');
    return {
      verdict: PAGE_VERDICT.RED, title: PAGE_VERDICT_TITLE.red,
      text: `Weakest link: ${linkSentence(link)}${more}`,
      weakest: linkOf(link), counts,
    };
  }
  if (redOthers.length) {
    const link = weakest(redOthers);
    return {
      verdict: PAGE_VERDICT.AMBER, title: PAGE_VERDICT_TITLE.amber,
      text: `No endpoint that runs code or receives data is red, but ${plural(redOthers.length, 'endpoint')} ${redOthers.length === 1 ? 'is' : 'are'}. Weakest link: ${linkSentence(link)}${greyNote}`,
      weakest: linkOf(link), counts,
    };
  }
  if (greyLinks.length || !links.length) {
    const link = weakest(greyLinks);
    return {
      verdict: PAGE_VERDICT.GREY, title: PAGE_VERDICT_TITLE.grey,
      text: link
        ? `No endpoint is red, but ${plural(greyLinks.length, 'endpoint')} that ${greyLinks.length === 1 ? 'runs code or receives data' : 'run code or receive data'} could not be judged. First: ${greySentence(link)}`
        : 'Nothing that runs code in the page or receives data from it has been observed yet.',
      weakest: linkOf(link), counts,
    };
  }
  return {
    verdict: PAGE_VERDICT.GREEN, title: PAGE_VERDICT_TITLE.green,
    text: `Every endpoint that runs code in the page or receives data from it negotiated PQ key exchange (${plural(links.length, 'endpoint')}). This covers key exchange only, for one browser on one network path at one moment.`,
    weakest: null, counts,
  };
}

/**
 * Findings of a recording (section 3.5), weakest link first. Priority comes with work
 * package 4; until then a finding has none.
 * @param {object[]} endpoints endpoints of the inventory
 * @param {{rolesRecorded?: boolean, integrityObserved?: boolean}} [options]
 * @returns {object[]}
 */
export function chainFindingsOf(endpoints, { rolesRecorded = true, integrityObserved = true } = {}) {
  if (!rolesRecorded) return [];
  const out = [];
  for (const ep of [...endpoints].sort(compareLinks)) {
    if (!ep.pageRoles || !isRedState(ep.state)) continue;
    const base = { endpoint: ep.key, host: ep.host, state: ep.state, rule: ep.weakRule, roles: ep.pageRoles, tier: ep.dataTier };
    if (ep.pageRoles.includes(ROLE.RECEIVES_DATA)) {
      out.push({
        ...base, id: CHAIN_FINDING.EXPOSURE_HNDL,
        text: `${ep.host} receives page data (data tier ${ep.dataTier}) ${weaknessClause(ep)} (${ep.weakRule}). What it receives can be recorded today and decrypted later.`,
      });
    }
    if (ep.pageRoles.includes(ROLE.EXECUTES) && !codeIsPinned(ep)) {
      const p = ep.codePinned ?? { pinned: 0, total: 0, documents: 0 };
      const pinned = !integrityObserved
        ? 'integrity attributes were not recorded, so no script from it counts as pinned'
        : p.pinned ? `${p.pinned} of ${plural(p.total, 'response')} that run code from it ${p.pinned === 1 ? 'is' : 'are'} pinned with Subresource Integrity`
          : 'nothing that runs code from it is pinned with Subresource Integrity';
      out.push({
        ...base, id: CHAIN_FINDING.INTEGRITY_FUTURE, codePinned: p,
        text: `${ep.host} runs code in the page ${weaknessClause(ep)} (${ep.weakRule}), and ${pinned}.${p.documents ? ` ${p.documents === 1 ? 'One of them is a document, which' : `${p.documents} of them are documents, which`} cannot be pinned.` : ''} Pinning protects the script, not the document that holds the hash.`,
      });
    }
  }
  return out;
}
