// Results of one recording, live or stored (section 6.5).
// Recording verdict, counts and target domain on top; endpoints below, reds first.

import {
  CSP_LINK_TEXT, CSP_STATUS_TEXT, CSP_GRADE_TEXT, CSP_GRADE_REASON_TEXT, CERT_FLAG, CERT_FLAG_TEXT, CA_KEY_SOURCE_TEXT, LIFETIME_BAND_TEXT, SIGNATURE_CLASS_TEXT, FIX_TEXT, OWNER_TYPE_LABEL,
  caKeyText,
  CATEGORY_LABEL, CATEGORIES, ENDPOINT_STATES, EVIDENCE_REASON_TEXT, CHAIN_FINDINGS, CHAIN_FINDING_EXPLANATION, FLAG_TEXT, LIMITS_STATEMENT,
  PAGE_VERDICTS, PAGE_VERDICT_EXPLANATION, PAGE_VERDICT_LABEL, PAGE_VERDICT_TITLE, PRIORITIES, PRIORITY_EXPLANATION, RECORDING_SCHEMA, ROLES, ROLE_EXPLANATION,
  SHELF_LIFE_LABEL, SHELF_LIFE_QUESTION, SHELF_LIVES, priorityMappingText, shelfLifeOf,
  ROLE_LABEL, RULESET, SRI_EXPLANATION, SRI_LABEL, STATE_EXPLANATION, STATE_LABEL, STOP_REASON_TEXT, TIERS, TIER_EXPLANATION, TIER_LABEL,
  UNKNOWN_REASON_TEXT, contactFileName, describeMix, describeStateRule, explainNoEvidence, formatBytes, schemaOf,
  UNPROTECTED_EXPLANATION, UNPROTECTED_LABEL, UNPROTECTED_REASON, unprotectedRuleOf,
  POLICY_CLASS_TEXT, POLICY_KIND_TEXT, POLICY_STATUS_TEXT, citationText, policyProfiles, statusUnderText,
} from '../core/index.js';
import { call, saveFile } from './api.js';
import { announce, append, ask, clear, confirmAction, field, h, icon, uid } from './dom.js';
import { gradedPagesText, summaryCard } from './summary.js';
import { quickExport } from './exporter.js';
import {
  badge, evidenceQualityLine, formatDuration, formatUnixDate, hostLabel, plural, preflightText, recordingHeadline, stateBadge, timeEl, yesNo, VERDICT_LABEL,
} from './format.js';

const RULES = new Map(RULESET.rules.map((r) => [r.id, r]));
const PAGE = 50;

function ruleLine(ruleId) {
  const rule = RULES.get(ruleId) ?? describeStateRule(ruleId);
  return rule ? `${rule.summary}. ${rule.description}` : 'This rule is not part of the bundled rule set.';
}

function dl(pairs) {
  const list = h('dl', { class: 'facts' });
  for (const [term, value] of pairs) {
    if (value === null || value === undefined || value === '') continue;
    append(list, h('dt', { text: term }), h('dd', {}, value));
  }
  return list;
}

function categoryLabel(category) {
  if (category === 'first-party') return 'First party';
  // Not "Unknown" on its own: that word is a verdict here.
  if (category === 'unknown') return 'Category unknown';
  return CATEGORY_LABEL[category] ?? category;
}

function authText(reading) {
  if (reading === 'pq') return 'PQ signatures on every link that was seen';
  if (reading === 'classical') return 'Classical (at least one classical signature or key)';
  return 'Not known';
}

const FRAME_TEXT = {
  'top': 'the top-level document',
  'same-origin': 'a frame or worker of the same origin as the page',
  'cross-origin': 'a frame of another origin, which the browser keeps apart from the page',
};

const TRANSPORT_TEXT = {
  fetch: 'fetch', xhr: 'XHR', beacon: 'beacon', ping: 'ping', websocket: 'WebSocket', form: 'form submission',
  navigation: 'page load', eventsource: 'EventSource', webtransport: 'WebTransport', preflight: 'CORS preflight', subresource: 'subresource',
};

function roleTag(role) {
  return h('span', { class: `tag tag-role tag-role-${role}`, title: ROLE_EXPLANATION[role], dataset: { role }, text: ROLE_LABEL[role] ?? role });
}

function tierTag(tier) {
  return h('span', { class: `tag tag-tier tag-tier-${tier}`, title: TIER_EXPLANATION[tier], dataset: { tier }, text: TIER_LABEL[tier] ?? tier });
}

/**
 * Role chips and data tier of an endpoint (improvement brief, work package 2). A
 * recording made before roles existed says so, and keeps the chip it had.
 */
function roleTags(ep) {
  if (!ep.pageRoles) {
    return [
      h('span', { class: 'tag tag-norole', dataset: { role: 'not-recorded' }, text: 'Role not recorded' }),
      ep.verdict === 'red' && ep.dataCarrying ? h('span', { class: 'tag tag-data', text: 'Data-carrying' }) : null,
    ];
  }
  return [
    ep.pageRoles.map(roleTag),
    ep.dataTier && ep.dataTier !== 'none' ? tierTag(ep.dataTier) : null,
    ep.sri && ep.sri.status !== 'n/a' ? h('span', { class: `tag tag-sri tag-sri-${ep.sri.status}`, title: SRI_EXPLANATION[ep.sri.status], dataset: { sri: ep.sri.status }, text: SRI_LABEL[ep.sri.status] }) : null,
  ];
}

/**
 * The word within red: a red endpoint that had no encryption or a certificate problem
 * (the rule it is given with), or the sample of the legend (no rule). An open padlock and
 * a word, in the one red there is. Not a state: the badge of the row says Red as before.
 */
function unprotectedTag(rule = null) {
  return h('span', { class: 'tag tag-unprotected', title: rule ? UNPROTECTED_REASON[rule] : null, dataset: rule ? { unprotected: rule } : null },
    icon('unprotected'), h('span', { text: UNPROTECTED_LABEL }));
}

/** “4 run code, 5 receive data, 1 framed, 3 passive” for a count of endpoints by role. */
function roleCountText(c) {
  const words = { 'executes': ['runs code', 'run code'], 'receives-data': ['receives data', 'receive data'], 'frames': ['framed', 'framed'], 'passive': ['passive', 'passive'] };
  const parts = ROLES.map((role) => `${c[role] ?? 0} ${words[role][c[role] === 1 ? 0 : 1]}`);
  if (c.notRecorded) parts.push(`${c.notRecorded} without a recorded role`);
  return parts.join(', ');
}

/** Icon of a page verdict: the shapes of the endpoint verdicts, and a triangle for Amber. */
const PAGE_ICON = Object.freeze({ red: 'red', amber: 'warn', grey: 'incomplete', green: 'green' });

function findingTag(id) {
  return h('span', { class: `tag tag-finding tag-finding-${id.toLowerCase()}`, title: CHAIN_FINDING_EXPLANATION[id], dataset: { finding: id }, text: id });
}

/** Priority of a finding or an endpoint (work package 4), with the reason when there is one. */
function priorityTag(priority, reason) {
  return h('span', { class: `tag tag-priority tag-priority-${priority.toLowerCase()}`, title: reason ?? PRIORITY_EXPLANATION[priority], dataset: { priority }, text: priority });
}

/** One finding as a list item: its ID, its priority, its text and why it has that priority. */
function findingItem(f) {
  return h('li', { dataset: { finding: f.id, endpoint: f.endpoint, priority: f.priority ?? '' } },
    findingTag(f.id), f.priority ? [' ', priorityTag(f.priority, f.priorityReason)] : null, ` ${f.text}`,
    f.priorityReason ? h('span', { class: 'priority-reason', text: ` Priority ${f.priorityReason}` }) : null);
}

/** “1 EXPOSURE-HNDL (P2), 2 INTEGRITY-FUTURE”: the findings by ID, with their priorities. */
function findingCountText(list) {
  return CHAIN_FINDINGS.map((fid) => {
    const of = list.filter((f) => f.id === fid);
    if (!of.length) return null;
    const by = PRIORITIES.map((p) => [p, of.filter((f) => f.priority === p).length]).filter(([, n]) => n);
    const priorities = by.length === 1 && by[0][1] === of.length ? by[0][0] : by.map(([p, n]) => `${n} ${p}`).join(', ');
    return `${of.length} ${fid}${by.length ? ` (${priorities})` : ''}`;
  }).filter(Boolean).join(', ');
}

/** The hosts a request or an endpoint was loaded through, as text. */
function pathText(hosts) {
  return hosts.length ? `${hosts.join(' → ')} → this endpoint` : 'the top-level document itself, or a request the browser named no initiator for';
}

/** Grade of a page's own policy, with a shape and a word as well as a colour. */
function cspGradeBadge(grade) {
  return h('span', { class: `badge badge-${grade === 'good' ? 'green' : 'red'} badge-csp`, dataset: { cspGrade: grade } },
    icon(grade === 'good' ? 'green' : 'red'), h('span', { text: grade === 'good' ? 'Good CSP' : 'Bad CSP' }));
}

/**
 * Tone of a document row in the CSP section: red for a bad page of the site, green for a
 * good one, grey for a document that is not counted (a third-party frame) or not graded.
 */
function cspTone(d) {
  if (!d.counted || !d.grade) return 'grey';
  return d.grade === 'good' ? 'green' : 'red';
}

const CSP_TONE_ORDER = Object.freeze({ red: 0, grey: 1, green: 2 });

/** The badge a document row leads with. Grey has a dashed border, a shape and a word too. */
function cspRowBadge(tone) {
  if (tone !== 'grey') return cspGradeBadge(tone === 'green' ? 'good' : 'bad');
  return h('span', { class: 'badge badge-unknown badge-csp badge-csp-grey', dataset: { cspGrade: 'not-counted' } },
    icon('incomplete'), h('span', { text: 'Not counted' }));
}

function sourceNote(source) {
  return { catalogue: 'from the bundled catalogue', label: 'your label', 'first-party': 'the target domain', certificate: 'from the certificate', none: '' }[source] ?? '';
}

/** A group of the details, with a heading the summary can move the focus to. */
function group(title, kind, children) {
  const headingId = uid('group');
  const heading = h('h3', { class: 'group-title', id: headingId, tabIndex: -1, text: title });
  return { heading, el: h('section', { class: `group group-${kind}`, 'aria-labelledby': headingId }, heading, children) };
}

/**
 * @param {object} options
 * @param {string} options.id recording id
 * @param {object} options.actions callbacks: export(id, meta), replay(id, meta), compare(id, meta), deleted(id)
 * @param {object} [options.settings] the settings; alwaysShowDetails opens the details and Advanced
 * @param {string} [options.detailsLabel] label of the details disclosure
 */
export function createResults({ id, actions, settings = {}, detailsLabel = 'Details' }) {
  const headerEl = h('header', { class: 'verdict' });
  const policyEl = h('section', { class: 'policy-bar', 'aria-label': 'Policy pack status' });
  const noticesEl = h('div', { class: 'notices' });
  const findingsEl = h('details', { class: 'section findings', open: true, hidden: true });
  const cspEl = h('details', { class: 'section csp-section' });
  const legendEl = h('details', { class: 'section legend' });
  const rolesLegendEl = h('details', { class: 'section legend legend-roles' });
  const extensionsEl = h('section', { class: 'ext-traffic', hidden: true, 'aria-label': 'Traffic from other extensions' });
  const toolbarEl = h('div', { class: 'toolbar', role: 'group', 'aria-label': 'Recording actions' });
  const filtersEl = h('form', { class: 'filters', 'aria-label': 'Filter endpoints', onsubmit: (e) => e.preventDefault() });
  const listEl = h('ul', { class: 'endpoints', 'aria-label': 'Endpoints, red first' });
  const listTitle = h('h4', { class: 'list-title', tabIndex: -1, text: 'Endpoint list' });
  const emptyEl = h('p', { class: 'empty', hidden: true });
  const journeyEl = h('details', { class: 'section' });
  const eventsEl = h('details', { class: 'section' });
  const aboutEl = h('details', { class: 'section' });
  const errorEl = h('p', { class: 'error', role: 'alert', hidden: true });
  const summaryEl = h('div', { class: 'summary-slot' });

  // The details: every reading of the recording, grouped, folded behind one disclosure. Its
  // trigger sits in a heading, so the disclosure is a heading wrapping a button, and the
  // region stays findable with find-in-page while it is closed.
  const groups = {
    endpoints: group('Endpoints', 'endpoints', [headerEl, findingsEl, noticesEl, legendEl, rolesLegendEl, filtersEl, listTitle, listEl, emptyEl, extensionsEl]),
    csp: group('Content Security Policy', 'csp', [cspEl]),
    policy: group('Policy pack', 'policy', [policyEl]),
    record: group('Journey, log and versions', 'record', [journeyEl, eventsEl, aboutEl]),
  };
  const regionId = uid('details');
  const detailsButton = h('button', { type: 'button', class: 'disclosure', 'aria-expanded': 'false', 'aria-controls': regionId, onclick: () => setDetails(!detailsOpen) },
    icon('chevron'), h('span', { class: 'disclosure-label', text: detailsLabel }),
    h('span', { class: 'disclosure-hint', text: 'Endpoints, CSP, policy pack, journey' }));
  const detailsRegion = h('div', { class: 'details-region', id: regionId }, Object.values(groups).map((g) => g.el));
  detailsRegion.addEventListener('beforematch', () => setDetails(true));
  const advancedEl = h('details', { class: 'section advanced', open: Boolean(settings.alwaysShowDetails) },
    h('summary', {}, h('span', { text: 'Advanced' }), h('span', { class: 'disclosure-hint advanced-hint', text: 'Recording file, more formats, replay, compare, delete' })), toolbarEl);
  const root = h('section', { class: 'results' }, errorEl, summaryEl,
    h('h2', { class: 'disclosure-heading' }, detailsButton), detailsRegion, advancedEl);
  let detailsOpen = false;
  setDetails(Boolean(settings.alwaysShowDetails));

  function setDetails(open) {
    detailsOpen = open;
    detailsButton.setAttribute('aria-expanded', String(open));
    detailsRegion.hidden = open ? false : 'until-found';
  }

  /** Open the details at what a tile of the summary counts, and move the focus there. */
  function reveal(target) {
    setDetails(true);
    if (target === 'csp') {
      cspEl.open = true;
      groups.csp.heading.focus();
      return;
    }
    if (target === 'ca-key') {
      // Every state: a certificate with a block date is as likely on a green endpoint as on a red one.
      filter.states = new Set(ENDPOINT_STATES);
      filter.certFlag = CERT_FLAG.CA_KEY;
      filter.unprotected = '';
      filterSignature = '';
      renderFilters();
      renderList();
      announce(`Showing endpoints flagged ${CERT_FLAG.CA_KEY}. The Certificate flag filter above the list shows the others.`);
      listTitle.focus();
      return;
    }
    const states = { 'endpoints-red': ['red', 'inconsistent'], 'endpoints-green': ['green'], 'endpoints-intercepted': ['intercepted'], 'endpoints-unjudged': ['not-observed', 'unknown'] }[target];
    if (states) {
      filter.states = new Set(states);
      // A count by state counts every endpoint in it, whatever its certificate and whatever made it red.
      filter.certFlag = '';
      filter.unprotected = '';
      filterSignature = '';
      renderFilters();
      renderList();
      announce(`Showing ${{ 'endpoints-red': 'red', 'endpoints-green': 'green', 'endpoints-intercepted': 'intercepted' }[target] ?? 'not judged'} endpoints. The State filter above the list shows the others.`);
    }
    listTitle.focus();
  }

  const rows = new Map();
  const filter = { states: new Set(ENDPOINT_STATES), party: '', role: '', category: '', component: '', unprotected: '', certFlag: '', text: '' };
  let view = null;
  let destroyed = false;
  let busy = false;
  let again = false;
  let filterSignature = '';
  let extensionsSignature = '';
  let cspSignature = '';
  let policySignature = '';

  async function refresh() {
    if (destroyed) return;
    if (busy) { again = true; return; }
    busy = true;
    try {
      const next = await call('view', { id });
      if (destroyed) return;
      if (!next) throw new Error('The recording is not available.');
      view = next;
      errorEl.hidden = true;
      render();
    } catch (error) {
      errorEl.hidden = false;
      errorEl.textContent = error.message;
    } finally {
      busy = false;
      if (again) { again = false; refresh(); }
    }
  }

  function render() {
    renderSummary();
    renderHeader();
    renderPolicy();
    renderFindings();
    renderCsp();
    renderNotices();
    renderToolbar();
    renderLegend();
    renderFilters();
    renderList();
    renderExtensions();
    renderJourney();
    renderEvents();
    renderAbout();
  }

  // ---- executive summary (summary-first redesign) ------------------------------------------

  let summarySignature = '';
  function renderSummary() {
    // A running recording has its own live card in the Record view.
    summaryEl.hidden = Boolean(view.live);
    if (view.live) return;
    const { meta, summary } = view;
    // Everything the card shows: the third tile reads the CA key counts, which a
    // re-evaluation with a newer policy pack can change while every colour stays.
    const signature = JSON.stringify([summary.outcome, summary.counts?.unprotectedNow, summary.counts?.agility?.caKey, summary.csp?.counts, summary.csp?.documents?.map((d) => [d.counted, d.grade, d.gradeReasons]), summary.pageVerdict?.text, meta.stoppedAtMs, meta.targetDomain, view.coverage?.pages]);
    if (signature === summarySignature) return;
    // A rebuilt card would drop the focus; keep it on the control that had it.
    const at = summaryEl.contains(document.activeElement) ? document.activeElement.dataset : {};
    const had = at.export ?? at.tile ?? at.chip ?? null;
    summarySignature = signature;
    summaryEl.replaceChildren(summaryCard({ id, view, onReveal: reveal }));
    if (had) summaryEl.querySelector(`[data-export="${had}"], [data-tile="${had}"], [data-chip="${had}"]`)?.focus();
  }

  // ---- policy pack: profile, projection date, stamp (WP10) ------------------------------
  // A status is read under one profile at one date. It never changes a colour, a chip or
  // the order of the list; it is shown as text in the endpoint detail.

  /** The key that changes when the statuses of the endpoints can change. */
  function policyKey() {
    const cp = view?.summary.cryptoPolicy;
    return cp ? `${cp.packVersion}|${cp.profileId}|${cp.asOfDate}|${view.policy?.stamp?.evaluatedAt ?? ''}` : '';
  }

  async function savePolicy(patch, message) {
    try {
      await call('settings.set', { patch });
      announce(message);
      await refresh();
    } catch (error) { announce(error.message, 'error'); }
  }

  async function reEvaluate(button) {
    button.disabled = true;
    try {
      const next = await call('re-evaluate', { id });
      if (destroyed) return;
      view = next;
      render();
      announce(`Re-evaluated with policy pack ${next.policy?.stamp?.packVersion ?? ''} and rule set ${next.meta.versions?.ruleSet ?? ''}. Colours follow the current rule set; statuses follow the current pack.`);
    } catch (error) {
      announce(error.message, 'error');
      button.disabled = false;
    }
  }

  function renderPolicy() {
    const cp = view.summary.cryptoPolicy;
    const policy = view.policy ?? {};
    policyEl.hidden = !cp;
    if (!cp) return;
    const signature = JSON.stringify([cp.packVersion, cp.profileId, cp.asOfDate, policy, view.live, view.meta.status]);
    if (signature === policySignature) return;
    // The control the person used keeps the focus.
    const hadFocus = policyEl.contains(document.activeElement) ? document.activeElement.name : null;
    policySignature = signature;
    clear(policyEl);

    const settings = policy.settings ?? {};
    const profiles = policyProfiles();
    const profile = h('select', {
      class: 'policy-profile', name: 'policyProfile',
      onchange: () => savePolicy({ policyProfile: profile.value }, `Profile: ${profiles.find((p) => p.id === profile.value)?.label ?? profile.value}. Statuses updated; colours are unchanged.`),
    }, profiles.map((p) => h('option', { value: p.id, text: p.label, title: p.title, selected: p.id === cp.profileId })));
    const date = h('input', {
      type: 'date', class: 'policy-date', name: 'projectionDate', value: cp.asOfDate, required: true,
      onchange: () => {
        if (date.value && !/^\d{4}-\d{2}-\d{2}$/.test(date.value)) return;
        savePolicy({ projectionDate: date.value }, `Projection date: ${date.value || settings.projectionDateDefault}. Statuses updated; colours are unchanged.`);
      },
    });
    const reset = h('button', {
      type: 'button', class: 'linklike policy-reset', text: 'Reset to default',
      title: `Use the default projection date from Settings (${settings.projectionDateDefault ?? ''})`,
      onclick: () => savePolicy({ projectionDate: '' }, `Projection date: the default, ${settings.projectionDateDefault ?? ''}.`),
    });

    const stamp = policy.stamp;
    const bundled = policy.bundledPackVersion;
    const evaluated = stamp
      ? `Evaluated with policy pack ${stamp.packVersion} on ${String(stamp.evaluatedAt ?? '').slice(0, 10) || 'an unknown date'}.`
      : view.live
        ? `Read with the bundled policy pack ${bundled}. The recording is stamped with it when it stops.`
        : `Read with the bundled policy pack ${bundled}.`;
    const outdated = Boolean(stamp && bundled && stamp.packVersion !== bundled);
    const canReEvaluate = !view.live && view.meta.status === 'stopped';
    const button = canReEvaluate ? h('button', { type: 'button', class: outdated ? 'primary policy-reevaluate' : 'policy-reevaluate', text: 'Re-evaluate' }) : null;
    button?.addEventListener('click', () => reEvaluate(button));

    const counts = (kind) => {
      const c = cp.statusCounts?.[kind] ?? {};
      const parts = Object.keys(POLICY_STATUS_TEXT).filter((s) => c[s]).map((s) => `${c[s]} ${POLICY_STATUS_TEXT[s].toLowerCase()}`);
      return parts.length ? `${POLICY_KIND_TEXT[kind]}: ${parts.join(', ')}` : null;
    };
    const countLine = ['kex', 'signature'].map(counts).filter(Boolean).join(' · ');

    append(policyEl,
      h('p', { class: 'policy-evaluated', dataset: { packVersion: stamp?.packVersion ?? bundled ?? '' } }, evaluated,
        button && !outdated ? [' ', button] : null),
      outdated
        ? h('div', { class: 'notice notice-info policy-outdated' }, icon('info'),
          h('span', { text: `A newer policy pack (${bundled}) is bundled. Re-evaluate to apply it.` }), ' ', button)
        : null,
      h('div', { class: 'policy-controls' },
        field('Policy profile', profile),
        field('Projection date', date),
        h('div', { class: 'field policy-reset-field' }, reset)),
      h('p', { class: 'hint policy-reading' },
        `Statuses in the endpoint details are the status under ${cp.profileLabel ?? cp.profileId} on ${cp.asOfDate}, read from the policy pack. A status never changes a colour, a chip or the order of the list.${countLine ? ` Endpoints by worst status: ${countLine}.` : ''}`));
    if (hadFocus) policyEl.querySelector(`[name="${CSS.escape(hadFocus)}"]`)?.focus();
  }

  // ---- Content Security Policy, declared versus observed (work package 6) --------------

  function renderCsp() {
    const csp = view.summary.csp ?? { recorded: false, documents: [] };
    const signature = JSON.stringify(csp);
    if (signature === cspSignature) return;
    cspSignature = signature;
    clear(cspEl);
    if (!csp.recorded) {
      append(cspEl, h('summary', { text: 'Content Security Policy: not recorded' }),
        h('p', { class: 'hint', text: 'This recording was made before policies were captured.' }));
      return;
    }
    const c = csp.counts ?? {};
    const pages = c.pages;
    const parts = [
      pages?.total ? (pages.bad ? `${pages.bad} of ${gradedPagesText(csp)} bad` : `${pages.good} of ${gradedPagesText(csp)} good`) : null,
      `${c.withPolicy ?? 0} of ${plural(c.documents ?? 0, 'document')} with a policy`,
      c['accepted-weak-link'] ? plural(c['accepted-weak-link'], 'accepted weak link') : null,
      c['unmanaged-weak-link'] ? plural(c['unmanaged-weak-link'], 'unmanaged weak link') : null,
      c.latent ? plural(c.latent, 'latent host') : null,
    ].filter(Boolean);
    append(cspEl, h('summary', { text: `Content Security Policy: ${parts.join(' · ')}` }),
      h('p', { class: 'hint', text: 'What the policy of each document allows, next to what was observed. Each page of the site gets a grade for its own policy; third-party frames are graded but not counted. Red rows come first, then grey, then green: open a red or grey row to see why. A policy never changes the colour of an endpoint, and no host gets a CSP grade.' }),
      h('ul', { class: 'plain legend-list' },
        h('li', {}, cspRowBadge('red'), ` ${CSP_GRADE_TEXT.bad.replace(/^Bad: /, '')}`),
        h('li', {}, cspRowBadge('grey'), ' a third-party frame: its policy is graded, but it is not the site\'s, so it is not counted.'),
        h('li', {}, cspRowBadge('green'), ` ${CSP_GRADE_TEXT.good.replace(/^Good: /, '')}`),
        Object.entries(CSP_LINK_TEXT).map(([k, t]) => h('li', {}, h('span', { class: 'tag tag-csp', text: k }), ` ${t}`))));
    const rows = csp.documents.map((d) => ({ d, tone: cspTone(d) }))
      .sort((a, b) => CSP_TONE_ORDER[a.tone] - CSP_TONE_ORDER[b.tone]);
    cspEl.append(h('ul', { class: 'plain csp-rows', 'aria-label': 'Documents by CSP grade, red first' },
      rows.map(({ d, tone }) => h('li', {}, cspRow(d, tone)))));
  }

  /** One document: a badge and its URL. Red and grey rows open to say why. */
  function cspRow(d, tone) {
    const what = d.top ? 'Page' : d.counted ? 'First-party frame' : 'Third-party frame';
    const label = [cspRowBadge(tone), h('span', { class: 'csp-what', text: what }), h('span', { class: 'url csp-url', text: d.url })];
    const dataset = { documentUrl: d.url, grade: d.grade ?? '', tone };
    if (tone === 'green') return h('div', { class: 'csp-document csp-row csp-tone-green', dataset }, label);
    return h('details', { class: `csp-document csp-row csp-tone-${tone}`, dataset },
      h('summary', {}, label),
      h('div', { class: 'csp-why' }, cspWhy(d, tone), cspPolicyDetail(d)));
  }

  /** Why a row is red or grey, in words. */
  function cspWhy(d, tone) {
    const reasons = d.gradeReasons?.length ? d.gradeReasons.map((r) => CSP_GRADE_REASON_TEXT[r] ?? r).join(' ') : null;
    if (tone === 'red') {
      return h('p', { class: 'reason csp-grade' }, h('strong', { text: 'Why red: ' }), reasons ?? CSP_GRADE_TEXT.bad.replace(/^Bad: /, ''));
    }
    const notCounted = d.counted ? 'This page has no grade.' : 'A frame of another party: its policy is not the site\'s, so it is graded but not counted.';
    return [
      h('p', { class: 'reason csp-grade' }, h('strong', { text: 'Why grey: ' }), notCounted),
      d.grade ? h('p', { class: 'reason csp-own-grade' }, 'Its own grade: ', cspGradeBadge(d.grade),
        d.grade === 'bad' ? ` ${reasons ?? ''}` : ' An enforced policy without a high-severity or syntax finding.') : null,
    ];
  }

  /** The policies of a document, the findings of CSP Evaluator and its latent hosts. */
  function cspPolicyDetail(d) {
    return [
      h('p', { class: 'reason', text: d.policies.length ? `${plural(d.policies.length, 'policy')}, governing ${plural(d.requests, 'request')}.` : `No policy: every request it made (${d.requests}) is broadly allowed.` }),
      d.policies.map((p, i) => h('details', { class: 'sub csp-policy' },
        h('summary', { text: `Policy ${i + 1}: ${p.disposition === 'report' ? 'Report-Only' : 'enforced'}, from ${p.source === 'meta' ? 'a <meta> element' : 'the response header'}` }),
        h('ul', { class: 'plain csp-directives' }, Object.entries(p.directives).map(([name, values]) => h('li', {}, h('code', { text: name }), ` ${values.join(' ')}`))))),
      d.findings.length ? [
        h('p', { class: 'label', text: `Findings of CSP Evaluator (${d.findings.length})` }),
        h('ul', { class: 'plain csp-findings' }, d.findings.map((f) => h('li', { dataset: { severity: f.severity } }, h('strong', { text: f.severity }), ` ${f.directive}: ${f.description}`))),
      ] : null,
      d.latent.length ? [
        h('p', { class: 'label', text: 'Latent hosts: allowed by the policy, not seen in this journey' }),
        h('ul', { class: 'plain csp-latent' }, d.latent.map((l) => h('li', {}, h('code', { text: l.source }), ` in ${l.directives.join(', ')}${l.disposition === 'report' ? ' (Report-Only)' : ''}`))),
      ] : null,
    ];
  }

  // ---- top: verdict, counts, target domain (UI-01) -------------------------------------

  function renderHeader() {
    const { meta, summary, live } = view;
    const c = summary.counts;
    const pages = view.coverage?.pages ?? 0;
    const others = c.extensions?.requests ?? 0;
    // Roles when the recording has them; the count it had before when it does not.
    const hasRoles = Boolean(c.roles) && (c.roles.total === 0 || c.roles.notRecorded < c.roles.total);
    // The legend of roles is for a recording that has them.
    rolesLegendEl.hidden = !hasRoles;
    // The page verdict leads when the recording has one (work package 3). The verdict of
    // the endpoints follows it, so that Amber is never read without the red count.
    const pv = summary.pageVerdict;
    headerEl.className = pv ? `verdict verdict-page verdict-${pv.verdict}` : `verdict verdict-${summary.verdict}`;
    clear(headerEl);
    append(headerEl,
      h('p', { class: 'target' }, h('span', { class: 'label', text: 'Target domain ' }), h('strong', { text: meta.targetDomain })),
      pv
        ? h('h4', { class: 'headline', dataset: { pageVerdict: pv.verdict } }, icon(PAGE_ICON[pv.verdict]), h('span', { text: `${PAGE_VERDICT_LABEL[pv.verdict]}: ${pv.title}` }))
        : h('h4', { class: 'headline' }, icon(summary.verdict), h('span', { text: recordingHeadline(summary.verdict, c) })),
      pv ? h('p', { class: 'page-headline', text: pv.text }) : null,
      pv
        ? h('p', { class: 'endpoint-verdict' }, h('span', { class: 'label', text: 'Endpoints ' }), recordingHeadline(summary.verdict, c))
        : h('p', { class: 'page-headline not-recorded', text: 'Page verdict: not recorded. This recording was made before roles were captured, so it cannot say which red endpoint breaks the chain.' }),
      bucketTable(c),
      h('ul', { class: 'counts', 'aria-label': 'Counts' },
        hasRoles ? null : h('li', {}, h('strong', { text: String(c.dataCarryingRed) }), ' red data-carrying'),
        hasRoles ? h('li', { class: 'role-counts', dataset: { counts: 'roles' } }, h('span', { class: 'label', text: 'Endpoints by role ' }), roleCountText(c.roles)) : null,
        hasRoles && c.redRoles?.total ? h('li', { class: 'role-counts', dataset: { counts: 'red-roles' } }, h('span', { class: 'label', text: 'Red endpoints by role ' }), roleCountText(c.redRoles)) : null,
        h('li', {}, `${c.firstParty} first party, ${c.thirdParty} third party`),
        others ? h('li', {}, `${plural(others, 'more request')} came from other browser extensions. They are listed apart and are not in the table.`) : null),
      h('p', { class: 'evidence-quality' }, h('span', { class: 'label', text: 'Evidence quality ' }), evidenceQualityLine(summary.evidenceQuality) ?? 'not recorded',
        notObservedText(c), unknownText(c)),
      h('p', { class: 'when' }, 'Started ', timeEl(meta.startedAtMs, meta.startedAt),
        live ? ' · still recording' : [' · stopped ', timeEl(meta.stoppedAtMs, meta.stoppedAt), ` · ${formatDuration(meta.stoppedAtMs - meta.startedAtMs)}`]),
      live ? null : h('p', { class: 'coverage' }, h('span', { class: 'label', text: 'Coverage ' }),
        `${plural(pages, 'page')} opened, ${plural(view.journey.stats.steps, 'journey step')}. Only what was opened and used during the recording is checked${pages <= 2 ? '; record again and go through more of the site to cover more' : ''}.`),
      live ? null : h('p', { class: 'stop-reason' }, h('span', { class: 'label', text: 'Stop reason ' }), `${meta.stopReason}. ${STOP_REASON_TEXT[meta.stopReason] ?? ''}${meta.stopDetail ? ` ${meta.stopDetail}` : ''}`),
      meta.name ? h('p', { class: 'rec-name', text: meta.name }) : null,
      meta.notes ? h('p', { class: 'rec-notes', text: meta.notes }) : null);
  }

  /**
   * Every bucket, also the empty ones, with the totals they add up to: a request is in
   * exactly one row of the Requests column and an endpoint in exactly one row of the
   * Endpoints column.
   */
  function bucketTable(c) {
    const s = c.states ?? {};
    const q = c.requests ?? {};
    const none = (why) => h('td', { class: 'none', title: why }, h('span', { 'aria-hidden': 'true', text: '–' }), h('span', { class: 'visually-hidden', text: why }));
    const cell = (n) => h('td', { text: String(n ?? 0) });
    const row = (state, endpoints, requests) => h('tr', { class: `bucket bucket-${state}`, dataset: { state } }, h('th', { scope: 'row' }, stateBadge(state)), endpoints, requests);
    return h('table', { class: 'buckets' },
      h('caption', { text: 'Endpoints and requests by state' }),
      h('thead', {}, h('tr', {}, h('th', { scope: 'col', text: 'State' }), h('th', { scope: 'col', text: 'Endpoints' }), h('th', { scope: 'col', text: 'Requests' }))),
      h('tbody', {},
        row('red', cell(s.red), cell(q.red)),
        row('inconsistent', cell(s.inconsistent), none('A single request is red or green. Inconsistent is a state of an endpoint.')),
        row('intercepted', cell(s.intercepted), cell(q.intercepted)),
        row('not-observed', cell(s['not-observed']), cell(q['not-observed'])),
        row('unknown', cell(s.unknown), cell(q.unknown)),
        row('green', cell(s.green), cell(q.green)),
        row('not-network', none('An address such as data: or blob: belongs to no endpoint.'), cell(q['not-network']))),
      h('tfoot', {}, h('tr', {}, h('th', { scope: 'row', text: 'Total' }),
        h('td', { dataset: { total: 'endpoints' }, text: String(s.total ?? 0) }),
        h('td', { dataset: { total: 'requests' }, text: String(q.total ?? 0) }))));
  }

  /** The findings of the recording (section 3.5), weakest link first. */
  function renderFindings() {
    const { summary } = view;
    findingsEl.hidden = !summary.pageVerdict;
    if (findingsEl.hidden) return;
    const list = summary.findings ?? [];
    const shelfLife = shelfLifeOf(view.meta.shelfLife);
    const signature = JSON.stringify([shelfLife, list.map((f) => [f.id, f.endpoint, f.text, f.priority, f.priorityReason])]);
    if (findingsEl.dataset.signature === signature) return;
    findingsEl.dataset.signature = signature;
    clear(findingsEl);
    // One input per recording (work package 4): it sets the priority of EXPOSURE-HNDL.
    const select = h('select', {
      class: 'shelf-life',
      onchange: async () => {
        select.disabled = true;
        try {
          await call('shelfLife.set', { id, shelfLife: select.value });
          announce(`Shelf life: ${SHELF_LIFE_LABEL[select.value]}. Priorities updated; colours are unchanged.`);
          await refresh();
        } catch (error) { announce(error.message, 'error'); }
        select.disabled = false;
      },
    }, SHELF_LIVES.map((life) => h('option', { value: life, text: SHELF_LIFE_LABEL[life], selected: life === shelfLife })));
    append(findingsEl,
      h('summary', { text: list.length ? `Findings: ${findingCountText(list)}` : 'Findings: none' }),
      field(SHELF_LIFE_QUESTION, select, { hint: 'It sets the priority of EXPOSURE-HNDL: what an endpoint receives can be recorded today and decrypted later. The mapping is in Settings.' }),
      list.length
        ? h('ul', { class: 'plain finding-list' }, list.map(findingItem))
        : h('p', { class: 'hint', text: 'No endpoint that runs code in the page or receives data from it is red.' }),
      h('p', { class: 'hint', text: 'Priority applies to EXPOSURE-HNDL, from the shelf life above; data tier high raises it one step. Colours show evidence, priority shows urgency: a finding or a priority never changes a colour.' }));
  }

  function notObservedText(c) {
    const n = c.notObserved ?? {};
    const parts = [n.cache && `${n.cache} from a cache`, n['service-worker'] && `${n['service-worker']} by a service worker`, n.prefetch && `${n.prefetch} from a prefetch`].filter(Boolean);
    return parts.length ? ` Answered without a connection: ${parts.join(', ')}.` : '';
  }

  function unknownText(c) {
    const parts = Object.entries(c.unknownReasons ?? {}).filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1]).map(([code, n]) => `${n} ${UNKNOWN_REASON_TEXT[code] ?? code}`);
    return parts.length ? ` Unknown requests: ${parts.join(', ')}.` : '';
  }

  function notice(kind, text) {
    return h('p', { class: `notice notice-${kind}` }, icon(kind === 'ok' ? 'green' : kind === 'warn' || kind === 'risk' ? 'warn' : 'info'), h('span', { text }));
  }

  function renderNotices() {
    const { meta, summary } = view;
    clear(noticesEl);
    // A risk comes before everything else.
    const warnings = summary.warnings ?? [];
    for (const w of warnings.filter((x) => x.severity === 'risk')) noticesEl.append(notice('risk', w.message));
    const pre = preflightText(meta.preflight);
    if (pre) noticesEl.append(notice(pre.kind, pre.text));
    for (const w of warnings.filter((x) => x.severity !== 'risk')) noticesEl.append(notice('warn', w.message));
    if (meta.fullUrls) noticesEl.append(notice('warn', 'This recording keeps full URLs. Query strings can hold tokens and personal data.'));
    if (meta.excursionHosts?.length) noticesEl.append(notice('info', `Allowed excursion hosts: ${meta.excursionHosts.join(', ')}. Their requests are recorded as third party.`));
    const made = schemaOf(meta);
    const missing = made < 3 ? ' That schema did not capture roles, data tiers or integrity attributes.' : '';
    if (made < RECORDING_SCHEMA && !meta.imported && meta.status !== 'recording') {
      const e = meta.counts?.endpoints;
      const recorded = e ? ` As recorded: ${VERDICT_LABEL[meta.verdict] ?? meta.verdict}, with ${e.red} red, ${e.unknown} unknown and ${e.green} green of ${plural(e.total, 'endpoint')}.` : '';
      const model = made < 2 ? ' It is shown with the current model, which reads the stored evidence into the states Inconsistent, Intercepted and Not observed.' : '';
      noticesEl.append(notice('info', `This recording was made with schema ${made} and rule set ${meta.versions?.ruleSet ?? 'unknown'}.${recorded}${model} Nothing stored was changed; what that schema did not capture is shown as “not recorded”.${missing}`));
    }
    if (meta.capture?.cacheDisabled === false) noticesEl.append(notice('info', 'The browser cache was left on for this recording. A request answered from it shows no handshake and is counted as Not observed.'));
    if (meta.imported && meta.sourceVerdict && meta.sourceVerdict !== summary.verdict) {
      noticesEl.append(notice('warn', `The file states the recording verdict “${VERDICT_LABEL[meta.sourceVerdict] ?? meta.sourceVerdict}”. This build judged the requests again and arrives at “${VERDICT_LABEL[summary.verdict] ?? summary.verdict}”.`));
    }
    if (meta.imported) {
      const fileRules = meta.sourceRuleSet?.version;
      const differs = fileRules && (fileRules !== meta.versions?.ruleSet || (meta.sourceRuleSet.pqAllowlist || '') !== (meta.versions?.pqAllowlist || ''));
      // A file of an earlier schema lacks what later schemas capture; nothing is filled in for it.
      const older = made < RECORDING_SCHEMA ? ` The file holds a recording made with schema ${made}; what that schema did not capture is shown as “not recorded”.${missing}` : '';
      noticesEl.append(notice('info', `This recording was imported from a file and classified again with the rule set of this extension (version ${meta.versions?.ruleSet ?? 'unknown'}).${differs ? ` The file was made with rule set version ${fileRules}, PQ allowlist version ${meta.sourceRuleSet.pqAllowlist || 'unknown'}; verdicts can differ from those its author saw.` : ''}${older}${importedPackText(meta)}`));
    }
    if (meta.sourceRecordingId) noticesEl.append(notice('info', `This recording is a replay of recording ${meta.sourceRecordingId}.`));
    if (meta.replay) {
      const r = meta.replay;
      noticesEl.append(notice(r.finished && !r.skipped && !r.manual && !r.diverged ? 'ok' : 'warn',
        `Replay fidelity: ${r.completed} of ${r.total} steps completed, ${r.skipped} skipped, ${r.manual} done by hand, ${r.notReached} not reached${r.diverged ? `, ${r.diverged} without the navigation that followed in the source recording` : ''}${r.aborted ? ' (replay stopped early)' : ''}.`));
    }
  }

  /** The policy pack the file was evaluated with, when it is not the one this build reads it with (WP10). */
  function importedPackText(meta) {
    const used = meta.cryptoPolicy?.packVersion ?? view.policy?.bundledPackVersion ?? null;
    if (!meta.sourcePackVersion) return used ? ` The file names no policy pack; statuses here are read with policy pack ${used}.` : '';
    if (meta.sourcePackVersion === used) return '';
    return ` The file was evaluated with policy pack ${meta.sourcePackVersion}; statuses here are read with policy pack ${used}, and can differ from those its author saw.`;
  }

  /** Advanced: the recording file, every other format, and what changes the recording. */
  let toolbarSignature = '';
  function renderToolbar() {
    const { meta, live } = view;
    const signature = JSON.stringify([live, meta.id]);
    if (signature === toolbarSignature) return;
    toolbarSignature = signature;
    clear(toolbarEl);
    const more = h('button', { type: 'button', text: 'More export formats…', onclick: () => actions.export(id, meta) });
    advancedEl.querySelector('.advanced-hint').textContent = live ? 'Export what was seen so far' : 'Recording file, more formats, replay, compare, delete';
    if (live) {
      append(toolbarEl, h('div', { class: 'action-group' }, more));
      return;
    }
    const fileButton = h('button', { type: 'button', dataset: { export: 'native' } }, icon('download'), h('span', { text: 'Save recording file' }));
    fileButton.addEventListener('click', async () => {
      if (fileButton.getAttribute('aria-disabled') === 'true') return;
      fileButton.setAttribute('aria-disabled', 'true');
      try { await quickExport(id, 'native'); } catch (error) { announce(`The file could not be saved: ${error.message}`, 'error'); }
      fileButton.removeAttribute('aria-disabled');
    });
    append(toolbarEl,
      h('div', { class: 'action-group', role: 'group', 'aria-label': 'Files' },
        h('p', { class: 'action-group-title', text: 'Files' }),
        h('div', { class: 'row' }, fileButton, more),
        h('p', { class: 'hint', text: 'The recording file opens in this extension on another device. It is saved unencrypted; to encrypt it with a passphrase, choose More export formats.' })),
      h('div', { class: 'action-group', role: 'group', 'aria-label': 'This recording' },
        h('p', { class: 'action-group-title', text: 'This recording' }),
        h('div', { class: 'row' },
          h('button', { type: 'button', text: 'Replay…', onclick: () => actions.replay(id, meta) }),
          h('button', { type: 'button', text: 'Compare…', onclick: () => actions.compare(id, meta) }),
          h('button', { type: 'button', text: 'Name and notes…', onclick: rename }),
          h('button', { type: 'button', class: 'danger', text: 'Delete', onclick: remove }))));
  }

  function renderLegend() {
    if (legendEl.childElementCount) return;
    append(legendEl,
      h('summary', { text: 'What the states mean' }),
      h('ul', { class: 'plain legend-list' },
        h('li', {}, stateBadge('red'), ` ${STATE_EXPLANATION.red}`),
        h('li', {}, stateBadge('inconsistent'), ` ${STATE_EXPLANATION.inconsistent}`),
        h('li', {}, stateBadge('intercepted'), ` ${STATE_EXPLANATION.intercepted}`),
        h('li', {}, stateBadge('not-observed'), ` ${STATE_EXPLANATION['not-observed']}`),
        h('li', {}, stateBadge('unknown'), ` ${STATE_EXPLANATION.unknown} Grey is not a pass and not a fail: each grey endpoint says on its row what happened to its requests.`),
        h('li', {}, stateBadge('green'), ` ${STATE_EXPLANATION.green} It says nothing about authentication, which is flagged separately.`)),
      h('ul', { class: 'plain legend-list legend-unprotected' }, h('li', {}, unprotectedTag(), ` ${UNPROTECTED_EXPLANATION}`)),
      h('p', { class: 'hint', text: 'Only Red and Inconsistent count as red, and only Green counts as green. Intercepted is yellow: a product that is not on your trusted list terminated TLS, so investigate it. Not observed and Unknown are grey: they could not be judged. Behind a trusted interception product, such as your antivirus, an endpoint is judged by the handshake the browser made with that product; the list is under Settings › Advanced.' }));
    append(rolesLegendEl,
      h('summary', { text: 'What the page verdict, the roles and the data tiers mean' }),
      h('p', { class: 'hint', text: 'The page verdict reads the colours of the endpoints through their roles. The first line that applies decides.' }),
      h('ul', { class: 'plain legend-list legend-page' }, PAGE_VERDICTS.map((v) => h('li', { dataset: { pageVerdict: v } },
        h('span', { class: `badge badge-page badge-page-${v}` }, icon(PAGE_ICON[v]), h('span', { text: `${PAGE_VERDICT_LABEL[v]}: ${PAGE_VERDICT_TITLE[v]}` })), ` ${PAGE_VERDICT_EXPLANATION[v]}`))),
      h('ul', { class: 'plain legend-list legend-findings' }, CHAIN_FINDINGS.map((fid) => h('li', {}, findingTag(fid), ` ${CHAIN_FINDING_EXPLANATION[fid]}`))),
      h('p', { class: 'hint', text: 'Priority says how urgent an EXPOSURE-HNDL finding is. It follows from how long the data must stay confidential, which you set per recording. It never changes a colour.' }),
      h('ul', { class: 'plain legend-list legend-priorities' }, PRIORITIES.map((p) => h('li', {}, priorityTag(p), ` ${PRIORITY_EXPLANATION[p]}`))),
      h('p', { class: 'hint', text: 'A role says what the requests to an endpoint do in the page. An endpoint can have more than one. A role never changes a colour.' }),
      h('ul', { class: 'plain legend-list' }, ROLES.map((role) => h('li', {}, roleTag(role), ` ${ROLE_EXPLANATION[role]}`))),
      h('p', { class: 'hint', text: 'The data tier is the highest one any request to the endpoint reached. Only yes/no facts, counts and sizes are stored: never a cookie, a header value, a body or a query string.' }),
      h('ul', { class: 'plain legend-list' }, TIERS.filter((tier) => tier !== 'none').map((tier) => h('li', {}, tierTag(tier), ` ${TIER_EXPLANATION[tier]}`))),
      h('p', { class: 'hint', text: 'SRI (Subresource Integrity) says how many scripts and stylesheets from the endpoint were loaded by an element with an integrity attribute. A script loaded another way (a module import, a worker, importScripts) has no such element and counts as not pinned.' }));
  }

  async function rename() {
    const name = h('input', { type: 'text', value: view.meta.name ?? '', maxlength: 120 });
    const notes = h('textarea', { rows: 4, value: view.meta.notes ?? '', maxlength: 2000 });
    const result = await ask({
      title: 'Name and notes',
      body: [field('Name', name), field('Notes', notes)],
      actions: [{ label: 'Save', primary: true, collect: () => ({ name: name.value, notes: notes.value }) }],
    });
    if (!result) return;
    try {
      await call('rename', { id, ...result });
      announce('Saved.');
      refresh();
    } catch (error) { announce(error.message, 'error'); }
  }

  async function remove() {
    const ok = await confirmAction('Delete this recording?', `The recording of ${view.meta.targetDomain} and everything stored with it is removed from this device. This cannot be undone.`, 'Delete', { danger: true });
    if (!ok) return;
    try {
      await call('delete', { id });
      announce('The recording was deleted.');
      actions.deleted(id);
    } catch (error) { announce(error.message, 'error'); }
  }

  // ---- filters (UI-05) ---------------------------------------------------------------

  function renderFilters() {
    const { summary } = view;
    const categories = [...new Set(summary.endpoints.map((e) => e.category))].sort();
    const components = summary.components ?? [];
    const withRoles = summary.endpoints.some((e) => e.pageRoles);
    // Certificate flags the recording raised, each with the number of endpoints that carry it.
    const certFlags = new Map();
    for (const e of summary.endpoints) for (const f of e.certFlags ?? []) certFlags.set(f, (certFlags.get(f) ?? 0) + 1);
    if (filter.certFlag && !certFlags.has(filter.certFlag)) filter.certFlag = '';
    // Red endpoints that are unprotected now: a filter of their own, offered when there is one.
    const unprotected = summary.counts.unprotectedNow?.total ?? 0;
    if (filter.unprotected && !unprotected) filter.unprotected = '';
    const signature = JSON.stringify([categories, components.map((c) => c.key), summary.counts.states, withRoles, [...certFlags], unprotected]);
    if (signature === filterSignature) return;
    filterSignature = signature;
    const hadFocus = filtersEl.contains(document.activeElement) ? document.activeElement.name : null;
    clear(filtersEl);

    // Red, Unknown and Green are always offered; the other states when the recording has them.
    const verdicts = h('fieldset', { class: 'chips' }, h('legend', { text: 'State' }));
    const always = new Set(['red', 'unknown', 'green']);
    for (const v of ENDPOINT_STATES) {
      const n = summary.counts.states?.[v] ?? 0;
      if (!n && !always.has(v)) continue;
      const box = h('input', { type: 'checkbox', name: `state-${v}`, checked: filter.states.has(v), onchange: () => { if (box.checked) filter.states.add(v); else filter.states.delete(v); renderList(); } });
      verdicts.append(h('label', { class: `chip chip-${v}` }, box, icon(v), `${STATE_LABEL[v]} (${n})`));
    }

    const select = (name, label, options, key) => {
      const control = h('select', { name, onchange: () => { filter[key] = control.value; renderList(); } },
        h('option', { value: '', text: 'All' }), options.map(([value, text]) => h('option', { value, text, selected: filter[key] === value })));
      return field(label, control);
    };
    const search = h('input', { type: 'search', name: 'text', value: filter.text, placeholder: 'Host or organisation', oninput: () => { filter.text = search.value.trim().toLowerCase(); renderList(); } });

    append(filtersEl, verdicts,
      h('div', { class: 'filter-row' },
        select('party', 'Party', [['first', 'First party'], ['third', 'Third party']], 'party'),
        withRoles ? select('role', 'Role', ROLES.map((role) => [role, ROLE_LABEL[role]]), 'role') : null,
        select('category', 'Category', categories.map((c) => [c, categoryLabel(c)]), 'category'),
        select('component', 'Component', components.map((c) => [c.key, c.product ? `${c.product}${c.vendor ? ` (${c.vendor})` : ''}` : shortUrl(c.key)]), 'component'),
        unprotected ? select('unprotected', 'Protection', [['now', `${UNPROTECTED_LABEL} (${unprotected})`]], 'unprotected') : null,
        certFlags.size ? select('certFlag', 'Certificate flag', [...certFlags].sort(([a], [b]) => a.localeCompare(b)).map(([flag, n]) => [flag, `${flag} (${n})`]), 'certFlag') : null,
        field('Search', search)));
    if (hadFocus) filtersEl.querySelector(`[name="${CSS.escape(hadFocus)}"]`)?.focus();
  }

  function matches(ep) {
    if (!filter.states.has(ep.state)) return false;
    if (filter.party && ep.party !== filter.party) return false;
    if (filter.role && !(ep.pageRoles ?? []).includes(filter.role)) return false;
    if (filter.category && ep.category !== filter.category) return false;
    if (filter.component && !(ep.components ?? []).includes(filter.component)) return false;
    if (filter.certFlag && !(ep.certFlags ?? []).includes(filter.certFlag)) return false;
    if (filter.unprotected && !unprotectedRuleOf(ep)) return false;
    if (filter.text) {
      const hay = `${ep.host} ${ep.organisation ?? ''} ${ep.product ?? ''}`.toLowerCase();
      if (!hay.includes(filter.text)) return false;
    }
    return true;
  }

  // ---- endpoint list (UI-02, UI-04) ------------------------------------------------------

  function renderList() {
    const all = view.summary.endpoints;
    const shown = all.filter(matches);
    const seen = new Set();
    let i = 0;
    for (const ep of shown) {
      seen.add(ep.key);
      let row = rows.get(ep.key);
      if (!row) { row = createRow(ep.key); rows.set(ep.key, row); }
      updateRow(row, ep);
      if (listEl.children[i] !== row.li) listEl.insertBefore(row.li, listEl.children[i] ?? null);
      i += 1;
    }
    for (const [key, row] of rows) {
      if (!seen.has(key)) { row.li.remove(); rows.delete(key); }
    }
    emptyEl.hidden = shown.length > 0;
    emptyEl.textContent = all.length ? 'No endpoint matches the filters.' : view.live ? 'Waiting for the first request…' : 'No endpoint was recorded.';
  }

  function createRow(key) {
    const bodyId = uid('ep');
    const row = { key, expanded: false, signature: '', detailSignature: '', loading: false, shown: PAGE, stale: false };
    row.head = h('button', { type: 'button', class: 'ep-head', 'aria-expanded': 'false', 'aria-controls': bodyId, onclick: () => toggle(row) });
    row.body = h('div', { class: 'ep-body', id: bodyId, hidden: true });
    row.li = h('li', { class: 'ep' }, row.head, row.body);
    return row;
  }

  function updateRow(row, ep) {
    const weakest = view.summary.pageVerdict?.weakest?.key === ep.key;
    const unprotected = unprotectedRuleOf(ep);
    const signature = JSON.stringify([ep.state, ep.mix, ep.interception, ep.verdict, ep.requestCount, ep.organisation, ep.product, ep.category, ep.dataCarrying, ep.ruleIds, ep.flags, ep.party, ep.excursion, ep.label, ep.groups, ep.evidenceReasons, ep.failures, ep.pageRoles, ep.dataTier, ep.sri, ep.findings, ep.priority, ep.certFlags, ep.csp, weakest]);
    if (signature !== row.signature) {
      row.signature = signature;
      row.li.className = `ep ep-${ep.verdict} ep-state-${ep.state}`;
      clear(row.head);
      const organisation = ep.organisation && ep.organisation !== 'unattributed' ? ep.organisation : 'Unattributed';
      append(row.head,
        icon('chevron'),
        stateBadge(ep.state),
        h('span', { class: 'ep-main' },
          h('span', { class: 'ep-host' }, ep.scheme !== 'https' ? h('span', { class: 'tag tag-scheme', text: ep.scheme }) : null, h('strong', { text: hostLabel(ep) })),
          h('span', { class: 'ep-org', text: ep.product ? `${organisation} · ${ep.product}` : organisation }),
          h('span', { class: 'ep-tags' },
            weakest ? h('span', { class: 'tag tag-weakest', title: 'Named in the page verdict above.', text: 'Weakest link' }) : null,
            unprotected ? unprotectedTag(unprotected) : null,
            (ep.findings ?? []).map((fid) => [findingTag(fid), fid === 'EXPOSURE-HNDL' && ep.priority ? priorityTag(ep.priority) : null]),
            h('span', { class: 'tag', text: ep.party === 'first' ? 'First party' : ep.excursion ? 'Third party (excursion)' : 'Third party' }),
            ep.party === 'first' ? null : h('span', { class: 'tag', text: categoryLabel(ep.category) }),
            roleTags(ep),
            h('span', { class: 'tag tag-rule', text: ep.ruleIds.join(', ') }),
            ep.interception?.trusted ? h('span', { class: 'tag tag-via', title: 'Judged by the handshake the browser made with this trusted interception product. What the product negotiated with the endpoint is not seen.', text: `Via ${ep.interception.product ?? ep.interception.issuer} (trusted)` }) : null,
            ep.csp?.link ? h('span', { class: 'tag tag-csp', title: CSP_LINK_TEXT[ep.csp.link], dataset: { cspLink: ep.csp.link }, text: ep.csp.link === 'accepted-weak-link' ? 'Accepted weak link' : 'Unmanaged weak link' }) : null,
            (ep.certFlags ?? []).map((f) => h('span', { class: 'tag tag-cert', title: CERT_FLAG_TEXT[f], dataset: { certFlag: f }, text: f })),
            ep.groups?.length ? h('span', { class: 'tag', text: ep.groups.join(', ') }) : null,
            h('span', { class: 'tag', text: plural(ep.requestCount, 'request') })),
          ep.verdict === 'unknown' ? h('span', { class: 'ep-why', text: whyUnknown(ep) }) : null,
          ep.state === 'inconsistent' ? h('span', { class: 'ep-mix', text: `Both seen: ${describeMix(ep.mix)}.` }) : null));
    }
    // The detail also shows the status under the policy profile (WP10), which the head
    // never shows: a status changes no chip and no colour.
    row.detailKey = `${signature}|${policyKey()}|${JSON.stringify(ep.policy ?? null)}`;
    if (row.expanded && row.detailKey !== row.detailSignature) {
      if (row.body.contains(document.activeElement) && document.activeElement !== row.head) markStale(row);
      else loadDetail(row);
    }
  }

  /** Why an endpoint is not judged: intercepted (yellow), not observed or unknown. */
  function whyUnknown(ep) {
    if (ep.state === 'intercepted') {
      const i = ep.interception;
      if (i && !i.product) return `Why intercepted: one private issuer, “${i.issuer}”, signed certificates for unrelated sites, so a proxy probably terminates TLS. Find out what it is; if it is expected, trust the issuer under Settings › Advanced.`;
      const by = i ? `the certificate was issued by “${i.issuer}” (${i.product})` : 'the certificate was issued by an interception product';
      return `Why intercepted: ${by}, which is not on your trusted list, so the evidence describes that product and not this endpoint. Find out why it intercepts; if it is expected, trust it under Settings › Advanced.`;
    }
    const what = explainNoEvidence(ep.evidenceReasons, ep.failures);
    if (ep.state === 'not-observed') return `Why not observed: ${what || 'its requests were answered without a connection.'}`;
    return `Why unknown: ${what || 'no TLS details were reported for its requests.'}`;
  }

  function toggle(row) {
    row.expanded = !row.expanded;
    row.head.setAttribute('aria-expanded', String(row.expanded));
    row.body.hidden = !row.expanded;
    row.li.classList.toggle('open', row.expanded);
    if (row.expanded) loadDetail(row);
  }

  function markStale(row) {
    if (row.stale) return;
    row.stale = true;
    row.body.prepend(h('p', { class: 'notice notice-info stale' }, icon('info'), h('span', { text: 'New data arrived for this endpoint.' }),
      h('button', { type: 'button', text: 'Refresh', onclick: () => loadDetail(row) })));
  }

  async function loadDetail(row) {
    if (row.loading) return;
    row.loading = true;
    const signature = row.detailKey ?? row.signature;
    try {
      const detail = await call('detail', { id, endpointKey: row.key, offset: 0, limit: row.shown });
      if (destroyed || !row.expanded) return;
      row.stale = false;
      if (!detail) {
        clear(row.body).append(h('p', { text: 'This endpoint is no longer part of the recording.' }));
        return;
      }
      const open = new Set([...row.body.querySelectorAll('details[open][data-key]')].map((d) => d.dataset.key));
      clear(row.body);
      renderDetail(row, detail);
      for (const d of row.body.querySelectorAll('details[data-key]')) if (open.has(d.dataset.key)) d.open = true;
      row.detailSignature = signature;
    } catch (error) {
      clear(row.body).append(h('p', { class: 'error', text: error.message }));
    } finally {
      row.loading = false;
    }
  }

  // ---- expanded endpoint (UI-03, CLS-02) -------------------------------------------------

  function renderDetail(row, detail) {
    const ep = detail.endpoint;
    const body = row.body;

    // Why: the rule that fired and the values it looked at.
    const why = h('div', { class: 'block' }, h('h4', { text: 'Rule and observed values' }));
    why.append(h('p', { class: 'rule state-line' }, stateBadge(ep.state), ` ${STATE_EXPLANATION[ep.state] ?? ''}`));
    const unprotected = unprotectedRuleOf(ep);
    if (unprotected) why.append(h('p', { class: 'rule', dataset: { unprotected } }, unprotectedTag(unprotected), ` ${UNPROTECTED_REASON[unprotected]}`));
    if (ep.state === 'inconsistent' && ep.mix?.length) {
      why.append(h('table', { class: 'mix' },
        h('caption', { text: 'Handshakes of this endpoint by key exchange group and protocol' }),
        h('thead', {}, h('tr', {}, ['Key exchange group', 'TLS', 'HTTP', 'Requests', 'Connections'].map((t) => h('th', { scope: 'col', text: t })))),
        h('tbody', {}, ep.mix.map((m) => h('tr', { class: `mix-${m.verdict}` },
          h('th', { scope: 'row' }, badge(m.verdict), ` ${m.group || 'not reported'}`),
          h('td', { text: m.tlsProtocol }), h('td', { text: m.httpProtocol || 'not reported' }),
          h('td', { text: String(m.requests) }), h('td', { text: String(m.connections) }))))));
    }
    if (ep.interception) {
      const i = ep.interception;
      const named = i.product ? `${i.issuer} (${i.product})` : i.trusted ? i.issuer : `${i.issuer} (a private issuer across unrelated sites)`;
      why.append(h('p', { class: 'reason', text: i.trusted
        ? `Certificate issuer: ${named}, on your list of trusted interception products. The handshakes below were made with that product and are judged like any other; what it negotiated with this endpoint is not seen. Certificate details are not valid behind interception.`
        : `Certificate issuer: ${named}, not on your list of trusted interception products. The handshakes below were made with that product. Certificate details are not valid behind interception.` }));
    }
    const covered = new Set();
    for (const c of ep.connections ?? []) {
      covered.add(c.ruleId);
      why.append(h('div', { class: `conn conn-${c.intercepted ? 'unknown' : c.verdict}` },
        h('p', { class: 'rule' }, c.intercepted ? stateBadge('intercepted') : badge(c.verdict), ' ', h('strong', { text: c.ruleId }), ` ${ruleLine(c.ruleId)}`),
        dl([
          ['TLS protocol', c.tlsProtocol || 'none'],
          ['Key exchange group', c.tlsProtocol ? (c.group || 'not reported') : null],
          ['Cipher', c.cipher],
          ['Server signature scheme', c.sigSchemeName],
          ['Authentication', c.tlsProtocol ? authText(c.authReading) : null],
          ['Encrypted Client Hello', c.tlsProtocol ? yesNo(c.ech) : null],
          ['HTTP protocol', c.httpProtocol],
          ['Remote address', c.remoteIp],
          ['Requests', `${c.count} over ${plural(c.connectionCount || 1, 'connection')}`],
        ])));
    }
    for (const ruleId of ep.ruleIds ?? []) {
      if (covered.has(ruleId)) continue;
      why.append(h('p', { class: 'rule' }, h('strong', { text: ruleId }), ` ${ruleLine(ruleId)}`));
    }
    for (const [reason, count] of Object.entries(ep.evidenceReasons ?? {})) {
      why.append(h('p', { class: 'reason', text: `${plural(count, 'request')} without TLS evidence: ${EVIDENCE_REASON_TEXT[reason] ?? reason}` }));
    }
    if (ep.failures?.length) why.append(h('p', { class: 'reason', text: `The browser reported: ${ep.failures.join('; ')}` }));
    body.append(why);
    body.append(roleBlock(ep));
    if (detail.findings?.length) {
      body.append(h('div', { class: 'block block-findings' }, h('h4', { text: 'Findings' }),
        h('ul', { class: 'plain finding-list' }, detail.findings.map(findingItem))));
    }
    if (detail.loadedBy?.paths?.length) {
      const lb = detail.loadedBy;
      body.append(h('div', { class: 'block block-loaded-by' }, h('h4', { text: 'Loaded by' }),
        h('p', { class: 'hint', text: 'The hosts on the way from the page to the requests of this endpoint, with the number of requests that took each way.' }),
        h('ul', { class: 'plain loaded-by' }, lb.paths.map((p) => h('li', {}, h('span', { class: 'path', text: pathText(p.hosts) }), ` · ${plural(p.requests, 'request')}`))),
        lb.distinct > lb.paths.length ? h('p', { class: 'hint', text: `${plural(lb.distinct - lb.paths.length, 'more way')} not shown.` }) : null));
    }

    if (ep.flags?.length) {
      body.append(h('div', { class: 'block' }, h('h4', { text: 'Flags' }), h('ul', { class: 'flag-list' }, ep.flags.map((f) => h('li', { class: 'tag tag-flag', text: FLAG_TEXT[f] ?? f })))));
    }

    body.append(h('div', { class: 'block' }, h('h4', { text: 'Attribution' }), dl([
      ['Party', ep.party === 'first' ? 'First party' : ep.excursion ? 'Third party (allowed excursion host)' : 'Third party'],
      ['Organisation', ep.organisation === 'unattributed' ? 'Unattributed' : `${ep.organisation}${sourceNote(ep.organisationSource) ? ` (${sourceNote(ep.organisationSource)})` : ''}`],
      ['Product', ep.product],
      ['Category', `${categoryLabel(ep.category)}${sourceNote(ep.categorySource) ? ` (${sourceNote(ep.categorySource)})` : ''}`],
      ['TLS terminated by', ep.tlsTerminator ? `${ep.tlsTerminator.organisation} (signal: ${ep.tlsTerminator.signal})` : null],
      ['Initiator chain depth', ep.minDepth === ep.maxDepth ? String(ep.maxDepth) : `${ep.minDepth} to ${ep.maxDepth}`],
      ['Contact', ep.contact],
    ])));

    if (detail.components?.length) {
      body.append(h('div', { class: 'block' }, h('h4', { text: 'Initiating components' }), h('ul', { class: 'plain' },
        detail.components.map((c) => h('li', {}, h('strong', { text: c.product ?? (c.party === 'first' ? 'First-party code' : 'Unattributed') }), c.vendor ? ` (${c.vendor})` : '', h('span', { class: 'url', text: ` ${c.url ?? c.key}` }))))));
    }

    if (ep.fixes?.length) {
      body.append(h('div', { class: 'block block-fixes' }, h('h4', { text: 'Owner and fix options' }),
        h('p', { class: 'reason', dataset: { owner: ep.owner.type } }, h('strong', { text: OWNER_TYPE_LABEL[ep.owner.type] }), ep.owner.organisation ? ` · ${ep.owner.organisation}` : ''),
        h('ul', { class: 'fix-list' }, ep.fixes.map((fix) => h('li', { dataset: { fix }, text: FIX_TEXT[fix] })))));
    }
    body.append(cspBlock(ep));
    body.append(agilityBlock(ep));
    body.append(policyBlock(ep));
    for (const cert of detail.certs ?? []) body.append(certificateBlock(cert));

    body.append(labelEditor(row, ep));
    if (ep.verdict === 'red' && ep.party !== 'first') body.append(contactBlock(ep));
    body.append(resourceBlock(row, detail));
  }

  /** What the requests to an endpoint do in the page, what they carry, and how its scripts were loaded. */
  function roleBlock(ep) {
    const block = h('div', { class: 'block block-roles' }, h('h4', { text: 'Role and data' }));
    const sent = [ep.sens?.cookies && 'cookies', ep.sens?.auth && 'an Authorization header', ep.sens?.body && 'a request body'].filter(Boolean);
    if (!ep.pageRoles) {
      block.append(h('p', { class: 'reason', text: 'Role, data tier and integrity attributes: not recorded. This recording was made before they were captured.' }));
      if (ep.verdict === 'red') block.append(h('p', { class: 'reason', text: ep.dataCarrying ? `Data-carrying: requests to this endpoint sent ${sent.join(', ')}.` : 'Not data-carrying: no request sent cookies, an Authorization header or a body.' }));
      return block;
    }
    // Requests by what each of them does. An endpoint that runs code can serve an image
    // too: that request is listed here as passive, while the endpoint itself is not.
    block.append(h('ul', { class: 'plain role-list' }, ROLES.filter((role) => ep.roleCounts?.[role]).map((role) => h('li', { dataset: { role } }, roleTag(role),
      ` ${plural(ep.roleCounts[role], 'request')}. ${ROLE_EXPLANATION[role]}`))));
    const tiers = ep.tierCounts ?? {};
    const tierLine = TIERS.filter((tier) => tiers[tier]).map((tier) => `${tiers[tier]} ${tier === 'none' ? 'without data' : tier}`).join(', ');
    block.append(h('p', { class: 'reason', dataset: { tier: ep.dataTier } }, tierTag(ep.dataTier),
      ` ${TIER_EXPLANATION[ep.dataTier] ?? ''} Requests by tier: ${tierLine || 'none'}.${sent.length ? ` Seen on requests to this endpoint: ${sent.join(', ')}.` : ''}`));
    if (!ep.sri) {
      block.append(h('p', { class: 'reason', text: 'Subresource Integrity: not recorded.' }));
    } else {
      const part = (n, what) => (n.total ? `${n.pinned} of ${plural(n.total, what)}` : null);
      const numbers = [part(ep.sri.scripts, 'script'), part(ep.sri.stylesheets, 'stylesheet')].filter(Boolean).join(' and ');
      block.append(h('p', { class: 'reason', dataset: { sri: ep.sri.status } }, h('strong', { text: SRI_LABEL[ep.sri.status] }),
        `. ${SRI_EXPLANATION[ep.sri.status]}${numbers ? ` Loaded with an integrity attribute: ${numbers}.` : ''}`));
    }
    return block;
  }

  /**
   * Status under the policy profile at the projection date (WP10), per algorithm that was
   * observed on this endpoint, with the citation of the rule that decided it. Text only:
   * a status never changes a colour.
   */
  function policyBlock(ep) {
    const block = h('div', { class: 'block block-policy' }, h('h4', { text: 'Policy status' }));
    const cp = view.summary.cryptoPolicy;
    if (!cp) {
      block.append(h('p', { class: 'reason', text: 'Policy status: not available for this recording.' }));
      return block;
    }
    const kinds = ['kex', 'signature', 'protocol', 'cipher'];
    const readings = new Map();
    for (const c of ep.connections ?? []) {
      for (const kind of kinds) {
        const r = c.policy?.[kind];
        if (r && !readings.has(`${kind}|${r.key}`)) readings.set(`${kind}|${r.key}`, r);
      }
    }
    if (!readings.size) {
      block.append(h('p', { class: 'reason', text: 'No TLS handshake was observed for this endpoint, so there is nothing to read a status from.' }));
      return block;
    }
    block.append(h('p', { class: 'hint', text: `What ${cp.profileTitle ?? cp.profileLabel ?? cp.profileId} says about each algorithm observed here, at the projection date. A status never changes a colour.` }));
    if (ep.interception) block.append(h('p', { class: 'reason', text: 'These handshakes were made by the intercepting product, not by this endpoint.' }));
    const list = h('ul', { class: 'plain policy-list' });
    for (const kind of kinds) {
      for (const r of [...readings.values()].filter((x) => x.kind === kind)) {
        const name = kind === 'signature' ? (ep.connections.find((c) => c.policy?.signature === r)?.sigSchemeName || r.key) : r.key;
        const cite = citationText(r.citation);
        list.append(h('li', { class: 'policy-status', dataset: { policyKind: kind, policyStatus: r.status, policyKey: r.key } },
          h('strong', { text: `${POLICY_KIND_TEXT[kind]} ${name || 'not reported'}` }),
          ` (${POLICY_CLASS_TEXT[r.class] ?? r.class}). `,
          h('span', { class: 'policy-status-text', text: statusUnderText(r) }), '.',
          cite ? h('span', { class: 'policy-citation', text: ` Source: ${cite}${r.citation?.note ? `. ${r.citation.note}` : ''}.` }) : null,
          r.ruleId ? h('span', { class: 'policy-rule', text: ` ${r.ruleId}: the policy pack does not classify it.` }) : null));
      }
    }
    block.append(list);
    if (cp.assumption) block.append(h('p', { class: 'hint', text: `Assumption of this profile: ${cp.assumption}` }));
    return block;
  }

  /** What the policy of the governing document says about the requests to this endpoint (work package 6). */
  function cspBlock(ep) {
    const block = h('div', { class: 'block block-csp' }, h('h4', { text: 'Content Security Policy' }));
    if (!view.summary.csp?.recorded) {
      block.append(h('p', { class: 'reason', text: 'Content Security Policy: not recorded.' }));
    } else if (!ep.csp) {
      block.append(h('p', { class: 'reason', text: 'No policy governs the requests to this endpoint: it served the page itself.' }));
    } else {
      block.append(h('p', { class: 'reason', dataset: { cspStatus: ep.csp.status } }, h('strong', { text: ep.csp.status }), `. ${CSP_STATUS_TEXT[ep.csp.status] ?? ''}`));
      block.append(dl([
        ['Directive', ep.csp.directives.length ? ep.csp.directives.join(', ') : 'none governs these requests'],
        ['Requests by status', Object.entries(ep.csp.statusCounts).map(([s, n]) => `${s}: ${n}`).join(', ')],
        ['Report-Only', ep.csp.reportOnly],
      ]));
      if (ep.csp.link) block.append(h('p', { class: 'reason' }, h('span', { class: 'tag tag-csp', text: ep.csp.link }), ` ${CSP_LINK_TEXT[ep.csp.link]}`));
    }
    return block;
  }

  /** Certificate lifetime and handshake signature (work package 5). Never part of a colour. */
  function agilityBlock(ep) {
    const block = h('div', { class: 'block block-agility' }, h('h4', { text: 'Certificate and signature agility' }));
    const a = ep.agility;
    if (!a) {
      block.append(h('p', { class: 'reason', text: 'Certificate and signature agility: not recorded.' }));
      return block;
    }
    if (a.status === 'intercepted') {
      block.append(h('p', { class: 'reason', text: 'Certificate and signature data: not valid behind interception. The certificate and the handshake were made by the intercepting product.' }));
      return block;
    }
    block.append(h('p', { class: 'hint', text: 'Lifetime and signature say how fast this endpoint can change its keys. They never change a colour.' }));
    const sigs = a.signatures.map((s) => `${s.name ?? `code 0x${Number(s.code).toString(16).padStart(4, '0')}`} (${s.class})`).join(', ');
    const leaf = a.leaf;
    block.append(dl([
      ['Handshake signature', sigs ? `${sigs}. ${SIGNATURE_CLASS_TEXT[a.signatureClass] ?? ''}` : 'not reported'],
      ['Leaf lifetime', leaf ? `${plural(leaf.lifetimeDays, 'day')}. ${LIFETIME_BAND_TEXT[leaf.band] ?? ''}` : 'no certificate was read for this endpoint'],
      ['Remaining', leaf ? `${plural(leaf.remainingDays, 'day')} when the recording ended (${Math.round(leaf.remainingFraction * 100)} % of the lifetime)` : null],
      ['Lifetime cap', leaf ? `${leaf.capDays} days for a certificate issued then${leaf.overCap ? ' (this one is longer)' : ''}${leaf.nextCap ? `; ${leaf.nextCap.maxDays} days from ${leaf.nextCap.from}` : ''}` : null],
    ]));
    if (a.flags.length) {
      block.append(h('ul', { class: 'plain cert-flags' }, a.flags.map((f) => h('li', { dataset: { certFlag: f } }, h('span', { class: 'tag tag-cert', text: f }), ` ${CERT_FLAG_TEXT[f]}`))));
    }
    // The CA keys above the certificate, read against the dated rules of browser vendors in
    // the policy pack: what was observed, how it was read, what was announced and for what.
    const caKey = a.caKey;
    if (caKey) {
      const rule = caKey.rule;
      const facts = dl([
        ['CA keys above the certificate', caKeyText(caKey)],
        ['How the key was read', caKey.keys.length ? [...new Set(caKey.keys.map((key) => CA_KEY_SOURCE_TEXT[key.source]))].join(' ') : null],
        ['The rule covers', rule?.scope ?? null],
        ['Source', rule ? `${citationText(rule.citation)}.${rule.citation?.note ? ` ${rule.citation.note}` : ''}${rule.url ? ` ${rule.url}` : ''}` : null],
      ]);
      facts.dataset.caKey = caKey.status;
      block.append(facts);
    }
    if (a.chain?.certificates?.length) {
      block.append(h('table', { class: 'mix chain-table' },
        h('caption', { text: 'Chain as served' }),
        h('thead', {}, h('tr', {}, ['Subject', 'Issuer', 'Valid', 'Public key', 'Signature'].map((t) => h('th', { scope: 'col', text: t })))),
        h('tbody', {}, a.chain.certificates.map((c) => h('tr', {},
          h('th', { scope: 'row', text: c.subject || 'no subject' }),
          h('td', { text: c.issuer || 'not reported' }),
          h('td', { text: c.notBefore && c.notAfter ? `${formatUnixDate(c.notBefore)} to ${formatUnixDate(c.notAfter)}` : 'not reported' }),
          h('td', { text: [c.publicKeyAlgorithm, c.publicKeyCurve, c.publicKeyBits && `${c.publicKeyBits} bit`].filter(Boolean).join(' ') || 'not reported' }),
          h('td', { text: c.signatureAlgorithm || 'not reported' }))))));
      const k = a.chain.longestLivedChainKey;
      if (k) block.append(h('p', { class: 'reason', text: `Longest-lived key in the chain: ${k.subject}, ${[k.publicKeyAlgorithm, k.publicKeyBits && `${k.publicKeyBits} bit`].filter(Boolean).join(' ')}, valid to ${formatUnixDate(k.notAfter)}.` }));
    } else {
      block.append(h('p', { class: 'hint', text: 'Chain not available for this endpoint.' }));
    }
    return block;
  }

  function certificateBlock(cert) {
    const sans = cert.sanList ?? [];
    const block = h('div', { class: 'block' }, h('h4', { text: 'Certificate' }), dl([
      ['Subject', cert.subject],
      ['Issuer', cert.issuer],
      ['Valid', `${formatUnixDate(cert.validFrom)} to ${formatUnixDate(cert.validTo)}`],
      ['Certificate Transparency', cert.ct],
      ['Subject alternative names', `${sans.slice(0, 8).join(', ')}${sans.length > 8 ? ` and ${sans.length - 8} more` : ''}${cert.sanTruncated ? ' (list cut at capture)' : ''}`],
    ]));
    if (cert.chain?.length) {
      block.append(h('p', { class: 'label', text: 'Chain as served' }), h('ol', { class: 'chain' }, cert.chain.map((link) => h('li', {},
        h('strong', { text: link.subject || 'no subject' }),
        ` · key ${[link.publicKeyFamily || link.publicKeyAlgorithm, link.publicKeyCurve, link.publicKeyBits && `${link.publicKeyBits} bit`].filter(Boolean).join(' ')}`,
        ` · signed with ${link.signatureAlgorithm || 'unknown'}`,
        link.selfSigned ? ' · self-signed' : ''))));
    } else {
      block.append(h('p', { class: 'hint', text: 'The chain is retrieved for the top-level document only; for other endpoints the server signature scheme is the evidence.' }));
    }
    return block;
  }

  function labelEditor(row, ep) {
    const vendor = h('input', { type: 'text', value: ep.label?.vendor ?? '', maxlength: 120 });
    const category = h('select', {}, h('option', { value: '', text: 'No change' }), CATEGORIES.map((c) => h('option', { value: c, text: categoryLabel(c), selected: ep.label?.category === c })));
    const contact = h('input', { type: 'text', value: ep.label?.contact ?? '', maxlength: 200 });
    const save = async (label) => {
      try {
        await call('labels.set', { endpointKey: ep.key, label });
        announce(label ? 'Label saved. It applies to this endpoint in every recording.' : 'Label removed.');
        row.detailSignature = '';
        await refresh();
        loadDetail(row);
      } catch (error) { announce(error.message, 'error'); }
    };
    return h('details', { class: 'block sub', dataset: { key: 'label' } },
      h('summary', { text: ep.label ? 'Your label for this endpoint' : 'Label this endpoint' }),
      h('p', { class: 'hint', text: 'A label is kept for this endpoint across recordings. It never changes a verdict.' }),
      field('Vendor', vendor), field('Category', category), field('Contact', contact),
      h('div', { class: 'row' },
        h('button', { type: 'button', class: 'primary', text: 'Save label', onclick: () => save({ vendor: vendor.value, category: category.value, contact: contact.value }) }),
        ep.label ? h('button', { type: 'button', text: 'Remove label', onclick: () => save(null) }) : null));
  }

  function contactBlock(ep) {
    const out = h('div', { class: 'contact-out' });
    const open = async () => {
      try {
        const pack = await call('contact', { id, endpointKey: ep.key });
        clear(out);
        if (!pack) { out.append(h('p', { text: 'No evidence is available for this endpoint.' })); return; }
        const text = h('textarea', { class: 'pack', rows: 12, readOnly: true, value: `${pack.subject}\n\n${pack.text}`, 'aria-label': 'Evidence summary' });
        const lookupOut = h('div', { class: 'lookup', 'aria-live': 'polite' });
        append(out, text,
          h('div', { class: 'row' },
            h('button', { type: 'button', text: 'Copy', onclick: async () => { try { await navigator.clipboard.writeText(text.value); announce('Copied.'); } catch { text.select(); announce('Select the text and copy it.', 'error'); } } }),
            h('button', { type: 'button', text: 'Save as text file', onclick: async () => { try { await saveFile({ name: contactFileName(ep.host, view?.meta), text: `${text.value}\n`, mime: 'text/plain' }); announce('Saved to your downloads folder.'); } catch (e) { announce(e.message, 'error'); } } }),
            h('button', { type: 'button', text: 'Look up security.txt', onclick: () => lookup(ep, lookupOut) })),
          h('p', { class: 'hint', text: `The lookup is a network request from this browser to ${ep.host}, and to its registrable domain when the host has no security.txt of its own. It is made only when you ask for it (RFC 9116).` }),
          lookupOut);
      } catch (error) { announce(error.message, 'error'); }
    };
    return h('div', { class: 'block' }, h('h4', { text: 'Contact pack' }),
      h('p', { class: 'hint', text: 'An evidence summary you can send to this third party.' }),
      h('button', { type: 'button', text: 'Show contact pack', onclick: open }), out);
  }

  async function lookup(ep, out) {
    clear(out).append(h('p', { text: 'Looking up…' }));
    try {
      const result = await call('contact.lookup', { host: ep.host, port: ep.port });
      clear(out);
      if (!result.found) { out.append(h('p', { text: result.error || 'No security.txt was found.' })); return; }
      append(out, h('p', { class: 'label', text: `Contacts from ${result.source}` }),
        h('ul', { class: 'plain' }, result.contacts.map((c) => h('li', { text: c }))),
        result.expires ? h('p', { class: 'hint', text: `Expires ${result.expires}${result.expired ? ' (already expired)' : ''}` }) : null);
    } catch (error) {
      clear(out).append(h('p', { class: 'error', text: error.message }));
    }
  }

  function resourceBlock(row, detail) {
    const block = h('div', { class: 'block' }, h('h4', { text: `Resources (${detail.total})` }));
    const list = h('ul', { class: 'resources' });
    for (const r of detail.resources) {
      const reason = r.evidenceReason && r.verdict !== 'red' && r.verdict !== 'green' ? (EVIDENCE_REASON_TEXT[r.evidenceReason] ?? r.evidenceReason) : null;
      const failure = r.failure ? [r.failure.blockedReason && `blocked (${r.failure.blockedReason})`, r.failure.errorText, r.failure.canceled && 'cancelled'].filter(Boolean).join(', ') : null;
      const facts = r.dataFacts ?? {};
      const pinnable = r.type === 'Script' || r.type === 'Stylesheet';
      const observed = Boolean(detail.endpoint.sri);
      const integrity = !pinnable ? null
        : !observed ? 'not recorded'
          : r.sri === true ? 'yes'
            : r.sri === false ? 'no' : 'no element with this address was seen, so it counts as not pinned';
      const size = facts.hasBody ? (Number.isInteger(facts.bodyBytes) ? ` (${formatBytes(facts.bodyBytes)})` : ' (size not reported)') : '';
      const query = Number.isInteger(facts.queryParamCount) ? `, query parameters: ${facts.queryParamCount}` : '';
      list.append(h('li', {}, h('details', { class: `res res-${r.verdict}`, dataset: { key: `r${r.id}` } },
        h('summary', {}, stateBadge(r.state ?? r.verdict), h('span', { class: 'res-type', text: `${r.method} ${r.type}${r.status ? ` ${r.status}` : ''}` }), h('span', { class: 'url', text: r.fullUrl || r.url })),
        dl([
          ['Rule', `${r.ruleId}. ${RULES.get(r.ruleId)?.summary ?? ''}`],
          ['TLS', r.tls ? `${r.tls.protocol}, group ${r.tls.group || 'not reported'}, cipher ${r.tls.cipher || 'not reported'}${r.tls.source === 'connection' ? ' (taken from another response on the same connection)' : ''}` : null],
          ['No evidence because', reason],
          ['Failure', failure],
          ['Role', r.roles ? [r.roles.flatMap((role) => [roleTag(role), ' ']), r.tier && r.tier !== 'none' ? tierTag(r.tier) : null] : 'not recorded'],
          ['Sent', `cookies: ${yesNo(r.sens?.cookies)}, Authorization: ${yesNo(r.sens?.auth)}, body: ${yesNo(r.sens?.body)}${size}${query}`],
          ['Sent as', TRANSPORT_TEXT[facts.transport] ?? facts.transport],
          ['Initiator', [r.initiator?.type, r.initiatorHost && `from ${r.initiatorHost}`].filter(Boolean).join(' ') || null],
          ['Made in', r.frame ? FRAME_TEXT[r.frame] ?? r.frame : 'not recorded'],
          ['Document', r.documentUrl || null],
          ['Integrity attribute', integrity],
          ['Served by', [r.fromServiceWorker && 'a service worker', (r.fromDiskCache || r.fromMemoryCache || r.fromPrefetchCache) && 'a cache'].filter(Boolean).join(' and ') || null],
          ['Protocol and address', [r.httpProtocol, r.remoteIp && `${r.remoteIp}${r.remotePort ? `:${r.remotePort}` : ''}`, Number.isFinite(r.connectionId) && r.connectionId > 0 ? `connection ${r.connectionId}` : null].filter(Boolean).join(', ') || null],
          ['Requested from', r.session && r.session !== 'page' ? r.session.replace('_', ' ') : null],
          ['Mixed content', r.mixedContent && r.mixedContent !== 'none' ? r.mixedContent : null],
          ['Time', `${r.at} (+${(r.t / 1000).toFixed(1)} s)`],
        ]),
        h('p', { class: 'label', text: `Initiator chain (depth ${r.depth})` }),
        h('ol', { class: 'chain' }, (r.chain ?? []).map((node) => h('li', {},
          h('strong', { text: node.product ?? (node.party === 'first' ? 'First party' : 'Unattributed') }), node.vendor ? ` (${node.vendor})` : '',
          h('span', { class: 'tag', text: node.link ?? node.type ?? '' }), h('span', { class: 'url', text: ` ${node.url}` })))))));
    }
    block.append(list);
    if (detail.total > detail.resources.length) {
      block.append(h('button', { type: 'button', text: `Show ${Math.min(PAGE * 2, detail.total - detail.resources.length)} more of ${detail.total}`, onclick: () => { row.shown += PAGE * 2; loadDetail(row); } }));
    }
    return block;
  }

  // ---- traffic of other browser extensions ------------------------------------------------
  // Kept apart from the site: it describes this browser, so it has no place in the
  // verdict above. A red one is a risk to the user, and says what to do about it.

  function renderExtensions() {
    const list = view.summary.extensions ?? [];
    const signature = JSON.stringify(list);
    if (signature === extensionsSignature) return;
    extensionsSignature = signature;
    clear(extensionsEl);
    extensionsEl.hidden = !list.length;
    if (!list.length) return;
    append(extensionsEl,
      h('h3', { class: 'list-title', text: 'Traffic from other extensions' }),
      h('p', { class: 'hint', text: `Requests that other browser extensions made from this page. They describe this browser, not ${view.meta.targetDomain}, so they are left out of the verdict, the endpoint list above and the exports.` }),
      list.map(extensionBlock),
      h('div', { class: 'row' }, h('button', { type: 'button', text: 'Save this list as a text file', onclick: saveExtensionReport })),
      h('p', { class: 'hint', text: 'The file names each extension by its ID and lists the endpoints and addresses it reached. You can hand it to your IT department.' }));
  }

  function extensionBlock(x) {
    const risk = x.verdict === 'red'
      ? `Risk: this extension made connections without PQ key exchange${x.dataCarrying ? ' and sent cookies, credentials or a request body over them' : ''}. Remove it, or ask your IT department to find out why this traffic exists.`
      : null;
    return h('div', { class: `ext ext-${x.verdict}` },
      h('p', { class: 'ext-head' }, badge(x.verdict), h('span', { text: ' Extension ' }), h('code', { class: 'ext-id', text: x.id }),
        h('span', { class: 'tag', text: `${plural(x.requestCount, 'request')} to ${plural(x.endpointCount, 'endpoint')}` })),
      risk ? notice('risk', risk) : null,
      h('ul', { class: 'ext-endpoints' }, x.endpoints.map((ep) => {
        const organisation = ep.organisation && ep.organisation !== 'unattributed' ? ep.organisation : null;
        return h('li', {}, stateBadge(ep.state ?? ep.verdict), h('strong', { class: 'ep-host', text: ` ${ep.scheme !== 'https' ? `${ep.scheme}://` : ''}${hostLabel(ep)}` }),
          organisation ? h('span', { class: 'ep-org', text: ` ${organisation}${ep.product ? ` · ${ep.product}` : ''}` }) : null,
          h('span', { class: 'ep-tags' },
            ep.verdict === 'red' && ep.dataCarrying ? h('span', { class: 'tag tag-data', text: 'Data-carrying' }) : null,
            unprotectedRuleOf(ep) ? unprotectedTag(unprotectedRuleOf(ep)) : null,
            h('span', { class: 'tag tag-rule', text: ep.ruleIds.join(', ') }),
            ep.groups?.length ? h('span', { class: 'tag', text: ep.groups.join(', ') }) : null,
            h('span', { class: 'tag', text: plural(ep.requestCount, 'request') })),
          ep.verdict === 'unknown' ? h('span', { class: 'ep-why', text: whyUnknown(ep) }) : null);
      })),
      x.endpointCount > x.endpoints.length ? h('p', { class: 'hint', text: `${x.endpointCount - x.endpoints.length} more endpoints are in the text file.` }) : null,
      h('div', { class: 'row' }, h('button', { type: 'button', text: 'Show this extension in Chrome', onclick: () => call('extensions.open', { extensionId: x.id }).catch((error) => announce(error.message, 'error')) })),
      h('p', { class: 'hint', text: 'Chrome opens its own page about the extension in a new tab, with its name and a Remove button.' }));
  }

  async function saveExtensionReport() {
    try {
      const report = await call('extensions.report', { id });
      if (!report) { announce('No traffic from other extensions is stored with this recording.', 'error'); return; }
      await saveFile({ name: report.name, text: report.text, mime: 'text/plain' });
      announce(`Saved ${report.name} to your downloads folder.`);
    } catch (error) { announce(error.message, 'error'); }
  }

  // ---- journey, events, versions ------------------------------------------------------------

  function renderJourney() {
    const j = view.journey;
    const open = journeyEl.open;
    clear(journeyEl);
    append(journeyEl,
      h('summary', { text: `Journey: ${plural(j.stats.steps, 'step')}, ${plural(j.stats.inputs, 'input step')}, ${j.stats.risky} with side-effect risk` }),
      h('p', { class: 'hint', text: 'Typed characters and field values are never stored. An input step records only that a field was filled.' }),
      h('ol', { class: 'steps' }, j.steps.map((s) => h('li', {},
        h('span', { text: s.description }),
        s.input ? h('span', { class: 'tag', text: 'input, value not stored' }) : null,
        s.risk ? h('span', { class: 'tag tag-data', text: 'side-effect risk' }) : null,
        s.frame ? h('span', { class: 'tag', text: 'child frame' }) : null))));
    journeyEl.open = open;
  }

  function renderEvents() {
    const events = view.events ?? [];
    const open = eventsEl.open;
    clear(eventsEl);
    append(eventsEl, h('summary', { text: `Event log (${events.length})` }),
      h('ul', { class: 'events' }, events.map((e) => h('li', {},
        h('span', { class: 'ev-time', text: `+${(e.t / 1000).toFixed(1)} s` }), ' ', h('strong', { text: e.type }), e.host ? ` ${e.host}` : '', e.detail ? ` · ${e.detail}` : ''))));
    eventsEl.open = open;
  }

  function renderAbout() {
    const { meta } = view;
    const v = meta.versions ?? {};
    const open = aboutEl.open;
    clear(aboutEl);
    append(aboutEl, h('summary', { text: 'Versions and limits' }), dl([
      ['Recording ID', meta.id],
      ['Schema', String(schemaOf(meta))],
      ['Cache while recording', meta.capture ? (meta.capture.cacheDisabled === false ? 'left on' : 'disabled') : 'not recorded'],
      ['Integrity attributes', meta.capture?.sri === true ? 'observed' : 'not recorded'],
      ['Data tier thresholds', meta.tiers
        ? `query parameters count as data from ${meta.tiers.lowQueryParamsData || 'never'} on fetch, XHR, beacon and ping, and from ${meta.tiers.lowQueryParamsOther || 'never'} on other requests`
        : 'not recorded'],
      ['Shelf life', SHELF_LIFE_LABEL[shelfLifeOf(meta.shelfLife)]],
      ['Priority mapping', view.summary.priority ? priorityMappingText(view.summary.priority.mapping) : null],
      ['Chrome', v.chrome],
      ['Extension', v.extension],
      ['Rule set', v.ruleSet],
      ['PQ allowlist', v.pqAllowlist],
      ['Policy pack', meta.cryptoPolicy
        ? `${meta.cryptoPolicy.packVersion}, evaluated ${String(meta.cryptoPolicy.evaluatedAt ?? '').slice(0, 10) || 'on an unknown date'}${view.policy?.bundledPackVersion && view.policy.bundledPackVersion !== meta.cryptoPolicy.packVersion ? ` (bundled: ${view.policy.bundledPackVersion})` : ''}`
        : view.policy?.bundledPackVersion ? `${view.policy.bundledPackVersion} (bundled; not stamped yet)` : null],
      ['Catalogue', v.catalogue],
      ['Public suffix list', v.psl],
      ['Start URL', meta.startUrl],
    ]), h('p', { class: 'limits', text: LIMITS_STATEMENT }));
    aboutEl.open = open;
  }

  function shortUrl(url) {
    try { const u = new URL(url); return `${u.host}${u.pathname}`.slice(0, 60); } catch { return String(url).slice(0, 60); }
  }

  return {
    el: root,
    refresh,
    get view() { return view; },
    destroy() { destroyed = true; root.remove(); },
  };
}
