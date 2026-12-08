// Executive summary of a stopped recording (summary-first redesign): the outcome, the two
// numbers that matter, and the two exports most people want. A third number is shown only
// when a certificate has a block date. Everything else is one click away in the details
// below it. The parts and their order are in docs/design-system.md.

import {
  CSP_GRADE_TEXT, PAGE_VERDICT_LABEL, RECORDING_OUTCOME_LABEL, RECORDING_OUTCOME_TEXT, ROLE_LABEL, RULESET, STATE_EXPLANATION, STATE_LABEL, TIER_LABEL, UNPROTECTED_EXPLANATION, UNPROTECTED_LABEL, caKeyCountsText, outcomeOf,
  unprotectedCountText,
} from '../core/index.js';
import { announce, h, icon, uid } from './dom.js';
import { formatDuration, plural, timeEl } from './format.js';
import { quickExport, savedText } from './exporter.js';
import { gauge } from './gauge.js';

const OUTCOME_ICON = Object.freeze({ failed: 'red', investigate: 'intercepted', passed: 'green', inconclusive: 'incomplete' });

/** Counted pages by the first reason that made their policy bad. */
function badReasons(documents) {
  const out = {};
  for (const d of documents ?? []) {
    if (!d.counted || d.grade !== 'bad') continue;
    const reason = d.gradeReasons?.[0] ?? 'no-policy';
    out[reason] = (out[reason] ?? 0) + 1;
  }
  return out;
}

/**
 * “of 3 pages”, or “of 3 pages and frames” when first-party frames are among them, so the
 * count does not read against the pages opened.
 */
export function gradedPagesText(csp) {
  const total = csp?.counts?.pages?.total ?? 0;
  const frames = (csp?.documents ?? []).filter((d) => d.counted && !d.top).length;
  return frames ? `${total} ${total === 1 ? 'page or frame' : 'pages and frames'}` : plural(total, 'page');
}

const REASON_SHORT = Object.freeze({ 'no-policy': 'without a policy', 'report-only': 'only Report-Only', high: 'with a high-severity finding', syntax: 'with a syntax error' });

/**
 * One number with what it counts and where to see it. A tile that leads somewhere is a
 * button: its whole text is its name, so a screen reader hears the number and the label.
 */
function tile({ kind, tone, iconName, label, value, of, foot, unprotected, go, onClick, wide = false }) {
  const body = [
    h('span', { class: 'tile-label', text: label }),
    h('span', { class: 'tile-value' }, iconName ? icon(iconName) : null, h('span', { class: 'tile-num', text: value }), of ? h('span', { class: 'tile-of', text: ` ${of}` }) : null),
    foot ? h('span', { class: 'tile-foot', text: foot }) : null,
    // A part of the number above that needs its own word: the shape and the word of the tag on the rows it counts.
    unprotected ? h('span', { class: 'tile-foot tile-unprotected', dataset: { unprotected: 'count' } }, icon('unprotected'), h('span', { text: unprotected })) : null,
    go ? h('span', { class: 'tile-go' }, h('span', { text: go }), icon('arrow')) : null,
  ];
  const attrs = { class: `tile tile-${tone}${wide ? ' tile-wide' : ''}`, dataset: { tile: kind, tone } };
  return onClick ? h('button', { type: 'button', ...attrs, onclick: onClick }, body) : h('div', attrs, body);
}

/**
 * The counts behind the arc of the dial, one per state in the order of the arc: its legend.
 * A count that is not zero is a button that opens the list at those endpoints.
 */
function stateCounts(o, intercepted, onReveal) {
  if (o.empty) return null;
  const chip = (kind, iconName, label, n, target) => {
    const body = [icon(iconName), h('span', { class: 'count-chip-label', text: label }), ' ', h('strong', { class: 'count-chip-num', text: String(n) }),
      h('span', { class: 'visually-hidden', text: n ? ` ${n === 1 ? 'endpoint' : 'endpoints'}, show in the list` : ' endpoints' })];
    const attrs = { class: `count-chip count-chip-${kind}${n ? '' : ' count-chip-none'}`, dataset: { chip: kind } };
    return h('li', {}, n ? h('button', { type: 'button', ...attrs, onclick: () => onReveal(target) }, body) : h('span', attrs, body));
  };
  return h('ul', { class: 'count-chips', 'aria-label': 'Endpoints by state' },
    chip('red', 'red', 'Red', o.red, 'endpoints-red'),
    intercepted ? chip('intercepted', 'intercepted', 'Intercepted', intercepted, 'endpoints-intercepted') : null,
    o.unjudged ? chip('unjudged', 'incomplete', 'Not judged', o.unjudged, 'endpoints-unjudged') : null,
    chip('green', 'green', 'Green', o.green, 'endpoints-green'));
}

/** The interception products and proxies that are not trusted, by name, from the warnings. */
export function untrustedInterception(warnings) {
  const names = (warnings ?? []).filter((w) => w.code === 'tls-interception-suspected' && w.state === 'intercepted').map((w) => w.product ?? `the issuer “${w.issuer}”`);
  return [...new Set(names)];
}

/** “A”, “A and B”, “A, B and C”. */
function joinNames(names) {
  return names.length < 2 ? names.join('') : `${names.slice(0, -1).join(', ')} and ${names.at(-1)}`;
}

const RULE_SUMMARY = new Map(RULESET.rules.map((r) => [r.id, r.summary]));

/**
 * The page verdict and its weakest link as a short list of facts: which endpoint, what it
 * does in the page and what was observed on its connections. The full sentence is in the
 * details, under Endpoints.
 */
function verdictFacts(summary, o) {
  const pv = summary.pageVerdict;
  if (!pv) return null;
  const rows = [['Page verdict', `${PAGE_VERDICT_LABEL[pv.verdict] ?? pv.verdict}: ${pv.title}`]];
  const link = pv.weakest;
  if (link && o.outcome === 'failed') {
    const ep = (summary.endpoints ?? []).find((e) => e.key === link.key);
    const does = [...(link.roles ?? []).map((role) => ROLE_LABEL[role] ?? role), link.tier && link.tier !== 'none' ? TIER_LABEL[link.tier] ?? null : null].filter(Boolean);
    const seen = [...(ep?.protocols ?? []), ...(ep?.groups ?? [])];
    rows.push(['Weakest link', h('strong', { text: link.host })]);
    if (does.length) rows.push(['What it does', does.join(' · ')]);
    rows.push(['Observed', [seen.join(' · ') || (link.rule === 'R-CLEARTEXT' ? 'No encryption' : 'Not reported'),
      link.rule ? [' ', h('span', { class: 'tag tag-rule', title: RULE_SUMMARY.get(link.rule) ?? '', text: link.rule })] : null]]);
    const others = pv.verdict === 'red' ? (pv.counts?.redLinks ?? 1) - 1 : 0;
    if (others > 0) rows.push(['Also red', `${plural(others, 'other endpoint')} that ${others === 1 ? 'runs code or receives data' : 'run code or receive data'}`]);
  } else if (link) {
    rows.push(['First to check', [h('strong', { text: link.host }), ` · ${STATE_LABEL[link.state] ?? link.state}`]]);
  }
  return h('dl', { class: 'verdict-facts' }, rows.map(([term, value]) => h('div', { class: 'verdict-fact' }, h('dt', { text: term }), h('dd', {}, value))));
}

/**
 * @param {object} options
 * @param {string} options.id recording id
 * @param {object} options.view the view of the recording
 * @param {(target: string) => void} options.onReveal open the details at a target: endpoints-red, endpoints-intercepted, endpoints-unjudged, endpoints-green, csp or ca-key
 */
export function summaryCard({ id, view, onReveal }) {
  const { meta, summary } = view;
  const o = summary.outcome ?? outcomeOf(summary.counts?.states);
  const csp = summary.csp ?? { recorded: false };
  const pages = csp.counts?.pages ?? null;
  const titleId = uid('outcome');

  // ---- endpoints tile -----------------------------------------------------------------
  let endpointTile;
  const intercepted = o.intercepted ?? 0;
  const untrusted = untrustedInterception(summary.warnings);
  if (o.empty) {
    endpointTile = tile({ kind: 'endpoints', tone: 'neutral', iconName: 'incomplete', label: 'Endpoints', value: '0', foot: 'No endpoint was reached.' });
  } else if (o.red) {
    // Among the red ones, those without encryption or with a certificate problem get a line
    // of their own. It is a part of the red count and moves nothing: not the tone, not the outcome.
    endpointTile = tile({ kind: 'endpoints', tone: 'bad', iconName: 'red', label: 'Red endpoints', value: String(o.red), of: `of ${o.total}`,
      foot: 'No PQ key exchange, or not on every connection', unprotected: unprotectedCountText(summary.counts?.unprotectedNow, o.red),
      go: 'Review red endpoints', onClick: () => onReveal('endpoints-red') });
  } else if (intercepted) {
    endpointTile = tile({ kind: 'endpoints', tone: 'warn', iconName: 'intercepted', label: 'Intercepted endpoints', value: String(intercepted), of: `of ${o.total}`,
      foot: untrusted.length ? `Behind ${joinNames(untrusted)}, not on your trusted list` : 'Behind a product that is not on your trusted list',
      go: 'Review intercepted endpoints', onClick: () => onReveal('endpoints-intercepted') });
  } else if (o.unjudged) {
    endpointTile = tile({ kind: 'endpoints', tone: 'neutral', iconName: 'incomplete', label: 'Endpoints not judged', value: String(o.unjudged), of: `of ${o.total}`,
      foot: o.green ? `${o.green} green, none red` : 'None red', go: 'See why', onClick: () => onReveal('endpoints-unjudged') });
  } else {
    endpointTile = tile({ kind: 'endpoints', tone: 'good', iconName: 'green', label: 'Green endpoints', value: String(o.green), of: `of ${o.total}`,
      foot: 'PQ key exchange observed', go: 'Show green endpoints', onClick: () => onReveal('endpoints-green') });
  }

  // ---- CSP tile -------------------------------------------------------------------------
  let cspTile;
  const third = pages?.thirdPartyFrames ? `${plural(pages.thirdPartyFrames, 'third-party frame')} listed, not counted` : null;
  if (!csp.recorded || !pages) {
    cspTile = tile({ kind: 'csp', tone: 'neutral', iconName: 'incomplete', label: 'Content Security Policy', value: '–', foot: 'Not recorded: this recording was made before policies were captured.' });
  } else if (!pages.total) {
    cspTile = tile({ kind: 'csp', tone: 'neutral', iconName: 'incomplete', label: 'Content Security Policy', value: '0', foot: 'No page of the site was graded.', go: 'Show CSP', onClick: () => onReveal('csp') });
  } else if (pages.bad) {
    const reasons = Object.entries(badReasons(csp.documents)).map(([r, n]) => `${n} ${REASON_SHORT[r] ?? r}`).join(' · ');
    cspTile = tile({ kind: 'csp', tone: 'bad', iconName: 'warn', label: `${pages.bad === 1 ? 'Page' : 'Pages'} with a bad CSP`, value: String(pages.bad), of: `of ${gradedPagesText(csp)}`,
      foot: [reasons, third].filter(Boolean).join(' · '), go: 'Review CSP', onClick: () => onReveal('csp') });
  } else {
    cspTile = tile({ kind: 'csp', tone: 'good', iconName: 'shield', label: `${pages.good === 1 ? 'Page' : 'Pages'} with a good CSP`, value: String(pages.good), of: `of ${gradedPagesText(csp)}`,
      foot: third, go: 'Show CSP', onClick: () => onReveal('csp') });
  }

  // ---- certificates with a block date -----------------------------------------------------
  // Only when there is one: endpoints whose certificate is under a CA key that a browser
  // vendor announced it will block. The vendor and the date come from the policy pack. It
  // is about the certificate, so it never moves the outcome above it.
  const caKey = summary.counts?.agility?.caKey ?? null;
  const caKeyTile = caKey?.affected
    ? tile({ kind: 'ca-key', tone: 'warn', iconName: 'warn', wide: true, label: `${caKey.affected === 1 ? 'Certificate' : 'Certificates'} with a block date`,
      value: String(caKey.affected), of: `of ${caKey.total}`, foot: caKeyCountsText(caKey), go: 'Review certificates', onClick: () => onReveal('ca-key') })
    : null;

  // ---- exports ----------------------------------------------------------------------------
  const done = h('p', { class: 'export-done', hidden: true });
  const exportButton = (kind, label) => {
    const button = h('button', { type: 'button', class: 'export-quick', dataset: { export: kind } }, icon('download'), h('span', { text: label }));
    button.addEventListener('click', async () => {
      // aria-disabled keeps the focus on the button while the file is built.
      if (button.getAttribute('aria-disabled') === 'true') return;
      button.setAttribute('aria-disabled', 'true');
      try {
        const result = await quickExport(id, kind);
        done.hidden = false;
        done.textContent = savedText(result.files);
      } catch (error) {
        announce(`The file could not be saved: ${error.message}`, 'error');
      } finally {
        button.removeAttribute('aria-disabled');
      }
    });
    return button;
  };

  const stoppedMs = meta.stoppedAtMs ?? Date.now();
  const coverage = view.coverage?.pages ?? 0;
  return h('section', { class: `summary-card outcome-${o.outcome}`, 'aria-labelledby': titleId, dataset: { outcome: o.outcome } },
    // The hero: the dial, the outcome in a word, the counts the dial shows, and what was recorded.
    h('div', { class: 'summary-hero' },
      gauge(o),
      h('div', { class: 'verdict-plate' },
        h('p', { class: 'eyebrow', text: 'Observed outcome' }),
        h('h2', { class: 'outcome-title', id: titleId, dataset: { outcome: o.outcome } }, icon(OUTCOME_ICON[o.outcome]), h('span', { text: RECORDING_OUTCOME_LABEL[o.outcome] }))),
      stateCounts(o, intercepted, onReveal),
      h('p', { class: 'summary-eyebrow' }, h('span', { class: 'summary-domain', text: meta.targetDomain }),
        h('span', { class: 'summary-when' }, ' · ', timeEl(stoppedMs, meta.stoppedAt), ` · ${formatDuration(stoppedMs - meta.startedAtMs)} · ${plural(coverage, 'page')}`))),
    // Why: one sentence, then the facts of the weakest link.
    h('div', { class: 'verdict-banner' },
      h('p', { class: 'outcome-text', text: o.empty ? RECORDING_OUTCOME_TEXT.empty : RECORDING_OUTCOME_TEXT[o.outcome] }),
      o.outcome === 'investigate' && untrusted.length ? h('p', { class: 'outcome-why', text: `Terminated TLS: ${joinNames(untrusted)}. If that is expected, such as your antivirus or company proxy, add it to the trusted list under Settings › Advanced and the endpoints are judged by their handshake.` }) : null,
      verdictFacts(summary, o)),
    h('div', { class: 'tiles' }, endpointTile, cspTile, caKeyTile),
    h('div', { class: 'summary-actions' },
      h('div', { class: 'export-row' }, exportButton('cbom', 'Export CBOM'), exportButton('sbom', 'Export SBOM')),
      h('p', { class: 'hint', text: 'CBOM: the cryptography every endpoint used. SBOM: every script, stylesheet and frame the site loaded. Both CycloneDX JSON, saved to your downloads folder. More formats are under Advanced.' }),
      done),
    h('details', { class: 'judged' },
      h('summary', { text: 'How this is judged' }),
      h('ul', { class: 'plain judged-list' },
        h('li', {}, h('strong', { text: 'Failed' }), ` when any endpoint is red. ${STATE_EXPLANATION.red}`),
        h('li', {}, h('strong', { text: UNPROTECTED_LABEL }), ` per red endpoint: ${UNPROTECTED_EXPLANATION[0].toLowerCase()}${UNPROTECTED_EXPLANATION.slice(1)} The line is shown only when there is one.`),
        h('li', {}, h('strong', { text: 'Needs investigation' }), ' when nothing is red but a product that is not on your trusted list terminated TLS: the handshake seen was with that product. Antivirus and security gateways such as Zscaler are trusted by default; their endpoints are judged by the handshake the browser made with them. Edit the list under Settings › Advanced.'),
        h('li', {}, h('strong', { text: 'Passed' }), ' when every endpoint that could be judged is green and none is left unjudged.'),
        h('li', {}, h('strong', { text: 'Inconclusive' }), ' when nothing is red or intercepted but some endpoints could not be judged: answered from a cache or without TLS details.'),
        h('li', {}, h('strong', { text: 'Bad CSP' }), ` per page of the site: ${CSP_GRADE_TEXT.bad.replace(/^Bad: /, '')} Third-party frames are listed but not counted. A policy never changes the colour of an endpoint or the outcome.`),
        h('li', {}, h('strong', { text: 'Certificate with a block date' }), ' per endpoint: a CA certificate above its certificate has a key that a browser vendor announced it will block from a set date. The key is read from the chain where the browser gave it, and matched by the name of the issuer otherwise. The number is shown only when there is one. It never changes the colour of an endpoint or the outcome.'),
        h('li', {}, h('strong', { text: 'The dial' }), ' shows the endpoints by state, red first: each colour takes the share of the arc that its endpoints are of all endpoints. The needle rests on the colour that decides the outcome.'))));
}
