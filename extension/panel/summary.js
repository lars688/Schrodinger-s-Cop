// Executive summary of a stopped recording (summary-first redesign): the outcome, the two
// numbers that matter, and the two exports most people want. Everything else is one click
// away in the details below it.

import { CSP_GRADE_TEXT, RECORDING_OUTCOME_LABEL, RECORDING_OUTCOME_TEXT, STATE_EXPLANATION, outcomeOf } from '../core/index.js';
import { announce, append, h, icon, uid } from './dom.js';
import { formatDuration, plural, timeEl } from './format.js';
import { quickExport, savedText } from './exporter.js';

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

const REASON_SHORT =Object.freeze({ 'no-policy': 'without a policy', 'report-only': 'only Report-Only', high: 'with a high-severity finding', syntax: 'with a syntax error' });

/**
 * One number with what it counts and where to see it. A tile that leads somewhere is a
 * button: its whole text is its name, so a screen reader hears the number and the label.
 */
function tile({ kind, tone, iconName, label, value, of, foot, go, onClick }) {
  const body = [
    h('span', { class: 'tile-label', text: label }),
    h('span', { class: 'tile-value' }, iconName ? icon(iconName) : null, h('span', { class: 'tile-num', text: value }), of ? h('span', { class: 'tile-of', text: ` ${of}` }) : null),
    foot ? h('span', { class: 'tile-foot', text: foot }) : null,
    go ? h('span', { class: 'tile-go' }, h('span', { text: go }), icon('arrow')) : null,
  ];
  const attrs = { class: `tile tile-${tone}`, dataset: { tile: kind, tone } };
  return onClick ? h('button', { type: 'button', ...attrs, onclick: onClick }, body) : h('div', attrs, body);
}

/** Proportion of red, intercepted, not-judged and green endpoints. Decorative: the numbers say the same. */
function meter(red, intercepted, unjudged, green) {
  const total = red + intercepted + unjudged + green;
  if (!total) return null;
  const seg = (n, tone) => (n ? h('span', { class: `meter-seg meter-${tone}`, dataset: { share: String(Math.round((n / total) * 1000) / 10) } }) : null);
  const el = h('span', { class: 'meter', 'aria-hidden': 'true' }, seg(red, 'bad'), seg(intercepted, 'warn'), seg(unjudged, 'neutral'), seg(green, 'good'));
  // The share of each segment is set as a flex-grow, which CSP allows from script.
  for (const s of el.children) s.style.flexGrow = s.dataset.share;
  return el;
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

/**
 * @param {object} options
 * @param {string} options.id recording id
 * @param {object} options.view the view of the recording
 * @param {(target: string) => void} options.onReveal open the details at a target: endpoints-red, endpoints-green, endpoints-unjudged or csp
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
  const breakdown = [intercepted && `${intercepted} intercepted`, o.green && `${o.green} green`, o.unjudged && `${o.unjudged} not judged`];
  if (o.empty) {
    endpointTile = tile({ kind: 'endpoints', tone: 'neutral', iconName: 'incomplete', label: 'Endpoints', value: '0', foot: 'No endpoint was reached.' });
  } else if (o.red) {
    endpointTile = tile({ kind: 'endpoints', tone: 'bad', iconName: 'red', label: 'Red endpoints', value: String(o.red), of: `of ${o.total}`,
      foot: breakdown.filter(Boolean).join(' · ') || null, go: 'Review red endpoints', onClick: () => onReveal('endpoints-red') });
  } else if (intercepted) {
    endpointTile = tile({ kind: 'endpoints', tone: 'warn', iconName: 'intercepted', label: 'Intercepted endpoints', value: String(intercepted), of: `of ${o.total}`,
      foot: untrusted.length ? `Behind ${joinNames(untrusted)}, not on your trusted list` : 'Behind a product that is not on your trusted list',
      go: 'Review intercepted endpoints', onClick: () => onReveal('endpoints-intercepted') });
  } else if (o.unjudged) {
    endpointTile = tile({ kind: 'endpoints', tone: 'neutral', iconName: 'incomplete', label: 'Endpoints not judged', value: String(o.unjudged), of: `of ${o.total}`,
      foot: o.green ? `${o.green} green, none red` : 'None red', go: 'See why', onClick: () => onReveal('endpoints-unjudged') });
  } else {
    endpointTile = tile({ kind: 'endpoints', tone: 'good', iconName: 'green', label: 'Green endpoints', value: String(o.green), of: `of ${o.total}`,
      go: 'Show green endpoints', onClick: () => onReveal('endpoints-green') });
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

  // ---- exports ----------------------------------------------------------------------------
  const done = h('p', { class: 'export-done', hidden: true });
  const exportButton = (kind, label, primary) => {
    const button = h('button', { type: 'button', class: primary ? 'primary export-quick' : 'export-quick', dataset: { export: kind } }, icon('download'), h('span', { text: label }));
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

  const pv = summary.pageVerdict;
  const stoppedMs = meta.stoppedAtMs ?? Date.now();
  const coverage = view.coverage?.pages ?? 0;
  const card = h('section', { class: `summary-card outcome-${o.outcome}`, 'aria-labelledby': titleId, dataset: { outcome: o.outcome } },
    h('div', { class: 'summary-top' },
      h('p', { class: 'summary-eyebrow' }, h('span', { class: 'summary-domain', text: meta.targetDomain }),
        h('span', { class: 'summary-when' }, ' · ', timeEl(stoppedMs, meta.stoppedAt), ` · ${formatDuration(stoppedMs - meta.startedAtMs)} · ${plural(coverage, 'page')}`)),
      h('h2', { class: 'outcome-title', id: titleId, dataset: { outcome: o.outcome } }, icon(OUTCOME_ICON[o.outcome]), h('span', { text: RECORDING_OUTCOME_LABEL[o.outcome] })),
      h('p', { class: 'outcome-text', text: o.empty ? RECORDING_OUTCOME_TEXT.empty : RECORDING_OUTCOME_TEXT[o.outcome] }),
      o.outcome === 'failed' && pv?.weakest ? h('p', { class: 'outcome-why', text: pv.text }) : null,
      o.outcome === 'investigate' && untrusted.length ? h('p', { class: 'outcome-why', text: `Terminated TLS: ${joinNames(untrusted)}. If that is expected, such as your antivirus or company proxy, add it to the trusted list under Settings › Advanced and the endpoints are judged by their handshake.` }) : null),
    h('div', { class: 'tiles' }, endpointTile, cspTile),
    meter(o.red, intercepted, o.unjudged, o.green),
    h('div', { class: 'summary-actions' },
      h('div', { class: 'export-row' }, exportButton('cbom', 'Export CBOM', true), exportButton('sbom', 'Export SBOM', false)),
      h('p', { class: 'hint', text: 'CBOM: the cryptography every endpoint used. SBOM: every script, stylesheet and frame the site loaded. Both CycloneDX JSON, saved to your downloads folder. More formats are under Advanced.' }),
      done),
    h('details', { class: 'judged' },
      h('summary', { text: 'How this is judged' }),
      h('ul', { class: 'plain judged-list' },
        h('li', {}, h('strong', { text: 'Failed' }), ` when any endpoint is red. ${STATE_EXPLANATION.red}`),
        h('li', {}, h('strong', { text: 'Needs investigation' }), ' when nothing is red but a product that is not on your trusted list terminated TLS: the handshake seen was with that product. Antivirus and security gateways such as Zscaler are trusted by default; their endpoints are judged by the handshake the browser made with them. Edit the list under Settings › Advanced.'),
        h('li', {}, h('strong', { text: 'Passed' }), ' when every endpoint that could be judged is green and none is left unjudged.'),
        h('li', {}, h('strong', { text: 'Inconclusive' }), ' when nothing is red or intercepted but some endpoints could not be judged: answered from a cache or without TLS details.'),
        h('li', {}, h('strong', { text: 'Bad CSP' }), ` per page of the site: ${CSP_GRADE_TEXT.bad.replace(/^Bad: /, '')} Third-party frames are listed but not counted. A policy never changes the colour of an endpoint or the outcome.`))));
  return card;
}
