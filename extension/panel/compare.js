// Compare two recordings of the same domain (section 6.8).

import { describeStep } from '../core/index.js';
import { call, saveFile } from './api.js';
import { announce, append, clear, field, h, icon } from './dom.js';
import { badge, formatDateTime, hostLabel, plural, VERDICT_LABEL } from './format.js';

export function mountCompare(main, { app, state }) {
  const root = h('section', { class: 'compare' });
  const out = h('div', { class: 'compare-out', 'aria-live': 'polite' });
  main.append(root);
  let list = [];
  let destroyed = false;

  const domainSel = h('select', { onchange: () => { fillRecordings(); clear(out); } });
  const firstSel = h('select', {});
  const secondSel = h('select', {});
  const fold = h('input', { type: 'checkbox', checked: state.settings.foldHashedNames !== false });
  const run = h('button', { type: 'button', class: 'primary', text: 'Compare', onclick: compare });

  const label = (m) => `${formatDateTime(m.startedAtMs)} · ${VERDICT_LABEL[m.verdict] ?? m.verdict}${m.name ? ` · ${m.name}` : ''}`;

  function fillRecordings() {
    const metas = list.filter((m) => m.targetDomain === domainSel.value && m.status !== 'recording');
    for (const sel of [firstSel, secondSel]) {
      clear(sel);
      for (const m of metas) sel.append(h('option', { value: m.id, text: label(m) }));
    }
    // Default: the two newest, older one as the baseline.
    if (metas.length > 1) { firstSel.value = metas[1].id; secondSel.value = metas[0].id; }
    run.disabled = metas.length < 2;
  }

  async function init() {
    if (state.protection?.locked) {
      root.append(h('p', { class: 'notice notice-warn' }, icon('warn'), h('span', { text: 'Stored recordings are locked. Unlock them on the Record tab.' })));
      return;
    }
    try { list = (await call('list')).sort((a, b) => b.startedAtMs - a.startedAtMs); } catch (error) { root.append(h('p', { class: 'error', role: 'alert', text: error.message })); return; }
    if (destroyed) return;
    const domains = [...new Set(list.map((m) => m.targetDomain))].sort();
    append(root, h('h2', { text: 'Compare two recordings' }));
    if (!domains.length) { root.append(h('p', { class: 'empty', text: 'No recording is stored.' })); return; }
    for (const d of domains) domainSel.append(h('option', { value: d, text: `${d} (${list.filter((m) => m.targetDomain === d).length})` }));
    if (app.compareSeed) domainSel.value = app.compareSeed.targetDomain;
    fillRecordings();
    if (app.compareSeed) {
      secondSel.value = app.compareSeed.id;
      const other = list.find((m) => m.targetDomain === app.compareSeed.targetDomain && m.id !== app.compareSeed.id && m.status !== 'recording');
      if (other) firstSel.value = other.id;
      app.compareSeed = null;
    }
    append(root,
      h('p', { class: 'hint', text: 'Both recordings must be of the same target domain. Each one is what one browser negotiated on one network path at one moment.' }),
      field('Target domain', domainSel),
      field('Baseline (earlier)', firstSel),
      field('Compared with (later)', secondSel),
      field('Treat hashed file names as the same file', fold, { inline: true, hint: 'app.3f9a1c.js and app.77b0e2.js count as one resource.' }),
      h('div', { class: 'row' }, run), out);
  }

  async function compare() {
    clear(out);
    if (firstSel.value === secondSel.value) { out.append(h('p', { class: 'error', text: 'Pick two different recordings.' })); return; }
    const args = { a: firstSel.value, b: secondSel.value, foldHashes: fold.checked };
    let diff;
    try { diff = await call('compare', args); } catch (error) { out.append(h('p', { class: 'error', role: 'alert', text: error.message })); return; }
    render(diff, args);
  }

  const endpointName = (e) => `${e.scheme === 'https' ? '' : `${e.scheme}://`}${hostLabel(e)}`;

  function endpointList(title, items, extra) {
    if (!items.length) return null;
    return h('div', { class: 'block' }, h('h4', { text: `${title} (${items.length})` }), h('ul', { class: 'diff-list' }, items.map((e) => h('li', {},
      badge(e.verdict), ' ', h('strong', { text: endpointName(e) }), ` · ${e.party === 'first' ? 'first party' : 'third party'} · ${e.organisation ?? ''}`,
      e.dataCarrying && e.verdict === 'red' ? h('span', { class: 'tag tag-data', text: 'Data-carrying' }) : null,
      extra ? extra(e) : null))));
  }

  function render(diff, args) {
    const e = diff.endpoints;
    const nothing = !e.added.length && !e.removed.length && !e.changed.length;
    append(out,
      h('h3', { text: `${diff.targetDomain}: ${formatDateTime(Date.parse(diff.first.startedAt))} → ${formatDateTime(Date.parse(diff.second.startedAt))}` }),
      diff.verdictChange
        ? h('p', { class: 'transition' }, 'Recording verdict: ', badge(diff.verdictChange.from), ' → ', badge(diff.verdictChange.to))
        : h('p', { class: 'transition' }, 'Recording verdict unchanged: ', badge(diff.second.verdict)),
      (diff.notes ?? []).map((n) => h('p', { class: 'notice notice-warn' }, icon('warn'), h('span', { text: n }))),
      h('p', { class: 'summary-line', text: `Endpoints: ${e.added.length} added, ${e.removed.length} removed, ${e.changed.length} changed, ${e.unchanged} unchanged. Resources: ${diff.resources.added} added, ${diff.resources.removed} removed.` }),
      nothing ? h('p', { class: 'empty', text: 'No endpoint was added, removed or changed.' }) : null,
      endpointList('Endpoints added', e.added),
      endpointList('Endpoints removed', e.removed),
      endpointList('Endpoints changed', e.changed, (c) => h('ul', { class: 'changes' },
        c.verdictChange ? h('li', {}, 'Verdict: ', badge(c.verdictChange.from), ' → ', badge(c.verdictChange.to)) : null,
        c.dataCarryingChange ? h('li', { text: `Data-carrying: ${c.dataCarryingChange.from ? 'yes' : 'no'} → ${c.dataCarryingChange.to ? 'yes' : 'no'}` }) : null,
        c.changes.map((ch) => h('li', { text: `${ch.label}: ${ch.from || 'none'} → ${ch.to || 'none'}` })))),
      componentList('Components added', diff.components.added),
      componentList('Components removed', diff.components.removed),
      diff.chains.changed.length ? h('div', { class: 'block' }, h('h4', { text: `Initiator chains changed (${diff.chains.changed.length})` }), h('ul', { class: 'diff-list' },
        diff.chains.changed.map((c) => h('li', {}, h('strong', { text: c.product ?? short(c.key) }), h('div', { class: 'url', text: `before: ${c.from.map(short).join(' > ')}` }), h('div', { class: 'url', text: `after: ${c.to.map(short).join(' > ')}` }))))) : null,
      journeyBlock(diff.journey),
      h('div', { class: 'toolbar' },
        h('button', { type: 'button', text: 'Export comparison as CSV', onclick: () => save({ ...args, format: 'csv' }) }),
        h('button', { type: 'button', text: 'Export comparison as JSON', onclick: () => save({ ...args, format: 'json' }) })),
      h('p', { class: 'limits', text: diff.limits }));
  }

  function componentList(title, items) {
    if (!items.length) return null;
    return h('div', { class: 'block' }, h('h4', { text: `${title} (${items.length})` }), h('ul', { class: 'diff-list' }, items.map((c) => h('li', {},
      h('strong', { text: c.product ?? (c.party === 'first' ? 'First-party code' : 'Unattributed') }), c.vendor ? ` (${c.vendor})` : '',
      h('div', { class: 'url', text: c.key }),
      c.chain?.length > 1 ? h('div', { class: 'hint', text: `Loaded through: ${c.chain.slice(0, -1).map(short).join(' > ')}` }) : null))));
  }

  function journeyBlock(journey) {
    if (!journey || journey.same) return h('p', { class: 'notice notice-ok' }, icon('green'), h('span', { text: `The two journeys have the same ${plural(journey?.countA ?? 0, 'step')}.` }));
    return h('details', { class: 'section' }, h('summary', { text: `Journeys differ: ${journey.countA} and ${journey.countB} steps, ${plural(journey.differences.length, 'difference')}` }),
      h('ul', { class: 'diff-list' }, journey.differences.map((d) => h('li', { text: `${d.op === 'only-in-first' ? 'Only in the baseline' : 'Only in the later recording'}: ${describeStep(d.step, { redact: true })}` }))));
  }

  function short(url) {
    try { const u = new URL(url); return `${u.host}${u.pathname}`; } catch { return String(url); }
  }

  async function save(args) {
    try {
      const result = await call('compare.export', args);
      for (const file of result.files) await saveFile(file);
      announce(`Saved ${result.files.map((f) => f.name).join(', ')} to your downloads folder.`);
    } catch (error) { announce(error.message, 'error'); }
  }

  init();
  return { destroy() { destroyed = true; } };
}
