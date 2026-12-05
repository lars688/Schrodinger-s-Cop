// History (section 6.6): recordings grouped by domain, newest first.

import { OWNER_TYPE_LABEL, PAGE_VERDICT_LABEL, PAGE_VERDICT_TITLE, ROLE_LABEL, STOP_REASON_TEXT, organisationHistory } from '../core/index.js';
import { call } from './api.js';
import { announce, append, ask, clear, confirmAction, field, h, icon } from './dom.js';
import { badge, formatBytes, formatDuration, plural, timeEl } from './format.js';
import { createResults } from './results.js';

export function mountHistory(main, { app, actions, state }) {
  let results = null;
  let destroyed = false;
  const root = h('section', { class: 'history' });
  main.append(root);

  function showList() {
    app.historyOpenId = null;
    results?.destroy();
    results = null;
    renderList();
  }

  function open(id) {
    app.historyOpenId = id;
    clear(root);
    results = createResults({ id, actions: { ...actions, deleted: () => showList() }, settings: state.settings });
    append(root, h('button', { type: 'button', class: 'back', onclick: showList }, '← All recordings'), results.el);
    results.refresh();
  }

  async function renderList() {
    clear(root);
    if (state.protection?.locked) {
      root.append(h('p', { class: 'notice notice-warn' }, icon('warn'), h('span', { text: 'Stored recordings are locked. Unlock them on the Record tab.' })));
      return;
    }
    let list;
    let usage;
    try {
      [list, usage] = await Promise.all([call('list'), call('usage')]);
    } catch (error) {
      root.append(h('p', { class: 'error', role: 'alert', text: error.message }));
      return;
    }
    if (destroyed || app.historyOpenId) return;

    const file = h('input', { type: 'file', accept: '.json,application/json', class: 'visually-hidden', tabIndex: -1, 'aria-hidden': 'true', onchange: () => importFile(file) });
    append(root,
      h('h2', { text: 'Recordings on this device' }),
      h('p', { class: 'storage' }, `Storage used: ${formatBytes(usage?.usage)}. `, state.settings.retentionDays > 0 ? `Recordings older than ${plural(state.settings.retentionDays, 'day')} are deleted automatically.` : 'Recordings are kept until you delete them.'),
      h('div', { class: 'toolbar' },
        h('button', { type: 'button', text: 'Import a recording…', onclick: () => file.click() }), file,
        h('button', { type: 'button', class: 'danger', text: 'Delete all recordings', disabled: !list.length, onclick: deleteAll })));

    if (!list.length) {
      root.append(h('p', { class: 'empty', text: 'No recording is stored.' }));
      return;
    }
    root.append(organisationBlock(list));
    const byDomain = new Map();
    for (const m of [...list].sort((a, b) => b.startedAtMs - a.startedAtMs)) {
      if (!byDomain.has(m.targetDomain)) byDomain.set(m.targetDomain, []);
      byDomain.get(m.targetDomain).push(m);
    }
    for (const [domain, metas] of byDomain) {
      append(root, h('h3', { class: 'domain', text: domain }),
        h('ul', { class: 'recordings' }, metas.map((m) => h('li', {}, h('button', { type: 'button', class: 'rec-row', onclick: () => open(m.id) },
          badge(m.status === 'recording' ? 'incomplete' : m.verdict),
          h('span', { class: 'rec-main' },
            h('span', { class: 'rec-when' }, timeEl(m.startedAtMs, m.startedAt), m.status === 'recording' ? ' · recording now' : ` · ${formatDuration((m.stoppedAtMs ?? m.startedAtMs) - m.startedAtMs)}`),
            m.name ? h('strong', { class: 'rec-title', text: m.name }) : null,
            h('span', { class: 'rec-sub', text: [
              m.pageVerdict ? `${PAGE_VERDICT_LABEL[m.pageVerdict] ?? m.pageVerdict}: ${PAGE_VERDICT_TITLE[m.pageVerdict] ?? ''}` : null,
              m.counts ? `${m.counts.endpoints.red} red, ${m.counts.endpoints.unknown} unknown, ${m.counts.endpoints.green} green of ${plural(m.counts.endpoints.total, 'endpoint')}` : null,
              m.counts ? plural(m.counts.resources.total, 'request') : null,
              m.status === 'recording' ? null : `stop reason: ${m.stopReason}`,
              m.sourceRecordingId ? 'replay' : null,
              m.imported ? 'imported' : null,
              m.fullUrls ? 'full URLs' : null,
              m.evidenceQuality === 'degraded-interception' ? 'evidence degraded by interception' : m.evidenceQuality === 'partial-cache' ? 'part answered without a connection' : null,
            ].filter(Boolean).join(' · '), title: STOP_REASON_TEXT[m.stopReason] ?? '' })))))));
    }
  }

  async function importFile(input) {
    const [picked] = input.files ?? [];
    input.value = '';
    if (!picked) return;
    let text;
    try { text = await picked.text(); } catch { announce('The file could not be read.', 'error'); return; }
    let passphrase;
    for (;;) {
      try {
        const meta = await call('import', { text, passphrase });
        announce(`Imported the recording of ${meta.targetDomain}.`);
        open(meta.id);
        return;
      } catch (error) {
        if (error.code !== 'needs-passphrase' && !/passphrase/i.test(error.message)) { announce(error.message, 'error'); return; }
        const pass = h('input', { type: 'password', autocomplete: 'off' });
        const answer = await ask({
          title: 'This file is encrypted',
          body: [passphrase !== undefined ? h('p', { class: 'error', text: error.message }) : null, field('Passphrase of the file', pass)],
          actions: [{ label: 'Import', primary: true, collect: () => pass.value }],
        });
        if (answer === null || answer === '') return;
        passphrase = answer;
      }
    }
  }

  async function deleteAll() {
    const ok = await confirmAction('Delete all recordings?', 'Every stored recording is removed from this device. Labels and settings stay. This cannot be undone.', 'Delete all', { danger: true });
    if (!ok) return;
    try {
      await call('deleteAll');
      announce('All recordings were deleted.');
      renderList();
    } catch (error) { announce(error.message, 'error'); }
  }

  /** Weak third parties by organisation over all recordings (work package 7). */
  function organisationBlock(list) {
    const { rows, notRecorded } = organisationHistory(list);
    const block = h('details', { class: 'block by-organisation' }, h('summary', { text: `By organisation: ${rows.length ? plural(rows.length, 'organisation') : 'none'} with weak endpoints` }));
    block.append(h('p', { class: 'hint', text: 'Third parties whose endpoints were red or inconsistent, with the sites they appear on. Use the vendor ask list export of a recording to send the details.' }));
    if (rows.length) {
      block.append(h('table', { class: 'mix org-table' },
        h('thead', {}, h('tr', {}, ['Organisation', 'Sites', 'Endpoints', 'Roles'].map((t) => h('th', { scope: 'col', text: t })))),
        h('tbody', {}, rows.map((r) => h('tr', { dataset: { organisation: r.organisation } },
          h('th', { scope: 'row', text: r.ownerType === 'vendor' ? r.organisation : OWNER_TYPE_LABEL[r.ownerType] }),
          h('td', { text: `${r.sites.length}: ${r.sites.join(', ')}` }),
          h('td', { text: `${r.hosts.length}: ${r.hosts.join(', ')}` }),
          h('td', { text: r.roles.length ? r.roles.map((role) => ROLE_LABEL[role] ?? role).join(', ') : 'not recorded' }))))));
    }
    if (notRecorded) block.append(h('p', { class: 'hint', text: `${plural(notRecorded, 'recording')} made before this view existed: not recorded.` }));
    return block;
  }

  if (app.historyOpenId) open(app.historyOpenId);
  else renderList();

  return {
    destroy() { destroyed = true; results?.destroy(); },
    onPush(message) {
      if (message.type === 'history' && !app.historyOpenId) renderList();
      if ((message.type === 'labels' || message.type === 'state' || (message.type === 'live' && message.id === app.historyOpenId)) && results) results.refresh();
    },
  };
}
