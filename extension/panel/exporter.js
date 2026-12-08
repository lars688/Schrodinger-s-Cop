// Export dialog (sections 6.7 and 6.10): choose a format and its options, then save.
// The dialog says what will be written and which warnings apply as soon as the options
// are set; looking at the file itself first is offered, not required (EXP-11).
// The file is built by the background worker from the stored recording and handed to
// the browser's download manager. Nothing is uploaded.

import { call, saveFile } from './api.js';
import { announce, append, clear, field, h, icon } from './dom.js';
import { formatBytes } from './format.js';

const KINDS = [
  { id: 'cbom', label: 'CBOM (CycloneDX JSON)', hint: 'Cryptographic bill of materials: endpoints as services, TLS findings as cryptographic assets.' },
  { id: 'sbom', label: 'Frontend SBOM (CycloneDX JSON)', hint: 'Every script, stylesheet and framed document the journey loaded, with product, vendor, party, Subresource Integrity and what loaded it. No versions or hashes: bodies are never stored.' },
  { id: 'resources-csv', label: 'CSV, one row per resource', hint: 'Opens in a spreadsheet. Cells that could be read as formulas are neutralised.' },
  { id: 'endpoints-csv', label: 'CSV, endpoint summary', hint: 'One row per endpoint.' },
  { id: 'vendor-asks', label: 'Vendor ask list (CSV)', hint: 'Third-party endpoints a vendor has to act on, grouped by organisation: a weak key exchange, or a certificate under a CA key with a block date. Hosts, roles, rule IDs, certificate flags, request counts and fix options. No addresses beyond the host, and no payload.' },
  { id: 'native', label: 'Recording file (for import)', hint: 'Everything in this recording, to open in this extension on another device.' },
  { id: 'playwright', label: 'Playwright test script', hint: 'The journey as a TypeScript test with the recorded selectors. The base URL is a parameter.' },
  { id: 'gate-bundle', label: 'Pipeline gate bundle', hint: 'Script, baseline, policy file and rule set for the gate runner in a build pipeline.' },
  { id: 'recorder', label: 'Chrome DevTools Recorder JSON', hint: 'The journey in the format the DevTools Recorder panel imports.' },
];

const PREVIEW_CHARS = 20_000;

/** File names of a finished export, as one sentence for the live region. */
export function savedText(files) {
  return files.length === 1 ? `Saved ${files[0].name} to your downloads folder.` : `Saved ${files.length} files to the folder ${files[0].name.split('/')[0]} in your downloads folder.`;
}

/**
 * One-click export from the summary: built with the default options and saved at once.
 * @returns {Promise<{files: object[], warnings: string[]}>}
 */
export async function quickExport(id, kind) {
  const result = await call('export', { id, kind, options: {} });
  for (const file of result.files) await saveFile(file);
  announce(savedText(result.files));
  return result;
}

export function openExport({ id, meta, settings, cbomVersions = [], kind: initialKind = 'cbom' }) {
  const dialog = h('dialog', { class: 'dialog dialog-wide', 'aria-labelledby': 'export-title' });
  const summary = h('div', { class: 'export-summary', 'aria-live': 'polite' });
  const preview = h('div', { class: 'preview' });
  let built = null; // the export for the options on screen, once it is ready
  let building = null; // the build in flight
  let failure = null;
  let generation = 0;
  let timer = 0;
  let previewOpen = false;
  let previewIndex = 0;

  const kind = h('select', { onchange: () => { sync(); changed(); } }, KINDS.map((k) => h('option', { value: k.id, text: k.label, selected: k.id === initialKind })));
  const kindHint = h('p', { class: 'hint' });
  const fullUrls = h('input', { type: 'checkbox', disabled: !meta.fullUrls, onchange: () => changed() });
  const delimiter = h('select', { onchange: () => changed() },
    h('option', { value: ',', text: 'Comma', selected: settings.csvDelimiter !== ';' }),
    h('option', { value: ';', text: 'Semicolon', selected: settings.csvDelimiter === ';' }));
  const spec = h('select', { onchange: () => changed() }, (cbomVersions.length ? cbomVersions : ['1.7']).map((v) => h('option', { value: v, text: `CycloneDX ${v}`, selected: v === settings.cbomSpecVersion })));
  const includeRisk = h('input', { type: 'checkbox', onchange: () => changed() });
  const environment = h('input', { type: 'text', value: 'production', maxlength: 40, oninput: () => changed({ typing: true }), spellcheck: false });
  const passphrase = h('input', { type: 'password', autocomplete: 'new-password', oninput: () => changed({ typing: true }) });

  const rows = {
    fullUrls: field('Include full URLs with query strings', fullUrls, { inline: true, hint: meta.fullUrls ? 'Off by default. Query strings can hold tokens and personal data.' : 'Not available: this recording was made without full URLs, so it holds none.' }),
    delimiter: field('Delimiter', delimiter, { hint: 'Semicolon suits spreadsheets set to a locale that uses a decimal comma. The file starts with a UTF-8 byte order mark either way.' }),
    spec: field('Format version', spec),
    includeRisk: field('Include steps with side-effect risk', includeRisk, { inline: true, hint: 'Left out by default and listed in the script header. Included steps can place orders or send forms when the script runs.' }),
    environment: field('Environment of this baseline', environment, { hint: 'The baseline names the environment it was recorded in, for example production or staging.' }),
    passphrase: field('Passphrase (optional)', passphrase, { hint: 'When set, the file is encrypted with AES-256-GCM and can only be imported with this passphrase.' }),
  };
  const USES = {
    cbom: ['spec', 'fullUrls'],
    sbom: ['fullUrls'],
    'resources-csv': ['delimiter', 'fullUrls'],
    'endpoints-csv': ['delimiter'],
    'vendor-asks': ['delimiter'],
    native: ['fullUrls', 'passphrase'],
    playwright: ['includeRisk', 'fullUrls'],
    'gate-bundle': ['environment', 'includeRisk', 'fullUrls'],
    recorder: ['includeRisk', 'fullUrls'],
  };

  const previewButton = h('button', { type: 'button', text: 'Preview', 'aria-expanded': 'false', onclick: togglePreview });
  const saveButton = h('button', { type: 'button', class: 'primary', text: 'Save', onclick: save });

  function sync() {
    const k = KINDS.find((x) => x.id === kind.value);
    kindHint.textContent = k.hint;
    for (const [name, row] of Object.entries(rows)) row.hidden = !USES[kind.value].includes(name);
  }

  function options() {
    return {
      fullUrls: fullUrls.checked,
      delimiter: delimiter.value,
      specVersion: spec.value,
      includeRisk: includeRisk.checked,
      environment: environment.value.trim() || 'production',
      passphrase: kind.value === 'native' ? passphrase.value : '',
    };
  }

  /** The options changed: what was built no longer matches them. */
  function changed({ typing = false } = {}) {
    generation += 1;
    built = null;
    failure = null;
    previewIndex = 0;
    clearTimeout(timer);
    timer = setTimeout(() => { ensureBuilt().catch(() => {}); }, typing ? 400 : 50);
    render();
  }

  /** The export for the options on screen. Built once, and again when they change. */
  async function ensureBuilt() {
    if (built) return built;
    if (building) {
      // Another caller started this build; it records the result or the failure first.
      await building;
      if (failure) throw failure;
      return ensureBuilt();
    }
    const token = generation;
    building = (async () => {
      try {
        return { result: await call('export', { id, kind: kind.value, options: options() }) };
      } catch (error) {
        return { error };
      }
    })();
    const outcome = await building;
    building = null;
    if (token !== generation) return ensureBuilt();
    if (outcome.error) {
      failure = outcome.error;
      render();
      throw outcome.error;
    }
    built = outcome.result;
    failure = null;
    render();
    return built;
  }

  function render() {
    clear(summary);
    clear(preview);
    if (failure) {
      summary.append(h('p', { class: 'error', role: 'alert', text: failure.message }));
      return;
    }
    if (!built) {
      summary.append(h('p', { class: 'hint', text: 'Preparing the file…' }));
      return;
    }
    const files = built.files;
    summary.append(files.length === 1
      ? h('p', { class: 'export-file' }, 'Save writes ', h('strong', { text: files[0].name }), ` (${formatBytes(files[0].bytes)}) to your downloads folder.`)
      : h('p', { class: 'export-file' }, `Save writes ${files.length} files to the folder `, h('strong', { text: files[0].name.split('/')[0] }), ` in your downloads folder (${formatBytes(files.reduce((n, f) => n + f.bytes, 0))}).`));
    for (const w of built.warnings ?? []) summary.append(h('p', { class: 'notice notice-warn' }, icon('warn'), h('span', { text: w })));
    summary.append(h('p', { class: 'limits', text: built.limits }));
    if (!previewOpen) return;

    const text = h('pre', { class: 'preview-text', tabIndex: 0, 'aria-label': 'File preview' });
    const note = h('p', { class: 'hint' });
    const show = (i) => {
      previewIndex = i;
      const body = files[i].text.charCodeAt(0) === 0xfeff ? files[i].text.slice(1) : files[i].text;
      const cut = body.length > PREVIEW_CHARS;
      text.textContent = cut ? body.slice(0, PREVIEW_CHARS) : body;
      note.textContent = cut ? `Showing the first ${PREVIEW_CHARS.toLocaleString()} of ${body.length.toLocaleString()} characters. The saved file is complete.` : 'This is the complete file.';
    };
    const fileSelect = h('select', { 'aria-label': 'File to preview', onchange: () => show(Number(fileSelect.value)) },
      files.map((f, i) => h('option', { value: String(i), text: `${f.name} (${formatBytes(f.bytes)})`, selected: i === previewIndex })));
    append(preview, files.length > 1 ? field(`${files.length} files`, fileSelect) : null, text, note);
    show(Math.min(previewIndex, files.length - 1));
  }

  function togglePreview() {
    previewOpen = !previewOpen;
    previewButton.textContent = previewOpen ? 'Hide preview' : 'Preview';
    previewButton.setAttribute('aria-expanded', String(previewOpen));
    render();
    if (previewOpen) ensureBuilt().catch(() => {});
  }

  async function save() {
    saveButton.disabled = true;
    clearTimeout(timer);
    try {
      const result = await ensureBuilt();
      for (const file of result.files) await saveFile(file);
      announce(savedText(result.files));
      dialog.close();
    } catch (error) {
      if (error !== failure) summary.prepend(h('p', { class: 'error', role: 'alert', text: `The file could not be saved: ${error.message}` }));
    } finally {
      saveButton.disabled = false;
    }
  }

  append(dialog,
    h('h2', { id: 'export-title', text: `Export the recording of ${meta.targetDomain}` }),
    h('div', { class: 'dialog-body' },
      h('p', { class: 'hint', text: 'Choose the format and its options, then save. An export is a file in your downloads folder; nothing is sent anywhere. Exports list where data travels over weak connections: treat them as confidential.' }),
      field('Format', kind), kindHint, Object.values(rows), summary, preview),
    h('div', { class: 'dialog-actions' }, previewButton, saveButton, h('button', { type: 'button', text: 'Close', onclick: () => dialog.close() })));
  dialog.addEventListener('close', () => { clearTimeout(timer); generation += 1; dialog.remove(); });
  document.body.append(dialog);
  sync();
  dialog.showModal();
  changed();
  return dialog;
}
