// Settings: limits, retention, exports, preflight, passphrase protection, versions.

import { DEFAULT_TRUSTED_INTERCEPTION, INTERCEPTION_KIND_TEXT, INTERCEPTION_PRODUCTS, LIMITS_STATEMENT, PRIORITIES, PRIORITY_SETTING, SHELF_LIFE_LABEL, SHELF_LIVES } from '../core/index.js';
import { call } from './api.js';
import { announce, append, clear, confirmAction, field, h, icon } from './dom.js';
import { formatBytes, preflightText } from './format.js';

export function mountSettings(main, { app, reload }) {
  const root = h('section', { class: 'settings' });
  main.append(root);
  let state = app.state;

  async function patch(change, message = 'Saved.') {
    try {
      state = { ...state, settings: await call('settings.set', { patch: change }) };
      app.state = { ...app.state, settings: state.settings };
      announce(message);
    } catch (error) { announce(error.message, 'error'); }
  }

  const number = (key, { min, max }) => {
    const input = h('input', { type: 'number', min: String(min), max: String(max), step: '1', value: String(state.settings[key]) });
    input.addEventListener('change', async () => { await patch({ [key]: Number(input.value) }); input.value = String(state.settings[key]); });
    return input;
  };
  const toggle = (key) => {
    const input = h('input', { type: 'checkbox', checked: Boolean(state.settings[key]) });
    input.addEventListener('change', () => patch({ [key]: input.checked }));
    return input;
  };

  const priority = (key) => {
    const select = h('select', { onchange: () => patch({ [key]: select.value }) },
      PRIORITIES.map((p) => h('option', { value: p, text: p, selected: p === state.settings[key] })));
    return select;
  };

  /**
   * Settings › Advanced › Trusted TLS interception. A product on the list is judged by the
   * handshake the browser made with it; any other, and a private issuer across unrelated
   * sites, makes its endpoints Intercepted (yellow). Open recordings are read again at once.
   */
  function interceptionBlock(s) {
    const trusted = new Set(s.trustedInterceptionProducts ?? DEFAULT_TRUSTED_INTERCEPTION);
    const boxes = [];
    const save = () => patch({ trustedInterceptionProducts: boxes.filter((b) => b.checked).map((b) => b.value) }, 'Saved. Recordings are read again with the new list.');
    const groups = Object.entries(INTERCEPTION_KIND_TEXT).map(([kind, legend]) => {
      const products = INTERCEPTION_PRODUCTS.filter((p) => p.kind === kind);
      if (!products.length) return null;
      return h('fieldset', { class: 'trust-group' },
        h('legend', { text: legend }),
        products.map((p) => {
          const box = h('input', { type: 'checkbox', value: p.product, checked: trusted.has(p.product), onchange: save });
          boxes.push(box);
          return field(p.product, box, { inline: true });
        }));
    });
    const issuers = h('textarea', { rows: 3, value: (s.trustedInterceptionIssuers ?? []).join('\n'), spellcheck: false });
    issuers.addEventListener('change', () => patch({ trustedInterceptionIssuers: issuers.value.split('\n').map((x) => x.trim()).filter(Boolean) }, 'Saved. Recordings are read again with the new list.'));
    const reset = h('button', {
      type: 'button', text: 'Restore the default list',
      onclick: async () => {
        await patch({ trustedInterceptionProducts: [...DEFAULT_TRUSTED_INTERCEPTION] }, 'The default list is restored.');
        render();
        root.querySelector('.trust-reset')?.focus();
      },
    });
    reset.classList.add('trust-reset');
    return h('div', { class: 'trust' },
      h('h4', { text: 'Trusted TLS interception' }),
      h('p', { class: 'hint', text: 'Antivirus and security gateways such as Zscaler terminate TLS to inspect traffic, so the browser makes its handshake with them, not with the site. Behind a product ticked here, an endpoint is judged by that handshake: green with PQ key exchange, red without. Behind any other product, or a private certificate authority that signs unrelated sites, the endpoint is Intercepted and shown in yellow, to investigate. A change applies to every recording when you next open it; the History list keeps the result each recording had when it stopped.' }),
      groups,
      field('Other trusted certificate issuers', issuers, { hint: 'One per line, part of the issuer name as shown on an intercepted endpoint, such as your organisation’s proxy or a test certificate authority. Case does not matter.' }),
      h('div', { class: 'row' }, reset));
  }

  function render() {
    clear(root);
    const s = state.settings;

    const delimiter = h('select', { onchange: () => patch({ csvDelimiter: delimiter.value }) },
      h('option', { value: ',', text: 'Comma', selected: s.csvDelimiter !== ';' }), h('option', { value: ';', text: 'Semicolon', selected: s.csvDelimiter === ';' }));
    const spec = h('select', { onchange: () => patch({ cbomSpecVersion: spec.value }) },
      (state.cbomVersions ?? ['1.7']).map((v) => h('option', { value: v, text: `CycloneDX ${v}`, selected: v === s.cbomSpecVersion })));
    const risk = h('textarea', { rows: 5, value: (s.riskPatterns ?? []).join('\n'), spellcheck: false });
    risk.addEventListener('change', () => patch({ riskPatterns: risk.value.split('\n').map((x) => x.trim()).filter(Boolean) }));
    const endpoint = h('input', { type: 'url', value: s.preflightEndpoint, spellcheck: false });
    endpoint.addEventListener('change', async () => { await patch({ preflightEndpoint: endpoint.value }); endpoint.value = state.settings.preflightEndpoint; });
    const preflightOut = h('p', { class: 'hint', 'aria-live': 'polite' });
    const runCheck = h('button', {
      type: 'button', text: 'Run the check now',
      onclick: async () => {
        runCheck.disabled = true;
        preflightOut.textContent = 'Checking…';
        try {
          const result = await call('preflight.run');
          preflightOut.textContent = preflightText(result)?.text ?? '';
        } catch (error) { preflightOut.textContent = error.message; }
        runCheck.disabled = false;
      },
    });

    append(root,
      h('h2', { text: 'Settings' }),

      h('h3', { text: 'Results' }),
      field('Always show details', toggle('alwaysShowDetails'), { inline: true, hint: 'Off: a result opens with the summary, and the endpoints, CSP, policy pack and advanced actions stay folded until you open them. On: they start open.' }),

      h('h3', { text: 'Recording' }),
      field('Stop after this many requests', number('maxRequests', { min: 100, max: 200000 }), { hint: 'A recording that reaches the ceiling stops with the reason “limit reached”.' }),
      field('Stop after this many journey steps', number('maxSteps', { min: 10, max: 20000 })),
      field('Disable cache while recording', toggle('disableCacheWhileRecording'), { inline: true, hint: 'On: the tab reloads without the browser cache, so every request shows its own handshake. Off: a request answered from the cache shows no handshake and is counted as Not observed.' }),
      field('Record a sampled pointer trace with the journey', toggle('recordPointerTrace'), { inline: true, hint: 'Pointer positions, a few per second. No keys and no values.' }),
      field('Risk patterns', risk, { hint: 'One per line. A journey step whose element text matches is treated as a side-effect risk: replay asks first, and the Playwright export leaves it out by default.' }),

      h('h3', { text: 'Data tiers' }),
      h('p', { class: 'hint', text: 'A request that sends an Authorization header, a form, cookies or a body is counted as data whatever these numbers say. They decide when query parameters alone count, as the tier “low”. A recording keeps the numbers it was made with.' }),
      field('Query parameters from which a fetch, XHR, beacon or ping counts as data', number('tierLowQueryParamsData', { min: 0, max: 1000 }), { hint: '0 switches this off. A WebSocket or WebTransport connection always counts: its messages are not observed.' }),
      field('Query parameters from which any other request counts as data', number('tierLowQueryParamsOther', { min: 0, max: 1000 }), { hint: 'Images, scripts, stylesheets, fonts, media and page loads. 0 switches this off.' }),

      h('h3', { text: 'Priority' }),
      h('p', { class: 'hint', text: 'The priority of an EXPOSURE-HNDL finding, from how long the data of a recording must stay confidential. Priority never changes a colour. A recording is shown with the mapping that is set here when it is opened.' }),
      SHELF_LIVES.map((life) => field(`Shelf life: ${SHELF_LIFE_LABEL[life].toLowerCase()}`, priority(PRIORITY_SETTING[life]))),
      field('Data tier high raises the priority one step', toggle(PRIORITY_SETTING.highRaises), { inline: true, hint: 'P3 becomes P2 and P2 becomes P1. P1 stays P1.' }),

      h('h3', { text: 'Certificates' }),
      field('Days before expiry that flag R-CERT-EXPIRING', number('certExpiringDays', { min: 0, max: 365 }), { hint: 'A flag in the endpoint detail and the exports. It never changes a colour.' }),

      policyBlock(),

      h('h3', { text: 'Preflight check' }),
      field('Check before each recording that this browser can negotiate PQ key exchange', toggle('preflightEnabled'), { inline: true, hint: 'One request to the address below, in a background tab that closes at once. The result is stored with the recording.' }),
      field('Check address (https)', endpoint),
      h('div', { class: 'row' }, runCheck), preflightOut,

      h('h3', { text: 'History' }),
      field('Delete recordings after this many days', number('retentionDays', { min: 0, max: 3650 }), { hint: '0 keeps recordings until you delete them.' }),
      h('p', { class: 'hint', text: `Storage used: ${formatBytes(state.usage?.usage)}.` }),

      h('h3', { text: 'Exports and comparison' }),
      field('CSV delimiter', delimiter),
      field('CBOM format version', spec),
      field('Compare: treat hashed file names as the same file', toggle('foldHashedNames'), { inline: true }),

      protectionBlock(),

      h('h3', { text: 'Advanced' }),
      interceptionBlock(s),

      h('h3', { text: 'Delete all data' }),
      h('p', { class: 'hint', text: 'Removes every recording and the key they are encrypted under, every label, these settings, the passphrase protection and the first-run confirmation from this device. The extension is then as it was after installation. No passphrase is needed. Removing the extension from Chrome also deletes everything.' }),
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'danger', text: 'Delete all data', onclick: eraseAll })),

      h('h3', { text: 'About' }),
      h('dl', { class: 'facts' },
        h('dt', { text: 'Extension' }), h('dd', { text: state.versions.extension }),
        h('dt', { text: 'Rule set' }), h('dd', { text: state.versions.ruleSet }),
        h('dt', { text: 'PQ allowlist' }), h('dd', { text: `${state.versions.pqAllowlist}: ${state.pqAllowlist.join(', ')}` }),
        h('dt', { text: 'Catalogue' }), h('dd', { text: state.versions.catalogue })),
      h('p', { class: 'limits', text: LIMITS_STATEMENT }),
      h('p', { class: 'hint', text: 'Green means “PQ key exchange observed”. It is a statement about the key exchange of the connections this browser made, not about the site as a whole and not about authentication.' }));
  }

  /** The policy pack (WP10): its version, the profile statuses are read under, and the default projection date. */
  function policyBlock() {
    const s = state.settings;
    const policy = state.policy ?? { packVersion: '', profiles: [], defaultProfile: '', defaultProjectionDate: '' };
    const labelOf = (id) => policy.profiles.find((p) => p.id === id)?.label ?? id;
    const profile = h('select', { name: 'policyProfile', onchange: () => patch({ policyProfile: profile.value }, `Profile: ${labelOf(profile.value)}.`) },
      policy.profiles.map((p) => h('option', { value: p.id, text: p.label, title: p.title, selected: p.id === s.policyProfile })));
    const date = h('input', { type: 'date', name: 'projectionDateDefault', value: s.projectionDateDefault, required: true });
    date.addEventListener('change', async () => {
      if (!date.value) { date.value = state.settings.projectionDateDefault; return; }
      await patch({ projectionDateDefault: date.value }, `Default projection date: ${date.value}.`);
      date.value = state.settings.projectionDateDefault;
    });
    const chosen = s.projectionDate ? h('p', { class: 'hint', text: `A recording view has set the projection date ${s.projectionDate}; it applies until you choose “Reset to default” there.` }) : null;
    return h('div', { class: 'policy-settings' },
      h('h3', { text: 'Policy pack' }),
      h('p', { class: 'hint', text: `Every recording also shows a status for what it observed: the status under one profile of the policy pack, at a projection date, with the document and section it comes from. A status never changes a colour. It is a status under that profile, never a claim that a site meets a rule.` }),
      h('dl', { class: 'facts' }, h('dt', { text: 'Policy pack' }), h('dd', { text: policy.packVersion })),
      field('Profile', profile, { hint: `The default is ${labelOf(policy.defaultProfile)}. You can also change it from a recording.` }),
      field('Default projection date', date, { hint: `The date statuses are read at. The pack’s own default is ${policy.defaultProjectionDate}.` }),
      chosen);
  }

  async function eraseAll() {
    const ok = await confirmAction('Delete all data?', 'Every recording, label and setting is removed from this device, and passphrase protection is switched off. This cannot be undone.', 'Delete all data', { danger: true });
    if (!ok) return;
    try {
      await call('eraseAll');
      announce('All data was deleted.');
      await reload();
    } catch (error) { announce(error.message, 'error'); }
  }

  function protectionBlock() {
    const p = state.protection ?? { enabled: false, locked: false };
    const block = h('div', {}, h('h3', { text: 'Passphrase protection' }));
    const refresh = async () => { await reload(); };
    if (!p.enabled) {
      const one = h('input', { type: 'password', autocomplete: 'new-password' });
      const two = h('input', { type: 'password', autocomplete: 'new-password' });
      append(block,
        h('p', { class: 'hint', text: 'Stored recordings are encrypted with AES-256-GCM. Without a passphrase the key lies in this browser profile, beside the recordings. That protects them against casual reading of the profile files, not against someone who can run code as you. A passphrase protects against that: the key is then derived from your passphrase and is not kept in the profile. You enter it once per browser session. If you forget it, the recordings cannot be recovered.' }),
        h('form', { onsubmit: async (e) => {
          e.preventDefault();
          if (one.value !== two.value) { announce('The two passphrases differ.', 'error'); return; }
          try { await call('protection.enable', { passphrase: one.value }); announce('Passphrase protection is on.'); await refresh(); } catch (error) { announce(error.message, 'error'); }
        } }, field('Passphrase (8 characters or more)', one), field('Repeat the passphrase', two), h('div', { class: 'row' }, h('button', { type: 'submit', text: 'Switch protection on' }))));
      return block;
    }
    const pass = h('input', { type: 'password', autocomplete: 'off' });
    append(block, h('p', { class: 'notice notice-info' }, icon('info'), h('span', { text: p.locked ? 'Protection is on and the recordings are locked.' : 'Protection is on and unlocked for this browser session.' })));
    if (p.locked) {
      block.append(h('form', { onsubmit: async (e) => { e.preventDefault(); try { await call('protection.unlock', { passphrase: pass.value }); announce('Unlocked.'); await refresh(); } catch (error) { announce(error.message, 'error'); } } },
        field('Passphrase', pass), h('div', { class: 'row' }, h('button', { type: 'submit', class: 'primary', text: 'Unlock' }))));
    } else {
      block.append(
        h('div', { class: 'row' }, h('button', { type: 'button', text: 'Lock now', onclick: async () => { try { await call('protection.lock'); announce('Locked.'); await refresh(); } catch (error) { announce(error.message, 'error'); } } })),
        h('form', { onsubmit: async (e) => {
          e.preventDefault();
          if (!(await confirmAction('Switch protection off?', 'Stored recordings are encrypted again under the key that lies in this browser profile. They then open without the passphrase.', 'Switch off', { danger: true }))) return;
          try { await call('protection.disable', { passphrase: pass.value }); announce('Passphrase protection is off.'); await refresh(); } catch (error) { announce(error.message, 'error'); }
        } }, field('Passphrase, to switch protection off', pass), h('div', { class: 'row' }, h('button', { type: 'submit', class: 'danger', text: 'Switch protection off' }))));
    }
    return block;
  }

  render();
  return { destroy() {} };
}
