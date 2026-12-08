// Side panel shell: tabs, the persistent recording indicator, the first-run notice
// and the Record view. The panel shows state; the background worker owns it.

import { RULESET, SHELF_LIFE_LABEL, SHELF_LIFE_QUESTION, SHELF_LIVES } from '../core/index.js';
import { call, forcedTabId, subscribe } from './api.js';
import { announce, append, clear, confirmAction, field, h, icon } from './dom.js';
import { formatDuration, plural } from './format.js';
import { createResults } from './results.js';
import { mountHistory } from './history.js';
import { mountCompare } from './compare.js';
import { mountSettings } from './settings.js';
import { openExport } from './exporter.js';

const main = document.getElementById('main');
const bar = document.getElementById('recording-bar');
const tabs = [...document.querySelectorAll('[role="tab"]')];

const app = {
  state: null,
  view: 'record',
  current: null, // the mounted view: { destroy(), onPush?(message) }
  lastStoppedId: null,
  historyOpenId: null,
  compareSeed: null,
  timer: 0,
};

// ---- tabs --------------------------------------------------------------------------------

function selectTab(view, { focus = false } = {}) {
  app.view = view;
  for (const tab of tabs) {
    const selected = tab.dataset.view === view;
    tab.setAttribute('aria-selected', String(selected));
    tab.tabIndex = selected ? 0 : -1;
    if (selected) {
      main.setAttribute('aria-labelledby', tab.id);
      if (focus) tab.focus();
    }
  }
  mount();
}

for (const tab of tabs) {
  tab.addEventListener('click', () => selectTab(tab.dataset.view));
  tab.addEventListener('keydown', (event) => {
    const i = tabs.indexOf(tab);
    const next = { ArrowRight: tabs[(i + 1) % tabs.length], ArrowLeft: tabs[(i - 1 + tabs.length) % tabs.length], Home: tabs[0], End: tabs[tabs.length - 1] }[event.key];
    if (!next) return;
    event.preventDefault();
    selectTab(next.dataset.view, { focus: true });
  });
}

const actions = {
  export: (id, meta) => openExport({ id, meta, settings: app.state.settings, cbomVersions: app.state.cbomVersions }),
  replay: (id, meta) => startReplay(id, meta),
  compare: (id, meta) => { app.compareSeed = { id, targetDomain: meta.targetDomain }; selectTab('compare'); },
  deleted: (id) => {
    if (app.lastStoppedId === id) app.lastStoppedId = null;
    if (app.historyOpenId === id) app.historyOpenId = null;
    mount();
  },
  open: (id) => { app.historyOpenId = id; selectTab('history'); },
};

function mount() {
  app.current?.destroy?.();
  app.current = null;
  clear(main);
  const state = app.state;
  if (!state) { main.append(h('p', { class: 'loading', text: 'Loading…' })); return; }
  if (app.view === 'history') app.current = mountHistory(main, { app, actions, state });
  else if (app.view === 'compare') app.current = mountCompare(main, { app, state });
  else if (app.view === 'settings') app.current = mountSettings(main, { app, state, reload: loadState });
  else app.current = mountRecord();
}

// ---- persistent indicator (LC-05) ------------------------------------------------------------

function renderBar() {
  const active = app.state?.active;
  clearInterval(app.timer);
  clear(bar);
  bar.hidden = !active;
  if (!active) return;
  const elapsed = h('span', { class: 'elapsed', role: 'timer', 'aria-label': 'Elapsed time' });
  const tick = () => { elapsed.textContent = formatDuration(Date.now() - active.startedAtMs); };
  tick();
  app.timer = setInterval(tick, 1000);
  append(bar,
    h('span', { class: 'rec-dot', 'aria-hidden': 'true' }),
    h('span', { class: 'rec-text' }, 'Recording ', h('strong', { text: active.targetDomain }), ' · ', elapsed),
    h('button', { type: 'button', class: 'stop', onclick: stop }, icon('stop'), h('span', { text: 'Stop' })));
}

async function stop() {
  try {
    await call('stop');
  } catch (error) { announce(error.message, 'error'); }
}

// ---- Record view --------------------------------------------------------------------------------

function mountRecord() {
  const state = app.state;
  if (!state.consent?.accepted) return mountFirstRun();
  if (state.active) return mountLive(state.active);
  return mountIdle();
}

/** LC-03, DIS-01: what is captured, what is left out, where it is stored. */
function mountFirstRun() {
  const settings = app.state.settings;
  const preflight = h('input', { type: 'checkbox', checked: settings.preflightEnabled !== false });
  const endpoint = h('input', { type: 'url', value: settings.preflightEndpoint ?? '', spellcheck: false });
  const understood = h('input', { type: 'checkbox' });
  const confirm = h('button', {
    type: 'button', class: 'primary', disabled: true, text: 'Confirm and enable recording',
    onclick: async () => {
      try {
        await call('consent.accept', { preflightEnabled: preflight.checked, preflightEndpoint: endpoint.value.trim() });
        announce('Recording is enabled. Nothing is recorded until you start a recording.');
        await loadState();
      } catch (error) { announce(error.message, 'error'); }
    },
  });
  understood.addEventListener('change', () => { confirm.disabled = !understood.checked; });

  const list = (items) => h('ul', {}, items.map((t) => h('li', { text: t })));
  append(main, h('section', { class: 'first-run' },
    h('h2', { text: 'Before the first recording' }),
    h('p', { text: 'This extension records which endpoints your browser reaches while you browse one domain, and whether each connection used a post-quantum hybrid key exchange. It is off until you start a recording, and it is off again after every recording.' }),
    h('h3', { text: 'What a recording captures' }),
    list([
      'Every request of the recorded tab: address without query string, method, type, status, time, initiator, remote address and protocol.',
      'The TLS result of each connection: protocol version, key exchange group, cipher, server signature scheme and certificate details.',
      'Three yes/no facts per request: cookies were sent, an Authorization header was sent, a body was present.',
      'Your journey: navigation, clicks, scrolling, named keys and which fields got focus, so it can be replayed. With each click, the label of the element: up to 120 characters of its visible text and accessible name. If a page shows personal data as ordinary text and you click on it, that text is in the journey.',
    ]),
    h('h3', { text: 'What is left out' }),
    list([
      'Request and response bodies, cookie values and header values (apart from a short list of infrastructure headers such as Server and Via).',
      'Typed characters, field values and anything in password fields.',
      'Query strings and fragments, unless you switch on full URLs for one recording.',
      'Other tabs, other windows and Incognito windows.',
    ]),
    h('h3', { text: 'Where it is stored' }),
    h('p', { text: 'On this device only, in the browser’s storage for this extension. Nothing that is recorded is sent anywhere. A file leaves the device only when you export it. There is no telemetry.' }),
    h('h3', { text: 'What Chrome shows' }),
    list([
      'At install, Chrome warns that the extension can “access the page debugger backend” and “read and change all your data on all websites”. That is the wording for the debugger permission, which is the only way to read the TLS result of each connection. The extension uses it on the one tab you record, through a fixed list of commands. It does not intercept, block or rewrite requests.',
      'While a recording runs, the extension places its own recorder script in the recorded tab. A replay repeats your recorded steps in the tab, and only when you start one.',
      'While a recording runs, Chrome shows a banner saying this extension started debugging the browser. Cancel on that banner stops the recording.',
      'Starting a recording reloads the tab with the HTTP cache switched off, so that every connection is observed.',
    ]),
    h('h3', { text: 'Your responsibility' }),
    h('p', { text: 'Recordings and exports show where data travels over weak connections. Treat them as confidential. Only record a site you are entitled to test.' }),
    h('p', { text: 'The extension is provided as it is, without warranty. A result is an observation of what this browser negotiated, not a security assessment, a certification or legal advice.' }),
    h('h3', { text: 'Optional preflight check' }),
    h('p', { text: 'A recording can only show PQ key exchange when this browser and network can negotiate it. Before each recording the extension can open the address below once, in a background tab, and store which key exchange group was negotiated. This is the only network request the extension makes on its own; you can switch it off or change the address here and in Settings.' }),
    field('Run the preflight check before each recording', preflight, { inline: true }),
    field('Check address', endpoint),
    h('hr'),
    field('I have read this, and I will only record sites I am entitled to test.', understood, { inline: true }),
    h('div', { class: 'row' }, confirm)));
  return { destroy() {} };
}

function mountIdle() {
  const state = app.state;
  const fullUrls = h('input', { type: 'checkbox' });
  const excursions = h('input', { type: 'text', placeholder: 'login.example.net, pay.example.org', spellcheck: false });
  const name = h('input', { type: 'text', maxlength: 120 });
  const shelfLife = h('select', {}, SHELF_LIVES.map((life) => h('option', { value: life, text: SHELF_LIFE_LABEL[life] })));
  const error = h('p', { class: 'error', role: 'alert', hidden: true });
  const start = h('button', {
    type: 'button', class: 'primary start',
    onclick: async () => {
      error.hidden = true;
      start.disabled = true;
      try {
        await call('start', {
          tabId: forcedTabId(),
          fullUrls: fullUrls.checked,
          excursionHosts: excursions.value.split(/[\s,;]+/).filter(Boolean),
          name: name.value.trim(),
          shelfLife: shelfLife.value,
        });
      } catch (e) {
        error.hidden = false;
        error.textContent = e.message;
        start.disabled = false;
        if (e.code === 'needs-consent' || e.code === 'locked') loadState();
      }
    },
  }, icon('record'), h('span', { text: 'Start recording this tab' }));

  // After a recording, its result is what the view is about: the steps and the options fold away.
  const after = Boolean(app.lastStoppedId);
  const section = h('section', { class: after ? 'idle idle-again' : 'idle', 'aria-labelledby': 'start-title' });
  // The control strip: the state of the recorder in words, and the one action that changes it.
  append(section,
    h('div', { class: 'control-strip' },
      h('p', { class: 'off-state' }, h('span', { class: 'state-dot', 'aria-hidden': 'true' }), h('span', { text: 'Recording is off. No debugger is attached.' })),
      start),
    error);
  if (state.protection?.locked) {
    const pass = h('input', { type: 'password', autocomplete: 'off' });
    append(section, h('div', { class: 'notice notice-warn block-notice' }, icon('warn'), h('span', { text: 'Stored recordings are protected with a passphrase and locked. Unlock them to record or to open history.' })),
      h('form', { class: 'row', onsubmit: async (e) => { e.preventDefault(); try { await call('protection.unlock', { passphrase: pass.value }); announce('Unlocked.'); await loadState(); } catch (err) { announce(err.message, 'error'); } } },
        field('Passphrase', pass), h('button', { type: 'submit', class: 'primary', text: 'Unlock' })));
  }
  // The steps: open, start, use, stop. After a recording they fold away, so that the
  // result is near the top.
  const steps = h('ol', { class: 'how' },
    h('li', {}, h('strong', { text: 'Open the site' }), ' you want to check in this tab. Its domain becomes the target domain.'),
    h('li', {}, h('strong', { text: 'Start the recording.' }), ' The tab reloads with the cache off, so that every connection is seen.'),
    h('li', {}, h('strong', { text: 'Use the site.' }), ' Only what you open and use while the recording runs is checked. Go through the main pages and do what a visitor does: sign in, search, fill in a form, start a checkout. A page you do not open is not checked.'),
    h('li', {}, h('strong', { text: 'Stop' }), ' when you have been through the parts that matter. Leaving the domain stops the recording too.'));
  const options = h('details', { class: 'section' }, h('summary', { text: 'Options for this recording' }),
    field('Keep full URLs, including query strings', fullUrls, { inline: true, hint: 'Off by default. Query strings can hold tokens and personal data, and they will be stored on this device.' }),
    field('Hosts the tab may visit without stopping', excursions, { hint: 'For sign-in or payment on another domain. Their requests are recorded as third party. Separate with commas; *.example.net matches subdomains.' }),
    field('Name', name),
    field(SHELF_LIFE_QUESTION, shelfLife, { hint: 'It sets the priority of findings about data that leaves the page. You can change it after the recording.' }));
  append(section, after
    ? h('div', { class: 'start-more' },
      h('h2', { class: 'visually-hidden', id: 'start-title', text: 'Record again' }),
      h('details', { class: 'section' }, h('summary', { text: 'How to record a site' }), steps),
      options)
    : h('div', { class: 'start-card' },
      h('h2', { class: 'start-title', id: 'start-title', text: 'Check a site' }),
      h('p', { class: 'start-lede', text: 'Use a site the way a visitor does, and see which servers it reached without post-quantum key exchange.' }),
      h('h3', { class: 'how-title', text: 'How to record a site' }), steps,
      options,
      h('p', { class: 'hint', text: `Until you start a recording, nothing about the pages you visit is stored. Green means “PQ key exchange observed”: the connection used one of ${RULESET.pqAllowlist.groups.map((g) => g.name).join(', ')}. It says nothing about authentication, which is flagged separately.` })));

  // The strip stays on top; after a recording, its result follows at once.
  let results = null;
  main.append(section);
  if (after) {
    results = createResults({ id: app.lastStoppedId, actions, settings: state.settings });
    main.append(h('h2', { class: 'visually-hidden', text: 'Last recording' }), results.el);
    results.refresh();
  }
  return {
    destroy() { results?.destroy(); },
    onPush(message) { if (message.type === 'labels' || message.type === 'state') results?.refresh(); },
  };
}

// How often the live count is read out at most. The number on screen follows every
// change; a screen reader hears it only now and then, so it is not interrupted all the time.
const LIVE_ANNOUNCE_MS = 20_000;

function mountLive(active) {
  const replayEl = h('section', { class: 'replay', hidden: true, 'aria-live': 'polite', 'aria-label': 'Replay' });
  const results = createResults({ id: active.id, actions, settings: app.state.settings, detailsLabel: 'Live details' });
  // While it runs, the recording shows one thing: how many endpoints it has found. A
  // recording covers only what is opened and used, so the card says what to do.
  const count = h('span', { class: 'live-num', text: '0' });
  const countWord = h('span', { class: 'live-unit', text: 'endpoints detected' });
  const pagesEl = h('dd', { text: '0' });
  const requestsEl = h('dd', { text: '0' });
  const elapsedEl = h('dd', { class: 'elapsed' });
  const newestEl = h('p', { class: 'live-newest', hidden: true });
  const card = h('section', { class: 'live-card', 'aria-labelledby': 'live-title' },
    h('p', { class: 'live-eyebrow' }, h('span', { class: 'live-dot', 'aria-hidden': 'true' }), h('span', { text: 'Analysing' })),
    h('h2', { class: 'live-title', id: 'live-title', text: active.targetDomain }),
    h('p', { class: 'live-count' }, count, countWord),
    h('dl', { class: 'live-stats' },
      h('div', {}, h('dt', { text: 'Pages' }), pagesEl),
      h('div', {}, h('dt', { text: 'Requests' }), requestsEl),
      h('div', {}, h('dt', { text: 'Elapsed' }), elapsedEl)),
    newestEl,
    h('p', { class: 'live-help', text: `Use ${active.targetDomain} as a visitor does: open the main pages, sign in, search, fill in a form, start a checkout. Only what you open is checked. Stop when new pages no longer add endpoints.` }),
    h('div', { class: 'row' }, h('button', { type: 'button', class: 'primary live-stop', text: 'Stop recording', onclick: stop })));
  const tick = () => { elapsedEl.textContent = formatDuration(Date.now() - active.startedAtMs); };
  tick();
  const timer = setInterval(tick, 1000);

  const seen = new Set();
  let newest = [];
  let spoken = 0;
  let spokenAt = Date.now();
  const renderProgress = () => {
    const view = results.view;
    if (!view) return;
    const fresh = view.summary.endpoints.filter((e) => !seen.has(e.key));
    for (const e of fresh) seen.add(e.key);
    if (fresh.length && seen.size > fresh.length) newest = fresh.map((e) => e.host);
    count.textContent = String(seen.size);
    countWord.textContent = seen.size === 1 ? 'endpoint detected' : 'endpoints detected';
    pagesEl.textContent = String(view.coverage?.pages ?? 0);
    requestsEl.textContent = String(view.summary.counts?.requests?.total ?? view.summary.counts?.resources?.total ?? 0);
    newestEl.hidden = !newest.length;
    newestEl.textContent = newest.length ? `Newest: ${newest.slice(0, 3).join(', ')}${newest.length > 3 ? ` and ${newest.length - 3} more` : ''}` : '';
    if (seen.size !== spoken && Date.now() - spokenAt >= LIVE_ANNOUNCE_MS) {
      spoken = seen.size;
      spokenAt = Date.now();
      announce(`${plural(seen.size, 'endpoint')} detected so far.`);
    }
  };
  append(main, card, replayEl, results.el);

  const renderReplay = () => {
    const replay = results.view?.replay;
    replayEl.hidden = !replay;
    if (!replay) return;
    clear(replayEl);
    const c = replay.counts ?? {};
    const labels = { run: 'Run this step', skip: 'Skip this step', continue: 'Continue, I did it by hand', retry: 'Try again', abort: 'Stop the replay' };
    const done = replay.state === 'finished' || replay.state === 'aborted';
    const headline = {
      starting: 'Replay is starting…', running: 'Replay is running', confirm: 'Replay is waiting for your confirmation',
      input: 'Replay is waiting for you to type', missing: 'Replay could not find an element', manual: 'Replay is waiting for you',
      finished: 'Replay finished', aborted: 'Replay stopped',
    }[replay.state] ?? `Replay: ${replay.state}`;
    append(replayEl,
      h('h2', { text: headline }),
      h('p', { text: `Step ${Math.min(replay.index + 1, replay.total)} of ${replay.total} · ${c.completed ?? 0} completed, ${c.skipped ?? 0} skipped, ${c.manual ?? 0} by hand` }),
      replay.current ? h('p', { class: 'step-now' }, h('strong', { text: replay.current.description })) : null,
      replay.current?.reason ? h('p', { text: replay.current.reason }) : null,
      replay.error ? h('p', { class: 'error', text: replay.error }) : null,
      replay.current?.actions?.length ? h('div', { class: 'row' }, replay.current.actions.map((a) => h('button', {
        type: 'button', class: a === 'run' || a === 'continue' ? 'primary' : a === 'abort' ? 'danger' : '', text: labels[a] ?? a,
        onclick: () => call('replay.decide', { action: a }).catch((e) => announce(e.message, 'error')),
      }))) : null,
      done ? h('p', { text: 'The recording is still running, so you can keep browsing. Stop it when you are done; the fidelity report is stored with it.' }) : null);
  };

  const update = async () => { await results.refresh(); renderProgress(); renderReplay(); };
  update();
  return {
    destroy() { clearInterval(timer); results.destroy(); },
    onPush(message) {
      if ((message.type === 'live' || message.type === 'replay') && message.id === active.id) update();
      if (message.type === 'labels' || message.type === 'state') update();
    },
  };
}

// ---- replay (REP-05, REP-07, REP-08) ---------------------------------------------------------------

async function startReplay(id, meta) {
  let plan;
  try { plan = await call('replay.plan', { id }); } catch (error) { announce(error.message, 'error'); return; }
  if (plan.busy) { announce('Stop the running recording before you start a replay.', 'error'); return; }
  if (!plan.ok) {
    await confirmAction('This journey cannot be replayed', plan.reason, 'Close');
    return;
  }
  const s = plan.journey.stats;
  const ok = await confirmAction('Replay this journey?',
    `The tab in front will be driven through ${plural(s.steps, 'recorded step')} on ${meta.targetDomain}, as a new recording. `
    + `It pauses at each of the ${plural(s.inputs, 'input step')} so you can type, and asks before each of the ${plural(s.risky, 'step')} that may submit a form or match a risk pattern. `
    + 'The replay never leaves the target domain and holds no typed data.',
    'Start replay');
  if (!ok) return;
  try {
    await call('replay.start', { id, tabId: forcedTabId(), confirmed: true });
    selectTab('record');
  } catch (error) { announce(error.message, 'error'); }
}

// ---- state --------------------------------------------------------------------------------------

async function loadState() {
  try {
    app.state = await call('state');
  } catch (error) {
    clear(main).append(h('p', { class: 'error', role: 'alert', text: error.message }));
    return;
  }
  renderBar();
  mount();
}

let lastActiveId = null;
subscribe(async (message) => {
  if (message.type === 'stopped') {
    app.lastStoppedId = message.id;
    announce(`Recording stopped: ${message.reason}.${message.detail ? ` ${message.detail}` : ''}`, message.reason === 'user' ? 'info' : 'error');
  }
  if (message.type === 'state') {
    const before = lastActiveId;
    try { app.state = await call('state'); } catch { return; }
    lastActiveId = app.state.active?.id ?? null;
    renderBar();
    // Remount only when the recording started or stopped, so an open view keeps its place.
    if (before !== lastActiveId || !app.current) mount();
    else app.current?.onPush?.(message);
    return;
  }
  app.current?.onPush?.(message);
});

await loadState();
lastActiveId = app.state?.active?.id ?? null;
