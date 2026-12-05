// Journey model: the ordered steps a user performed during a recording (section 6.3).
//
// Steps are stored in the shape of a Chrome DevTools Recorder user flow (REP-10),
// with one extra `scc` object per step for what Recorder has no field for.
// No step ever holds typed characters or input values (REP-04): a `change` step
// records that input happened and where, and its `value` is always empty.

import { clamp, isoWithOffset, parseUrl, redactUrl, normaliseUrl } from './util.js';
import { isWithinDomain } from './psl.js';

export const STEP_TYPES = Object.freeze(['setViewport', 'navigate', 'click', 'doubleClick', 'scroll', 'keyDown', 'change', 'customStep']);
export const FOCUS_STEP = 'scc.focus';

/** Keys that are recorded by name. Every other key press is recorded as input only. */
export const NAMED_KEYS = Object.freeze({
  Enter: { code: 'Enter', keyCode: 13, text: '\r' },
  Tab: { code: 'Tab', keyCode: 9 },
  Escape: { code: 'Escape', keyCode: 27 },
  ArrowUp: { code: 'ArrowUp', keyCode: 38 },
  ArrowDown: { code: 'ArrowDown', keyCode: 40 },
  ArrowLeft: { code: 'ArrowLeft', keyCode: 37 },
  ArrowRight: { code: 'ArrowRight', keyCode: 39 },
  PageUp: { code: 'PageUp', keyCode: 33 },
  PageDown: { code: 'PageDown', keyCode: 34 },
  Home: { code: 'Home', keyCode: 36 },
  End: { code: 'End', keyCode: 35 },
});

export const DEFAULT_RISK_PATTERNS = Object.freeze(['delete', 'remove', 'pay now', 'place order', 'purchase', 'buy now', 'transfer', 'unsubscribe', 'cancel subscription']);

const SELECTOR_MAX = 400;
const MAX_SELECTORS = 6;

function num(value, min, max, fallback = 0) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

function cleanSelectors(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (const entry of raw) {
    const parts = (Array.isArray(entry) ? entry : [entry]).filter((p) => typeof p === 'string' && p).slice(0, 4).map((p) => clamp(p, SELECTOR_MAX));
    if (parts.length) out.push(parts);
    if (out.length >= MAX_SELECTORS) break;
  }
  return out;
}

/**
 * Validate and bound a step reported by the page recorder. The recorder runs in an
 * isolated world, yet its output is still treated as untrusted (SEC-06).
 * @returns {object|null} a clean step, or null when the payload is not a step
 */
export function sanitiseStep(raw, { seq, startedAt, now = Date.now() } = {}) {
  if (!raw || typeof raw !== 'object' || !STEP_TYPES.includes(raw.type)) return null;
  const whenMs = num(raw.ts, 0, 8.64e15, now) || now;
  const step = { type: raw.type, target: 'main' };
  const meta = {
    seq: seq ?? 0,
    at: isoWithOffset(whenMs),
    t: Math.max(0, Math.round(whenMs - (startedAt ?? whenMs))),
  };
  if (raw.pointer) meta.pointer = { x: Math.round(num(raw.pointer.x, -1e5, 1e5)), y: Math.round(num(raw.pointer.y, -1e5, 1e5)) };
  if (raw.viewport) meta.viewport = { w: Math.round(num(raw.viewport.w, 0, 1e5)), h: Math.round(num(raw.viewport.h, 0, 1e5)) };
  if (raw.scroll) meta.scroll = { x: Math.round(num(raw.scroll.x, -1e7, 1e7)), y: Math.round(num(raw.scroll.y, -1e7, 1e7)) };
  if (raw.element && typeof raw.element === 'object') {
    meta.element = {
      tag: clamp(raw.element.tag ?? '', 24).toLowerCase(),
      role: clamp(raw.element.role ?? '', 32),
      name: clamp(raw.element.name ?? '', 120),
      text: clamp(raw.element.text ?? '', 120),
      inputType: clamp(raw.element.inputType ?? '', 24).toLowerCase(),
      inForm: Boolean(raw.element.inForm),
    };
  }
  if (raw.submit) meta.submit = true;
  if (raw.frameUrl) meta.frameUrl = redactUrl(String(raw.frameUrl));

  switch (raw.type) {
    case 'setViewport':
      step.width = Math.round(num(raw.width, 0, 1e5));
      step.height = Math.round(num(raw.height, 0, 1e5));
      step.deviceScaleFactor = num(raw.deviceScaleFactor, 0.1, 10, 1);
      step.isMobile = Boolean(raw.isMobile);
      step.hasTouch = Boolean(raw.hasTouch);
      step.isLandscape = step.width >= step.height;
      break;
    case 'navigate':
      if (typeof raw.url !== 'string' || !/^https?:/i.test(raw.url)) return null;
      step.url = clamp(raw.url, 4096);
      break;
    case 'click':
    case 'doubleClick':
      step.selectors = cleanSelectors(raw.selectors);
      step.offsetX = num(raw.offsetX, -1e5, 1e5);
      step.offsetY = num(raw.offsetY, -1e5, 1e5);
      if (raw.button === 'secondary' || raw.button === 'auxiliary') step.button = raw.button;
      break;
    case 'scroll':
      step.x = Math.round(num(raw.x, -1e7, 1e7));
      step.y = Math.round(num(raw.y, -1e7, 1e7));
      break;
    case 'keyDown':
      if (!Object.hasOwn(NAMED_KEYS, raw.key)) return null;
      step.key = raw.key;
      step.selectors = cleanSelectors(raw.selectors);
      break;
    case 'change':
      step.selectors = cleanSelectors(raw.selectors);
      step.value = '';
      meta.input = true;
      meta.inputKind = clamp(raw.inputKind ?? meta.element?.inputType ?? 'text', 24).toLowerCase();
      break;
    case 'customStep':
      if (raw.name !== FOCUS_STEP) return null;
      step.name = FOCUS_STEP;
      step.parameters = { selectors: cleanSelectors(raw.selectors) };
      break;
    default:
      return null;
  }
  step.scc = meta;
  return step;
}

export function stepSelectors(step) {
  return step.type === 'customStep' ? (step.parameters?.selectors ?? []) : (step.selectors ?? []);
}

/** Split recorded selectors into the kinds a replayer can use (REP-02). */
export function selectorCandidates(step) {
  const out = [];
  for (const entry of stepSelectors(step)) {
    const s = entry[entry.length - 1];
    if (entry.length !== 1) continue; // nested (shadow) paths are not replayed in version 1
    if (s.startsWith('aria/')) {
      const m = /^aria\/(.*?)(?:\[role="([^"]+)"\])?$/s.exec(s);
      if (m) out.push({ kind: 'role', name: m[1], role: m[2] ?? null });
    } else if (s.startsWith('text/')) {
      out.push({ kind: 'text', text: s.slice(5) });
    } else if (s.startsWith('xpath/')) {
      out.push({ kind: 'xpath', xpath: s.slice(6) });
    } else if (!s.startsWith('pierce/')) {
      out.push({ kind: 'css', selector: s });
    }
  }
  return out;
}

function primarySelector(step) {
  const c = selectorCandidates(step);
  const role = c.find((x) => x.kind === 'role' && x.name);
  if (role) return `${role.role ?? 'element'} “${role.name}”`;
  const text = c.find((x) => x.kind === 'text');
  if (text) return `“${text.text}”`;
  const css = c.find((x) => x.kind === 'css');
  if (css) return css.selector;
  return step.scc?.element?.tag ? `<${step.scc.element.tag}>` : 'element';
}

/** Short human description of a step. Never contains typed data, because none is stored. */
export function describeStep(step, { redact = false } = {}) {
  const where = step.scc?.frameUrl ? ` (in frame ${parseUrl(step.scc.frameUrl)?.host ?? 'child'})` : '';
  switch (step.type) {
    case 'setViewport': return `Viewport ${step.width}×${step.height}`;
    case 'navigate': return `Navigate to ${redact ? redactUrl(step.url) : step.url}`;
    case 'click': return `Click ${primarySelector(step)}${where}`;
    case 'doubleClick': return `Double-click ${primarySelector(step)}${where}`;
    case 'scroll': return `Scroll to ${step.x}, ${step.y}`;
    case 'keyDown': return `Press ${step.key}${stepSelectors(step).length ? ` in ${primarySelector(step)}` : ''}${where}`;
    case 'change': return `Input in ${primarySelector(step)}${step.scc?.inputKind ? ` (${step.scc.inputKind})` : ''}${where}`;
    case 'customStep': return `Focus ${primarySelector(step)}${where}`;
    default: return step.type;
  }
}

function compilePattern(pattern) {
  const p = String(pattern ?? '').trim();
  if (!p) return null;
  const m = /^\/(.+)\/([a-z]*)$/.exec(p);
  if (m) {
    try { return new RegExp(m[1], m[2].includes('i') ? m[2] : `${m[2]}i`); } catch { return null; }
  }
  return new RegExp(p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i');
}

/**
 * Side-effect risk of a step (REP-08): it submits a form, or a user-defined pattern
 * matches what the step acts on.
 * @returns {{risk: boolean, reasons: string[]}}
 */
export function stepRisk(step, patterns = DEFAULT_RISK_PATTERNS) {
  const reasons = [];
  if (step.scc?.submit) reasons.push('submits a form');
  if (step.type === 'click' || step.type === 'doubleClick' || step.type === 'keyDown' || step.type === 'navigate') {
    const haystack = [
      ...stepSelectors(step).flat(),
      step.scc?.element?.name ?? '',
      step.scc?.element?.text ?? '',
      step.type === 'navigate' ? (parseUrl(step.url)?.pathname ?? '') : '',
    ].join('\n');
    for (const pattern of patterns ?? []) {
      const re = compilePattern(pattern);
      if (re && re.test(haystack)) reasons.push(`matches risk pattern “${clamp(pattern, 60)}”`);
    }
  }
  return { risk: reasons.length > 0, reasons };
}

export function isInputStep(step) {
  return step.type === 'change';
}

/**
 * Assign a stable placeholder name to every input step (PW-03).
 * @returns {Map<number, string>} step seq -> placeholder name
 */
export function inputPlaceholders(steps) {
  const names = new Map();
  const used = new Set();
  let n = 0;
  for (const step of steps) {
    if (!isInputStep(step)) continue;
    n += 1;
    const label = step.scc?.element?.name || step.scc?.inputKind || 'input';
    const slug = label.normalize('NFKD').replace(/[^\x20-\x7e]/g, '').toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 24) || 'INPUT';
    let name = `SCC_INPUT_${n}_${slug}`;
    while (used.has(name)) name += '_X';
    used.add(name);
    names.set(step.scc?.seq ?? n, name);
  }
  return names;
}

/**
 * The journey as a Chrome DevTools Recorder user flow.
 * Input steps carry their placeholder name as value, never data.
 */
export function toRecorderFlow(title, steps, { redactUrls = true, includeRisk = true, riskPatterns = DEFAULT_RISK_PATTERNS } = {}) {
  const placeholders = inputPlaceholders(steps);
  const out = [];
  for (const step of steps) {
    if (!includeRisk && stepRisk(step, riskPatterns).risk) continue;
    const { scc, ...rest } = step;
    const copy = JSON.parse(JSON.stringify(rest));
    if (copy.type === 'navigate' && redactUrls) copy.url = redactUrl(copy.url);
    if (copy.assertedEvents) {
      copy.assertedEvents = copy.assertedEvents.map((e) => ({ ...e, url: redactUrls && e.url ? redactUrl(e.url) : e.url }));
    }
    if (copy.type === 'change') copy.value = `{{${placeholders.get(scc?.seq)}}}`;
    out.push(copy);
    if (copy.type === 'keyDown') out.push({ type: 'keyUp', key: copy.key, target: copy.target });
  }
  return { title: clamp(title, 200), steps: out };
}

/** Comparable signature of a step; noise such as scrolling and focus is left out. */
function signature(step, foldHashes) {
  switch (step.type) {
    case 'navigate': {
      const u = parseUrl(normaliseUrl(step.url, { foldHashes }));
      return `navigate ${u ? u.pathname : step.url}`;
    }
    case 'click':
    case 'doubleClick':
      return `${step.type} ${primarySelector(step)}`;
    case 'change':
      return `input ${primarySelector(step)}`;
    case 'keyDown':
      return `key ${step.key}`;
    default:
      return null;
  }
}

/**
 * Compare two journeys so a different click path is not read as a site change (CMP-06).
 * @returns {{same: boolean, countA: number, countB: number, differences: Array<{op: string, index: number, step: string}>}}
 */
export function compareJourneys(stepsA, stepsB, { foldHashes = true } = {}) {
  const a = stepsA.map((s) => signature(s, foldHashes)).filter(Boolean).slice(0, 1500);
  const b = stepsB.map((s) => signature(s, foldHashes)).filter(Boolean).slice(0, 1500);
  // Longest common subsequence, then read the edit script back.
  const rows = a.length + 1;
  const cols = b.length + 1;
  const table = new Uint16Array(rows * cols);
  for (let i = a.length - 1; i >= 0; i--) {
    for (let j = b.length - 1; j >= 0; j--) {
      table[i * cols + j] = a[i] === b[j]
        ? table[(i + 1) * cols + j + 1] + 1
        : Math.max(table[(i + 1) * cols + j], table[i * cols + j + 1]);
    }
  }
  const differences = [];
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) { i += 1; j += 1; } else if (table[(i + 1) * cols + j] >= table[i * cols + j + 1]) {
      differences.push({ op: 'only-in-first', index: i, step: a[i] });
      i += 1;
    } else {
      differences.push({ op: 'only-in-second', index: j, step: b[j] });
      j += 1;
    }
  }
  for (; i < a.length; i++) differences.push({ op: 'only-in-first', index: i, step: a[i] });
  for (; j < b.length; j++) differences.push({ op: 'only-in-second', index: j, step: b[j] });
  return { same: differences.length === 0, countA: a.length, countB: b.length, differences: differences.slice(0, 200) };
}

/**
 * Check that a journey may be replayed on a target domain (REP-09).
 * @returns {{ok: boolean, reason?: string, startUrl?: string}}
 */
export function replayPreflight(steps, targetDomain) {
  const first = steps.find((s) => s.type === 'navigate');
  if (!first) return { ok: false, reason: 'The journey has no navigation step to start from.' };
  for (const step of steps) {
    if (step.type !== 'navigate') continue;
    const u = parseUrl(step.url);
    if (!u || !/^https?:$/.test(u.protocol)) return { ok: false, reason: 'The journey contains a navigation that is not http or https.' };
    if (!isWithinDomain(u.hostname, targetDomain)) {
      return { ok: false, reason: `The journey navigates to ${u.hostname}, which is outside the target domain ${targetDomain}. Replay is refused.` };
    }
  }
  return { ok: true, startUrl: first.url };
}

/** Counts for the export preview and the script header (PW-08). */
/**
 * How many different pages of the target domain the tab showed: documents it loaded, and
 * views a single-page application put under an address of their own. Addresses are
 * compared without query string and fragment.
 *
 * @param {{type: string, url?: string}[]} events the event log of a recording
 */
export function pagesOpened(events = []) {
  const pages = new Set();
  for (const e of events) {
    if ((e.type === 'navigation' || e.type === 'view') && e.url) pages.add(redactUrl(e.url));
  }
  return pages.size;
}

export function journeyStats(steps, riskPatterns = DEFAULT_RISK_PATTERNS) {
  let inputs = 0;
  let risky = 0;
  let framed = 0;
  for (const step of steps) {
    if (isInputStep(step)) inputs += 1;
    if (stepRisk(step, riskPatterns).risk) risky += 1;
    if (step.scc?.frameUrl) framed += 1;
  }
  return { steps: steps.length, inputs, risky, framed };
}
