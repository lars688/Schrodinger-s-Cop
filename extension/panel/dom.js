// DOM helpers for the panel. Every string that comes from a page, a recording or an
// imported file reaches the document as a text node, never as markup (SEC-06).

const SVG_NS = 'http://www.w3.org/2000/svg';

/**
 * Create an element. Props: class, text, dataset, on<event> handlers, DOM properties
 * such as value/checked/disabled, and anything else as an attribute.
 */
export function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props ?? {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === 'class') el.className = value;
    else if (key === 'text') el.textContent = String(value);
    else if (key === 'dataset') Object.assign(el.dataset, value);
    else if (key.startsWith('on') && typeof value === 'function') el.addEventListener(key.slice(2), value);
    else if (PROPERTIES.has(key)) el[key] = value;
    else el.setAttribute(key, value === true ? '' : String(value));
  }
  append(el, children);
  return el;
}

const PROPERTIES = new Set(['value', 'checked', 'disabled', 'hidden', 'selected', 'open', 'readOnly', 'required', 'multiple', 'htmlFor', 'id', 'type', 'name', 'placeholder', 'rows', 'min', 'max', 'step', 'title', 'tabIndex', 'accept', 'autocomplete', 'spellcheck']);

export function append(parent, ...children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false || child === '') continue;
    parent.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return parent;
}

export function clear(el) {
  el.replaceChildren();
  return el;
}

const ICONS = {
  // 16×16, drawn with currentColor.
  red: ['M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13Z', 'M5.4 5.4l5.2 5.2M10.6 5.4l-5.2 5.2'],
  green: ['M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13Z', 'M4.8 8.3l2.2 2.2 4.2-4.6'],
  unknown: ['M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13Z', 'M6.2 6.3a1.9 1.9 0 1 1 2.7 1.7c-.6.3-.9.7-.9 1.4', 'M8 11.6v.2'],
  incomplete: ['M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13Z', 'M4.6 8h6.8'],
  excluded: ['M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13Z'],
  // States beyond the three colours. Each has a shape of its own (UI-06).
  inconsistent: ['M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13Z', 'M5 6.5h6', 'M5 9.5h6', 'M9.8 4.4 6.2 11.6'],
  intercepted: ['M8 1.4 14.6 8 8 14.6 1.4 8Z', 'M8 5v3.6', 'M8 10.9v.2'],
  'not-observed': ['M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13Z', 'M5 8h.2', 'M8 8h.2', 'M11 8h.2'],
  warn: ['M8 1.8 14.6 13.6H1.4L8 1.8Z', 'M8 6.2v3.6', 'M8 11.6v.2'],
  // An open padlock: a red endpoint that is unprotected today. Not a state: red keeps its own shapes.
  unprotected: ['M3 7.5h10V14H3Z', 'M5.2 7.5V4.9a2.8 2.8 0 0 1 5.5-.7'],
  info: ['M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13Z', 'M8 7.2v4', 'M8 4.8v.2'],
  chevron: ['M5.5 3.5 10.5 8l-5 4.5'],
  download: ['M8 2v8.2', 'M4.6 7 8 10.4 11.4 7', 'M2.5 12.2v1.3h11v-1.3'],
  arrow: ['M3 8h9.5', 'M8.8 4.3 12.5 8l-3.7 3.7'],
  shield: ['M8 1.6 13.2 3.5v4.1c0 3.2-2.2 5.6-5.2 6.8-3-1.2-5.2-3.6-5.2-6.8V3.5Z'],
  pulse: ['M1.5 8h3l1.6-3.6 3 7.2L10.7 8h3.8'],
  record: ['M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13Z', 'M8 5.4a2.6 2.6 0 1 0 0 5.2 2.6 2.6 0 0 0 0-5.2Z'],
  stop: ['M4.5 4.5h7v7h-7Z'],
};

/** The paths of an icon, for a drawing that places icons itself. */
export function iconPaths(name) {
  return ICONS[name] ?? ICONS.info;
}

/**
 * An SVG element. Everything is an attribute; how it looks comes from its class, since
 * the pages allow no inline style.
 */
export function s(tag, attrs, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs ?? {})) {
    if (value === null || value === undefined || value === false) continue;
    el.setAttribute(key, String(value));
  }
  for (const child of children.flat(Infinity)) if (child) el.append(child);
  return el;
}

/** A decorative icon; the text next to it always says the same thing. */
export function icon(name) {
  return s('svg', { viewBox: '0 0 16 16', class: `icon icon-${name}`, 'aria-hidden': 'true', focusable: 'false' }, iconPaths(name).map((d) => s('path', { d })));
}

let idCounter = 0;
export function uid(prefix = 'id') {
  idCounter += 1;
  return `${prefix}-${idCounter}`;
}

/** A labelled form control. */
export function field(label, control, { hint = null, inline = false } = {}) {
  const id = control.id || uid('f');
  control.id = id;
  const hintEl = hint ? h('span', { class: 'hint', id: `${id}-hint`, text: hint }) : null;
  if (hintEl) control.setAttribute('aria-describedby', hintEl.id);
  if (inline) return h('div', { class: 'field field-inline' }, control, h('label', { htmlFor: id, text: label }), hintEl);
  return h('div', { class: 'field' }, h('label', { htmlFor: id, text: label }), control, hintEl);
}

/** A modal question. Resolves with the value of the chosen button, or null. */
export function ask({ title, body = [], actions = [{ value: 'ok', label: 'OK', primary: true }], cancelLabel = 'Cancel' }) {
  return new Promise((resolve) => {
    const dialog = h('dialog', { class: 'dialog', 'aria-labelledby': 'dialog-title' });
    let result = null;
    const buttons = [
      ...actions.map((a) => h('button', {
        type: 'button', class: a.primary ? 'primary' : a.danger ? 'danger' : '', text: a.label,
        onclick: () => { result = typeof a.collect === 'function' ? a.collect() : a.value; dialog.close(); },
      })),
      cancelLabel ? h('button', { type: 'button', text: cancelLabel, onclick: () => dialog.close() }) : null,
    ];
    append(dialog, h('h2', { id: 'dialog-title', text: title }), h('div', { class: 'dialog-body' }, body), h('div', { class: 'dialog-actions' }, buttons));
    dialog.addEventListener('close', () => { dialog.remove(); resolve(result); });
    document.body.append(dialog);
    dialog.showModal();
  });
}

export async function confirmAction(title, text, okLabel, { danger = false } = {}) {
  return Boolean(await ask({ title, body: [h('p', { text })], actions: [{ value: true, label: okLabel, primary: !danger, danger }] }));
}

/** Status line that screen readers announce. */
export function announce(text, kind = 'info') {
  const region = document.getElementById('status');
  if (!region) return;
  region.className = `status status-${kind}`;
  region.textContent = text;
  clearTimeout(announce.timer);
  if (text) announce.timer = setTimeout(() => { region.textContent = ''; region.className = 'status'; }, kind === 'error' ? 12_000 : 6000);
}
