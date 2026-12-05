// Integrity observer (improvement brief, work package 2). This module only holds text:
// the function below is never called in the extension or in the gate runner. Its source
// is installed through the debugger in an isolated world of the observed page, for the
// duration of a recording and no longer.
//
// The DevTools Protocol does not say whether a script or a stylesheet was loaded with
// Subresource Integrity, so the page has to be asked. The observer reports, for each
// <script src> and <link rel="stylesheet" href>, three things and nothing else: the kind
// of element, its address without query string and fragment, and whether it carries an
// integrity attribute with a hash the browser checks. It never reports the hash, the
// content of an element or any other attribute. Elements the parser inserts and elements
// a script inserts later are seen alike.

export const OBSERVER_GLOBAL = '__sccIntegrity';
/** World and binding the gate runner installs the observer with. The extension uses those of its journey recorder. */
export const OBSERVER_WORLD = 'schrodingers-cop-observer';
export const OBSERVER_BINDING = '__schrodingersCopFacts';

/* eslint-disable no-restricted-globals */
function integrityObserver(BINDING, GLOBAL) {
  if (globalThis[GLOBAL]) return;
  let alive = true;
  let queue = [];
  let timer = 0;
  let observer = null;
  const reported = new WeakMap();

  const stop = () => {
    alive = false;
    observer?.disconnect();
    clearTimeout(timer);
    queue = [];
    try { removeEventListener('pagehide', flush, true); } catch { /* no window left */ }
  };
  Object.defineProperty(globalThis, GLOBAL, { value: { stop } });

  // Declared as a function so that stop() above can name it.
  function flush() {
    timer = 0;
    if (!alive || !queue.length) return;
    const items = queue;
    queue = [];
    try {
      const fn = globalThis[BINDING];
      if (typeof fn === 'function') fn(JSON.stringify({ kind: 'integrity', items }));
    } catch {
      stop();
    }
  }

  // A hash the browser checks starts with one of the three algorithms it knows.
  const hasHash = (value) => String(value ?? '').split(' ').some((part) => {
    const p = part.trim().toLowerCase();
    return p.startsWith('sha256-') || p.startsWith('sha384-') || p.startsWith('sha512-');
  });

  const schedule = () => {
    if (queue.length >= 40) flush();
    else if (!timer) timer = setTimeout(flush, 80);
  };

  // A policy a <meta http-equiv> element declares (work package 6), with the address of
  // its document without query string. The background keeps only the parsed policy.
  const noteMeta = (el) => {
    if (String(el.getAttribute('http-equiv') ?? '').trim().toLowerCase() !== 'content-security-policy') return;
    const text = String(el.getAttribute('content') ?? '').slice(0, 4096);
    const doc = String(location.href).split('#')[0].split('?')[0].slice(0, 2048);
    if (!text || (!doc.startsWith('http://') && !doc.startsWith('https://'))) return;
    const key = `m${text}`;
    if (reported.get(el) === key) return;
    reported.set(el, key);
    queue.push(['m', doc, text]);
    schedule();
  };

  const note = (el) => {
    if (!alive || !el || el.nodeType !== 1) return;
    const tag = el.localName;
    if (tag === 'meta') { noteMeta(el); return; }
    let address = '';
    if (tag === 'script') address = el.src || '';
    else if (tag === 'link' && String(el.rel ?? '').toLowerCase().split(' ').includes('stylesheet')) address = el.href || '';
    else return;
    if (!address.startsWith('http://') && !address.startsWith('https://')) return;
    let end = address.length;
    for (const mark of ['?', '#']) {
      const at = address.indexOf(mark);
      if (at !== -1 && at < end) end = at;
    }
    const url = address.slice(0, Math.min(end, 2048));
    const pinned = hasHash(el.getAttribute('integrity'));
    const key = `${pinned ? 1 : 0}${url}`;
    if (reported.get(el) === key) return;
    reported.set(el, key);
    queue.push([tag === 'script' ? 's' : 'l', url, pinned ? 1 : 0]);
    schedule();
  };

  const scan = (node) => {
    if (!node || node.nodeType !== 1) return;
    if (node.localName === 'script' || node.localName === 'link' || node.localName === 'meta') { note(node); return; }
    if (!node.firstElementChild) return;
    for (const el of node.querySelectorAll('script[src],link[href],meta[http-equiv]')) note(el);
  };

  try {
    observer = new MutationObserver((records) => {
      for (const record of records) {
        if (record.type === 'attributes') note(record.target);
        else for (const node of record.addedNodes) scan(node);
      }
    });
    observer.observe(document, { childList: true, subtree: true, attributes: true, attributeFilter: ['src', 'href', 'integrity', 'rel', 'content', 'http-equiv'] });
    scan(document.documentElement);
    // What is still waiting goes out before the document is left.
    addEventListener('pagehide', flush, true);
  } catch {
    stop();
  }
}
/* eslint-enable no-restricted-globals */

/** Source of the observer. `bindingName` is the binding it reports through. */
export function integrityObserverSource(bindingName) {
  return `(${integrityObserver.toString()})(${JSON.stringify(bindingName)}, ${JSON.stringify(OBSERVER_GLOBAL)});`;
}

/** Source of the one-liner that tells the observer to disconnect and remove its listener. */
export function integrityObserverStopSource() {
  return `globalThis[${JSON.stringify(OBSERVER_GLOBAL)}]?.stop();`;
}

const MAX_ITEMS_PER_MESSAGE = 200;
const MAX_PAYLOAD_LENGTH = 200_000;

/** Read the text of one binding call as the observer sends it. Anything else gives an empty list. */
export function readIntegrityPayload(text) {
  let payload;
  try { payload = JSON.parse(String(text ?? '').slice(0, MAX_PAYLOAD_LENGTH)); } catch { return []; }
  return readIntegrityMessage(payload);
}

/**
 * Read a message of the observer. The page can reach nothing in the isolated world, but
 * the text still crossed a process boundary: it is checked field by field.
 * @param {object} payload parsed JSON of one binding call
 * @returns {Array<{element: 'script'|'stylesheet', url: string, pinned: boolean}>}
 */
export function readIntegrityMessage(payload) {
  if (!payload || payload.kind !== 'integrity' || !Array.isArray(payload.items)) return [];
  const out = [];
  for (const item of payload.items.slice(0, MAX_ITEMS_PER_MESSAGE)) {
    if (!Array.isArray(item) || item.length < 3) continue;
    const [tag, url, pinned] = item;
    if ((tag !== 's' && tag !== 'l' && tag !== 'm') || typeof url !== 'string' || !url || url.length > 2048) continue;
    if (!url.startsWith('http://') && !url.startsWith('https://')) continue;
    if (tag === 'm') {
      // The policy text of a <meta http-equiv> element: parsed and sanitised in the background, never kept as text.
      if (typeof pinned === 'string' && pinned && pinned.length <= 4096) out.push({ element: 'csp-meta', url, text: pinned });
      continue;
    }
    out.push({ element: tag === 's' ? 'script' : 'stylesheet', url, pinned: pinned === 1 || pinned === true });
  }
  return out;
}
