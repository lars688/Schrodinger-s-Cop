// Journey recorder (section 6.3). This module only holds text: the function below is
// never called in the extension. Its source is installed through the debugger in an
// isolated world of the recorded tab, for the duration of a recording and no longer
// (LC-01). It reports steps through one binding and reads nothing a user typed:
// no input values, no key characters, no password fields, and no text of an element
// that can be edited in place or that holds one (REP-04).

import { integrityObserverSource, integrityObserverStopSource } from '../core/page-observer.js';

export const RECORDER_WORLD = 'schrodingers-cop-journey';
export const RECORDER_BINDING = '__schrodingersCopStep';

/* eslint-disable no-restricted-globals */
function recorder(BINDING, TRACE) {
  if (globalThis.__sccRecorder) return;
  const listeners = [];
  let alive = true;

  const stop = () => {
    if (!alive) return;
    alive = false;
    for (const [target, type, fn] of listeners) target.removeEventListener(type, fn, true);
    listeners.length = 0;
    clearTimeout(scrollTimer);
    clearTimeout(focusTimer);
    clearTimeout(resizeTimer);
    clearInterval(traceTimer);
  };
  const emit = (payload) => {
    if (!alive) return;
    try {
      const fn = globalThis[BINDING];
      if (typeof fn !== 'function') return;
      fn(JSON.stringify(payload));
    } catch {
      stop();
    }
  };
  Object.defineProperty(globalThis, '__sccRecorder', {
    value: { stop: () => { const count = listeners.length; emit({ kind: 'stopped', listeners: count }); stop(); } },
  });

  const on = (type, fn, target = window) => {
    target.addEventListener(type, fn, true);
    listeners.push([target, type, fn]);
  };

  const NAMED = new Set(['Enter', 'Tab', 'Escape', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'PageUp', 'PageDown', 'Home', 'End']);
  const INTERACTIVE = 'a[href],button,input,select,textarea,summary,label,[role="button"],[role="link"],[role="tab"],[role="menuitem"],[role="checkbox"],[role="radio"],[role="option"],[role="switch"]';
  const squash = (text, max) => String(text ?? '').replace(/\s+/g, ' ').trim().slice(0, max);
  const isField = (el) => el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement || el instanceof HTMLSelectElement;
  // Text a user can type in place: an editing host in any spelling of the attribute, a
  // document in design mode, and every element inside one. An element that holds an
  // editing host counts as well, because its text includes what was typed there.
  const EDITING_HOST = '[contenteditable]:not([contenteditable="false" i])';
  const editable = (el) => Boolean(el.isContentEditable || document.designMode === 'on' || el.closest?.(EDITING_HOST));
  const typedInto = (el) => editable(el) || Boolean(el.querySelector?.(EDITING_HOST));
  const visibleText = (el, max) => (!el || typedInto(el) ? '' : squash(el.innerText ?? el.textContent, max));
  const inFrame = window !== window.top;

  const roleOf = (el) => {
    const explicit = squash(el.getAttribute('role'), 32).split(' ')[0];
    if (explicit) return explicit;
    const tag = el.localName;
    if (tag === 'a') return el.hasAttribute('href') ? 'link' : '';
    if (tag === 'button') return 'button';
    if (tag === 'select') return el.multiple || el.size > 1 ? 'listbox' : 'combobox';
    if (tag === 'textarea') return 'textbox';
    if (tag === 'input') {
      const type = (el.getAttribute('type') || 'text').toLowerCase();
      if (['button', 'submit', 'reset', 'image'].includes(type)) return 'button';
      if (type === 'checkbox') return 'checkbox';
      if (type === 'radio') return 'radio';
      if (type === 'range') return 'slider';
      if (type === 'number') return 'spinbutton';
      if (type === 'search') return 'searchbox';
      if (['text', 'email', 'tel', 'url'].includes(type)) return 'textbox';
      return '';
    }
    if (/^h[1-6]$/.test(tag)) return 'heading';
    if (tag === 'img') return 'img';
    return '';
  };

  // The accessible name, as far as it can be read without touching anything typed.
  const nameOf = (el) => {
    const aria = squash(el.getAttribute('aria-label'), 120);
    if (aria) return aria;
    const labelledBy = el.getAttribute('aria-labelledby');
    if (labelledBy) {
      const text = squash(labelledBy.split(/\s+/).map((id) => (id ? visibleText(document.getElementById(id), 120) : '')).join(' '), 120);
      if (text) return text;
    }
    if (isField(el)) {
      if (el instanceof HTMLInputElement && ['button', 'submit', 'reset'].includes(el.type)) {
        // The label of a button input is page content, not user input.
        return squash(el.getAttribute('value') || (el.type === 'submit' ? 'Submit' : el.type === 'reset' ? 'Reset' : ''), 120);
      }
      if (el instanceof HTMLInputElement && el.type === 'image') return squash(el.getAttribute('alt') || el.getAttribute('title'), 120);
      const label = el.labels?.[0];
      if (label) {
        // Leave out the text of fields nested in the label.
        const clone = label.cloneNode(true);
        for (const field of clone.querySelectorAll('input,select,textarea,[contenteditable]')) field.remove();
        const text = squash(clone.textContent, 120);
        if (text) return text;
      }
      return squash(el.getAttribute('title') || el.getAttribute('placeholder'), 120);
    }
    if (typedInto(el)) return squash(el.getAttribute('title'), 120);
    const text = visibleText(el, 120);
    if (text) return text;
    const img = el.querySelector?.('img[alt]');
    return squash(img?.getAttribute('alt') || el.getAttribute('title') || el.getAttribute('alt'), 120);
  };

  const unique = (selector) => {
    try { return document.querySelectorAll(selector).length === 1; } catch { return false; }
  };

  const cssOf = (el) => {
    const attrs = ['data-testid', 'data-test', 'data-qa', 'data-cy'];
    for (const attr of attrs) {
      const value = el.getAttribute(attr);
      if (value && value.length <= 80) {
        const selector = `[${attr}="${CSS.escape(value)}"]`;
        if (unique(selector)) return selector;
      }
    }
    const parts = [];
    let node = el;
    while (node && node.nodeType === 1 && parts.length < 8) {
      if (node.id && node.id.length <= 60 && !/\d{4,}/.test(node.id)) {
        const selector = `#${CSS.escape(node.id)}`;
        if (unique(selector)) { parts.unshift(selector); return parts.join(' > '); }
      }
      let part = node.localName;
      if (part === 'html' || part === 'body') { parts.unshift(part); break; }
      if (node.localName === 'input' && node.getAttribute('name') && node.getAttribute('name').length <= 60) {
        part += `[name="${CSS.escape(node.getAttribute('name'))}"]`;
      }
      const parent = node.parentElement;
      if (parent) {
        const same = [...parent.children].filter((c) => c.localName === node.localName);
        if (same.length > 1) part += `:nth-of-type(${same.indexOf(node) + 1})`;
      }
      parts.unshift(part);
      const candidate = parts.join(' > ');
      if (parts.length >= 2 && unique(candidate)) return candidate;
      node = parent;
    }
    return parts.join(' > ');
  };

  const selectorsOf = (el) => {
    const out = [];
    const role = roleOf(el);
    const name = nameOf(el);
    if (name && role) out.push([`aria/${name}[role="${role}"]`]);
    else if (name && isField(el)) out.push([`aria/${name}`]);
    const css = cssOf(el);
    if (css) out.push([css]);
    if (!isField(el)) {
      const text = visibleText(el, 80);
      if (text && text.length >= 2 && el.children.length <= 3) out.push([`text/${text}`]);
    }
    return out;
  };

  const describe = (el) => ({
    tag: el.localName,
    role: roleOf(el),
    name: nameOf(el),
    text: isField(el) ? '' : visibleText(el, 120),
    inputType: el instanceof HTMLInputElement ? (el.getAttribute('type') || 'text').toLowerCase() : (el instanceof HTMLSelectElement ? 'select' : el instanceof HTMLTextAreaElement ? 'textarea' : ''),
    inForm: Boolean(el.closest?.('form')),
  });

  const context = () => ({
    viewport: { w: window.innerWidth, h: window.innerHeight },
    scroll: { x: Math.round(window.scrollX), y: Math.round(window.scrollY) },
    frameUrl: inFrame ? location.href : undefined,
    ts: Date.now(),
  });

  const submits = (el) => {
    const form = el.closest?.('form');
    if (!form) return false;
    if (el instanceof HTMLButtonElement) return (el.getAttribute('type') || 'submit').toLowerCase() === 'submit';
    if (el instanceof HTMLInputElement) return el.type === 'submit' || el.type === 'image';
    return false;
  };

  let lastClick = { el: null, at: 0, passedOn: false };
  let lastEnter = { el: null, at: 0 };
  let lastInput = 0; // the last key or pointer input of the user, as a time only
  let focusTimer = 0;
  let scrollTimer = 0;
  let resizeTimer = 0;
  let traceTimer = 0;

  const noteInput = (event) => { if (event.isTrusted) lastInput = Date.now(); };
  on('pointerdown', noteInput);
  on('mousedown', noteInput);

  const labelled = (el) => (el instanceof HTMLLabelElement ? el.control : null);

  const click = (type) => (event) => {
    if (!event.isTrusted || !(event.target instanceof Element)) return;
    const el = event.target.closest(INTERACTIVE) ?? event.target;
    const now = Date.now();
    if (type === 'click') {
      // The Enter key is a step of its own. The click the browser makes from it, on the
      // focused button or link or on the default button of the form, would be a second
      // activation in a replay.
      if (event.detail === 0 && lastEnter.el && now - lastEnter.at < 1000) {
        const same = lastEnter.el === el || lastEnter.el === event.target;
        const implicit = submits(el) && lastEnter.el !== el && (lastEnter.el.form ?? lastEnter.el.closest?.('form') ?? null) === el.closest('form');
        if (same || implicit) return;
      }
      // A click on a label is passed on to its control. The click on the label stands for both.
      if (!lastClick.passedOn && now - lastClick.at < 200 && labelled(lastClick.el) === el) {
        lastClick.passedOn = true;
        return;
      }
    }
    const rect = el.getBoundingClientRect();
    lastClick = { el, at: now, passedOn: false };
    clearTimeout(focusTimer);
    emit({
      kind: 'step',
      step: {
        type,
        selectors: selectorsOf(el),
        offsetX: Math.round((event.clientX - rect.left) * 10) / 10,
        offsetY: Math.round((event.clientY - rect.top) * 10) / 10,
        button: event.button === 2 ? 'secondary' : event.button === 1 ? 'auxiliary' : undefined,
        pointer: { x: Math.round(event.clientX), y: Math.round(event.clientY) },
        element: describe(el),
        submit: submits(el) || Boolean(labelled(el) && submits(labelled(el))) || undefined,
        ...context(),
      },
    });
  };
  on('click', click('click'));
  on('auxclick', click('click'));
  on('dblclick', click('doubleClick'));

  on('change', (event) => {
    if (!event.isTrusted || !isField(event.target)) return;
    const el = event.target;
    if (el instanceof HTMLInputElement && ['checkbox', 'radio', 'button', 'submit', 'reset', 'image'].includes(el.type)) return; // the click says it all
    emit({ kind: 'step', step: { type: 'change', selectors: selectorsOf(el), inputKind: el instanceof HTMLInputElement ? el.type : el.localName, element: describe(el), ...context() } });
  });

  on('keydown', (event) => {
    if (!event.isTrusted) return;
    lastInput = Date.now();
    const el = event.target instanceof Element ? event.target : null;
    if (event.key === 'Enter' && el) lastEnter = { el, at: lastInput };
    if (event.repeat || event.ctrlKey || event.metaKey || event.altKey) return;
    if (!NAMED.has(event.key)) return; // character keys are never reported, not even as a count
    const inTextField = el instanceof HTMLInputElement && !['checkbox', 'radio', 'button', 'submit', 'reset', 'image', 'file'].includes(el.type);
    emit({
      kind: 'step',
      step: {
        type: 'keyDown',
        key: event.key,
        selectors: el && el !== document.body ? selectorsOf(el) : [],
        element: el ? describe(el) : undefined,
        // Enter in a text field submits its form; Enter on a submit button presses it.
        submit: (event.key === 'Enter' && el && ((inTextField && Boolean(el.closest('form'))) || submits(el))) || undefined,
        ...context(),
      },
    });
  });

  on('focusin', (event) => {
    if (!event.isTrusted || !isField(event.target)) return;
    // A script can move the focus as well. Only a focus that follows a key or pointer
    // input of the user is a step of the journey.
    if (Date.now() - lastInput > 1000) return;
    const el = event.target;
    clearTimeout(focusTimer);
    // A click on the same element, or on its label, follows within a moment and already implies the focus.
    focusTimer = setTimeout(() => {
      if (Date.now() - lastClick.at < 600 && (lastClick.el === el || labelled(lastClick.el) === el)) return;
      emit({ kind: 'step', step: { type: 'customStep', name: 'scc.focus', selectors: selectorsOf(el), element: describe(el), ...context() } });
    }, 250);
  });

  // form.requestSubmit() from a script fires a trusted event as well; the background only
  // uses this to flag a click or key step of the user that came just before it.
  on('submit', (event) => { if (event.isTrusted) emit({ kind: 'submit', ts: Date.now() }); });

  on('scroll', (event) => {
    if (!event.isTrusted || (event.target !== document && event.target !== document.documentElement)) return;
    clearTimeout(scrollTimer);
    // A script can scroll the page as well, and a scroll bar gives no pointer event to tell
    // the two apart. The position is all a scroll step holds, and the background keeps one
    // step for a run of them.
    scrollTimer = setTimeout(() => {
      emit({ kind: 'step', step: { type: 'scroll', x: Math.round(window.scrollX), y: Math.round(window.scrollY), ...context() } });
    }, 300);
  });

  if (!inFrame) {
    on('resize', () => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        emit({ kind: 'step', step: { type: 'setViewport', width: window.innerWidth, height: window.innerHeight, deviceScaleFactor: window.devicePixelRatio, ...context() } });
      }, 400);
    });
  }

  if (TRACE && !inFrame) {
    let points = [];
    let lastSample = 0;
    on('pointermove', (event) => {
      if (!event.isTrusted) return;
      const now = Date.now();
      if (now - lastSample < 100) return;
      lastSample = now;
      points.push([now, Math.round(event.clientX), Math.round(event.clientY)]);
    });
    traceTimer = setInterval(() => {
      if (!points.length) return;
      emit({ kind: 'trace', points });
      points = [];
    }, 1500);
  }
}
/* eslint-enable no-restricted-globals */

function stopper() {
  globalThis.__sccRecorder?.stop();
}

const body = recorder.toString();

/** Source of the recorder with the sampled pointer trace (REP-03). */
export const RECORDER_SOURCE = `(${body})(${JSON.stringify(RECORDER_BINDING)}, true);`;
/** Source of the recorder without the pointer trace. */
export const RECORDER_SOURCE_NO_TRACE = `(${body})(${JSON.stringify(RECORDER_BINDING)}, false);`;
/** Run in the same world when a recording stops: removes every listener the recorder added. */
export const RECORDER_STOP_SOURCE = `(${stopper.toString()})();`;

/**
 * The integrity observer of the shared core, in the world and on the binding of the
 * journey recorder: it reports which script and stylesheet elements carry an
 * integrity attribute (improvement brief, work package 2).
 */
export const OBSERVER_SOURCE = integrityObserverSource(RECORDER_BINDING);
/** Run in the same world when a recording stops: disconnects the observer. */
export const OBSERVER_STOP_SOURCE = integrityObserverStopSource();
