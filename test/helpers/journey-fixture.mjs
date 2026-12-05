// A recorded journey for tests: log in, look around, one risky click.

import { FOCUS_STEP, sanitiseStep } from '../../extension/core/index.js';
import { T0 } from './cdp-fixtures.mjs';

let seq = 0;
export const step = (raw) => sanitiseStep({ ts: T0 + 1000 * (seq + 1), ...raw }, { seq: ++seq, startedAt: T0 });

export function sampleJourney() {
  seq = 0;
  return [
    step({ type: 'setViewport', width: 1280, height: 720, deviceScaleFactor: 1 }),
    step({ type: 'navigate', url: 'https://www.example.com/?utm=QUERY-SECRET-TOKEN' }),
    step({ type: 'click', selectors: [['aria/Sign in[role="link"]'], ['#signin'], ['text/Sign in']], offsetX: 5, offsetY: 6, pointer: { x: 400, y: 30 }, element: { tag: 'a', role: 'link', name: 'Sign in', text: 'Sign in' } }),
    step({ type: 'customStep', name: FOCUS_STEP, selectors: [['#email']], element: { tag: 'input', inputType: 'email', name: 'Email address' } }),
    step({ type: 'change', selectors: [['aria/Email address[role="textbox"]'], ['#email']], value: 'TYPED-SECRET-EMAIL', inputKind: 'email', element: { tag: 'input', inputType: 'email', name: 'Email address', inForm: true } }),
    step({ type: 'change', selectors: [['#password']], value: 'TYPED-SECRET-PASSWORD', inputKind: 'password', element: { tag: 'input', inputType: 'password', name: 'Password', inForm: true } }),
    step({ type: 'keyDown', key: 'Tab' }),
    step({ type: 'click', selectors: [['aria/Log in[role="button"]'], ['form > button']], submit: true, element: { tag: 'button', role: 'button', name: 'Log in', inForm: true } }),
    step({ type: 'scroll', x: 0, y: 900 }),
    step({ type: 'click', selectors: [['aria/Delete account[role="button"]'], ['#danger']], element: { tag: 'button', role: 'button', name: 'Delete account' } }),
    step({ type: 'click', selectors: [['text/Products'], ['nav a:nth-of-type(2)']], element: { tag: 'a', role: 'link', name: 'Products' } }),
  ];
}

export function resetSeq() { seq = 0; }
