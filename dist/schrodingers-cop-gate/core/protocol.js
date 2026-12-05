// DevTools Protocol guard (SEC-03).
//
// Every debugger command passes through `guard.command()`, which accepts a fixed
// allowlist of methods and rebuilds the parameters from a whitelist of fields.
// What is absent matters as much as what is present: there is no cookie access,
// no request interception (Fetch.*, Network.setRequestInterception, setBlockedURLs),
// no arbitrary script evaluation (Runtime.evaluate, Runtime.callFunctionOn) and,
// on a recorded tab, no access to request or response bodies.
//
// Events are filtered the same way, so page console output, DOM mutations and the
// like are dropped before any other code sees them.

import { NAMED_KEYS } from './journey.js';

export class ProtocolError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ProtocolError';
  }
}

const int = (v, min, max, fallback) => {
  const n = Number(v);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.round(n)));
};
const num = (v, min, max, fallback) => {
  const n = Number(v);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
};
const none = () => ({});

function nodeRef(p) {
  if (Number.isInteger(p?.backendNodeId) && p.backendNodeId > 0) return { backendNodeId: p.backendNodeId };
  if (Number.isInteger(p?.nodeId) && p.nodeId > 0) return { nodeId: p.nodeId };
  throw new ProtocolError('A node reference is required.');
}

function httpUrl(url, { httpsOnly = false } = {}) {
  let u;
  try { u = new URL(String(url)); } catch { throw new ProtocolError('The URL is not valid.'); }
  if (u.protocol !== 'https:' && (httpsOnly || u.protocol !== 'http:')) throw new ProtocolError(`Navigation to ${u.protocol} is not allowed.`);
  return u;
}

// ---- parameter builders ------------------------------------------------------

const networkEnable = () => ({ maxPostDataSize: 1 }); // bodies are never requested; 0 would mean "no limit"
const cacheDisabled = (p) => ({ cacheDisabled: p?.cacheDisabled !== false });
const autoAttach = (p) => ({ autoAttach: p?.autoAttach !== false, waitForDebuggerOnStart: p?.waitForDebuggerOnStart !== false, flatten: true });
const getCertificate = (p) => ({ origin: httpUrl(p?.origin, { httpsOnly: true }).origin });

const MOUSE_TYPES = new Set(['mouseMoved', 'mousePressed', 'mouseReleased', 'mouseWheel']);
const MOUSE_BUTTONS = new Set(['none', 'left', 'middle', 'right']);
function mouseEvent(p) {
  if (!MOUSE_TYPES.has(p?.type)) throw new ProtocolError('Unsupported mouse event type.');
  const out = { type: p.type, x: num(p.x, -1e5, 1e5, 0), y: num(p.y, -1e5, 1e5, 0), button: MOUSE_BUTTONS.has(p.button) ? p.button : 'none', modifiers: 0 };
  if (p.type === 'mouseWheel') {
    out.deltaX = num(p.deltaX, -1e6, 1e6, 0);
    out.deltaY = num(p.deltaY, -1e6, 1e6, 0);
  } else {
    out.buttons = int(p.buttons, 0, 7, 0);
    out.clickCount = int(p.clickCount, 0, 2, 0);
  }
  return out;
}

const KEY_TYPES = new Set(['rawKeyDown', 'keyDown', 'keyUp', 'char']);
/** Only named keys can be dispatched. Replay types no characters (REP-07). */
function keyEvent(p) {
  if (!KEY_TYPES.has(p?.type)) throw new ProtocolError('Unsupported key event type.');
  if (!Object.hasOwn(NAMED_KEYS, p.key)) throw new ProtocolError('Only named keys can be dispatched; text is never typed.');
  const def = NAMED_KEYS[p.key];
  const out = { type: p.type, key: p.key, code: def.code, windowsVirtualKeyCode: def.keyCode, nativeVirtualKeyCode: def.keyCode, modifiers: 0 };
  if (def.text && (p.type === 'keyDown' || p.type === 'char')) out.text = def.text;
  return out;
}

const CAPTURE_COMMANDS = {
  'Network.enable': networkEnable,
  'Network.setCacheDisabled': cacheDisabled,
  'Network.getCertificate': getCertificate,
  'Page.enable': none,
  'Page.getFrameTree': none,
  'Target.setAutoAttach': autoAttach,
  // Without parameters: the kind of the target the session itself is attached to.
  // Used to tell a shared worker from a service worker, which Chrome lists alike.
  'Target.getTargetInfo': none,
  'Runtime.runIfWaitingForDebugger': none,
};

/**
 * Commands that install a bundled script in an isolated world of the page: the journey
 * recorder (extension only) and the integrity observer (extension and gate runner).
 */
function recorderCommands(options) {
  const { worldName, bindingName } = options;
  // The scripts themselves, and the bundled one-liners that tell them to remove their listeners.
  const bundled = [options.recorderSource, options.recorderStopSource, options.observerSource, options.observerStopSource]
    .filter((s) => typeof s === 'string' && s);
  if (!bundled.length || !worldName || !bindingName) return {};
  return {
    // Needed for the binding the bundled scripts report through; every Runtime event
    // other than the call of that one binding is dropped.
    'Runtime.enable': none,
    'Runtime.addBinding': () => ({ name: bindingName, executionContextName: worldName }),
    // Only the bundled scripts, in their own isolated world. The source is compared
    // with the bundled text, so no other script can be passed in.
    'Page.addScriptToEvaluateOnNewDocument': (p) => {
      if (!bundled.includes(p?.source)) throw new ProtocolError('Only the bundled journey recorder and integrity observer can be installed.');
      return { source: p.source, worldName, runImmediately: true };
    },
  };
}

function replayCommands(options) {
  const allowNavigation = options.allowNavigation ?? (() => false);
  return {
    'Page.reload': (p) => ({ ignoreCache: p?.ignoreCache !== false }),
    'Page.navigate': (p) => {
      const u = httpUrl(p?.url);
      if (!allowNavigation(u)) throw new ProtocolError(`Navigation to ${u.hostname} is outside the target domain.`);
      return { url: u.toString() };
    },
    'Page.getLayoutMetrics': none,
    'DOM.enable': none,
    'DOM.getDocument': () => ({ depth: 0, pierce: false }),
    'DOM.querySelector': (p) => ({ nodeId: int(p?.nodeId, 1, 2 ** 31, 0), selector: String(p?.selector ?? '').slice(0, 1000) }),
    'DOM.performSearch': (p) => ({ query: String(p?.query ?? '').slice(0, 1000), includeUserAgentShadowDOM: false }),
    'DOM.getSearchResults': (p) => ({ searchId: String(p?.searchId ?? ''), fromIndex: int(p?.fromIndex, 0, 1e6, 0), toIndex: int(p?.toIndex, 0, 1e6, 1) }),
    'DOM.discardSearchResults': (p) => ({ searchId: String(p?.searchId ?? '') }),
    'DOM.scrollIntoViewIfNeeded': nodeRef,
    'DOM.getContentQuads': nodeRef,
    'DOM.focus': nodeRef,
    'Accessibility.queryAXTree': (p) => {
      const out = { ...nodeRef(p) };
      if (typeof p.accessibleName === 'string') out.accessibleName = p.accessibleName.slice(0, 400);
      if (typeof p.role === 'string') out.role = p.role.slice(0, 40);
      return out;
    },
    'Input.dispatchMouseEvent': mouseEvent,
    'Input.dispatchKeyEvent': keyEvent,
  };
}

const CAPTURE_EVENTS = new Set([
  'Network.requestWillBeSent', 'Network.requestWillBeSentExtraInfo', 'Network.responseReceived',
  'Network.loadingFinished', 'Network.loadingFailed', 'Network.requestServedFromCache',
  'Network.webSocketCreated', 'Network.webSocketWillSendHandshakeRequest', 'Network.webSocketHandshakeResponseReceived',
  'Network.webSocketFrameError', 'Network.webSocketClosed',
  'Network.webTransportCreated', 'Network.webTransportConnectionEstablished', 'Network.webTransportClosed',
  'Page.frameAttached', 'Page.frameNavigated', 'Page.frameDetached', 'Page.windowOpen',
  'Page.loadEventFired', 'Page.domContentEventFired', 'Page.navigatedWithinDocument',
  'Target.attachedToTarget', 'Target.detachedFromTarget',
]);

const LOOKUP_EVENTS = new Set([
  'Network.requestWillBeSent', 'Network.responseReceived', 'Network.loadingFinished', 'Network.loadingFailed', 'Page.loadEventFired',
]);

/**
 * Profiles:
 *   capture  the recorded tab: observe, install the bundled journey recorder and
 *            integrity observer, replay
 *   gate     the pipeline runner next to Playwright: observe, and install the bundled
 *            integrity observer when the caller passes its source
 *   lookup   a tab the extension itself opened for the preflight check or a
 *            security.txt lookup; it may read the one response it asked for
 */
export function createGuard(profile, options = {}) {
  let commands;
  let events;
  if (profile === 'capture') {
    commands = { ...CAPTURE_COMMANDS, ...recorderCommands(options), ...replayCommands(options) };
    events = new Set(CAPTURE_EVENTS);
    if (options.bindingName) events.add('Runtime.bindingCalled');
  } else if (profile === 'gate') {
    commands = {
      ...CAPTURE_COMMANDS,
      // The integrity observer and nothing else: the gate has no journey recorder.
      ...recorderCommands({ worldName: options.worldName, bindingName: options.bindingName, observerSource: options.observerSource, observerStopSource: options.observerStopSource }),
      'Target.getTargets': none,
      'Target.attachToTarget': (p) => ({ targetId: String(p?.targetId ?? ''), flatten: true }),
      'Target.detachFromTarget': (p) => ({ sessionId: String(p?.sessionId ?? '') }),
    };
    events = new Set(CAPTURE_EVENTS);
    if (options.worldName && options.bindingName && options.observerSource) events.add('Runtime.bindingCalled');
  } else if (profile === 'lookup') {
    commands = {
      'Network.enable': networkEnable,
      'Network.setCacheDisabled': cacheDisabled,
      'Page.enable': none,
      // A lookup must never leave a file behind, whatever the server answers.
      'Page.setDownloadBehavior': () => ({ behavior: 'deny' }),
      'Page.navigate': (p) => ({ url: httpUrl(p?.url, { httpsOnly: true }).toString() }),
      'Network.getResponseBody': (p) => ({ requestId: String(p?.requestId ?? '') }),
    };
    events = new Set(LOOKUP_EVENTS);
  } else {
    throw new ProtocolError(`Unknown protocol profile "${profile}".`);
  }
  const frozen = Object.freeze(commands);

  return Object.freeze({
    profile,
    /** Method names this profile may send. */
    methods: Object.freeze(Object.keys(frozen).sort()),
    /**
     * Validate a command and return the parameters to send.
     * @throws {ProtocolError} when the method is not on the allowlist or its parameters are not acceptable
     */
    command(method, params) {
      if (!Object.hasOwn(frozen, method)) throw new ProtocolError(`Debugger command ${method} is not on the allowlist.`);
      return frozen[method](params ?? {});
    },
    /** True when an event may be handed to the rest of the code. */
    event(method, params) {
      if (!events.has(method)) return false;
      if (method === 'Runtime.bindingCalled') return params?.name === options.bindingName;
      return true;
    },
  });
}

/** Methods that must never be on any allowlist; a unit test checks every profile against this. */
export const FORBIDDEN_METHOD_PATTERNS = Object.freeze([
  /^Fetch\./, /^Storage\./, /^IndexedDB\./, /^DOMStorage\./, /^CacheStorage\./,
  /Cookie/i, /^Runtime\.(evaluate|callFunctionOn|compileScript|runScript|getProperties)$/,
  /^Debugger\./, /^Network\.(setRequestInterception|setBlockedURLs|setExtraHTTPHeaders|getRequestPostData|emulateNetworkConditions|setUserAgentOverride|replayXHR|loadNetworkResource)$/,
  /^Page\.(captureScreenshot|printToPDF|setDocumentContent|getResourceContent|captureSnapshot)$/,
  /^DOM\.(getOuterHTML|setOuterHTML|setAttributeValue|setNodeValue|getAttributes|resolveNode|describeNode)$/,
  /^Input\.(insertText|imeSetComposition|dispatchDragEvent)$/,
  /^Emulation\./, /^Browser\./, /^IO\./, /^Security\.setIgnoreCertificateErrors$/,
]);
