// Capture controller: sets up observation on a debugging session and on every
// target below it (child frames in other processes, dedicated, shared and service
// workers), and feeds the events into a CaptureSession.
//
// It is shared by the extension (transport: chrome.debugger) and the gate runner
// (transport: a DevTools Protocol socket next to Playwright), so both observe a
// page the same way (GATE-02).
//
// Auto-attach is set up level by level: each new session is told to auto-attach its
// own children. Targets start paused (waitForDebuggerOnStart) so their first
// requests are seen; setup commands are sent without waiting for their answers
// before the target is resumed, because a paused target answers some of them late.

import { describeChain } from './x509.js';
import { endpointOf } from './util.js';

const PAGE_TYPES = new Set(['page', 'iframe']);
const WORKER_TYPES = new Set(['worker', 'service_worker', 'shared_worker']);

export class CaptureController {
  /**
   * @param {object} options
   * @param {(method: string, params: object, sessionId: string) => Promise<any>} options.send
   *        sends a command; `sessionId` is '' for the root session
   * @param {import('./capture.js').CaptureSession} options.capture
   * @param {boolean} [options.disableCache] disable the HTTP cache so every request shows a handshake (LC-03)
   * @param {(info: {sessionId: string, type: string, url: string, waiting: boolean}) => (Promise<void>|void)} [options.onSession]
   *        called for each new child session before it is resumed
   * @param {(message: string, detail?: any) => void} [options.log]
   */
  constructor(options) {
    this.send = options.send;
    this.capture = options.capture;
    this.disableCache = options.disableCache !== false;
    this.onSession = options.onSession ?? null;
    this.log = options.log ?? (() => {});
    /** @type {Map<string, {type: string, url: string, targetId: string, parent: string}>} */
    this.sessions = new Map();
    this.targets = new Set();
    this.chainRequested = new Set();
    this.started = false;
  }

  quietly(method, params, sessionId) {
    let pending;
    try { pending = this.send(method, params, sessionId); } catch (error) { this.log(`${method} refused`, error); return Promise.resolve(null); }
    return Promise.resolve(pending).catch((error) => {
      this.log(`${method} failed on ${sessionId || 'root'}`, error);
      return null;
    });
  }

  /** Enable observation on the root session. Call before the page is reloaded. */
  async start() {
    this.started = true;
    await this.send('Network.enable', {}, '');
    if (this.disableCache) await this.quietly('Network.setCacheDisabled', { cacheDisabled: true }, '');
    await this.send('Page.enable', {}, '');
    await this.send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, '');
    const tree = await this.quietly('Page.getFrameTree', {}, '');
    if (tree?.frameTree?.frame) {
      this.capture.setMainFrame(tree.frameTree.frame.id, tree.frameTree.frame.url);
      const walk = (node, parentId) => {
        for (const child of node.childFrames ?? []) {
          this.capture.handle('', 'Page.frameAttached', { frameId: child.frame.id, parentFrameId: parentId });
          walk(child, child.frame.id);
        }
      };
      walk(tree.frameTree, tree.frameTree.frame.id);
    }
    return tree?.frameTree?.frame ?? null;
  }

  /**
   * Feed one protocol event.
   * @param {string} sessionId '' for the root session
   * @returns {boolean} true when the event was used
   */
  handleEvent(sessionId, method, params) {
    const sid = sessionId ?? '';
    if (method === 'Target.attachedToTarget') {
      this.onAttached(sid, params);
      return true;
    }
    if (method === 'Target.detachedFromTarget') {
      const info = this.sessions.get(params.sessionId);
      if (info) this.targets.delete(info.targetId);
      this.sessions.delete(params.sessionId);
      this.capture.unregisterSession(params.sessionId);
      return true;
    }
    if (method.startsWith('Network.') || method.startsWith('Page.')) {
      this.capture.handle(sid, method, params);
      if (method === 'Network.responseReceived' && sid === '') this.maybeFetchChain(params);
      return true;
    }
    return false;
  }

  onAttached(parentSessionId, params) {
    const childId = params.sessionId;
    const info = params.targetInfo ?? {};
    const type = String(info.type ?? 'other');
    if (!childId) return;
    this.sessions.set(childId, { type, url: info.url ?? '', targetId: info.targetId ?? '', parent: parentSessionId });
    if (info.targetId) this.targets.add(info.targetId);
    this.capture.registerSession(childId, { type, url: info.url ?? '', parent: parentSessionId });
    this.setUp(childId, type, info.url ?? '', Boolean(params.waitingForDebugger));
  }

  /**
   * Set up a session this controller did not receive through auto-attach
   * (a shared worker attached by target ID).
   */
  adopt(sessionId, { type, url, targetId, waiting = false }) {
    if (this.sessions.has(sessionId)) return;
    this.sessions.set(sessionId, { type, url: url ?? '', targetId: targetId ?? '', parent: '' });
    if (targetId) this.targets.add(targetId);
    this.capture.registerSession(sessionId, { type, url: url ?? '' });
    this.setUp(sessionId, type, url ?? '', waiting);
  }

  setUp(sessionId, type, url, waiting) {
    const observe = PAGE_TYPES.has(type) || WORKER_TYPES.has(type);
    if (observe) {
      this.quietly('Network.enable', {}, sessionId);
      if (this.disableCache) this.quietly('Network.setCacheDisabled', { cacheDisabled: true }, sessionId);
      if (PAGE_TYPES.has(type)) this.quietly('Page.enable', {}, sessionId);
      this.quietly('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, sessionId);
    }
    let extra = null;
    if (observe && this.onSession) {
      try { extra = this.onSession({ sessionId, type, url, waiting }); } catch (error) { this.log('onSession failed', error); }
    }
    const resume = () => { if (waiting) this.quietly('Runtime.runIfWaitingForDebugger', {}, sessionId); };
    // The hook may send its own setup commands; they are queued before the resume
    // command, and nothing here waits for an answer.
    resume();
    return extra;
  }

  /** True when a target ID is already observed through some session. */
  hasTarget(targetId) {
    return this.targets.has(targetId);
  }

  /**
   * Certificate chain for the top-level origin (CAP-09). The protocol only answers
   * for origins the page itself has loaded, so this is asked once per origin after
   * a main-frame document response.
   */
  maybeFetchChain(params) {
    if (params.type !== 'Document' || !params.response?.securityDetails) return;
    const endpoint = endpointOf(params.response.url ?? '');
    if (!endpoint || endpoint.scheme !== 'https' || this.chainRequested.has(endpoint.key)) return;
    if (params.frameId && this.capture.mainFrameId && params.frameId !== this.capture.mainFrameId) return;
    this.chainRequested.add(endpoint.key);
    const origin = `https://${endpoint.host}${endpoint.port === 443 ? '' : `:${endpoint.port}`}`;
    this.quietly('Network.getCertificate', { origin }, '').then((result) => {
      const table = result?.tableNames;
      if (!Array.isArray(table) || !table.length) return;
      try {
        const chain = describeChain(table);
        if (chain.length) this.capture.attachChain(endpoint.key, chain);
      } catch (error) {
        this.log('certificate chain could not be read', error);
      }
    });
  }
}
