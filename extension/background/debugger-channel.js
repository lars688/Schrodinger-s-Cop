// The one place that talks to chrome.debugger for a recorded tab (section 5.2).
// Every command goes through the protocol guard (SEC-03); nothing else in the
// extension calls chrome.debugger.sendCommand for a recorded tab.
//
// Session names used by the rest of the code:
//   ''                      the tab itself
//   '<sessionId>'           a target below the tab (frame, worker), flat session
//   'tw:<targetId>'         a target attached on its own (a shared worker)
//   'tw:<targetId>|<sid>'   a target below such a target

const PROTOCOL_VERSION = '1.3';

export class DebuggerChannel {
  /**
   * @param {{tabId: number, guard: {command: Function, event: Function}}} options
   */
  constructor({ tabId, guard }) {
    this.tabId = tabId;
    this.guard = guard;
    this.attached = false;
    /** @type {Set<string>} target IDs attached on their own */
    this.extraTargets = new Set();
  }

  async attach() {
    await chrome.debugger.attach({ tabId: this.tabId }, PROTOCOL_VERSION);
    this.attached = true;
  }

  /** Mark as attached without attaching, after a background worker restart. */
  assumeAttached() {
    this.attached = true;
  }

  debuggeeFor(session) {
    const sid = session ?? '';
    if (sid.startsWith('tw:')) {
      const [targetId, child] = sid.slice(3).split('|');
      return child ? { targetId, sessionId: child } : { targetId };
    }
    return sid ? { tabId: this.tabId, sessionId: sid } : { tabId: this.tabId };
  }

  /**
   * Send an allowlisted command. Rejects with ProtocolError for anything else.
   * @param {string} method
   * @param {object} [params]
   * @param {string} [session]
   */
  send(method, params, session = '') {
    const safe = this.guard.command(method, params); // throws when not allowed
    if (!this.attached) return Promise.reject(new Error('The debugger is not attached.'));
    return chrome.debugger.sendCommand(this.debuggeeFor(session), method, safe);
  }

  /**
   * Session name for an event source, or null when the event is not ours.
   * @param {chrome.debugger.DebuggerSession} source
   */
  sessionOf(source) {
    if (source.tabId === this.tabId) return source.sessionId ?? '';
    if (source.targetId && this.extraTargets.has(source.targetId)) return source.sessionId ? `tw:${source.targetId}|${source.sessionId}` : `tw:${source.targetId}`;
    return null;
  }

  /** Attach to a further target by ID (shared workers do not auto-attach below a tab). */
  async attachTarget(targetId) {
    if (this.extraTargets.has(targetId)) return false;
    this.extraTargets.add(targetId);
    try {
      await chrome.debugger.attach({ targetId }, PROTOCOL_VERSION);
      return true;
    } catch (error) {
      this.extraTargets.delete(targetId);
      throw error;
    }
  }

  forgetTarget(targetId) {
    this.extraTargets.delete(targetId);
  }

  /** Let go of a target that was attached on its own. */
  async detachTarget(targetId) {
    this.extraTargets.delete(targetId);
    try { await chrome.debugger.detach({ targetId }); } catch { /* already gone */ }
  }

  async detach() {
    const wasAttached = this.attached;
    this.attached = false;
    for (const targetId of this.extraTargets) {
      try { await chrome.debugger.detach({ targetId }); } catch { /* already gone */ }
    }
    this.extraTargets.clear();
    if (!wasAttached) return;
    try { await chrome.debugger.detach({ tabId: this.tabId }); } catch { /* already gone */ }
  }
}

/**
 * Explain a failed attach in the user's terms (LC-13).
 * @returns {{policy: boolean, message: string}}
 */
export function explainAttachError(error) {
  const raw = String(error?.message ?? error ?? '');
  if (/another debugger/i.test(raw)) {
    return { policy: false, message: 'Another debugger is already attached to this tab. Close it, then start again.' };
  }
  if (/polic|not allowed|cannot attach to this target|cannot access|disabled by/i.test(raw)) {
    return { policy: true, message: `The browser refused the debugging session, most likely because of an enterprise policy or because this page type cannot be debugged. Nothing was recorded. Browser message: ${raw}` };
  }
  if (/no tab with/i.test(raw)) return { policy: false, message: 'The tab is gone.' };
  return { policy: false, message: `The debugging session could not start. Nothing was recorded. Browser message: ${raw}` };
}
