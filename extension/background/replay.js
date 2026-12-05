// Step replay (section 6.3, REP-05 to REP-11).
//
// A replay drives the recorded tab through the stored journey while a new recording
// runs, so the result can be compared with the source recording.
//
//   - It types nothing. At every input step it stops and hands over (REP-07).
//   - It asks before any step that submits a form or matches a risk pattern (REP-08).
//   - It never leaves the target domain: the command guard refuses the navigation (REP-09).
//   - It finds elements and clicks through allowlisted debugger commands only;
//     no script is evaluated in the page.

import { describeStep, selectorCandidates, stepRisk } from '../core/index.js';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function xpathLiteral(text) {
  if (!text.includes("'")) return `'${text}'`;
  if (!text.includes('"')) return `"${text}"`;
  return `concat(${text.split("'").map((part) => `'${part}'`).join(`, "'", `)})`;
}

const NO_NAVIGATION_NOTE = 'the page did not navigate as it did in the source recording';

export class ReplayEngine {
  /**
   * @param {object} options
   * @param {(method: string, params?: object) => Promise<any>} options.send command on the tab's root session
   * @param {import('../core/capture.js').CaptureSession} options.capture
   * @param {object[]} options.steps journey of the source recording
   * @param {string} options.sourceRecordingId
   * @param {string[]} options.riskPatterns
   * @param {() => void} options.onChange called whenever the public state changes
   * @param {number} [options.elementTimeoutMs]
   */
  constructor(options) {
    this.send = options.send;
    this.capture = options.capture;
    this.steps = options.steps;
    this.sourceRecordingId = options.sourceRecordingId;
    this.riskPatterns = options.riskPatterns ?? [];
    this.onChange = options.onChange ?? (() => {});
    this.elementTimeoutMs = options.elementTimeoutMs ?? 8000;

    this.state = 'starting';
    this.index = -1;
    this.counts = { completed: 0, skipped: 0, manual: 0 };
    this.log = [];
    this.current = null;
    this.pending = null;
    this.stopped = false;
    this.aborted = false;
    this.driving = false;
    this.navCount = 0;
    this.loadCount = 0;
    this.error = null;
    this.diverged = 0;
  }

  // ---- signals from the recording manager -------------------------------------------

  onNavigated() { this.navCount += 1; }
  onLoad() { this.loadCount += 1; }
  onRecordedStep() { /* the new recording keeps its own journey; nothing to do here */ }
  isDriving() { return this.driving; }

  publicState() {
    return {
      state: this.state,
      index: this.index,
      total: this.steps.length,
      counts: { ...this.counts },
      current: this.current,
      sourceRecordingId: this.sourceRecordingId,
      log: this.log.slice(-60),
      error: this.error,
    };
  }

  /** The fidelity report stored with the new recording (REP-11). */
  finish(stopReason) {
    this.stopped = true;
    this.pending?.resolve('abort');
    return {
      total: this.steps.length,
      completed: this.counts.completed,
      skipped: this.counts.skipped,
      manual: this.counts.manual,
      diverged: this.diverged,
      notReached: Math.max(0, this.steps.length - this.counts.completed - this.counts.skipped - this.counts.manual),
      finished: this.state === 'finished',
      aborted: this.aborted,
      stoppedBy: stopReason ?? null,
    };
  }

  /** Answer from the panel while the replay is paused. */
  decide(action) {
    if (!this.pending) return false;
    if (!this.pending.actions.includes(action)) return false;
    const { resolve } = this.pending;
    this.pending = null;
    // Leave the paused state at once, so the panel cannot answer the same question twice.
    if (action !== 'abort') this.set('running');
    resolve(action);
    return true;
  }

  // ---- helpers ------------------------------------------------------------------------

  set(state, current = this.current) {
    this.state = state;
    this.current = current;
    this.onChange();
  }

  record(step, outcome, note = '') {
    this.counts[outcome] += 1;
    this.log.push({ seq: step.scc?.seq ?? this.index + 1, description: describeStep(step, { redact: true }), outcome, note });
  }

  pause(state, step, reason, actions) {
    if (this.stopped) return Promise.resolve('abort');
    return new Promise((resolve) => {
      this.pending = { resolve, actions };
      this.set(state, { seq: step.scc?.seq ?? this.index + 1, description: describeStep(step, { redact: true }), reason, actions });
    });
  }

  async waitFor(test, timeoutMs, pollMs = 100) {
    const deadline = Date.now() + timeoutMs;
    while (!this.stopped && Date.now() < deadline) {
      if (test()) return true;
      await sleep(pollMs);
    }
    return test();
  }

  /** Wait for the network to settle (REP-06), within a bound so a chatty page cannot stall the replay. */
  async settle(maxMs = 6000) {
    await sleep(150);
    await this.waitFor(() => this.capture.isQuiet(500), maxMs);
  }

  /** Find the element of a step through the recorded selectors, in order (REP-02, REP-06). */
  async find(step, timeoutMs = this.elementTimeoutMs) {
    const candidates = selectorCandidates(step);
    if (!candidates.length) return null;
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      try {
        const doc = await this.send('DOM.getDocument', {});
        const root = doc?.root?.nodeId;
        if (root) {
          for (const c of candidates) {
            const ref = await this.resolve(root, c).catch(() => null);
            if (ref && await this.visibleCentre(ref)) return ref;
          }
        }
      } catch { /* the document is changing; try again */ }
      if (this.stopped || Date.now() > deadline) return null;
      await sleep(250);
    }
  }

  async resolve(root, c) {
    if (c.kind === 'role') {
      const params = { nodeId: root, accessibleName: c.name };
      if (c.role) params.role = c.role;
      const result = await this.send('Accessibility.queryAXTree', params);
      // Only the node reference is read; names and values in the answer are not kept.
      const node = (result?.nodes ?? []).find((n) => !n.ignored && Number.isInteger(n.backendDOMNodeId));
      return node ? { backendNodeId: node.backendDOMNodeId } : null;
    }
    if (c.kind === 'css') {
      const result = await this.send('DOM.querySelector', { nodeId: root, selector: c.selector });
      return result?.nodeId ? { nodeId: result.nodeId } : null;
    }
    const literal = c.kind === 'text' ? xpathLiteral(c.text) : null;
    // Innermost element whose text is exactly the recorded text.
    const query = c.kind === 'text' ? `//body//*[normalize-space(.)=${literal}][not(.//*[normalize-space(.)=${literal}])]` : c.xpath;
    const search = await this.send('DOM.performSearch', { query });
    if (!search?.searchId) return null;
    try {
      if (!search.resultCount) return null;
      const results = await this.send('DOM.getSearchResults', { searchId: search.searchId, fromIndex: 0, toIndex: 1 });
      return results?.nodeIds?.[0] ? { nodeId: results.nodeIds[0] } : null;
    } finally {
      this.send('DOM.discardSearchResults', { searchId: search.searchId }).catch(() => {});
    }
  }

  /** Centre of the element in viewport coordinates, or null when it has no box. */
  async visibleCentre(ref) {
    try {
      await this.send('DOM.scrollIntoViewIfNeeded', ref).catch(() => null);
      const result = await this.send('DOM.getContentQuads', ref);
      const quad = result?.quads?.[0];
      if (!quad || quad.length < 8) return null;
      const x = (quad[0] + quad[2] + quad[4] + quad[6]) / 4;
      const y = (quad[1] + quad[3] + quad[5] + quad[7]) / 4;
      return { x, y };
    } catch {
      return null;
    }
  }

  async click(point, count) {
    await this.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: point.x, y: point.y });
    for (let n = 1; n <= count; n++) {
      await this.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: point.x, y: point.y, button: 'left', buttons: 1, clickCount: n });
      await this.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: point.x, y: point.y, button: 'left', buttons: 0, clickCount: n });
    }
  }

  expectsNavigation(step) {
    return Array.isArray(step.assertedEvents) && step.assertedEvents.some((e) => e.type === 'navigation');
  }

  /** @returns {Promise<string>} a note for the fidelity report, empty when the step went as recorded */
  async afterAction(step, navBefore) {
    let note = '';
    if (this.expectsNavigation(step)) {
      const loadBefore = this.loadCount;
      const navigated = await this.waitFor(() => this.navCount > navBefore, 10_000);
      if (navigated) await this.waitFor(() => this.loadCount > loadBefore, 10_000);
      else { note = NO_NAVIGATION_NOTE; this.diverged += 1; }
    }
    await this.settle();
    return note;
  }

  // ---- the run ------------------------------------------------------------------------

  async run() {
    this.driving = true;
    this.set('running', null);
    try {
      // The recording manager has already sent the tab to the first navigation of the journey.
      await this.waitFor(() => this.loadCount > 0, 20_000);
      await this.settle();
      const firstNavigate = this.steps.findIndex((s) => s.type === 'navigate');

      for (let i = 0; i < this.steps.length && !this.stopped; i++) {
        this.index = i;
        const step = this.steps[i];
        this.set('running', { seq: step.scc?.seq ?? i + 1, description: describeStep(step, { redact: true }), reason: null, actions: [] });

        if (i === firstNavigate) { this.record(step, 'completed', 'start of the replay'); continue; }
        const outcome = await this.perform(step);
        if (outcome === 'abort') { this.aborted = true; break; }
      }
      this.driving = false;
      if (this.stopped && !this.aborted) return;
      this.set(this.aborted ? 'aborted' : 'finished', null);
    } catch (error) {
      this.driving = false;
      this.error = String(error?.message ?? error).slice(0, 300);
      this.set('aborted', null);
      this.aborted = true;
    }
  }

  /** @returns {Promise<'completed'|'skipped'|'manual'|'abort'>} */
  async perform(step) {
    // Steps inside a child frame are handed over: the replay acts on the top-level document only.
    if (step.scc?.frameUrl && step.type !== 'navigate') {
      return this.handOver(step, 'manual', 'This step was recorded inside an embedded frame. Do it by hand, then continue.');
    }

    const risk = stepRisk(step, this.riskPatterns);
    if (risk.risk) {
      const answer = await this.pause('confirm', step, `This step ${risk.reasons.join(' and ')}. Run it?`, ['run', 'skip', 'abort']);
      if (answer === 'abort') return 'abort';
      if (answer === 'skip') { this.record(step, 'skipped', 'not confirmed'); return 'skipped'; }
      this.set('running');
    }

    const navBefore = this.navCount;
    switch (step.type) {
      case 'setViewport':
        // The window is left as it is; a different size is noted, not forced.
        this.record(step, 'completed', await this.viewportNote(step));
        return 'completed';

      case 'navigate': {
        const loadBefore = this.loadCount;
        try {
          const result = await this.send('Page.navigate', { url: step.url });
          if (result?.errorText) throw new Error(result.errorText);
        } catch (error) {
          return this.handOver(step, 'missing', `The navigation was refused or failed: ${String(error.message).slice(0, 160)}`);
        }
        await this.waitFor(() => this.loadCount > loadBefore, 15_000);
        await this.settle();
        this.record(step, 'completed');
        return 'completed';
      }

      case 'click':
      case 'doubleClick': {
        for (;;) {
          const ref = await this.find(step);
          const point = ref ? await this.visibleCentre(ref) : null;
          if (point) {
            await this.click(point, step.type === 'doubleClick' ? 2 : 1);
            this.record(step, 'completed', await this.afterAction(step, navBefore));
            return 'completed';
          }
          const answer = await this.pause('missing', step, 'The element was not found with any recorded selector. Do the step by hand and continue, try again, or skip it.', ['continue', 'retry', 'skip', 'abort']);
          if (answer === 'retry') { this.set('running'); continue; }
          return this.closeHandOver(step, answer, navBefore);
        }
      }

      case 'keyDown':
        try {
          await this.send('Input.dispatchKeyEvent', { type: 'keyDown', key: step.key });
          await this.send('Input.dispatchKeyEvent', { type: 'keyUp', key: step.key });
        } catch (error) {
          return this.handOver(step, 'missing', `The key could not be sent: ${String(error.message).slice(0, 160)}`);
        }
        this.record(step, 'completed', await this.afterAction(step, navBefore));
        return 'completed';

      case 'scroll':
        try {
          const metrics = await this.send('Page.getLayoutMetrics', {});
          const vp = metrics?.cssVisualViewport ?? metrics?.visualViewport ?? {};
          const dx = (step.x ?? 0) - (vp.pageX ?? 0);
          const dy = (step.y ?? 0) - (vp.pageY ?? 0);
          if (dx || dy) {
            await this.send('Input.dispatchMouseEvent', { type: 'mouseWheel', x: Math.max(1, (vp.clientWidth ?? 800) / 2), y: Math.max(1, (vp.clientHeight ?? 600) / 2), deltaX: dx, deltaY: dy });
            await sleep(350);
          }
          this.record(step, 'completed');
        } catch {
          this.record(step, 'skipped', 'could not scroll');
          return 'skipped';
        }
        return 'completed';

      case 'customStep': {
        // Focus is a convenience; a missing element here does not hold the replay up.
        const ref = await this.find(step, 2000);
        if (ref) await this.send('DOM.focus', ref).catch(() => null);
        this.record(step, ref ? 'completed' : 'skipped', ref ? '' : 'element not found');
        return ref ? 'completed' : 'skipped';
      }

      case 'change': {
        // Nothing typed was stored, so there is nothing to type. Put the cursor there and hand over.
        const ref = await this.find(step, 3000);
        if (ref) await this.send('DOM.focus', ref).catch(() => null);
        const answer = await this.pause('input', step, 'Type the value for this field yourself. The replay holds no typed data. Continue when done.', ['continue', 'skip', 'abort']);
        return this.closeHandOver(step, answer, navBefore);
      }

      default:
        this.record(step, 'skipped', 'unsupported step');
        return 'skipped';
    }
  }

  async handOver(step, state, reason) {
    const answer = await this.pause(state, step, reason, ['continue', 'skip', 'abort']);
    return this.closeHandOver(step, answer, this.navCount);
  }

  async closeHandOver(step, answer, navBefore) {
    if (answer === 'abort') return 'abort';
    if (answer === 'skip') { this.record(step, 'skipped', 'skipped by you'); this.set('running'); return 'skipped'; }
    this.set('running');
    if (this.navCount > navBefore) await this.waitFor(() => this.loadCount > 0, 5000);
    await this.settle();
    this.record(step, 'manual', 'done by hand');
    return 'manual';
  }

  async viewportNote(step) {
    try {
      const metrics = await this.send('Page.getLayoutMetrics', {});
      const vp = metrics?.cssVisualViewport ?? metrics?.visualViewport;
      if (vp && (Math.abs(vp.clientWidth - step.width) > 20 || Math.abs(vp.clientHeight - step.height) > 20)) {
        return `recorded at ${step.width}×${step.height}, replayed at ${Math.round(vp.clientWidth)}×${Math.round(vp.clientHeight)}`;
      }
    } catch { /* not important */ }
    return '';
  }
}
