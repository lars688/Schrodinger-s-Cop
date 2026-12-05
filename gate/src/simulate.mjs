// The simulation of work package 9 (decision D11): what breaks if the red links are
// blocked? This module holds the parts that do not drive a browser: which endpoints to
// block, what a run saw, how two runs compare, and the report. runner.mjs runs the journey.
//
// The extension's capture stays passive. Blocking uses Playwright's own routing, and the
// page events come from Playwright, not from the observing connection.
//
// Console text and exception messages are page content: only counts and one first line,
// clamped, are kept. Failed requests are kept as endpoint and error code, never as an
// address with a path or query.

import core from './core.mjs';

const { EXIT, LIMITS_STATEMENT, SENSITIVITY_NOTICE, SIMULATION_FORMAT, STATE, endpointOf, mdCell, roleClassOf } = core;

export const SIMULATION_FORMAT_VERSION = 1;

/** Longest first line of a console message or an exception that is kept. */
export const FIRST_LINE_MAX = 200;

/** Most endpoints listed per kind of failure; the count stays complete. */
const LIST_MAX = 20;

export const SIMULATION_OUTCOME = Object.freeze({
  COMPLETED: 'simulated',
  PAGE_ORIGIN: 'not-run-page-origin',
  NOTHING_TO_BLOCK: 'nothing-to-block',
  JOURNEY_INCOMPLETE: 'journey-incomplete',
  NO_PQ: 'runner-cannot-negotiate-pq',
});

export const SIMULATION_OUTCOME_TEXT = Object.freeze({
  'simulated': 'Simulation complete',
  'not-run-page-origin': 'Simulation not run: the page’s own origin would be blocked',
  'nothing-to-block': 'Nothing to block: no red link',
  'journey-incomplete': 'Journey could not complete without blocking',
  'runner-cannot-negotiate-pq': 'Runner cannot negotiate PQ',
});

export const BREAKAGE = Object.freeze({ BREAKS: 'breaks', NONE: 'no-observed-breakage' });
export const BREAKAGE_TEXT = Object.freeze({ 'breaks': 'Breaks', 'no-observed-breakage': 'No observed breakage' });

/** A simulation judges nothing, so it never fails the build: 0 when it wrote a report. */
export function simulationExitCode(outcome) {
  switch (outcome) {
    case SIMULATION_OUTCOME.JOURNEY_INCOMPLETE: return EXIT.JOURNEY_INCOMPLETE;
    case SIMULATION_OUTCOME.NO_PQ: return EXIT.NO_PQ;
    case SIMULATION_OUTCOME.COMPLETED: case SIMULATION_OUTCOME.PAGE_ORIGIN: case SIMULATION_OUTCOME.NOTHING_TO_BLOCK: return EXIT.PASS;
    default: return EXIT.ERROR;
  }
}

/** The first line of a page-derived text, on one line, without control characters, clamped. */
export function firstLine(value, max = FIRST_LINE_MAX) {
  const text = String(value ?? '');
  const line = text.split(String.fromCharCode(10))[0];
  const clean = [...line].map((c) => { const n = c.charCodeAt(0); return n < 32 || (n >= 127 && n < 160) || n === 0x2028 || n === 0x2029 ? ' ' : c; }).join('').trim();
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean;
}

/**
 * The endpoints a simulation blocks: Red or Inconsistent, and running code in the page
 * or receiving data from it. Passive and framed endpoints stay: blocking them says
 * nothing about the chain.
 * @param {object} inventory
 */
export function endpointsToBlock(inventory) {
  return inventory.endpoints
    .filter((e) => (e.state === STATE.RED || e.state === STATE.INCONSISTENT) && roleClassOf(e) === 'active')
    .map((e) => ({ endpoint: e.key, host: e.host, party: e.party, organisation: e.organisation, state: e.state, roles: [...e.pageRoles], tier: e.dataTier, rule: e.weakRule ?? e.ruleIds?.[0] ?? null }))
    .sort((a, b) => (a.endpoint < b.endpoint ? -1 : a.endpoint > b.endpoint ? 1 : 0));
}

/** Endpoint keys of the page's own origin: the base URL of the run and its main role. */
export function pageOriginKeys(baseURL, roles = {}) {
  return new Set([baseURL, roles?.main].map((o) => endpointOf(o ?? '')?.key).filter(Boolean));
}

function bump(map, key) {
  map.set(key, (map.get(key) ?? 0) + 1);
}

/**
 * Counts what one run saw through Playwright's page events.
 * @param {Set<string>} blocked endpoint keys blocked in this run
 */
export function createCollector(blocked = new Set()) {
  const failed = new Map();
  const blockedCounts = new Map();
  const consoleErrors = { count: 0, first: null };
  const exceptions = { count: 0, first: null };
  let blockNotices = 0;
  return {
    /** A request that failed: kept as its endpoint and error code only. */
    requestFailed(url, errorText) {
      const key = endpointOf(url)?.key ?? 'other';
      if (blocked.has(key)) { bump(blockedCounts, key); return; }
      bump(failed, `${key} ${firstLine(errorText, 80) || 'failed'}`);
    },
    /** A console message. Only errors count; the browser's own note about a blocked request is counted apart. */
    console(type, text) {
      if (type !== 'error') return;
      if (String(text ?? '').includes('ERR_BLOCKED_BY_CLIENT')) { blockNotices += 1; return; }
      consoleErrors.count += 1;
      consoleErrors.first ??= firstLine(text);
    },
    /** An uncaught exception in a page. */
    exception(error) {
      exceptions.count += 1;
      exceptions.first ??= firstLine(error?.message ?? error);
    },
    summary() {
      const list = (map, shape) => [...map.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, LIST_MAX).map(shape);
      const total = (map) => [...map.values()].reduce((n, v) => n + v, 0);
      return {
        failedRequests: {
          count: total(failed),
          endpoints: list(failed, ([k, count]) => { const at = k.indexOf(' '); return { endpoint: k.slice(0, at), error: k.slice(at + 1), count }; }),
        },
        blockedRequests: { count: total(blockedCounts), endpoints: list(blockedCounts, ([endpoint, count]) => ({ endpoint, count })) },
        consoleErrors: { ...consoleErrors },
        blockNotices,
        exceptions: { ...exceptions },
      };
    },
  };
}

/**
 * Compare a blocked run with the unblocked one.
 * @param {{journey: object, events: object}} unblocked
 * @param {{journey: object, events: object}} blocked
 * @param {string} [endpoint] the endpoint the result is for, to count its blocked requests
 * @returns {{verdict: string, breaks: boolean, blockedRequests: number|null, signals: object[]}}
 */
export function compareRuns(unblocked, blocked, endpoint = null) {
  const signals = [];
  const u = unblocked.events;
  const b = blocked.events;
  if (!unblocked.journey.error && blocked.journey.error) {
    signals.push({ kind: 'journey-stopped', text: `The journey stopped at step ${blocked.journey.failedStep} of ${blocked.journey.total}: ${firstLine(blocked.journey.error)}` });
  }
  if (b.exceptions.count > u.exceptions.count) {
    signals.push({ kind: 'exceptions', text: `${b.exceptions.count} uncaught exception(s), against ${u.exceptions.count} without blocking. First: ${b.exceptions.first ?? ''}` });
  }
  if (b.consoleErrors.count > u.consoleErrors.count) {
    signals.push({ kind: 'console-errors', text: `${b.consoleErrors.count} console error(s), against ${u.consoleErrors.count} without blocking. First: ${b.consoleErrors.first ?? ''}` });
  }
  if (b.failedRequests.count > u.failedRequests.count) {
    const before = new Set(u.failedRequests.endpoints.map((f) => f.endpoint));
    const fresh = [...new Set(b.failedRequests.endpoints.map((f) => f.endpoint).filter((e) => !before.has(e)))];
    signals.push({ kind: 'failed-requests', text: `${b.failedRequests.count} other request(s) failed, against ${u.failedRequests.count} without blocking${fresh.length ? `; new: ${fresh.slice(0, 5).join(', ')}` : ''}.` });
  }
  const blockedRequests = endpoint ? (b.blockedRequests.endpoints.find((x) => x.endpoint === endpoint)?.count ?? 0) : b.blockedRequests.count;
  const breaks = signals.length > 0;
  return { verdict: breaks ? BREAKAGE.BREAKS : BREAKAGE.NONE, breaks, blockedRequests, signals };
}

// ---- report ----------------------------------------------------------------------------------

const ROLE_WORDS = { 'executes': 'runs code', 'receives-data': 'receives data', 'frames': 'framed', 'passive': 'passive' };

function eventsLine(events) {
  if (!events) return 'not recorded';
  const c = events.consoleErrors;
  const x = events.exceptions;
  return `${events.failedRequests.count} failed request(s); ${c.count} console error(s)${c.first ? ` (first: ${mdCell(c.first)})` : ''}; ${x.count} uncaught exception(s)${x.first ? ` (first: ${mdCell(x.first)})` : ''}`;
}

function evidenceText(t) {
  const r = t.result;
  if (!r) return 'Not run.';
  const parts = [];
  parts.push(r.blockedRequests ? `${r.blockedRequests} request(s) blocked.` : 'No request to it was made in the blocked run, so blocking it was not tested.');
  if (t.blockedWith?.length > 1) parts.push(`Blocked together with ${t.blockedWith.length - 1} other endpoint(s).`);
  for (const s of r.signals) parts.push(s.text);
  if (!r.signals.length) parts.push('The journey completed with no more failed requests, console errors or uncaught exceptions than without blocking.');
  return parts.join(' ');
}

/** The simulation report in Markdown. Every line says that it is a simulation. */
export function simulationMarkdown(result) {
  const lines = [];
  lines.push(`# Schrödinger’s Cop simulation (report only): ${SIMULATION_OUTCOME_TEXT[result.outcome] ?? mdCell(result.outcome)}`);
  lines.push('');
  lines.push('> This is a simulation. The runner blocked the Red and Inconsistent endpoints that run code in the page or receive data from it, ran the journey again and compared it with a run without blocking. It is not a recording and not a gate result, and it is never used as a baseline.');
  lines.push('');
  lines.push(`- Environment: ${mdCell(result.environment)} (${mdCell(result.baseURL)})`);
  lines.push(`- Mode: ${mdCell(result.mode)}`);
  lines.push(`- Vantage: ${mdCell(result.vantage)}`);
  lines.push(`- Started: ${mdCell(result.startedAt)}; duration ${Math.round((result.durationMs ?? 0) / 100) / 10} s; ${result.runs} run(s) of the journey`);
  if (result.preflight) {
    const p = result.preflight;
    lines.push(`- Preflight: ${p.status === 'pq-ok' ? `PQ negotiated (${mdCell(p.group)}) with ${mdCell(p.endpoint)}` : p.status === 'disabled' ? 'switched off' : `${mdCell(p.status)}${p.group ? ` (${mdCell(p.group)})` : ''} with ${mdCell(p.endpoint)}`}`);
  }
  if (result.unblocked) {
    const j = result.unblocked.journey;
    lines.push(`- Without blocking: journey ${j.completed} of ${j.total} step(s)${j.error ? ` (stopped: ${mdCell(firstLine(j.error))})` : ''}; ${eventsLine(result.unblocked.events)}`);
  }
  if (result.together) {
    const j = result.together.journey;
    lines.push(`- With all ${result.endpoints.length} endpoint(s) blocked: journey ${j.completed} of ${j.total} step(s)${j.error ? ` (stopped: ${mdCell(firstLine(j.error))})` : ''}; ${eventsLine(result.together.events)}`);
  }
  lines.push('');

  if (result.outcome === SIMULATION_OUTCOME.PAGE_ORIGIN) {
    lines.push('## Not run');
    lines.push('');
    lines.push(`The page’s own origin (${result.pageOrigin.map(mdCell).join(', ')}) is among the endpoints to block. Blocking it blocks the page itself, so the simulation stopped before any blocked run. Fix the key exchange of that origin first.`);
    lines.push('');
  }
  if (result.outcome === SIMULATION_OUTCOME.NOTHING_TO_BLOCK) {
    lines.push('No endpoint that runs code in the page or receives data from it is Red or Inconsistent in the unblocked run. There was nothing to block.');
    lines.push('');
  }
  if (result.outcome === SIMULATION_OUTCOME.JOURNEY_INCOMPLETE) {
    lines.push('The journey did not complete without blocking, so no blocked run was compared. Repair the script or the selectors, then run again.');
    lines.push('');
  }
  if (result.endpoints?.length) {
    lines.push(result.outcome === SIMULATION_OUTCOME.COMPLETED ? '## Blocked endpoints (simulation)' : '## Endpoints that would be blocked');
    lines.push('');
    lines.push('| Result | Endpoint | Role | State | Rule | Evidence |');
    lines.push('| --- | --- | --- | --- | --- | --- |');
    for (const t of result.endpoints) {
      const verdict = t.result ? BREAKAGE_TEXT[t.result.verdict] : 'Not run';
      lines.push(`| ${verdict} | ${mdCell(t.endpoint)} | ${t.roles.map((r) => ROLE_WORDS[r] ?? r).join(', ')}${t.tier && t.tier !== 'none' ? ` (data tier ${mdCell(t.tier)})` : ''} | ${mdCell(t.state)} | ${mdCell(t.rule)} | ${mdCell(evidenceText(t))} |`);
    }
    lines.push('');
  }
  for (const note of result.notes ?? []) {
    lines.push(`> ${mdCell(note)}`);
    lines.push('');
  }
  lines.push('---');
  lines.push('Simulation only. “No observed breakage” means that this journey, in this run, showed nothing more going wrong; parts of the site the journey does not reach can still depend on the endpoint. Console text is reduced to counts and a first line.');
  lines.push(LIMITS_STATEMENT);
  lines.push(SENSITIVITY_NOTICE);
  lines.push('');
  return lines.join('\n');
}

/** The simulation as data. Its format is not a baseline's, and the runner refuses it as one. */
export function simulationJson(result) {
  return {
    format: SIMULATION_FORMAT,
    formatVersion: SIMULATION_FORMAT_VERSION,
    simulation: true,
    label: 'Simulation (report only). Not a recording, not a gate result, never a baseline.',
    ...result,
    limits: LIMITS_STATEMENT,
    notice: SENSITIVITY_NOTICE,
  };
}
