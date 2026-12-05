// Work package 9: the parts of the simulate command that do not drive a browser.

import test from 'node:test';
import assert from 'node:assert/strict';

import { SIMULATION_FORMAT, validateBaseline } from '../../extension/core/index.js';
import {
  BREAKAGE, FIRST_LINE_MAX, SIMULATION_OUTCOME, compareRuns, createCollector, endpointsToBlock, firstLine, pageOriginKeys, simulationExitCode,
  simulationJson, simulationMarkdown,
} from '../../gate/src/simulate.mjs';
import { CLASSICAL, sampleSite } from '../helpers/cdp-fixtures.mjs';

const NL = String.fromCharCode(10);

test('the endpoints to block are the Red and Inconsistent ones that run code or receive data', () => {
  const page = sampleSite();
  page.request('https://img.photohost.example/p.png', { type: 'Image', tls: { ...CLASSICAL, subjectName: 'img.photohost.example' } });
  page.frame('F-CHAT', 'https://embed.chatco.example/w.html', { request: { tls: { ...CLASSICAL, subjectName: 'embed.chatco.example' } } });
  const targets = endpointsToBlock(page.recording('example.com').inventory);
  assert.deepEqual(targets.map((t) => [t.endpoint, t.state, t.roles.join(' ')]), [['https://www.google-analytics.com:443', 'red', 'executes receives-data']]);
  assert.equal(targets[0].rule, 'R-KEX-CLASSICAL');
  assert.deepEqual([...pageOriginKeys('https://www.example.com', { main: 'https://www.example.com:8443' })], ['https://www.example.com:443', 'https://www.example.com:8443']);
});

test('page events are kept as counts and one clamped first line; requests as endpoint and error only', () => {
  const blocked = new Set(['https://cdn.trackco.example:443']);
  const c = createCollector(blocked);
  c.requestFailed('https://cdn.trackco.example/t.js?uid=SECRET-QUERY', 'net::ERR_BLOCKED_BY_CLIENT');
  c.requestFailed('https://cdn.trackco.example/t2.js', 'net::ERR_BLOCKED_BY_CLIENT');
  c.requestFailed('https://api.shop.example/cart?token=SECRET-QUERY', 'net::ERR_CONNECTION_RESET');
  c.console('error', 'Failed to load resource: net::ERR_BLOCKED_BY_CLIENT');
  c.console('log', 'not an error');
  c.console('error', `Uncaught TypeError: widget is undefined at https://www.shop.example/app.js?session=SECRET-QUERY${NL}second line with SECRET-SECOND`);
  c.console('error', 'a later error');
  c.exception(new Error(`${'x'.repeat(500)}${NL}stack SECRET-STACK`));
  const s = c.summary();
  assert.deepEqual(s.blockedRequests, { count: 2, endpoints: [{ endpoint: 'https://cdn.trackco.example:443', count: 2 }] });
  assert.deepEqual(s.failedRequests, { count: 1, endpoints: [{ endpoint: 'https://api.shop.example:443', error: 'net::ERR_CONNECTION_RESET', count: 1 }] });
  assert.equal(s.blockNotices, 1, 'the browser’s note about a blocked request is not a console error of the page');
  assert.equal(s.consoleErrors.count, 2);
  assert.match(s.consoleErrors.first, /^Uncaught TypeError: widget is undefined/);
  assert.equal(s.exceptions.count, 1);
  assert.equal(s.exceptions.first.length, FIRST_LINE_MAX);
  const text = JSON.stringify(s);
  for (const secret of ['SECRET-SECOND', 'SECRET-STACK', 'uid=', 'token=', '/cart']) assert.ok(!text.includes(secret), secret);
  assert.equal(firstLine(`one${String.fromCharCode(9)}two${NL}three`), 'one two');
});

test('a blocked run is compared with the unblocked run: breaks, or no observed breakage, with the evidence', () => {
  const quiet = () => createCollector().summary();
  const unblocked = { journey: { completed: 2, total: 2, error: null }, events: quiet() };
  const blockedSet = new Set(['https://cdn.widgetco.example:443']);
  const c = createCollector(blockedSet);
  c.requestFailed('https://cdn.widgetco.example/w.js', 'net::ERR_BLOCKED_BY_CLIENT');
  c.exception(new Error('Widget is not defined'));
  const broken = { journey: { completed: 1, total: 2, error: 'locator.click: Timeout 3000ms exceeded.', failedStep: 2 }, events: c.summary() };
  const r = compareRuns(unblocked, broken, 'https://cdn.widgetco.example:443');
  assert.equal(r.verdict, BREAKAGE.BREAKS);
  assert.equal(r.blockedRequests, 1);
  assert.deepEqual(r.signals.map((s) => s.kind), ['journey-stopped', 'exceptions']);
  assert.match(r.signals[0].text, /The journey stopped at step 2 of 2: locator\.click/);

  const fine = compareRuns(unblocked, { journey: unblocked.journey, events: quiet() }, 'https://cdn.widgetco.example:443');
  assert.equal(fine.verdict, BREAKAGE.NONE);
  assert.equal(fine.blockedRequests, 0);
});

test('the simulation report says simulation, is never a baseline, and keeps the notice (WP9)', () => {
  const quiet = createCollector().summary();
  const result = {
    simulation: true, outcome: SIMULATION_OUTCOME.COMPLETED, environment: 'staging', baseURL: 'https://www.shop.example', mode: 'pre-deploy', vantage: 'ci-runner',
    startedAt: '2026-12-05T10:00:00Z', durationMs: 4200, runs: 2, preflight: { status: 'pq-ok', group: 'X25519MLKEM768', endpoint: 'https://pq.example' },
    unblocked: { journey: { completed: 2, total: 2 }, events: quiet }, together: { journey: { completed: 1, total: 2, error: 'stopped' }, events: quiet },
    endpoints: [{
      endpoint: 'https://cdn.widgetco.example:443', state: 'red', roles: ['executes'], tier: 'none', rule: 'R-KEX-CLASSICAL',
      result: { verdict: 'breaks', blockedRequests: 1, signals: [{ kind: 'journey-stopped', text: 'The journey stopped at step 2 of 2: [click](https://x.example/a)' }] }, blockedWith: ['https://cdn.widgetco.example:443'],
    }],
    notes: [], versions: {},
  };
  const md = simulationMarkdown(result);
  assert.match(md, /^# Schrödinger’s Cop simulation \(report only\): Simulation complete/);
  assert.match(md, /This is a simulation\./);
  assert.match(md, /\| Breaks \| https:\/\/cdn\.widgetco\.example:443 \| runs code \| red \| R-KEX-CLASSICAL \| 1 request\(s\) blocked\./);
  assert.ok(!md.includes('[click](https'), 'page-derived text cannot form a link');
  assert.match(md, /Confidential: a recording is sensitive data/);
  assert.doesNotMatch(md, /quantum[\s-]?(safe|secure|proof)/i);

  const data = simulationJson(result);
  assert.equal(data.format, SIMULATION_FORMAT);
  assert.equal(data.simulation, true);
  assert.match(data.label, /Simulation \(report only\)/);
  assert.match(validateBaseline(data)[0], /never used as a baseline/);

  const stopped = simulationMarkdown({ ...result, outcome: SIMULATION_OUTCOME.PAGE_ORIGIN, pageOrigin: ['https://www.shop.example:443'], together: null, endpoints: result.endpoints.map((e) => ({ ...e, result: null })) });
  assert.match(stopped, /Simulation not run: the page’s own origin would be blocked/);
  assert.match(stopped, /stopped before any blocked run/);
  assert.match(stopped, /\| Not run \|/);

  assert.equal(simulationExitCode(SIMULATION_OUTCOME.COMPLETED), 0);
  assert.equal(simulationExitCode(SIMULATION_OUTCOME.PAGE_ORIGIN), 0);
  assert.equal(simulationExitCode(SIMULATION_OUTCOME.JOURNEY_INCOMPLETE), 2);
  assert.equal(simulationExitCode(SIMULATION_OUTCOME.NO_PQ), 3);
});
