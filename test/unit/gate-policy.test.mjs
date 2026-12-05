// Work package 8: a gate that knows what an endpoint does in the page.

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  BASELINE_FORMAT_VERSION, SIMULATION_FORMAT, VANTAGE, buildBaseline, buildGateBundle, defaultPolicy, evaluateGate, exposureOf,
  normalisePolicy, roleClassOf, summaryMarkdown, upgradeBaseline, validateBaseline, withPriority, OUTCOME, SENSITIVITY_NOTICE,
} from '../../extension/core/index.js';
import { CLASSICAL, scriptInitiator, sampleSite } from '../helpers/cdp-fixtures.mjs';
import { sampleJourney } from '../helpers/journey-fixture.mjs';

const DOC = 'https://www.example.com/';
const policy = (extra) => normalisePolicy({ format: 'schrodingers-cop-policy', formatVersion: 2, ...extra }).policy;

function site(mutate) {
  const page = sampleSite();
  if (mutate) mutate(page);
  return page.recording('example.com', {}, { steps: sampleJourney() });
}
const summary = (mutate, options = {}) => buildBaseline(site(mutate), { environment: 'staging', ...options });
const failing = (result) => result.findings.filter((f) => f.action === 'fail').map((f) => [f.type, f.endpoint]);

/** A classical tracking script: it runs in the page and sends a beacon home. */
const addTracker = (page) => {
  page.parserScript('https://cdn.trackco.example/t.js', DOC, { tls: { ...CLASSICAL, subjectName: '*.trackco.example' } });
  page.request('https://cdn.trackco.example/hit', { type: 'Ping', method: 'POST', body: true, initiator: scriptInitiator('https://cdn.trackco.example/t.js'), tls: { ...CLASSICAL, subjectName: '*.trackco.example' } });
};
/** A classical image host: passive content only. */
const addImage = (page) => page.request('https://img.photohost.example/p.png', { type: 'Image', tls: { ...CLASSICAL, subjectName: 'img.photohost.example' } });

test('acceptance: a classical tracking script fails the gate; a classical image host only warns (WP8)', () => {
  const baseline = summary();

  const tracked = evaluateGate(baseline, summary(addTracker), defaultPolicy());
  assert.equal(tracked.failed, true);
  assert.deepEqual(failing(tracked), [
    ['new-endpoint', 'https://cdn.trackco.example:443'],
    ['new-red-active', 'https://cdn.trackco.example:443'],
  ]);
  const red = tracked.findings.find((f) => f.type === 'new-red-active');
  assert.deepEqual(red.roles, ['executes', 'receives-data']);
  assert.match(red.message, /runs code in the page and receives page data .* and is red \(R-KEX-CLASSICAL\)/);
  assert.ok(!tracked.findings.some((f) => f.type === 'new-red'), 'the role-aware type takes the place of new-red');

  const imaged = evaluateGate(baseline, summary(addImage), defaultPolicy());
  assert.equal(imaged.failed, false);
  const forImage = imaged.findings.filter((f) => f.endpoint === 'https://img.photohost.example:443');
  assert.deepEqual(forImage.map((f) => [f.type, f.action]).sort(), [['new-endpoint', 'warn'], ['new-red-passive', 'warn']]);
  assert.ok(forImage.find((f) => f.type === 'new-endpoint').capped, 'new-endpoint is held at passiveNewEndpoint');
  assert.match(forImage.find((f) => f.type === 'new-endpoint').message, /Held at warn: the endpoint only serves passive content/);
});

test('an existing link that turns red fails; a passive endpoint that turns red warns (WP8)', () => {
  const greenTracker = (page) => {
    page.parserScript('https://cdn.trackco.example/t.js', DOC, { tls: { subjectName: '*.trackco.example' } });
    page.request('https://img.photohost.example/p.png', { type: 'Image', tls: { subjectName: 'img.photohost.example' } });
  };
  const redTracker = (page) => {
    page.parserScript('https://cdn.trackco.example/t.js', DOC, { tls: { ...CLASSICAL, subjectName: '*.trackco.example' } });
    page.request('https://img.photohost.example/p.png', { type: 'Image', tls: { ...CLASSICAL, subjectName: 'img.photohost.example' } });
  };
  const result = evaluateGate(summary(greenTracker), summary(redTracker), defaultPolicy());
  const types = Object.fromEntries(result.findings.map((f) => [f.endpoint, [f.type, f.action, f.from]]));
  assert.deepEqual(types['https://cdn.trackco.example:443'], ['turned-red-active', 'fail', 'green']);
  assert.deepEqual(types['https://img.photohost.example:443'], ['new-red-passive', 'warn', 'green']);

  // Red in the baseline as an image host; now the same host serves a script: a red link nobody approved.
  const escalated = evaluateGate(summary(addImage), summary((page) => {
    addImage(page);
    page.parserScript('https://img.photohost.example/widget.js', DOC, { tls: { ...CLASSICAL, subjectName: 'img.photohost.example' } });
  }), defaultPolicy());
  assert.deepEqual(failing(escalated), [['turned-red-active', 'https://img.photohost.example:443']]);
  assert.equal(escalated.findings[0].from, 'red, passive');
});

test('Inconsistent counts as red, and a framed endpoint is judged like a passive one (decisions D1, D3)', () => {
  const mixed = (page) => {
    page.parserScript('https://api.mixed.example/a.js', DOC, { tls: { subjectName: 'api.mixed.example' }, connectionId: 7001 });
    page.parserScript('https://api.mixed.example/b.js', DOC, { tls: { ...CLASSICAL, subjectName: 'api.mixed.example' }, connectionId: 7002 });
  };
  const run = summary(mixed);
  assert.equal(run.endpoints.find((e) => e.endpoint === 'https://api.mixed.example:443').state, 'inconsistent');
  const result = evaluateGate(summary(), run, defaultPolicy());
  const f = result.findings.find((x) => x.type === 'new-red-active');
  assert.equal(f.state, 'inconsistent');
  assert.match(f.message, /is Inconsistent \(R-KEX-MIXED/);

  const framed = summary((page) => page.frame('F-CHAT', 'https://embed.chatco.example/w.html', { request: { tls: { ...CLASSICAL, subjectName: 'embed.chatco.example' } } }));
  const chat = framed.endpoints.find((e) => e.endpoint === 'https://embed.chatco.example:443');
  assert.deepEqual(chat.pageRoles, ['frames']);
  assert.equal(roleClassOf(chat), 'passive');
  const framedResult = evaluateGate(summary(), framed, defaultPolicy());
  assert.equal(framedResult.failed, false);
  assert.deepEqual(framedResult.findings.filter((x) => x.endpoint === chat.endpoint).map((x) => [x.type, x.action]).sort(), [['new-endpoint', 'warn'], ['new-red-passive', 'warn']]);

  // passiveNewEndpoint fail judges a new passive or framed endpoint like any other.
  assert.equal(evaluateGate(summary(), framed, policy({ passiveNewEndpoint: 'fail' })).failed, true);
  // Any other action the policy asks for is kept, for a passive endpoint too.
  assert.deepEqual(failing(evaluateGate(summary(), framed, policy({ findings: { 'new-red-passive': 'fail' } }))), [['new-red-passive', chat.endpoint]]);
});

test('certificate expiry is an optional failure; a missing certFlags field reads as none (WP8, WP5)', () => {
  const baseline = summary();
  const run = summary();
  const ga = run.endpoints.find((e) => e.endpoint === 'https://www.google-analytics.com:443');
  ga.certFlags = ['R-CERT-EXPIRING', 'R-CERT-RENEWAL-LATE'];
  const off = evaluateGate(baseline, run, defaultPolicy());
  assert.equal(off.failed, false, 'off by default');
  assert.deepEqual(off.findings.map((f) => [f.type, f.action]), [['cert-expiring', 'ignore']]);
  const on = evaluateGate(baseline, run, policy({ findings: { 'cert-expiring': 'fail' } }));
  assert.deepEqual(failing(on), [['cert-expiring', 'https://www.google-analytics.com:443']]);

  for (const e of run.endpoints) delete e.certFlags;
  assert.deepEqual(evaluateGate(baseline, run, policy({ findings: { 'cert-expiring': 'fail' } })).findings, []);
});

test('first party by name, third party by infrastructure: reported until a baseline approves it (WP8)', () => {
  const infra = [{ id: 'role:main', host: 'www.example.com', target: 'd111.cloudfront.net', organisation: 'Amazon Web Services' }];
  const run = summary(undefined, { infrastructure: infra });
  assert.deepEqual(run.infrastructure, infra);
  const result = evaluateGate(summary(), run, defaultPolicy());
  assert.deepEqual(result.findings.map((f) => [f.type, f.action, f.organisation]), [['foreign-infrastructure', 'warn', 'Amazon Web Services']]);
  assert.match(result.findings[0].message, /www\.example\.com is a first-party name, but it resolves through d111\.cloudfront\.net to the infrastructure of Amazon Web Services/);
  assert.deepEqual(evaluateGate(run, run, defaultPolicy()).findings, [], 'a baseline that lists the host approves it');
  const moved = summary(undefined, { infrastructure: [{ ...infra[0], target: 'x.akamaiedge.net', organisation: 'Akamai' }] });
  assert.equal(evaluateGate(run, moved, defaultPolicy()).findings[0].organisation, 'Akamai', 'another organisation is reported again');
});

test('baseline format 2 carries roles, state, tier and vantage; a format 1 file still loads (WP8)', () => {
  const v2 = summary();
  assert.equal(BASELINE_FORMAT_VERSION, 2);
  assert.equal(v2.formatVersion, 2);
  assert.equal(v2.source.vantage, VANTAGE.EXTENSION);
  assert.equal(v2.notice, SENSITIVITY_NOTICE);
  assert.equal(v2.pageVerdict, 'red');
  const ga = v2.endpoints.find((e) => e.endpoint === 'https://www.google-analytics.com:443');
  assert.deepEqual([ga.state, ga.pageRoles, ga.dataTier, ga.weakRule], ['red', ['executes', 'receives-data'], 'medium', 'R-KEX-CLASSICAL']);
  assert.deepEqual(ga.chainFindings, ['EXPOSURE-HNDL', 'INTEGRITY-FUTURE']);
  assert.equal(buildBaseline(site(), { environment: 'x' }).source.vantage, 'browser-extension');
  const runner = sampleSite().recording('example.com', { producer: 'gate-runner' });
  assert.equal(buildBaseline(runner, { environment: 'x' }).source.vantage, VANTAGE.CI_RUNNER);

  // A format 1 file as the extension wrote it before work package 8.
  const v1 = JSON.parse(JSON.stringify(v2));
  v1.formatVersion = 1;
  for (const key of ['pageVerdict', 'infrastructure', 'notice']) delete v1[key];
  delete v1.source.vantage;
  for (const e of v1.endpoints) for (const key of ['state', 'pageRoles', 'dataTier', 'weakRule', 'chainFindings', 'certFlags']) delete e[key];
  assert.deepEqual(validateBaseline(v1), []);
  const upgraded = upgradeBaseline(v1);
  assert.equal(upgraded.upgradedFrom, 1);
  assert.equal(upgraded.endpoints.find((e) => e.endpoint === ga.endpoint).state, 'red');
  assert.equal(upgraded.endpoints[0].pageRoles, null);
  assert.equal(v1.formatVersion, 1, 'the file itself is not changed');
  assert.deepEqual(evaluateGate(upgraded, summary(), defaultPolicy()).findings, [], 'the same site against a format 1 baseline passes');
  assert.deepEqual(failing(evaluateGate(upgraded, summary(addTracker), defaultPolicy())).map(([t]) => t), ['new-endpoint', 'new-red-active']);
  assert.deepEqual(validateBaseline({ ...v1, formatVersion: 3 }), ['formatVersion 3 is not supported.']);
  assert.match(validateBaseline({ format: SIMULATION_FORMAT })[0], /never used as a baseline/);
});

test('policy format 2 fields; a format 1 policy decides as before (WP8)', () => {
  const v1 = normalisePolicy({ format: 'schrodingers-cop-policy', formatVersion: 1, findings: { 'new-endpoint': 'fail', 'new-red': 'fail' } });
  assert.deepEqual(v1.problems, []);
  assert.equal(v1.policy.passiveNewEndpoint, 'fail');
  assert.equal(v1.policy.findings['new-red-passive'], 'fail');
  const old = evaluateGate(summary(), summary(addImage), v1.policy);
  assert.equal(old.failed, true, 'under a format 1 policy a classical image host fails, as it did');
  assert.deepEqual(failing(old).map(([t]) => t), ['new-endpoint', 'new-red-passive']);

  // In format 2, new-red passes its action down to a role-aware type the file leaves out.
  const lenient = policy({ findings: { 'new-red': 'warn', 'new-red-passive': 'ignore' } });
  assert.deepEqual([lenient.findings['new-red-active'], lenient.findings['turned-red-active'], lenient.findings['new-red-passive']], ['warn', 'warn', 'ignore']);

  const good = normalisePolicy({ format: 'schrodingers-cop-policy', formatVersion: 2, passiveNewEndpoint: 'ignore', shelfLife: 'over-10', priorityMapping: { 'not-set': 'P1', highRaises: false }, cnameCheck: false });
  assert.deepEqual(good.problems, []);
  assert.deepEqual([good.policy.passiveNewEndpoint, good.policy.shelfLife, good.policy.priorityMapping['not-set'], good.policy.priorityMapping['1-to-5'], good.policy.cnameCheck], ['ignore', 'over-10', 'P1', 'P2', false]);
  const bad = normalisePolicy({ format: 'schrodingers-cop-policy', formatVersion: 9, passiveNewEndpoint: 'loud', shelfLife: 'forever', priorityMapping: { 'not-set': 'P0' }, cnameCheck: 'yes', findings: { 'cert-expiring': 'maybe' } });
  assert.equal(bad.problems.length, 6, bad.problems.join(' | '));

  const bundle = buildGateBundle(sampleSite().recording('example.com', { shelfLife: '5-to-10' }, { steps: sampleJourney() }), { environment: 'production' });
  const exported = JSON.parse(bundle.files.find((f) => f.name === 'policy.json').text);
  assert.equal(exported.formatVersion, 2);
  assert.equal(exported.shelfLife, '5-to-10', 'the bundle carries the shelf life of the recording');
  assert.equal(exported.passiveNewEndpoint, 'warn');
  assert.equal(JSON.parse(bundle.files.find((f) => f.name === 'baselines/production.baseline.json').text).formatVersion, 2);
});

test('the gate report gives each EXPOSURE-HNDL finding its priority from the shelf life (WP8, WP4)', () => {
  const rec = site(addTracker);
  const notSet = exposureOf(rec.inventory, defaultPolicy());
  assert.equal(notSet.shelfLife, 'not-set');
  assert.deepEqual(notSet.findings.map((f) => [f.endpoint, f.priority]).sort(), [['https://cdn.trackco.example:443', 'P2'], ['https://www.google-analytics.com:443', 'P2']]);
  const long = exposureOf(rec.inventory, policy({ shelfLife: 'over-10' }));
  assert.ok(long.findings.every((f) => f.priority === 'P1'));
  assert.equal(rec.inventory.findings.find((f) => f.id === 'EXPOSURE-HNDL').priority, 'P2', 'the recording keeps its own priority; the policy decides the report');

  const evaluation = withPriority({ ...evaluateGate(summary(), buildBaseline(rec, { environment: 'staging' }), defaultPolicy()), runs: 1 }, long);
  assert.equal(evaluation.findings.find((f) => f.type === 'new-red-active').priority, 'P1');
  assert.equal(evaluation.findings.find((f) => f.type === 'new-red-active').action, 'fail', 'priority never changes an action');

  const md = summaryMarkdown({
    outcome: OUTCOME.GATE_FAILED, environment: 'staging', baseURL: DOC, mode: 'pre-deploy', vantage: 'ci-runner', startedAt: '2026-12-05T09:00:00Z', durationMs: 1,
    journey: { completed: 1, total: 1 }, run: { verdict: 'red', pageVerdict: 'red', counts: rec.inventory.counts }, evaluation, exposure: long, versions: {}, notes: [],
  });
  assert.match(md, /- Vantage: ci-runner/);
  assert.match(md, /## Exposure and priority/);
  assert.match(md, /Shelf life: Over 10 years/);
  assert.match(md, /\| P1 \| https:\/\/cdn\.trackco\.example:443 \|/);
  assert.match(md, /\| fail \| New red link \| https:\/\/cdn\.trackco\.example:443 \| .* Priority P1\. \|/);
  assert.ok(md.includes(SENSITIVITY_NOTICE), 'the summary keeps the sensitivity notice');
});
