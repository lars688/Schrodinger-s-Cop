import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  EXIT, FORBIDDEN_METHOD_PATTERNS, OUTCOME, ProtocolError, buildBaseline, buildGateBundle, confirmFindings, createGuard,
  defaultPolicy, endpointIdentity, evaluateGate, exitCodeFor, junitXml, normalisePolicy, resolveRoles, summaryMarkdown, validateBaseline,
  validateRuleSet,
} from '../../extension/core/index.js';
import { Page, CLASSICAL, sampleSite } from '../helpers/cdp-fixtures.mjs';
import { sampleJourney } from '../helpers/journey-fixture.mjs';

const policy = () => normalisePolicy(undefined).policy;
// A format 1 policy judges every endpoint alike, as the gate did before work package 8.
// The tests of the comparison itself (roles, allowlist, confirmation) use it, so that a
// passive test endpoint is not held at warn by passiveNewEndpoint of format 2.
const legacyPolicy = () => normalisePolicy({ format: 'schrodingers-cop-policy', formatVersion: 1 }).policy;

function site(mutate) {
  const page = sampleSite();
  if (mutate) mutate(page);
  return page.recording('example.com', {}, { steps: sampleJourney() });
}

test('baseline names its source recording, date and environment (PW-06)', () => {
  const rec = site();
  const baseline = buildBaseline(rec, { environment: 'staging', createdAt: '2026-12-04T09:30:00.000Z' });
  assert.deepEqual(validateBaseline(baseline), []);
  assert.equal(baseline.environment, 'staging');
  assert.equal(baseline.source.recordingId, 'rec-test-1');
  assert.match(baseline.source.recordedAt, /^2026-12-04T/);
  assert.equal(baseline.source.targetDomain, 'example.com');
  assert.equal(baseline.versions.ruleSet, '1.1.0');
  assert.deepEqual(baseline.roles, { main: 'https://www.example.com' });
  const ids = baseline.endpoints.map((e) => e.id);
  assert.deepEqual(ids, ['https://cdn.jsdelivr.net:443', 'https://www.google-analytics.com:443', 'https://www.googletagmanager.com:443', 'role:main']);
  const ga = baseline.endpoints.find((e) => e.endpoint === 'https://www.google-analytics.com:443');
  assert.equal(ga.verdict, 'red');
  assert.deepEqual(ga.groups, ['X25519']);
  assert.deepEqual(ga.certIssuers, ['YE1']);
  assert.ok(baseline.components.some((c) => c.product === 'Google Tag Manager'));
  assert.ok(!JSON.stringify(baseline).includes('QUERY-SECRET-TOKEN'));
  assert.ok(validateBaseline({ format: 'x' }).length > 0);
});

test('a run that matches its baseline passes', () => {
  const baseline = buildBaseline(site(), { environment: 'staging' });
  const run = buildBaseline(site(), { environment: 'staging', status: 'proposed' });
  const result = evaluateGate(baseline, run, policy());
  assert.deepEqual(result.findings, []);
  assert.equal(result.failed, false);
});

test('acceptance: one added third-party script fails the gate and names the new endpoint (GATE-03)', () => {
  const baseline = buildBaseline(site(), { environment: 'staging' });
  const run = buildBaseline(site((page) => page.parserScript('https://widget.newvendor.net/w.js', 'https://www.example.com/')), { environment: 'staging' });
  const result = evaluateGate(baseline, run, policy());
  assert.equal(result.failed, true);
  const fails = result.findings.filter((f) => f.action === 'fail');
  assert.equal(fails.length, 1);
  assert.equal(fails[0].type, 'new-endpoint');
  assert.equal(fails[0].endpoint, 'https://widget.newvendor.net:443');
  assert.match(fails[0].message, /widget\.newvendor\.net/);
  assert.ok(result.findings.some((f) => f.type === 'new-component' && f.action === 'warn'));
});

test('an endpoint that turns red fails; lost evidence, removed endpoints and issuer changes warn by default (GATE-04, format 1 policy)', () => {
  const baseline = buildBaseline(site((page) => {
    page.request('https://api.partner.net/v1', { tls: { issuer: 'Old CA', subjectName: 'api.partner.net' } });
    page.request('https://img.partner.net/a.png', { tls: { subjectName: 'img.partner.net' } });
    page.request('https://gone.partner.net/a.png');
    page.request('https://cert.partner.net/a', { tls: { issuer: 'Old CA', subjectName: 'cert.partner.net' } });
  }), { environment: 'prod' });
  const run = buildBaseline(site((page) => {
    page.request('https://api.partner.net/v1', { tls: { ...CLASSICAL, issuer: 'Old CA', subjectName: 'api.partner.net' } });
    page.request('https://img.partner.net/a.png', { fromDiskCache: true });
    page.request('https://cert.partner.net/a', { tls: { issuer: 'New CA', subjectName: 'cert.partner.net' } });
  }), { environment: 'prod' });
  const result = evaluateGate(baseline, run, legacyPolicy());
  const byType = Object.fromEntries(result.findings.map((f) => [f.type, f]));
  // The roles were recorded, so the red finding is the role-aware kind of new red; under
  // a format 1 policy it takes the action of new-red.
  assert.deepEqual(Object.keys(byType).sort(), ['changed-issuer', 'lost-evidence', 'new-red-passive', 'removed-endpoint']);
  assert.equal(byType['new-red-passive'].action, 'fail');
  assert.equal(byType['new-red-passive'].endpoint, 'https://api.partner.net:443');
  assert.equal(byType['new-red-passive'].from, 'green');
  assert.equal(byType['lost-evidence'].action, 'warn');
  assert.equal(byType['lost-evidence'].endpoint, 'https://img.partner.net:443');
  assert.equal(byType['removed-endpoint'].endpoint, 'https://gone.partner.net:443');
  assert.equal(byType['changed-issuer'].from, 'Old CA');
  assert.equal(byType['changed-issuer'].to, 'New CA');
  assert.deepEqual(result.counts, { fail: 1, warn: 3, ignore: 0 });
  assert.equal(result.findings[0].action, 'fail', 'failing findings come first');

  // An endpoint that was red in the baseline and is still red is not a new red.
  const stillRed = evaluateGate(baseline, buildBaseline(site((page) => {
    page.request('https://api.partner.net/v1', { tls: { issuer: 'Old CA', subjectName: 'api.partner.net' } });
    page.request('https://img.partner.net/a.png', { tls: { subjectName: 'img.partner.net' } });
    page.request('https://gone.partner.net/a.png');
    page.request('https://cert.partner.net/a', { tls: { issuer: 'Old CA', subjectName: 'cert.partner.net' } });
  }), { environment: 'prod' }), legacyPolicy());
  assert.equal(stillRed.failed, false);

  // Without recorded roles (a recording made before roles existed) it is new-red, as before.
  const roleless = { ...run, endpoints: run.endpoints.map((e) => ({ ...e, pageRoles: null })) };
  const old = evaluateGate(baseline, roleless, legacyPolicy());
  assert.equal(old.findings.find((f) => f.endpoint === 'https://api.partner.net:443' && f.action === 'fail').type, 'new-red');
});

test('the policy file sets fail, warn or ignore per finding type', () => {
  const { policy: strict, problems } = normalisePolicy({
    format: 'schrodingers-cop-policy', formatVersion: 1,
    findings: { 'new-endpoint': 'warn', 'removed-endpoint': 'fail', 'new-component': 'ignore' },
  });
  assert.deepEqual(problems, []);
  const baseline = buildBaseline(site((page) => page.request('https://gone.partner.net/a.png')), { environment: 'prod' });
  const run = buildBaseline(site((page) => page.parserScript('https://widget.newvendor.net/w.js', 'https://www.example.com/')), { environment: 'prod' });
  const result = evaluateGate(baseline, run, strict);
  const byType = Object.fromEntries(result.findings.map((f) => [f.type, f.action]));
  assert.deepEqual(byType, { 'removed-endpoint': 'fail', 'new-endpoint': 'warn', 'new-component': 'ignore' });

  const bad = normalisePolicy({ format: 'nope', findings: { 'new-endpoint': 'explode', 'made-up': 'fail' }, confirmationRuns: 99, allowlist: [{}] });
  assert.equal(bad.problems.length, 5);
  assert.deepEqual(defaultPolicy().findings, {
    'new-endpoint': 'fail', 'new-red': 'fail', 'lost-evidence': 'warn', 'removed-endpoint': 'warn', 'new-component': 'warn', 'changed-issuer': 'warn',
    'new-red-active': 'fail', 'turned-red-active': 'fail', 'new-red-passive': 'warn', 'cert-expiring': 'ignore', 'foreign-infrastructure': 'warn', 'cert-ca-key': 'warn',
  });
});

test('allowlisted host patterns let rotating third parties change hosts (GATE-06)', () => {
  const { policy: p } = normalisePolicy({ format: 'schrodingers-cop-policy', formatVersion: 1, allowlist: [{ hosts: ['*.adrotate.net'], reason: 'rotating ad hosts' }] });
  const baseline = buildBaseline(site((page) => page.request('https://s1.adrotate.net/ad.js', { tls: { subjectName: '*.adrotate.net' } })), { environment: 'prod' });
  const rotated = buildBaseline(site((page) => page.request('https://s7.adrotate.net/ad.js', { tls: { subjectName: '*.adrotate.net' } })), { environment: 'prod' });
  assert.deepEqual(evaluateGate(baseline, rotated, p).findings.filter((f) => f.type !== 'new-component'), []);
  // Without the pattern the same run fails.
  assert.equal(evaluateGate(baseline, rotated, legacyPolicy()).failed, true);
  // The pattern approves the host, not a weaker connection.
  const rotatedRed = buildBaseline(site((page) => page.request('https://s9.adrotate.net/ad.js', { tls: { ...CLASSICAL, subjectName: '*.adrotate.net' } })), { environment: 'prod' });
  const result = evaluateGate(baseline, rotatedRed, p);
  assert.deepEqual(result.findings.filter((f) => f.action === 'fail').map((f) => [f.type, f.endpoint]), [['new-red-passive', 'https://s9.adrotate.net:443']]);

  // Nor a different weakness: the approved hosts are red for classical key exchange,
  // and a cleartext or TLS 1.2 host under the same pattern is still a new red.
  const classicalBase = buildBaseline(site((page) => page.request('https://s1.adrotate.net/ad.js', { tls: { ...CLASSICAL, subjectName: '*.adrotate.net' } })), { environment: 'prod' });
  const sameWeakness = buildBaseline(site((page) => page.request('https://s4.adrotate.net/ad.js', { tls: { ...CLASSICAL, subjectName: '*.adrotate.net' } })), { environment: 'prod' });
  assert.deepEqual(evaluateGate(classicalBase, sameWeakness, p).findings.filter((f) => f.action === 'fail'), [], 'the same weakness on a rotated host is approved');
  const cleartext = buildBaseline(site((page) => page.request('http://s5.adrotate.net/ad.js', { tls: null })), { environment: 'prod' });
  const worse = evaluateGate(classicalBase, cleartext, p);
  assert.deepEqual(worse.findings.filter((f) => f.action === 'fail').map((f) => [f.type, f.endpoint]), [['new-red-passive', 'http://s5.adrotate.net:80']]);
  assert.match(worse.findings.find((f) => f.type === 'new-red-passive').message, /not red for that reason \(cleartext-http\)/);
});

test('first-party hosts map to a role, so one baseline serves two environments (GATE-05)', () => {
  const prod = site((page) => page.request('https://static.example.com/app.css'));
  const baseline = buildBaseline(prod, { environment: 'production' });
  assert.deepEqual(baseline.roles, { main: 'https://www.example.com', static: 'https://static.example.com' });

  // The same site on staging hosts and a non-default port.
  const staging = new Page();
  const doc = 'https://staging.example.com:8443/';
  staging.document(doc, { cookies: true });
  staging.parserScript('https://staging.example.com:8443/assets/app.77aa00bb11.js', doc);
  staging.parserScript('https://cdn.jsdelivr.net/npm/lib@1/lib.min.js', doc);
  staging.parserScript('https://www.googletagmanager.com/gtm.js?id=GTM-ABC123', doc);
  staging.script('https://www.google-analytics.com/analytics.js', 'https://www.googletagmanager.com/gtm.js?id=GTM-ABC123', { tls: CLASSICAL });
  staging.request('https://www.google-analytics.com/collect', { tls: CLASSICAL, body: true, method: 'POST' });
  staging.request('https://static.staging.example.com/app.css');
  const stagingRec = staging.recording('example.com', { startUrl: doc });

  const roles = resolveRoles(baseline.roles, { baseURL: doc, overrides: { static: 'https://static.staging.example.com' } });
  assert.deepEqual(roles, { main: 'https://staging.example.com:8443', static: 'https://static.staging.example.com' });
  const run = buildBaseline(stagingRec, { environment: 'staging', roles });
  assert.equal(endpointIdentity('https://staging.example.com:8443', roles), 'role:main');
  assert.equal(endpointIdentity('wss://staging.example.com:8443', roles), 'role:main|websocket');
  const result = evaluateGate(baseline, run, legacyPolicy());
  assert.deepEqual(result.findings, [], JSON.stringify(result.findings, null, 1));

  // Without the role mapping the staging asset host is reported as new.
  const unmapped = buildBaseline(stagingRec, { environment: 'staging', roles: resolveRoles(baseline.roles, { baseURL: doc }) });
  const names = evaluateGate(baseline, unmapped, legacyPolicy()).findings.filter((f) => f.action === 'fail').map((f) => f.endpoint);
  assert.deepEqual(names, ['https://static.staging.example.com:443']);
});

test('confirmation runs drop failures that do not repeat (GATE-07)', () => {
  const baseline = buildBaseline(site(), { environment: 'prod' });
  const flaky = evaluateGate(baseline, buildBaseline(site((page) => page.request('https://sometimes.adnet.org/x.js')), { environment: 'prod' }), legacyPolicy());
  const clean = evaluateGate(baseline, buildBaseline(site(), { environment: 'prod' }), legacyPolicy());
  assert.equal(flaky.failed, true);
  const confirmed = confirmFindings([flaky, clean]);
  assert.equal(confirmed.failed, false);
  assert.equal(confirmed.unconfirmed.length, 1);
  assert.equal(confirmed.findings[0].action, 'warn');
  assert.match(confirmed.findings[0].message, /first run only/);
  const real = confirmFindings([flaky, flaky]);
  assert.equal(real.failed, true);
  assert.equal(real.findings[0].confirmedIn, 2);

  // A new third party that uses another host name on every load is the same finding in
  // both runs, and so is one that is red in one run and without evidence in the next.
  const withHost = (url, options) => evaluateGate(baseline, buildBaseline(site((page) => page.request(url, options)), { environment: 'prod' }), legacyPolicy());
  const rotating = confirmFindings([withHost('https://a81f.tracker-rotate.org/t.js', { tls: CLASSICAL }), withHost('https://c220.tracker-rotate.org/t.js', { tls: CLASSICAL })]);
  assert.equal(rotating.failed, true, 'a rotating host name does not get past the confirmation');
  assert.equal(rotating.unconfirmed.length, 0);
  const wavering = confirmFindings([withHost('https://x.tracker-rotate.org/t.js', { tls: CLASSICAL }), withHost('https://x.tracker-rotate.org/t.js', { tls: null, failed: true })]);
  assert.ok(wavering.findings.some((f) => f.type === 'new-endpoint' && f.action === 'fail'), 'the new endpoint is confirmed whatever its verdict in the second run');
});

test('exit codes separate the four outcomes; a broken journey is never a pass (GATE-08)', () => {
  assert.deepEqual(EXIT, { PASS: 0, GATE_FAILED: 1, JOURNEY_INCOMPLETE: 2, NO_PQ: 3, ERROR: 4 });
  assert.equal(exitCodeFor(OUTCOME.PASS), 0);
  assert.equal(exitCodeFor(OUTCOME.GATE_FAILED), 1);
  assert.equal(exitCodeFor(OUTCOME.JOURNEY_INCOMPLETE), 2);
  assert.equal(exitCodeFor(OUTCOME.NO_PQ), 3);
  assert.equal(exitCodeFor('anything else'), 4);
  assert.equal(new Set(Object.values(EXIT)).size, 5);
});

test('summary and JUnit artefacts (GATE-09)', () => {
  const rec = site((page) => page.parserScript('https://widget.newvendor.net/w<script>.js', 'https://www.example.com/'));
  const baseline = buildBaseline(site(), { environment: 'staging' });
  const evaluation = evaluateGate(baseline, buildBaseline(rec, { environment: 'staging' }), policy());
  const result = {
    outcome: OUTCOME.GATE_FAILED, environment: 'staging', baseURL: 'https://staging.example.com', mode: 'pre-deploy',
    startedAt: '2026-12-04T09:00:00.000Z', durationMs: 12345,
    journey: { completed: 9, total: 9, skippedRisk: 0 },
    preflight: { status: 'pq-ok', endpoint: 'https://pq.example.org', group: 'X25519MLKEM768' },
    run: { verdict: rec.inventory.verdict, counts: rec.inventory.counts },
    baseline, evaluation: { ...evaluation, runs: 1 },
    versions: { runner: '1.0.0', ruleSet: '1.0.0', pqAllowlist: '1', catalogue: '2026.12.0', chromium: '147.0' },
    notes: [],
  };
  const md = summaryMarkdown(result);
  assert.match(md, /^# Schrödinger’s Cop gate: Gate failed/);
  assert.match(md, /\| fail \| New endpoint \| https:\/\/widget\.newvendor\.net:443 \|/);
  assert.match(md, /PQ negotiated \(X25519MLKEM768\)/);
  assert.match(md, /with PQ key exchange observed/);
  assert.match(md, /never changes a baseline/);
  assert.ok(!md.includes('<script>'), 'page-derived text is escaped');

  const xml = junitXml(result);
  assert.match(xml, /^<\?xml version="1\.0" encoding="UTF-8"\?>\n<testsuites name="schrodingers-cop-gate" tests="\d+" failures="1" errors="0"/);
  assert.match(xml, /<failure type="new-endpoint" message="https:\/\/widget\.newvendor\.net:443 is not in the baseline/);
  assert.ok(!xml.includes('<script>'));
  assert.ok(xml.includes('w&lt;script&gt;.js') || xml.includes('%3Cscript%3E'));
  // Well-formed: every opened element closes.
  const opens = (xml.match(/<testcase /g) ?? []).length;
  const closes = (xml.match(/<\/testcase>/g) ?? []).length + (xml.match(/<testcase [^>]*\/>/g) ?? []).length;
  assert.equal(opens, closes);

  const broken = junitXml({ ...result, outcome: OUTCOME.JOURNEY_INCOMPLETE, evaluation: null, journey: { completed: 3, total: 9, error: 'Step 4: no element matches any recorded selector.' } });
  assert.match(broken, /errors="1"/);
  assert.match(broken, /<error type="journey-incomplete"/);
  const mdBroken = summaryMarkdown({ ...result, outcome: OUTCOME.JOURNEY_INCOMPLETE, evaluation: null, journey: { completed: 3, total: 9, error: 'Step 4: no element matches any recorded selector.' } });
  assert.match(mdBroken, /not a pass and not a gate failure/);
  assert.match(summaryMarkdown({ ...result, outcome: OUTCOME.NO_PQ, evaluation: null, preflight: { status: 'no-pq', endpoint: 'https://pq.example.org', group: 'X25519' } }), /cannot negotiate a PQ group/);
});

test('gate bundle: script, baseline, policy and rule set as plain text files (PW-05, PW-07)', () => {
  const rec = site();
  const bundle = buildGateBundle(rec, { environment: 'Production EU', generatedAt: '2026-12-04T09:30:00.000Z' });
  assert.deepEqual(bundle.files.map((f) => f.name), ['journey.ts', 'journey.spec.ts', 'baselines/production-eu.baseline.json', 'policy.json', 'ruleset.json', 'README.md', 'policy-pack.json']);
  for (const f of bundle.files) assert.equal(typeof f.text, 'string');
  const baseline = JSON.parse(bundle.files[2].text);
  assert.deepEqual(validateBaseline(baseline), []);
  assert.equal(baseline.environment, 'production-eu');
  assert.equal(baseline.status, 'approved');
  const p = JSON.parse(bundle.files[3].text);
  assert.deepEqual(normalisePolicy(p).problems, []);
  assert.deepEqual(validateRuleSet(JSON.parse(bundle.files[4].text)), []);
  assert.match(bundle.files[5].text, /Exit codes: 0 pass, 1 gate failed, 2 journey could not complete, 3 runner cannot negotiate PQ/);
  assert.match(bundle.files[5].text, /SCC_INPUT_1_EMAIL_ADDRESS/);
  const all = bundle.files.map((f) => f.text).join('\n');
  assert.ok(!all.includes('QUERY-SECRET-TOKEN'));
  assert.ok(!all.includes('TYPED-SECRET'));
});

// ---- debugger command guard ----------------------------------------------------

test('debugger commands pass a fixed allowlist; nothing forbidden is on any profile (SEC-03)', () => {
  const guards = [
    createGuard('capture', { recorderSource: 'RECORDER', worldName: 'scc', bindingName: 'sccStep', allowNavigation: () => true }),
    createGuard('capture'),
    createGuard('gate'),
    createGuard('lookup'),
  ];
  for (const guard of guards) {
    for (const method of guard.methods) {
      if (guard.profile === 'lookup' && method === 'Network.getResponseBody') continue; // only on tabs the extension opened itself
      for (const pattern of FORBIDDEN_METHOD_PATTERNS) assert.ok(!pattern.test(method), `${method} is on the ${guard.profile} allowlist`);
    }
  }
  const capture = guards[0];
  for (const method of ['Runtime.evaluate', 'Runtime.callFunctionOn', 'Network.getCookies', 'Network.getAllCookies', 'Storage.getCookies', 'Fetch.enable', 'Network.getResponseBody', 'Network.getRequestPostData', 'Network.setRequestInterception', 'Network.setBlockedURLs', 'Page.captureScreenshot', 'DOM.getOuterHTML', 'Input.insertText', 'Debugger.enable', 'constructor', '__proto__', 'toString']) {
    assert.throws(() => capture.command(method, {}), ProtocolError, method);
  }
  assert.throws(() => createGuard('gate').command('Page.navigate', { url: 'https://example.com' }), ProtocolError, 'the gate only observes');
  assert.throws(() => createGuard('gate').command('Runtime.enable', {}), ProtocolError);
  assert.throws(() => createGuard('nope'), ProtocolError);
});

test('command parameters are rebuilt from a whitelist', () => {
  let allowed = (u) => u.hostname.endsWith('example.com');
  const guard = createGuard('capture', { recorderSource: 'RECORDER', worldName: 'scc', bindingName: 'sccStep', allowNavigation: (u) => allowed(u) });
  assert.deepEqual(guard.command('Network.enable', { maxPostDataSize: 65536, maxTotalBufferSize: 1e9 }), { maxPostDataSize: 1 });
  assert.deepEqual(guard.command('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: false, filter: [{}] }), { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
  assert.deepEqual(guard.command('Page.reload', { ignoreCache: true, scriptToEvaluateOnLoad: 'alert(1)' }), { ignoreCache: true });
  assert.deepEqual(guard.command('Page.navigate', { url: 'https://www.example.com/a?b=1', referrer: 'x' }), { url: 'https://www.example.com/a?b=1' });
  assert.throws(() => guard.command('Page.navigate', { url: 'https://evil.example.org/' }), /outside the target domain/);
  assert.throws(() => guard.command('Page.navigate', { url: 'javascript:alert(1)' }), ProtocolError);
  assert.throws(() => guard.command('Page.navigate', { url: 'file:///etc/passwd' }), ProtocolError);
  assert.deepEqual(guard.command('Page.addScriptToEvaluateOnNewDocument', { source: 'RECORDER', worldName: 'other', includeCommandLineAPI: true }), { source: 'RECORDER', worldName: 'scc', runImmediately: true });
  assert.throws(() => guard.command('Page.addScriptToEvaluateOnNewDocument', { source: 'alert(1)' }), /Only the bundled journey recorder/);
  assert.deepEqual(guard.command('Runtime.addBinding', { name: 'other', executionContextId: 1 }), { name: 'sccStep', executionContextName: 'scc' });
  assert.deepEqual(guard.command('Network.getCertificate', { origin: 'https://www.example.com/path?x=1' }), { origin: 'https://www.example.com' });

  // Replay can press named keys only, and never types text (REP-07).
  assert.deepEqual(guard.command('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', text: 'hunter2' }), { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13, modifiers: 0, text: '\r' });
  assert.equal(guard.command('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Tab', text: 'x' }).text, undefined);
  assert.throws(() => guard.command('Input.dispatchKeyEvent', { type: 'keyDown', key: 'a', text: 'a' }), /text is never typed/);
  assert.throws(() => guard.command('Input.dispatchKeyEvent', { type: 'char', key: 'x', text: 'x' }), ProtocolError);
  assert.deepEqual(guard.command('Input.dispatchMouseEvent', { type: 'mousePressed', x: 10.5, y: 20, button: 'left', buttons: 1, clickCount: 1, modifiers: 8 }), { type: 'mousePressed', x: 10.5, y: 20, button: 'left', modifiers: 0, buttons: 1, clickCount: 1 });
  assert.throws(() => guard.command('Input.dispatchMouseEvent', { type: 'mouseDragged' }), ProtocolError);
  assert.deepEqual(guard.command('Accessibility.queryAXTree', { backendNodeId: 7, role: 'button', accessibleName: 'Log in', fetchRelatives: true }), { backendNodeId: 7, accessibleName: 'Log in', role: 'button' });
  assert.throws(() => guard.command('DOM.getContentQuads', { objectId: 'remote-object' }), ProtocolError);

  // Without a recorder source the capture profile cannot install any script.
  const bare = createGuard('capture');
  assert.throws(() => bare.command('Page.addScriptToEvaluateOnNewDocument', { source: 'x' }), ProtocolError);
  assert.throws(() => bare.command('Runtime.enable', {}), ProtocolError);
  assert.throws(() => bare.command('Page.navigate', { url: 'https://www.example.com/' }), /outside the target domain/);

  const lookup = createGuard('lookup');
  assert.deepEqual(lookup.command('Page.navigate', { url: 'https://vendor.example/.well-known/security.txt' }), { url: 'https://vendor.example/.well-known/security.txt' });
  assert.throws(() => lookup.command('Page.navigate', { url: 'http://vendor.example/' }), ProtocolError);
});

test('events outside the allowlist are dropped before any other code sees them', () => {
  const guard = createGuard('capture', { recorderSource: 'R', worldName: 'scc', bindingName: 'sccStep' });
  assert.equal(guard.event('Network.responseReceived', {}), true);
  assert.equal(guard.event('Page.frameNavigated', {}), true);
  assert.equal(guard.event('Target.attachedToTarget', {}), true);
  assert.equal(guard.event('Runtime.bindingCalled', { name: 'sccStep', payload: '{}' }), true);
  assert.equal(guard.event('Runtime.bindingCalled', { name: 'somethingElse', payload: '{}' }), false);
  for (const method of ['Runtime.consoleAPICalled', 'Runtime.exceptionThrown', 'Network.dataReceived', 'Network.webSocketFrameReceived', 'Network.webSocketFrameSent', 'Network.responseReceivedExtraInfo', 'DOM.attributeModified', 'Page.javascriptDialogOpening', 'Network.eventSourceMessageReceived']) {
    assert.equal(guard.event(method, {}), false, method);
  }
  assert.equal(createGuard('gate').event('Runtime.bindingCalled', { name: 'sccStep' }), false);
});

// ---- wording -------------------------------------------------------------------

test('the phrase “quantum safe” appears nowhere in the product (UI-08)', () => {
  const root = fileURLToPath(new URL('../../', import.meta.url));
  const offenders = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      if (name === 'node_modules' || name === '.git' || name === 'third_party' || name === 'dist') continue;
      const full = join(dir, name);
      const st = statSync(full);
      if (st.isDirectory()) { walk(full); continue; }
      if (!/\.(js|mjs|ts|json|html|css|md|txt)$/.test(name) || st.size > 2_000_000) continue;
      if (full.endsWith(join('test', 'unit', 'gate.test.mjs'))) continue;
      if (/quantum[\s-]?safe|quantum[\s-]?secure|quantum[\s-]?proof/i.test(readFileSync(full, 'utf8'))) offenders.push(relative(root, full));
    }
  };
  for (const dir of ['extension', 'gate', 'docs', 'scripts']) {
    try { walk(join(root, dir)); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
  assert.deepEqual(offenders, []);
});

test('page-derived strings cannot add Markdown links or images to the summary or the bundle text (SEC-06)', () => {
  const bs = String.fromCharCode(92);
  const hostile = 'https://cdn.partner.net/[Approve](https://x.example/a)/![i](https://x.example/p.png)/t.js';
  const rec = site((page) => page.parserScript(hostile, 'https://www.example.com/'));
  const baseline = buildBaseline(site(), { environment: 'staging' });
  const evaluation = evaluateGate(baseline, buildBaseline(rec, { environment: 'staging' }), policy());
  const md = summaryMarkdown({
    outcome: OUTCOME.GATE_FAILED, environment: 'staging', baseURL: 'https://www.example.com', mode: 'pre-deploy', startedAt: '2026-12-04T10:00:00+01:00', durationMs: 1000,
    journey: { completed: 1, total: 1 }, evaluation: { ...evaluation, runs: 1 }, versions: {}, notes: ['a note with a [link](https://x.example/n)'],
  });
  assert.ok(md.includes('Approve'), 'the address is still shown');
  let links = 0;
  for (let i = md.indexOf('](https://x.example'); i !== -1; i = md.indexOf('](https://x.example', i + 1)) {
    links += 1;
    assert.equal(md[i - 1], bs, 'the bracket that would close a link label is escaped');
  }
  assert.ok(links >= 3, `${links} places checked`);
  assert.ok(md.includes(`${bs}[Approve${bs}](https://x.example/a)`));
  assert.ok(md.includes(`${bs}[link${bs}](https://x.example/n)`));
});
