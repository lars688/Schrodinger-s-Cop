import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

import {
  DEFAULT_RISK_PATTERNS, FOCUS_STEP, compareJourneys, describeStep, deriveRoles, inputPlaceholders, journeyStats, pagesOpened,
  planPlaywrightExport, replayPreflight, resolveRoles, sanitiseStep, selectorCandidates, stepRisk, toPlaywright, toRecorderFlow,
} from '../../extension/core/index.js';
import { T0 } from '../helpers/cdp-fixtures.mjs';

import { sampleJourney, step, resetSeq } from '../helpers/journey-fixture.mjs';

test('steps are validated and hold no typed data (REP-01, REP-04)', () => {
  const steps = sampleJourney();
  assert.equal(steps.length, 11);
  assert.ok(steps.every(Boolean));
  const stored = JSON.stringify(steps);
  assert.ok(!stored.includes('TYPED-SECRET-EMAIL'));
  assert.ok(!stored.includes('TYPED-SECRET-PASSWORD'));
  const change = steps[4];
  assert.equal(change.value, '');
  assert.equal(change.scc.input, true);
  assert.equal(change.scc.inputKind, 'email');
  assert.equal(steps[2].scc.pointer.x, 400);
  assert.match(steps[2].scc.at, /^2026-12-04T/);
  assert.equal(steps[2].scc.t, 3000);

  // Anything that is not a known step shape is dropped.
  assert.equal(sanitiseStep({ type: 'evaluate', expression: 'alert(1)' }), null);
  assert.equal(sanitiseStep({ type: 'navigate', url: 'javascript:alert(1)' }), null);
  assert.equal(sanitiseStep({ type: 'keyDown', key: 'a' }), null, 'character keys are never stored');
  assert.equal(sanitiseStep({ type: 'keyDown', key: 'Enter' }).key, 'Enter');
  assert.equal(sanitiseStep({ type: 'customStep', name: 'other' }), null);
  assert.equal(sanitiseStep(null), null);
  const long = sanitiseStep({ type: 'click', selectors: [['x'.repeat(5000)], ...Array.from({ length: 30 }, (_, i) => [`#s${i}`])] });
  assert.ok(long.selectors.length <= 6);
  assert.ok(long.selectors[0][0].length <= 400);
});

test('several selectors per click: role and name, CSS, text (REP-02)', () => {
  const [, , click] = sampleJourney();
  assert.deepEqual(selectorCandidates(click), [
    { kind: 'role', name: 'Sign in', role: 'link' },
    { kind: 'css', selector: '#signin' },
    { kind: 'text', text: 'Sign in' },
  ]);
  assert.equal(describeStep(click), 'Click link “Sign in”');
});

test('risk: form submission and user-defined patterns (REP-08)', () => {
  const steps = sampleJourney();
  assert.deepEqual(stepRisk(steps[7]).reasons, ['submits a form']);
  assert.equal(stepRisk(steps[9]).risk, true);
  assert.match(stepRisk(steps[9]).reasons[0], /delete/);
  assert.equal(stepRisk(steps[2]).risk, false);
  assert.equal(stepRisk(steps[10], ['/prod.cts/']).risk, true);
  assert.equal(stepRisk(steps[10], ['(unclosed']).risk, false, 'a broken pattern is plain text, not an exception');
  assert.deepEqual(journeyStats(steps), { steps: 11, inputs: 2, risky: 2, framed: 0 });
  assert.ok(DEFAULT_RISK_PATTERNS.includes('delete'));
});

test('replay is refused outside the target domain (REP-09)', () => {
  const steps = sampleJourney();
  assert.deepEqual(replayPreflight(steps, 'example.com'), { ok: true, startUrl: 'https://www.example.com/?utm=QUERY-SECRET-TOKEN' });
  const elsewhere = replayPreflight(steps, 'example.org');
  assert.equal(elsewhere.ok, false);
  assert.match(elsewhere.reason, /outside the target domain/);
  assert.equal(replayPreflight(steps.filter((s) => s.type !== 'navigate'), 'example.com').ok, false);
});

test('journeys compare so a different click path is not read as a site change (CMP-06)', () => {
  const a = sampleJourney();
  const b = sampleJourney();
  assert.equal(compareJourneys(a, b).same, true);
  b.splice(10, 1);
  const diff = compareJourneys(a, b);
  assert.equal(diff.same, false);
  assert.deepEqual(diff.differences.map((d) => d.op), ['only-in-first']);
  assert.match(diff.differences[0].step, /Products/);
});

test('Chrome DevTools Recorder flow: placeholders instead of values, redacted URLs (REP-10)', () => {
  const steps = sampleJourney();
  const flow = toRecorderFlow('Login journey', steps);
  assert.equal(flow.title, 'Login journey');
  const text = JSON.stringify(flow);
  assert.ok(!text.includes('QUERY-SECRET-TOKEN'));
  assert.ok(!text.includes('"scc":'), 'the extension object is not part of a Recorder flow');
  const change = flow.steps.find((s) => s.type === 'change');
  assert.equal(change.value, '{{SCC_INPUT_1_EMAIL_ADDRESS}}');
  assert.ok(flow.steps.some((s) => s.type === 'keyUp' && s.key === 'Tab'));
  assert.deepEqual(new Set(flow.steps.map((s) => s.type)), new Set(['setViewport', 'navigate', 'click', 'customStep', 'change', 'keyDown', 'keyUp', 'scroll']));
  assert.equal(toRecorderFlow('x', steps, { includeRisk: false }).steps.filter((s) => s.type === 'click').length, 2);
  assert.deepEqual([...inputPlaceholders(steps).values()], ['SCC_INPUT_1_EMAIL_ADDRESS', 'SCC_INPUT_2_PASSWORD']);
});

test('first-party hosts map to roles (PW-02, GATE-05)', () => {
  const roles = deriveRoles(['https://www.example.com', 'http://www.example.com', 'https://static.example.com', 'https://example.com', 'https://api.example.com:8443'], 'https://www.example.com', 'example.com');
  assert.deepEqual(roles, {
    main: 'https://www.example.com',
    api: 'https://api.example.com:8443',
    apex: 'https://example.com',
    static: 'https://static.example.com',
    'main@http:80': 'http://www.example.com',
  });
  const staging = resolveRoles(roles, { baseURL: 'https://staging.example.net:9443/app', overrides: { static: 'https://static.staging.example.net' } });
  assert.deepEqual(staging, {
    main: 'https://staging.example.net:9443',
    api: 'https://api.example.com:8443',
    apex: 'https://example.com',
    static: 'https://static.staging.example.net',
    'main@http:80': 'http://staging.example.net',
  });
  assert.deepEqual(resolveRoles(roles, { baseURL: 'https://www.example.com' }), roles);
  assert.throws(() => resolveRoles(roles, { baseURL: 'ftp://x' }), /not an http/);
});

const recording = (steps) => ({ meta: { id: 'rec-test-1', targetDomain: 'example.com', startedAt: '2026-12-04T10:00:00+01:00', startUrl: 'https://www.example.com/' }, steps });

test('Playwright export: no secrets, placeholders for inputs, risk steps left out and listed (PW-01 to PW-04, PW-08)', () => {
  const steps = sampleJourney();
  const { files, plan } = toPlaywright(recording(steps), { generatedAt: '2026-12-04T09:30:00.000Z' });
  assert.deepEqual(files.map((f) => f.name), ['journey.ts', 'journey.spec.ts']);
  const script = files[0].text;
  assert.ok(!script.includes('TYPED-SECRET'));
  assert.ok(!script.includes('QUERY-SECRET-TOKEN'), 'navigation URLs are written without their query');
  assert.match(script, /await page\.goto\(url\("main", "\/"\)/);
  assert.match(script, /input\("SCC_INPUT_1_EMAIL_ADDRESS"\)/);
  assert.match(script, /input\("SCC_INPUT_2_PASSWORD"\)/);
  assert.match(script, /SCC_INPUT_1_EMAIL_ADDRESS {2}step 5/);
  assert.match(script, /Steps left out because they carry side-effect risk:/);
  assert.match(script, /step 8: Click button “Log in” \[submits a form\]/);
  assert.match(script, /step 10: .*Delete account/);
  assert.ok(!/\bfind\(page, 8,/.test(script), 'a left-out step has no code');
  assert.ok(!/goto\("https?:/.test(script), 'no hard-coded base URL in the steps');
  assert.match(script, /"main":"https:\/\/www\.example\.com"/, 'the recorded origin is kept as information');
  assert.equal(plan.leftOut.length, 2);
  assert.equal(plan.inputs.length, 2);
  assert.ok(plan.warnings.some((w) => /2 input step/.test(w)));
  assert.ok(plan.warnings.some((w) => /left out/.test(w)));

  const withRisk = toPlaywright(recording(steps), { includeRisk: true, fullUrls: true });
  assert.match(withRisk.files[0].text, /if \(!options\.skipRisk\) \{\n {4}await \(await find\(page, 8,/);
  assert.ok(withRisk.files[0].text.includes('QUERY-SECRET-TOKEN'));
  assert.ok(withRisk.plan.warnings.some((w) => /query string/.test(w)));
  assert.ok(withRisk.plan.warnings.some((w) => /side-effect risk are included/.test(w)));
  assert.equal(planPlaywrightExport(recording(steps), {}).planned.length, 9);
});

test('page-derived text cannot change the structure of the generated script (SEC-06)', () => {
  resetSeq();
  const hostile = [
    step({ type: 'navigate', url: 'https://www.example.com/a"b\\c`${process.exit(1)}' }),
    step({ type: 'click', selectors: [['aria/x"); process.exit(1); //[role="button"]'], ['a[title="*/ process.exit(2) /*"]'], ['text/line1\nprocess.exit(3) process.exit(4)']], element: { name: '*/\nprocess.exit(5)//', text: '`${process.exit(6)}`' } }),
  ];
  const { files } = toPlaywright(recording(hostile));
  const text = files[0].text;
  for (const line of text.split('\n')) {
    if (line.includes('process.exit')) {
      const code = line.trim();
      assert.ok(code.startsWith('//') || code.startsWith('await') || code.startsWith('riskSteps'), `unexpected line: ${code}`);
    }
  }
  assert.ok(!text.includes(String.fromCharCode(0x2028)));
});

test('the generated script is valid TypeScript that Node can import, and it drives a page', async () => {
  const steps = sampleJourney();
  const { files } = toPlaywright(recording(steps), { includeRisk: true });
  const dir = mkdtempSync(join(tmpdir(), 'scc-journey-'));
  try {
    writeFileSync(join(dir, 'journey.ts'), files[0].text);
    const mod = await import(pathToFileURL(join(dir, 'journey.ts')).href);
    assert.equal(mod.journeyInfo.targetDomain, 'example.com');
    assert.deepEqual(mod.journeyInfo.placeholders, ['SCC_INPUT_1_EMAIL_ADDRESS', 'SCC_INPUT_2_PASSWORD']);
    assert.deepEqual(mod.journeyInfo.riskStepsIncluded, [8, 10]);

    const calls = [];
    const locator = (desc) => ({
      count: async () => 1,
      first() { return this; },
      isVisible: async () => true,
      click: async () => { calls.push(`click ${desc}`); },
      dblclick: async () => { calls.push(`dblclick ${desc}`); },
      fill: async (v) => { calls.push(`fill ${desc} = ${v}`); },
      focus: async () => { calls.push(`focus ${desc}`); },
    });
    const frame = {
      getByRole: (role, o) => locator(`${role}:${o?.name ?? ''}`),
      getByLabel: (label) => locator(`label:${label}`),
      getByText: (t) => locator(`text:${t}`),
      locator: (css) => locator(css),
    };
    const page = {
      frames: () => [frame],
      mainFrame: () => frame,
      goto: async (u) => { calls.push(`goto ${u}`); },
      setViewportSize: async (v) => { calls.push(`viewport ${v.width}x${v.height}`); },
      evaluate: async (fn, arg) => { calls.push(`scroll ${arg.join(',')}`); },
      keyboard: { press: async (k) => { calls.push(`press ${k}`); } },
      waitForTimeout: async () => {},
      waitForEvent: async () => {},
      waitForLoadState: async () => {},
    };
    const after = [];
    await mod.journey(page, {
      baseURL: 'https://staging.example.net:8443/ignored/path',
      inputs: { SCC_INPUT_1_EMAIL_ADDRESS: 'bound-email', SCC_INPUT_2_PASSWORD: 'bound-password' },
      skipRisk: true,
      afterStep: (info) => { after.push(info.step); },
    });
    assert.deepEqual(calls, [
      'viewport 1280x720',
      'goto https://staging.example.net:8443/',
      'click link:Sign in',
      'focus #email',
      'fill textbox:Email address = bound-email',
      'fill #password = bound-password',
      'press Tab',
      'scroll 0,900',
      'click text:Products',
    ]);
    assert.deepEqual(after, [1, 2, 3, 4, 5, 6, 7, 9, 11]);

    // Unbound placeholders stop the journey with a clear error.
    await assert.rejects(mod.journey(page, { baseURL: 'https://staging.example.net' }), /SCC_INPUT_1_EMAIL_ADDRESS is not bound/);

    // A selector that matches nothing fails the step instead of passing silently.
    const nothing = { ...frame, getByRole: () => ({ ...locator('x'), count: async () => 0 }), locator: () => ({ ...locator('x'), count: async () => 0 }), getByText: () => ({ ...locator('x'), count: async () => 0 }) };
    const empty = { ...page, frames: () => [nothing], mainFrame: () => nothing };
    await assert.rejects(mod.journey(empty, { baseURL: 'https://staging.example.net', timeout: 50, inputs: { SCC_INPUT_1_EMAIL_ADDRESS: 'a', SCC_INPUT_2_PASSWORD: 'b' } }), /Step 3: no element matches any recorded selector/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('the generated script acts in the document a step was recorded in, and types no value into another frame (PW-03)', async () => {
  resetSeq();
  const steps = [
    step({ type: 'navigate', url: 'https://www.example.com//other.example/landing' }),
    step({ type: 'change', selectors: [['#password']], inputKind: 'password', element: { tag: 'input', inputType: 'password', name: 'Password', inForm: true } }),
    step({ type: 'change', selectors: [['#card']], inputKind: 'text', frameUrl: 'https://pay.vendor.test/frame?session=1', element: { tag: 'input', inputType: 'text', name: 'Card number', inForm: true } }),
    step({ type: 'click', selectors: [['#help']], frameUrl: 'https://help.example.com/widget', element: { tag: 'button', role: 'button', name: 'Help' } }),
  ];
  const { files, plan } = toPlaywright({ meta: { id: 'rec-frames', targetDomain: 'example.com', startedAt: '2026-12-04T10:00:00+01:00', startUrl: 'https://www.example.com/' }, steps }, {});
  assert.ok(plan.warnings.some((w) => /only in frames of the origin they were recorded in/.test(w)));
  const dir = mkdtempSync(join(tmpdir(), 'scc-journey-'));
  try {
    writeFileSync(join(dir, 'journey.ts'), files[0].text);
    const mod = await import(pathToFileURL(join(dir, 'journey.ts')).href);
    const calls = [];
    const makeFrame = (name, address, holds) => {
      const locator = (selector) => ({
        count: async () => (holds.includes(selector) ? 1 : 0),
        first() { return this; },
        isVisible: async () => true,
        click: async () => { calls.push(`${name} click ${selector}`); },
        fill: async (v) => { calls.push(`${name} fill ${selector} = ${v}`); },
      });
      return { url: () => address, getByRole: () => locator('-'), getByLabel: () => locator('-'), getByText: () => locator('-'), locator };
    };
    const inputs = { SCC_INPUT_1_PASSWORD: 'the-password', SCC_INPUT_2_CARD_NUMBER: 'the-card' };
    const run = (frames) => {
      calls.length = 0;
      const page = {
        frames: () => frames, mainFrame: () => frames[0],
        goto: async (u) => { calls.push(`goto ${u}`); },
        waitForTimeout: async () => {}, waitForEvent: async () => {}, waitForLoadState: async () => {},
      };
      return mod.journey(page, { baseURL: 'https://www.staging.example.net', origins: { help: 'https://help.staging.example.net' }, inputs, timeout: 40 });
    };

    // Every frame holds every element. Each step still lands in its own document only.
    const all = ['#password', '#card', '#help'];
    await run([
      makeFrame('main', 'https://www.staging.example.net/', all),
      makeFrame('ad', 'https://ads.tracker.test/slot', all),
      makeFrame('pay', 'https://pay.vendor.test/frame', all),
      makeFrame('help', 'https://help.staging.example.net/widget', all),
    ]);
    assert.deepEqual(calls, [
      'goto https://www.staging.example.net//other.example/landing',
      'main fill #password = the-password',
      'pay fill #card = the-card',
      'help click #help',
    ]);
    assert.equal(new URL(calls[0].slice(5)).host, 'www.staging.example.net', 'a path that starts with two slashes stays on the environment');

    // The page field is missing and a third-party frame has a field of the same name: the step fails.
    await assert.rejects(run([
      makeFrame('main', 'https://www.staging.example.net/', []),
      makeFrame('ad', 'https://ads.tracker.test/slot', all),
    ]), /Step 2: no element matches any recorded selector/);
    assert.ok(!calls.some((c) => c.includes('the-password')), 'the password went nowhere');

    // The payment frame is missing: its value is not typed into the page or another frame.
    await assert.rejects(run([
      makeFrame('main', 'https://www.staging.example.net/', all),
      makeFrame('ad', 'https://ads.tracker.test/slot', all),
    ]), /Step 3: no element matches any recorded selector/);
    assert.ok(!calls.some((c) => c.includes('the-card')), 'the card number went nowhere');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('pages opened: documents and single-page views count once per address, without query string and fragment', () => {
  assert.equal(pagesOpened([]), 0);
  assert.equal(pagesOpened(undefined), 0);
  const events = [
    { type: 'attached' },
    { type: 'navigation', url: 'https://www.example.com/' },
    { type: 'navigation', url: 'https://www.example.com/?utm=1#top' }, // the same page again
    { type: 'view', url: 'https://www.example.com/products/42' },
    { type: 'view', url: 'https://www.example.com/products/42?tab=reviews' },
    { type: 'navigation', url: 'https://www.example.com/cart' },
    { type: 'excursion', url: 'https://login.identity.net/authorize' }, // another site: not a page of this one
    { type: 'stopped', detail: 'user' },
  ];
  assert.equal(pagesOpened(events), 3);
});
