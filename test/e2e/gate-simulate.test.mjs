// End-to-end tests of work package 9: the simulate command of the gate runner blocks the
// red links with Playwright's routing, runs the journey again and reports what breaks.
// The bundles are written by hand: journeys on the fixture pages, the default policy.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startFixture } from '../helpers/fixture-site.mjs';
import { FIXTURE_TRUST, ROOT } from '../helpers/browser.mjs';
import { defaultPolicy } from '../../extension/core/index.js';

const GATE_BIN = process.env.SCC_GATE_BIN ? path.resolve(process.env.SCC_GATE_BIN) : path.join(ROOT, 'gate', 'bin', 'schrodingers-cop-gate.mjs');

let fx;
let work;

function gate(args) {
  return new Promise((resolve) => {
    const extra = [...fx.browserArgs.flatMap((a) => ['--chromium-arg', a]), '--no-cname-check', '--preflight-endpoint', `${fx.origins.check}/cdn-cgi/trace`];
    const child = spawn(process.execPath, [GATE_BIN, ...args, ...extra], { cwd: work });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

const readJson = (...parts) => JSON.parse(fs.readFileSync(path.join(...parts), 'utf8'));

/** A bundle with a journey of the given steps, each a line of Playwright code. */
function writeBundle(name, origin, steps) {
  const dir = path.join(work, name);
  fs.mkdirSync(dir, { recursive: true });
  const body = steps.map(([description, code], i) => `  ${code}\n  if (options.afterStep) await options.afterStep({ step: ${i + 1}, description: ${JSON.stringify(description)} });`).join('\n');
  fs.writeFileSync(path.join(dir, 'journey.ts'), `// Hand-written journey for the work package 9 tests.
export const journeyInfo = { steps: ${steps.length}, riskStepsIncluded: [], recordedOrigins: ${JSON.stringify({ main: origin })} };
export async function journey(page, options) {
  const at = (p) => new URL(p, options.baseURL).href;
${body}
}
`);
  const policy = defaultPolicy();
  policy.environments.production = { baseURL: origin, roles: {} };
  policy.trustedInterception = { issuers: FIXTURE_TRUST.trustedInterceptionIssuers };
  fs.writeFileSync(path.join(dir, 'policy.json'), `${JSON.stringify(policy, null, 2)}\n`);
  return dir;
}

before(async () => {
  fx = await startFixture();
  work = fs.mkdtempSync(path.join(os.tmpdir(), 'scc-gate-simulate-'));
});

after(async () => {
  await fx?.close();
  if (work) fs.rmSync(work, { recursive: true, force: true });
});

test('acceptance: simulate blocks the classical script host and reports it with a verdict and evidence (WP9)', async () => {
  const bundle = writeBundle('bundle-simulate', fx.origins.www, [
    ['Open the shop page', "await page.goto(at('/gate-simulate'), { timeout: options.timeout }); await page.locator('h1').waitFor({ timeout: options.timeout });"],
    ['Click Buy', "await page.locator('#buy').click({ timeout: options.timeout }); await page.locator('#state', { hasText: 'bought' }).waitFor({ timeout: options.timeout });"],
  ]);
  const out = path.join(work, 'out-simulate');
  const before = fs.readdirSync(bundle).sort();
  const r = await gate(['simulate', '--bundle', bundle, '--env', 'production', '--base-url', fx.origins.www, '--out', out, '--timeout', '3000']);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /^Simulation \(report only\) · Simulation complete · environment production · 2 endpoint\(s\) blocked: 1 break, 1 no observed breakage/m);
  assert.match(r.stdout, new RegExp(`BREAKS https://${fx.hosts.cdn.replaceAll('.', '\\.')}:\\d+ \\(executes, red\\): The journey stopped at step 2 of 2`));
  assert.match(r.stdout, new RegExp(`NO OBSERVED BREAKAGE https://${fx.hosts.ga.replaceAll('.', '\\.')}:\\d+`));

  // Only the simulation's own artefacts: no recording, no CBOM, no proposed baseline.
  assert.deepEqual(fs.readdirSync(out).sort(), ['simulation.json', 'simulation.md']);
  assert.deepEqual(fs.readdirSync(bundle).sort(), before, 'the bundle is untouched');
  const data = readJson(out, 'simulation.json');
  assert.equal(data.format, 'schrodingers-cop-gate-simulation');
  assert.equal(data.simulation, true);
  assert.equal(data.vantage, 'ci-runner');
  assert.equal(data.runs, 4, 'unblocked, all blocked, then each endpoint on its own');
  const byHost = Object.fromEntries(data.endpoints.map((e) => [new URL(e.endpoint).hostname, e]));
  const cdn = byHost[fx.hosts.cdn];
  assert.equal(cdn.result.verdict, 'breaks');
  assert.ok(cdn.result.blockedRequests >= 1, 'the evidence counts the blocked requests');
  assert.equal(cdn.result.signals[0].kind, 'journey-stopped');
  assert.deepEqual(cdn.roles, ['executes']);
  assert.equal(cdn.state, 'red');
  assert.equal(byHost[fx.hosts.ga].result.verdict, 'no-observed-breakage');
  assert.ok(byHost[fx.hosts.ga].result.blockedRequests >= 1);
  assert.equal(byHost[fx.hosts.www], undefined, 'the PQ first party is not blocked');
  assert.equal(data.unblocked.journey.completed, 2);

  const md = fs.readFileSync(path.join(out, 'simulation.md'), 'utf8');
  assert.match(md, /^# Schrödinger’s Cop simulation \(report only\)/);
  assert.match(md, /This is a simulation/);
  assert.match(md, new RegExp(`\\| Breaks \\| https://${fx.hosts.cdn.replaceAll('.', '\\.')}:\\d+ \\| runs code \\|`));
  assert.match(md, /Confidential: a recording is sensitive data/);

  // A simulation is never a baseline: the runner refuses it as one.
  const refuse = await gate(['run', '--bundle', bundle, '--env', 'production', '--base-url', fx.origins.www, '--baseline', path.join(out, 'simulation.json'), '--out', path.join(work, 'out-refused')]);
  assert.equal(refuse.status, 4);
  assert.match(refuse.stderr, /A simulation is never used as a baseline/);
});

test('simulate says so and stops when the page’s own origin is among the endpoints to block (WP9)', async () => {
  const hitsBefore = fx.hits.length;
  const bundle = writeBundle('bundle-own-origin', fx.origins.elsewhere, [
    ['Open the page', "await page.goto(at('/'), { timeout: options.timeout });"],
  ]);
  const out = path.join(work, 'out-own-origin');
  const r = await gate(['simulate', '--bundle', bundle, '--env', 'production', '--base-url', fx.origins.elsewhere, '--out', out]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /^Simulation \(report only\) · Simulation not run: the page’s own origin would be blocked/m);
  assert.match(r.stdout, /is among the endpoints to block; no blocked run was made/);
  const data = readJson(out, 'simulation.json');
  assert.equal(data.outcome, 'not-run-page-origin');
  assert.equal(data.runs, 1, 'only the unblocked run');
  assert.deepEqual(data.pageOrigin.map((o) => new URL(o).hostname), [fx.hosts.elsewhere]);
  assert.equal(fx.hits.slice(hitsBefore).filter((h) => h.host === fx.hosts.elsewhere).length, 1, 'the page was loaded once, without blocking');
  assert.match(fs.readFileSync(path.join(out, 'simulation.md'), 'utf8'), /stopped before any blocked run/);
});
