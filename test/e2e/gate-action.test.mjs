// End-to-end tests of the GitHub Action (action.yml): its step script, action/run.mjs, run
// the way the composite action runs it. Inputs arrive as SCC_ACTION_* variables, the step
// outputs and the job summary go to the files GitHub Actions names in GITHUB_OUTPUT and
// GITHUB_STEP_SUMMARY, and the runner is the packaged one in dist/.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startFixture } from '../helpers/fixture-site.mjs';
import { ROOT, launchExtension } from '../helpers/browser.mjs';
import { browseJourney, record, writeExport } from '../helpers/journeys.mjs';

const STEP = path.join(ROOT, 'action', 'run.mjs');
const TREND_ROW = path.join(ROOT, 'wiki', 'examples', 'pq-trend-row.mjs');

let fx;
let work;
let bundle;

/** The runner arguments the fixture needs, one per line, as the args input takes them. */
function fixtureArgs() {
  return [
    ...fx.browserArgs.flatMap((a) => ['--chromium-arg', a]),
    '--no-cname-check',
    '--preflight-endpoint', `${fx.origins.check}/cdn-cgi/trace`,
  ].join('\n');
}

/** Run the action's step as the composite action does; returns its exit code, outputs and summary. */
function runStep(inputs) {
  const dir = fs.mkdtempSync(path.join(work, 'step-'));
  const outputFile = path.join(dir, 'output.txt');
  const summaryFile = path.join(dir, 'summary.md');
  fs.writeFileSync(outputFile, '');
  fs.writeFileSync(summaryFile, '');
  const env = { ...process.env, GITHUB_OUTPUT: outputFile, GITHUB_STEP_SUMMARY: summaryFile };
  for (const [name, value] of Object.entries(inputs)) env[`SCC_ACTION_${name}`] = value;
  return new Promise((resolve) => {
    // Not spawnSync: the fixture servers live in this process.
    const child = spawn(process.execPath, [STEP], { env, cwd: work });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('close', (status) => {
      const outputs = Object.fromEntries(fs.readFileSync(outputFile, 'utf8').split('\n').filter(Boolean).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
      resolve({ status, outputs, summary: fs.readFileSync(summaryFile, 'utf8'), stdout, stderr });
    });
  });
}

before(async () => {
  fx = await startFixture();
  work = fs.mkdtempSync(path.join(os.tmpdir(), 'scc-action-'));
  const ext = await launchExtension({ args: fx.browserArgs });
  try {
    await ext.acceptFirstRun();
    const page = await ext.context.newPage();
    await page.goto(`${fx.origins.www}/`);
    const { id } = await record(ext, page, browseJourney);
    bundle = await writeExport(await ext.call('export', { id, kind: 'gate-bundle', options: { environment: 'production' } }), path.join(work, 'exported'));
  } finally {
    await ext.close();
  }
});

after(async () => {
  await fx?.close();
  if (work) fs.rmSync(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

test('ACTION-01 a run that matches the baseline passes, with outputs, trend line and job summary', async () => {
  const r = await runStep({ BUNDLE: bundle, ENVIRONMENT: 'production', OUT: 'out-pass', ARGS: fixtureArgs() });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.equal(r.outputs['exit-code'], '0');
  assert.equal(r.outputs.outcome, 'pass');
  assert.equal(r.outputs.failing, '0');
  assert.ok(Number(r.outputs.endpoints) > 0);
  assert.equal(Number(r.outputs.green) + Number(r.outputs.red) + Number(r.outputs.intercepted) + Number(r.outputs.unjudged), Number(r.outputs.endpoints));
  assert.equal(r.outputs.out, path.join(work, 'out-pass'));
  assert.match(r.summary, /^# Schrödinger’s Cop gate: Pass/m);

  // The trend line is the one the wiki's helper prints for the same diff.json.
  const helper = await new Promise((resolve) => {
    const child = spawn(process.execPath, [TREND_ROW, path.join(work, 'out-pass', 'diff.json')]);
    let text = '';
    child.stdout.on('data', (d) => { text += d; });
    child.on('close', () => resolve(text.trim()));
  });
  assert.equal(r.outputs['trend-row'], helper);
  assert.match(r.outputs['trend-row'], /^\d{4}-\d{2}-\d{2},production,pass,\d+,\d+,\d+,\d+,\d+,0,\d+$/);
});

test('ACTION-02 a new endpoint fails the step with exit code 1 and the counts of the run', async () => {
  const changed = path.join(work, 'bundle-empty-baseline');
  fs.cpSync(bundle, changed, { recursive: true });
  const file = path.join(changed, 'baselines', 'production.baseline.json');
  const baseline = JSON.parse(fs.readFileSync(file, 'utf8'));
  baseline.endpoints = [];
  fs.writeFileSync(file, `${JSON.stringify(baseline, null, 2)}\n`);

  const r = await runStep({ BUNDLE: changed, ENVIRONMENT: 'production', OUT: 'out-fail', ARGS: fixtureArgs(), JOB_SUMMARY: 'false' });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.equal(r.outputs['exit-code'], '1');
  assert.equal(r.outputs.outcome, 'gate-failed');
  assert.ok(Number(r.outputs.failing) > 0);
  assert.equal(r.summary, '', 'job-summary false writes no summary');
});

test('ACTION-03 a missing bundle is a configuration error: exit code 4, reported as an output', async () => {
  const r = await runStep({ BUNDLE: 'no-such-bundle', ENVIRONMENT: 'production', OUT: 'out-missing' });
  assert.equal(r.status, 4);
  assert.equal(r.outputs['exit-code'], '4');
  assert.equal(r.outputs.outcome, undefined, 'no diff.json, so no counts');
});

test('ACTION-04 invalid inputs stop before the runner starts', async () => {
  for (const inputs of [
    { BUNDLE: bundle, ENVIRONMENT: '' },
    { BUNDLE: '', ENVIRONMENT: 'production' },
    { BUNDLE: bundle, ENVIRONMENT: 'production', COMMAND: 'deploy' },
    { BUNDLE: bundle, ENVIRONMENT: 'production', MODE: 'sometimes' },
  ]) {
    const r = await runStep(inputs);
    assert.equal(r.status, 4, JSON.stringify(inputs));
    assert.equal(r.outputs['exit-code'], '4');
    assert.match(r.stderr, /^::error title=Schrödinger’s Cop gate::/m);
    assert.equal(r.stdout, '', 'the runner did not start');
  }
});
