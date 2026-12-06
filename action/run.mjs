// The step of the GitHub Action (action.yml in the repository root) that runs the gate.
//
// It starts the packaged gate runner in dist/schrodingers-cop-gate, lets its output through,
// adds summary.md to the job summary, writes the step outputs and ends with the runner's
// exit code, so that the step fails exactly when the runner does.
//
// Every input arrives as an environment variable (SCC_ACTION_*), never interpolated into a
// shell command. Extra runner arguments come one per line, so no argument is ever split or
// expanded by a shell.

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN = path.join(ROOT, 'dist', 'schrodingers-cop-gate', 'bin', 'schrodingers-cop-gate.mjs');
const COMMANDS = new Set(['run', 'propose', 'simulate']);
const MODES = new Set(['pre-deploy', 'post-deploy', 'scheduled']);
const CONFIG_ERROR = 4;

const input = (name) => String(process.env[`SCC_ACTION_${name}`] ?? '').trim();

/** Append name=value lines to the file GitHub Actions reads the step outputs from. */
function setOutputs(values) {
  const file = process.env.GITHUB_OUTPUT;
  if (!file) return;
  const lines = Object.entries(values).map(([name, value]) => `${name}=${String(value ?? '').replace(/[\r\n]+/g, ' ')}`);
  fs.appendFileSync(file, `${lines.join('\n')}\n`);
}

function fail(message) {
  console.error(`::error title=Schrödinger’s Cop gate::${message}`);
  setOutputs({ 'exit-code': CONFIG_ERROR });
  process.exit(CONFIG_ERROR);
}

/**
 * One CSV line for a trend file, with the columns of wiki/examples/pq-trend-row.mjs:
 * date,environment,gate,endpoints,green,red,intercepted,unjudged,failing,warning
 */
export function trendRow(diff) {
  const states = diff.run?.counts?.states ?? {};
  const n = (key) => states[key] ?? 0;
  return [
    String(diff.startedAt ?? '').slice(0, 10),
    diff.environment,
    diff.outcome,
    n('total'),
    n('green'),
    n('red') + n('inconsistent'),
    n('intercepted'),
    n('unknown') + n('not-observed'),
    diff.counts?.fail ?? 0,
    diff.counts?.warn ?? 0,
  ].join(',');
}

function main() {
  const command = input('COMMAND') || 'run';
  const bundle = input('BUNDLE');
  const environment = input('ENVIRONMENT');
  const mode = input('MODE') || 'pre-deploy';
  const out = input('OUT') || 'schrodingers-cop-gate-out';
  if (!COMMANDS.has(command)) fail(`command must be run, propose or simulate, not “${command}”.`);
  if (!bundle) fail('The bundle input is required: the folder of the gate bundle in your repository.');
  if (!environment) fail('The environment input is required, for example production or staging.');
  if (!MODES.has(mode)) fail(`mode must be pre-deploy, post-deploy or scheduled, not “${mode}”.`);

  const args = [BIN, command, '--bundle', bundle, '--env', environment, '--mode', mode, '--out', out];
  if (input('BASE_URL')) args.push('--base-url', input('BASE_URL'));
  for (const line of String(process.env.SCC_ACTION_ARGS ?? '').split(/\r?\n/)) {
    const arg = line.trim();
    if (arg) args.push(arg);
  }

  const result = spawnSync(process.execPath, args, { stdio: 'inherit' });
  const code = result.status ?? CONFIG_ERROR;

  const outputs = { 'exit-code': code, out: path.resolve(out) };
  const diffFile = path.join(out, 'diff.json');
  if (fs.existsSync(diffFile)) {
    const diff = JSON.parse(fs.readFileSync(diffFile, 'utf8'));
    const states = diff.run?.counts?.states ?? {};
    Object.assign(outputs, {
      outcome: diff.outcome ?? '',
      endpoints: states.total ?? 0,
      green: states.green ?? 0,
      red: (states.red ?? 0) + (states.inconsistent ?? 0),
      intercepted: states.intercepted ?? 0,
      unjudged: (states.unknown ?? 0) + (states['not-observed'] ?? 0),
      failing: diff.counts?.fail ?? 0,
      warning: diff.counts?.warn ?? 0,
      'trend-row': trendRow(diff),
    });
  }
  setOutputs(outputs);

  if (input('JOB_SUMMARY') !== 'false' && process.env.GITHUB_STEP_SUMMARY) {
    const summary = ['summary.md', 'simulation.md'].map((f) => path.join(out, f)).find((f) => fs.existsSync(f));
    if (summary) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${fs.readFileSync(summary, 'utf8')}\n`);
  }
  process.exit(code);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
