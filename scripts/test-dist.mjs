#!/usr/bin/env node
// Runs the gate end-to-end tests against the packaged runner in dist/, the folder that
// "npm run build" writes and that a pipeline or the container image would use. It shows
// that the package is complete: its own copy of the core library, nothing taken from
// the repository beside it except the installed dependencies.

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const bin = path.join(ROOT, 'dist', 'schrodingers-cop-gate', 'bin', 'schrodingers-cop-gate.mjs');
if (!fs.existsSync(bin)) {
  console.error('dist/schrodingers-cop-gate is missing. Run "npm run build" first.');
  process.exit(2);
}
if (!fs.existsSync(path.join(ROOT, 'dist', 'schrodingers-cop-gate', 'core', 'index.js'))) {
  console.error('The packaged runner has no core library of its own.');
  process.exit(2);
}

const result = spawnSync(process.execPath, ['--test', '--test-concurrency=1', path.join('test', 'e2e', 'gate.test.mjs')], {
  cwd: ROOT,
  stdio: 'inherit',
  env: { ...process.env, SCC_GATE_BIN: bin },
});
process.exit(result.status ?? 1);
