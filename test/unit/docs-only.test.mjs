// scripts/docs-only.mjs decides whether the test workflow may skip the tests for a change.
// It must say "documentation only" for wiki and docs edits, and never for anything a test
// or dist/ depends on.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import { DOC_EXTENSIONS, DOC_FOLDERS, isDocsOnly, isDocumentation } from '../../scripts/docs-only.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const SCRIPT = path.join(ROOT, 'scripts', 'docs-only.mjs');

test('wiki pages, pictures and examples, docs/ and top-level Markdown are documentation', () => {
  for (const file of [
    'README.md',
    'CHROMEWEBSTORE.md',
    'SECURITY.md',
    'wiki/Home.md',
    'wiki/_Sidebar.md',
    'wiki/images/history.png',
    'wiki/images/pipeline.svg',
    'wiki/examples/diff.json',
    'wiki/examples/gate-pass/console.txt',
    'docs/features.md',
  ]) assert.equal(isDocumentation(file), true, file);
});

test('code, dist/ inputs and Markdown outside the documentation folders are not', () => {
  for (const file of [
    'wiki/examples/pq-trend-row.mjs', // a test runs it
    'wiki/diagrams/sketch.js',
    'gate/README.md', // copied into dist/
    'policy/README.md',
    'dist/schrodingers-cop-gate/README.md',
    'extension/manifest.json',
    'scripts/publish-wiki.mjs',
    'action.yml',
    '.github/workflows/test.yml',
    'package.json',
    'wikis/Home.md',
    '',
  ]) assert.equal(isDocumentation(file), false, file);
});

test('a change is documentation only when every path is, and never when it is empty', () => {
  assert.equal(isDocsOnly(['wiki/Home.md', 'README.md', 'wiki/images/a.png']), true);
  assert.equal(isDocsOnly(['wiki/Home.md', 'extension/panel/panel.css']), false);
  assert.equal(isDocsOnly([]), false);
  assert.equal(isDocsOnly(['', '  ']), false);
});

test('the command reads git diff --name-only output and prints true or false', () => {
  const run = (input) => spawnSync(process.execPath, [SCRIPT], { input, encoding: 'utf8' });
  assert.equal(run('wiki/Home.md\nREADME.md\n').stdout, 'true\n');
  assert.equal(run('wiki/Home.md\r\ngate/run.mjs\r\n').stdout, 'false\n');
  assert.equal(run('').stdout, 'false\n');
});

test('CodeQL skips the same documentation paths on push and on pull requests', () => {
  const workflow = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'codeql.yml'), 'utf8');
  const expected = ['*.md', ...DOC_FOLDERS.flatMap((folder) => DOC_EXTENSIONS.map((ext) => `${folder}**/*${ext}`))];
  const lists = [...workflow.matchAll(/paths-ignore:\n((?: {6}- ".*"\n)+)/g)]
    .map((m) => [...m[1].matchAll(/"(.*)"/g)].map((x) => x[1]));
  assert.equal(lists.length, 2, 'one paths-ignore list for push and one for pull_request');
  for (const list of lists) assert.deepEqual(list, expected);
});
