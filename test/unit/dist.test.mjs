// dist/ is committed, so that the extension can be installed from one downloaded archive
// without a Chrome Web Store listing. These tests fail when the source changed and
// dist/ was not rebuilt, and when the README links to an archive that does not exist.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const DIST = path.join(ROOT, 'dist');
const REBUILD = 'the source changed since dist/ was built: run "npm run build" and commit dist/';
const { version } = JSON.parse(fs.readFileSync(path.join(ROOT, 'extension', 'manifest.json'), 'utf8'));
const ZIP_NAME = `schrodingers-cop-extension-${version}.zip`;

function listFiles(dir, skip = () => false) {
  const out = [];
  const walk = (current, prefix) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (skip(rel)) continue;
      if (entry.isDirectory()) walk(path.join(current, entry.name), rel);
      else out.push(rel);
    }
  };
  walk(dir, '');
  return out.sort();
}

/** Line endings are left to git, so text is compared with LF line ends. */
const same = (a, b) => a.equals(b) || a.toString('latin1').replaceAll('\r\n', '\n') === b.toString('latin1').replaceAll('\r\n', '\n');

/** The entries of an archive written by scripts/build.mjs: deflate, sizes in the local header. */
function unzip(buffer) {
  const entries = new Map();
  let at = 0;
  while (buffer.readUInt32LE(at) === 0x04034b50) {
    const size = buffer.readUInt32LE(at + 18);
    const nameLength = buffer.readUInt16LE(at + 26);
    const extraLength = buffer.readUInt16LE(at + 28);
    const name = buffer.toString('utf8', at + 30, at + 30 + nameLength);
    const start = at + 30 + nameLength + extraLength;
    entries.set(name, zlib.inflateRawSync(buffer.subarray(start, start + size)));
    at = start + size;
  }
  return entries;
}

test('dist/ holds the extension archive of the current version and nothing older', () => {
  assert.ok(fs.existsSync(path.join(DIST, ZIP_NAME)), `dist/${ZIP_NAME} is missing: ${REBUILD}`);
  const archives = fs.readdirSync(DIST).filter((f) => f.endsWith('.zip'));
  assert.deepEqual(archives, [ZIP_NAME], 'only the archive of the manifest version is in dist/');
});

test('the extension archive in dist/ matches extension/ file for file', () => {
  const entries = unzip(fs.readFileSync(path.join(DIST, ZIP_NAME)));
  const source = listFiles(path.join(ROOT, 'extension'));
  assert.deepEqual([...entries.keys()].sort(), ['LICENSE', ...source].sort(), REBUILD);
  assert.ok(same(entries.get('LICENSE'), fs.readFileSync(path.join(ROOT, 'LICENSE'))), REBUILD);
  for (const rel of source) {
    assert.ok(same(entries.get(rel), fs.readFileSync(path.join(ROOT, 'extension', ...rel.split('/')))), `${rel} differs: ${REBUILD}`);
  }
});

test('the gate runner in dist/ matches gate/ and the shared core', () => {
  const out = path.join(DIST, 'schrodingers-cop-gate');
  const expected = new Map([['LICENSE', path.join(ROOT, 'LICENSE')]]);
  for (const rel of listFiles(path.join(ROOT, 'gate'), (r) => /^(node_modules|core)(\/|$)/.test(r))) expected.set(rel, path.join(ROOT, 'gate', ...rel.split('/')));
  for (const rel of listFiles(path.join(ROOT, 'extension', 'core'))) expected.set(`core/${rel}`, path.join(ROOT, 'extension', 'core', ...rel.split('/')));
  assert.deepEqual(listFiles(out), [...expected.keys()].sort(), REBUILD);
  for (const [rel, from] of expected) {
    assert.ok(same(fs.readFileSync(path.join(out, ...rel.split('/'))), fs.readFileSync(from)), `${rel} differs: ${REBUILD}`);
  }
});

test('the README links to the archive of the current version', () => {
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  const links = [...readme.matchAll(/dist\/(schrodingers-cop-extension-[\w.-]*?\.zip)/g)].map((m) => m[1]);
  assert.ok(links.length, 'the README links to the archive');
  for (const name of links) assert.equal(name, ZIP_NAME, 'update the archive link in the README to the manifest version');
});
