#!/usr/bin/env node
// Vendors Google's CSP Evaluator (npm package csp_evaluator) into the extension
// (decision D8, work package 6):
//
//   npm run vendor:csp
//
// writes extension/core/vendor/csp-evaluator.js and the licence next to it.
//
// The package is CommonJS only. The extension is plain ES modules without a build
// step, and its own CSP forbids the evaluation tricks that load CommonJS in a page, so
// the published files are bundled once, here, into one ES module and checked in. The
// code of the package is not changed; only the module format is converted.
//
// Steps, each of which stops the script when it fails:
//   1. Download the pinned tarball with `npm pack` and compare its SHA-512 with the
//      pinned integrity value. A different tarball is never bundled.
//   2. Unpack it with the small tar reader below (no extra dependency, no shell tar).
//   3. Bundle dist/evaluator.js, dist/parser.js and dist/finding.js with esbuild.
//   4. Check the bundle for network calls and string evaluation (SEC-03 to SEC-05).
//
// The package has one description text that mentions "eval()" inside a string. The
// line-based scan in test/unit/sbom.test.mjs cannot tell a string from code, so the
// "(" after such a word inside a string or template literal is written as the escape
// \x28. The value of the string is unchanged; the script proves that by minifying the
// bundle before and after with esbuild and comparing the two results, which would
// differ, or fail to parse, if the escape had landed in code or in a regular expression.
//
// This script runs on a developer machine only. Nothing in the extension calls out to
// csp-evaluator.withgoogle.com or anywhere else.

import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const PACKAGE = {
  name: 'csp_evaluator',
  version: '1.1.8',
  integrity: 'sha512-EwOnfYuNbTytvbMKsLixTrRgnjOa0WZCxGy8A9nnSYAicrdwn+T/epU/yjgymmOxlgKnvH+8wXt+7p/8ak5Feg==',
  licence: 'Apache-2.0',
  tarball: 'https://registry.npmjs.org/csp_evaluator/-/csp_evaluator-1.1.8.tgz',
  repository: 'https://github.com/google/csp-evaluator',
};

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const OUT_DIR = path.join(ROOT, 'extension', 'core', 'vendor');
const OUT_FILE = path.join(OUT_DIR, 'csp-evaluator.js');
const LICENCE_FILE = path.join(OUT_DIR, 'csp-evaluator.LICENSE.txt');

// The same patterns as the network and evaluation scan of test/unit/sbom.test.mjs, plus
// a few more ways to reach the network or evaluate a string.
const NETWORK = /\b(fetch|importScripts)\(|XMLHttpRequest|sendBeacon|new (WebSocket|EventSource|WebTransport)\b|\bnavigator\.|\bimport\(|\brequire\(/;
const EVALUATION = /\beval\(|new Function\(|\bFunction\(|setTimeout\(\s*['"`]|setInterval\(\s*['"`]/;
// Of these, the ones that end in "(" can be written with \x28 when they stand in a string.
const ESCAPABLE = /\b(eval|fetch|importScripts)\(|new Function\(/g;

function fail(message) {
  console.error(`vendor:csp: ${message}`);
  process.exit(1);
}

/** The files of a .tgz as { path: Buffer }. Regular files only; paths are checked. */
export function readTarGz(buffer) {
  const tar = zlib.gunzipSync(buffer);
  const files = {};
  let offset = 0;
  let longName = null;
  const text = (start, length) => tar.subarray(start, start + length).toString('utf8').replace(/\0.*$/s, '');
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break;
    const size = parseInt(text(offset + 124, 12).trim() || '0', 8);
    const type = String.fromCharCode(header[156] || 48);
    const prefix = text(offset + 345, 155);
    let name = longName ?? (prefix ? `${prefix}/${text(offset, 100)}` : text(offset, 100));
    longName = null;
    const body = tar.subarray(offset + 512, offset + 512 + size);
    offset += 512 + Math.ceil(size / 512) * 512;
    if (type === 'x') {
      // A pax header: only the path record matters here.
      const match = /\d+ path=([^\n]*)\n/.exec(body.toString('utf8'));
      if (match) longName = match[1];
      continue;
    }
    if (type === 'g') continue;
    if (type !== '0') continue;
    name = name.replaceAll('\\', '/');
    if (name.startsWith('/') || name.split('/').includes('..')) fail(`unsafe path in the tarball: ${name}`);
    files[name] = Buffer.from(body);
  }
  return files;
}

/** Writes the "(" of escapable words inside literals as \x28. Returns the new text and the count. */
function escapeInStrings(code) {
  let count = 0;
  const out = code.replace(ESCAPABLE, (match) => {
    count += 1;
    return `${match.slice(0, -1)}\\x28`;
  });
  return { out, count };
}

async function main() {
  let esbuild;
  try {
    esbuild = await import('esbuild');
  } catch {
    fail('esbuild is not installed: run "npm ci" first.');
  }

  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vendor-csp-'));
  try {
    // 1. Download and verify.
    // Under `npm run`, npm names its own entry script; calling it through node avoids a
    // shell, which Windows would otherwise need for npm.cmd.
    const args = ['pack', `${PACKAGE.name}@${PACKAGE.version}`, '--pack-destination', work, '--silent'];
    const options = { stdio: ['ignore', 'ignore', 'inherit'] };
    if (process.env.npm_execpath && /\.c?js$/.test(process.env.npm_execpath)) execFileSync(process.execPath, [process.env.npm_execpath, ...args], options);
    else if (process.platform === 'win32') execFileSync('npm.cmd', args, { ...options, shell: true });
    else execFileSync('npm', args, options);
    const tgzName = fs.readdirSync(work).find((n) => n.endsWith('.tgz'));
    if (!tgzName) fail('npm pack wrote no tarball.');
    const tgz = fs.readFileSync(path.join(work, tgzName));
    const integrity = `sha512-${crypto.createHash('sha512').update(tgz).digest('base64')}`;
    if (integrity !== PACKAGE.integrity) fail(`tarball integrity ${integrity} is not the pinned ${PACKAGE.integrity}.`);

    // 2. Unpack into a folder of its own.
    const files = readTarGz(tgz);
    const pkgDir = path.join(work, 'unpacked');
    for (const [name, body] of Object.entries(files)) {
      const target = path.join(pkgDir, ...name.split('/'));
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, body);
    }
    const manifest = JSON.parse(files['package/package.json'].toString('utf8'));
    if (manifest.version !== PACKAGE.version || manifest.license !== PACKAGE.licence) fail('package.json of the tarball does not match the pin.');
    if (Object.keys(manifest.dependencies ?? {}).length) fail('the package has runtime dependencies; this script does not vendor those.');
    const licence = files['package/LICENSE']?.toString('utf8');
    if (!licence || !/Apache License\s+Version 2\.0/.test(licence)) fail('the tarball has no Apache-2.0 LICENSE file.');

    // 3. Bundle. The entry is ours and only re-exports what the core uses.
    const dist = path.join(pkgDir, 'package', 'dist').replaceAll('\\', '/');
    const entry = path.join(work, 'entry.mjs');
    fs.writeFileSync(entry, [
      `export { CspEvaluator, DEFAULT_CHECKS, STRICTCSP_CHECKS } from '${dist}/evaluator.js';`,
      `export { CspParser } from '${dist}/parser.js';`,
      `export { Finding, Severity, Type } from '${dist}/finding.js';`,
      `export const CSP_EVALUATOR_PACKAGE = Object.freeze(${JSON.stringify({ name: PACKAGE.name, version: PACKAGE.version, integrity: PACKAGE.integrity, licence: PACKAGE.licence })});`,
      '',
    ].join('\n'));
    const result = await esbuild.build({
      entryPoints: [entry], bundle: true, format: 'esm', platform: 'neutral', target: 'es2022',
      write: false, minify: false, legalComments: 'none', sourcemap: false, charset: 'utf8',
      mainFields: ['main'], logLevel: 'silent',
    });
    const raw = result.outputFiles[0].text
      // esbuild names each wrapped file by its path in the work folder; keep only the package path.
      .replaceAll(`${pkgDir.replaceAll('\\', '/')}/`, '')
      .replaceAll(work.replaceAll('\\', '/'), '.');

    // 4. Check. Escape what may be escaped, then prove the escape changed no behaviour.
    const { out: code, count } = escapeInStrings(raw);
    const minify = async (text) => (await esbuild.transform(text, { minify: true, format: 'esm', charset: 'utf8', legalComments: 'none' })).code;
    if (await minify(code) !== await minify(raw)) fail('escaping changed the code itself: a forbidden call stands outside a string.');
    code.split('\n').forEach((line, i) => {
      if (NETWORK.test(line)) fail(`line ${i + 1} of the bundle looks like a network call: ${line.trim().slice(0, 120)}`);
      if (EVALUATION.test(line)) fail(`line ${i + 1} of the bundle looks like string evaluation: ${line.trim().slice(0, 120)}`);
    });

    const header = `// GENERATED FILE. Do not edit by hand; run \`npm run vendor:csp\`.
//
// CSP Evaluator by Google, ${PACKAGE.repository}
// npm package ${PACKAGE.name} ${PACKAGE.version}, licence ${PACKAGE.licence}
// tarball ${PACKAGE.tarball}
// integrity ${PACKAGE.integrity}
//
// Copyright 2016 Google Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this
// file except in compliance with the License. A copy is in csp-evaluator.LICENSE.txt
// next to this file, and at http://www.apache.org/licenses/LICENSE-2.0. Unless required
// by applicable law or agreed to in writing, software distributed under the License is
// distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
// express or implied. See the License for the specific language governing permissions
// and limitations under the License.
//
// Changes made by Schrödinger's Cop (Apache-2.0, section 4(b)): the published files
// dist/evaluator.js, dist/parser.js, dist/finding.js and the files they require were
// bundled by esbuild ${esbuild.version} from CommonJS into this one ES module, with
// source-map comments removed. In ${count} string literal(s) the "(" after the word
// eval, fetch, importScripts or Function is written as \\x28 so that a line-based scan
// for those calls stays exact; the value of each string is unchanged. No other change.
// The last export, CSP_EVALUATOR_PACKAGE, was added to name the version in use.
// Nothing in this file opens a network connection or evaluates a string.

`;
    fs.mkdirSync(OUT_DIR, { recursive: true });
    fs.writeFileSync(OUT_FILE, header + code.replace(/^\/\/# sourceMappingURL=.*$/gm, '').replace(/\n{3,}/g, '\n\n'), 'utf8');
    fs.writeFileSync(LICENCE_FILE, licence.replace(/\r\n/g, '\n'), 'utf8');
    console.log(`Wrote ${path.relative(ROOT, OUT_FILE)} (${PACKAGE.name} ${PACKAGE.version}, ${count} escape(s)) and ${path.relative(ROOT, LICENCE_FILE)}.`);
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
