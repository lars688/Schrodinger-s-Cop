// The bills of materials the product ships with (SEC-08, GATE-13).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildAll, gateLock } from '../../scripts/make-sbom.mjs';
import { cbomErrors } from '../helpers/cbom-schema.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const built = await buildAll('2026-01-01T00:00:00.000Z');

for (const [rel, bom] of Object.entries(built)) {
  test(`${rel} is valid CycloneDX 1.7`, () => {
    assert.equal(bom.specVersion, '1.7');
    assert.deepEqual(cbomErrors(bom), []);
    const refs = new Set([bom.metadata.component['bom-ref'], ...bom.components.map((c) => c['bom-ref'])]);
    assert.equal(refs.size, bom.components.length + 1, 'every bom-ref is unique');
    for (const d of bom.dependencies) {
      assert.ok(refs.has(d.ref), `dependency ref ${d.ref} exists`);
      for (const on of d.dependsOn ?? []) assert.ok(refs.has(on), `dependency target ${on} exists`);
    }
  });

  test(`${rel} in the repository is current`, () => {
    const file = path.join(ROOT, ...rel.split('/'));
    assert.ok(fs.existsSync(file), 'run "npm run sbom"');
    const stored = JSON.parse(fs.readFileSync(file, 'utf8'));
    // The serial number follows from the content, so it is equal exactly when nothing changed.
    assert.equal(stored.serialNumber, bom.serialNumber, 'the product changed since the file was written: run "npm run sbom"');
  });
}

test('the extension has no registry package except the vendored evaluator, and the minimum permissions (SEC-01, SEC-02)', () => {
  const bom = built['extension/sbom/sbom.cdx.json'];
  const properties = Object.fromEntries(bom.metadata.component.properties.map((p) => [p.name.replace('schrodingers-cop:', ''), p.value]));
  assert.equal(properties.permissions, 'debugger storage sidePanel downloads');
  assert.equal(properties['host-permissions'], 'none');
  assert.equal(properties['remote-code'], 'none');
  // Decision D8: no package from a registry is part of the extension except the vendored
  // CSP Evaluator, and the bill of materials lists that one with purl, version, licence and hashes.
  assert.deepEqual(bom.components.filter((c) => c.purl).map((c) => c.name), ['csp_evaluator'], 'no registry package except the vendored evaluator');
  const vendored = bom.components.find((c) => c.name === 'csp_evaluator');
  const header = fs.readFileSync(path.join(ROOT, 'extension', 'core', 'vendor', 'csp-evaluator.js'), 'utf8');
  const version = /^\/\/ npm package csp_evaluator (\S+), licence (\S+)$/m.exec(header);
  const integrity = /^\/\/ integrity sha512-(\S+)$/m.exec(header);
  assert.ok(version && integrity, 'the vendored file names its version, licence and integrity');
  assert.equal(vendored.version, version[1]);
  assert.equal(vendored.purl, `pkg:npm/csp_evaluator@${version[1]}`);
  assert.equal(vendored.licenses[0].license.id, version[2]);
  assert.equal(vendored.licenses[0].license.id, 'Apache-2.0');
  assert.equal(vendored.hashes.find((h) => h.alg === 'SHA-512').content, Buffer.from(integrity[1], 'base64').toString('hex'));
  assert.ok(built['gate/sbom/sbom.cdx.json'].components.some((c) => c.purl === vendored.purl), 'the gate runner carries the same core and lists it too');
  assert.ok(fs.existsSync(path.join(ROOT, 'extension', 'core', 'vendor', 'csp-evaluator.LICENSE.txt')), 'its licence travels with it');
  assert.equal(bom.components.find((c) => c.name === 'Public Suffix List').licenses[0].license.id, 'MPL-2.0');
});

test('the manifest keeps the extension out of Incognito and names its minimum Chrome (PRV-03, COM-01, SEC-01)', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'extension', 'manifest.json'), 'utf8'));
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.incognito, 'not_allowed');
  assert.equal(manifest.minimum_chrome_version, '125');
  assert.equal(manifest.host_permissions, undefined);
  assert.equal(manifest.optional_host_permissions, undefined);
  assert.equal(manifest.content_scripts, undefined);
  assert.equal(manifest.externally_connectable, undefined);
  const csp = manifest.content_security_policy.extension_pages;
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /script-src 'self'(;|$)/);
  assert.match(csp, /connect-src 'none'/);
  assert.ok(!/unsafe-inline|unsafe-eval|https?:/.test(csp), 'no inline script, no eval, no remote source');
});

test('every debugger command goes through the allowlist wrapper, and the extension has no network call of its own (SEC-03, SEC-04, SEC-05)', () => {
  const files = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.js')) files.push(full);
    }
  };
  walk(path.join(ROOT, 'extension'));
  const sends = [];
  for (const file of files) {
    const rel = path.relative(ROOT, file).replaceAll(path.sep, '/');
    const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/);
    lines.forEach((line, i) => {
      const code = line.replace(/\/\/.*$/, '');
      if (/chrome\.debugger\.sendCommand\(/.test(code)) sends.push({ rel, line: i + 1, code, before: lines.slice(Math.max(0, i - 4), i).join('\n') });
      // No request of its own: pages are loaded through the debugger in a tab, never fetched.
      assert.ok(!/\b(fetch|importScripts)\(|XMLHttpRequest|sendBeacon|new (WebSocket|EventSource|WebTransport)\b/.test(code) || rel.startsWith('extension/core/export/playwright.js'), `${rel}:${i + 1} makes a network call`);
      assert.ok(!/\beval\(|new Function\(/.test(code), `${rel}:${i + 1} evaluates a string`);
    });
  }
  assert.deepEqual(sends.map((s) => s.rel).sort(), ['extension/background/debugger-channel.js', 'extension/background/lookup.js']);
  for (const s of sends) {
    assert.ok(/guard\.command\(/.test(s.code) || /=\s*this\.guard\.command\(|=\s*guard\.command\(/.test(s.before), `${s.rel}:${s.line} sends parameters that the guard rebuilt`);
  }
});

test('the gate runner pins its dependencies, and its lockfile matches the repository lockfile (SEC-09)', () => {
  const lock = gateLock();
  const stored = JSON.parse(fs.readFileSync(path.join(ROOT, 'gate', 'package-lock.json'), 'utf8'));
  assert.deepEqual(stored, lock);
  const gatePackage = JSON.parse(fs.readFileSync(path.join(ROOT, 'gate', 'package.json'), 'utf8'));
  const rootPackage = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  for (const [name, range] of Object.entries({ ...gatePackage.dependencies, ...rootPackage.devDependencies })) {
    assert.match(range, /^\d+\.\d+\.\d+$/, `${name} is pinned to an exact version`);
  }
  const bom = built['gate/sbom/sbom.cdx.json'];
  const playwright = bom.components.find((c) => c.name === 'playwright');
  assert.equal(playwright.version, gatePackage.dependencies.playwright);
  assert.equal(playwright.hashes[0].alg, 'SHA-512');
  for (const key of Object.keys(lock.packages).filter(Boolean)) assert.ok(lock.packages[key].integrity, `${key} has an integrity hash`);
});

test('the cryptography the extension uses itself is listed (SEC-07, SEC-08)', () => {
  const names = built['extension/sbom/cbom.cdx.json'].components.map((c) => c.name);
  assert.deepEqual(names, ['AES-256-GCM', 'PBKDF2-HMAC-SHA-256', 'SHA-256', 'Browser CSPRNG']);
  const source = fs.readFileSync(path.join(ROOT, 'extension', 'shared', 'crypto.js'), 'utf8');
  assert.match(source, /AES-GCM/);
  assert.match(source, /PBKDF2/);
  assert.match(source, /600[_]?000/, 'the iteration count in the CBOM is the one in the code');
});
