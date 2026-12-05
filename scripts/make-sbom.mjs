#!/usr/bin/env node
// Writes the bills of materials the product ships with (SEC-08, GATE-13):
//
//   extension/sbom/sbom.cdx.json   components of the extension
//   extension/sbom/cbom.cdx.json   cryptography the extension uses itself
//   gate/sbom/sbom.cdx.json        components of the gate runner
//   gate/sbom/cbom.cdx.json        cryptography the gate runner uses itself
//
// All four are CycloneDX 1.7 JSON. Everything except the time stamp follows from the
// files in the repository, so the output only changes when the product does.
//
// The CBOMs here describe the product's own cryptography. The cryptography of a
// recorded site is in the CBOM the user exports from a recording.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (...parts) => fs.readFileSync(path.join(ROOT, ...parts));
const readJson = (...parts) => JSON.parse(read(...parts).toString('utf8'));
const sha256 = (data) => crypto.createHash('sha256').update(data).digest('hex');
const prop = (name, value) => ({ name: `schrodingers-cop:${name}`, value: String(value) });

const OWN_LICENCE = [{ license: { id: 'MIT' } }];
const SUPPLIER_NOTE = 'First-party component of Schrödinger’s Cop';

/** Every file below a folder, as sorted forward-slash paths relative to it. */
function listFiles(dir, skip = () => false) {
  const out = [];
  const walk = (current, prefix) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (skip(rel)) continue;
      if (entry.isDirectory()) walk(path.join(current, entry.name), rel);
      else out.push(rel);
    }
  };
  walk(dir, '');
  return out;
}

/** One digest over the content of a set of files, independent of line-ending settings of the checkout. */
function treeDigest(dir, files) {
  const hash = crypto.createHash('sha256');
  for (const rel of files) {
    const body = fs.readFileSync(path.join(dir, rel));
    const text = /\.(js|mjs|json|html|css|md|txt)$/.test(rel) ? Buffer.from(body.toString('utf8').replace(/\r\n/g, '\n'), 'utf8') : body;
    hash.update(rel).update('\0').update(text).update('\0');
  }
  return hash.digest('hex');
}

function fileDigest(...parts) {
  return sha256(Buffer.from(read(...parts).toString('utf8').replace(/\r\n/g, '\n'), 'utf8'));
}

/** A stable urn:uuid derived from content, so an unchanged product keeps its BOM identity. */
function serialFrom(text) {
  const hex = sha256(text);
  const variant = ((parseInt(hex[16], 16) & 0x3) | 0x8).toString(16);
  return `urn:uuid:${hex.slice(0, 8)}-${hex.slice(8, 12)}-5${hex.slice(13, 16)}-${variant}${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

function finish(bom, timestamp) {
  const identity = JSON.stringify({ ...bom, metadata: { ...bom.metadata, timestamp: undefined } });
  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.7.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.7',
    serialNumber: serialFrom(identity),
    version: 1,
    ...bom,
    metadata: { timestamp, ...bom.metadata },
  };
}

const TOOL = {
  components: [{ type: 'application', 'bom-ref': 'tool:make-sbom', name: 'schrodingers-cop make-sbom', description: 'scripts/make-sbom.mjs of the product repository' }],
};

async function coreFacts() {
  const core = await import(pathToFileURL(path.join(ROOT, 'extension', 'core', 'index.js')).href);
  const psl = await import(pathToFileURL(path.join(ROOT, 'extension', 'core', 'data', 'psl.js')).href);
  const cspEvaluator = await import(pathToFileURL(path.join(ROOT, 'extension', 'core', 'vendor', 'csp-evaluator.js')).href);
  return {
    cspEvaluator: cspEvaluator.CSP_EVALUATOR_PACKAGE,
    coreVersion: core.CORE_VERSION,
    ruleSetVersion: core.RULESET.version,
    allowlistVersion: core.RULESET.pqAllowlist.version,
    allowlistGroups: core.RULESET.pqAllowlist.groups.map((g) => g.name),
    catalogueVersion: core.CATALOGUE.version,
    pslVersion: psl.PSL_VERSION,
    pslCommit: psl.PSL_COMMIT,
  };
}

/**
 * The one registry package inside the core (decision D8): Google's CSP Evaluator,
 * bundled by `npm run vendor:csp` into core/vendor/csp-evaluator.js. The SHA-512 is that
 * of the npm tarball the bundle was made from; the SHA-256 is that of the bundle.
 */
const cspEvaluatorRef = (pkg) => `pkg:npm/${pkg.name}@${pkg.version}`;
function vendoredCspEvaluator(pkg) {
  const integrity = /^sha512-(.+)$/.exec(pkg.integrity);
  if (!integrity) throw new Error('core/vendor/csp-evaluator.js names no SHA-512 integrity: run "npm run vendor:csp".');
  return {
    type: 'library', 'bom-ref': cspEvaluatorRef(pkg), name: pkg.name, version: pkg.version,
    purl: cspEvaluatorRef(pkg),
    supplier: { name: 'Google' },
    description: 'CSP Evaluator: findings on a Content Security Policy, run locally per recorded document. Vendored: the published CommonJS files bundled unchanged into one ES module.',
    licenses: [{ license: { id: pkg.licence } }],
    hashes: [
      { alg: 'SHA-512', content: Buffer.from(integrity[1], 'base64').toString('hex') },
      { alg: 'SHA-256', content: fileDigest('extension', 'core', 'vendor', 'csp-evaluator.js') },
    ],
    externalReferences: [
      { type: 'distribution', url: `https://registry.npmjs.org/${pkg.name}/-/${pkg.name}-${pkg.version}.tgz` },
      { type: 'vcs', url: 'https://github.com/google/csp-evaluator' },
    ],
    properties: [
      prop('file', 'core/vendor/csp-evaluator.js'),
      prop('licence-file', 'core/vendor/csp-evaluator.LICENSE.txt'),
      prop('delivery', 'vendored: npm tarball verified against the pinned integrity, converted from CommonJS to an ES module by esbuild, checked in'),
      prop('npm-integrity', pkg.integrity),
    ],
  };
}

function coreComponents(facts) {
  const coreDir = path.join(ROOT, 'extension', 'core');
  const coreFiles = listFiles(coreDir);
  return [
    {
      type: 'library', 'bom-ref': 'pkg:core', name: 'schrodingers-cop-core', version: facts.coreVersion,
      description: 'Shared core: capture, attribution, classification, comparison and exporters. Used unchanged by the extension and by the gate runner.',
      licenses: OWN_LICENCE,
      hashes: [{ alg: 'SHA-256', content: treeDigest(coreDir, coreFiles) }],
      properties: [prop('origin', SUPPLIER_NOTE), prop('files', coreFiles.length)],
    },
    {
      type: 'data', 'bom-ref': 'data:public-suffix-list', name: 'Public Suffix List', version: facts.pslVersion,
      description: 'Used to find the registrable domain of a host. Bundled in transformed form: comments removed, names converted to ASCII, rules split into exact, wildcard and exception lists.',
      licenses: [{ license: { id: 'MPL-2.0' } }],
      hashes: [{ alg: 'SHA-256', content: fileDigest('extension', 'core', 'data', 'psl.js') }],
      externalReferences: [
        { type: 'website', url: 'https://publicsuffix.org/' },
        { type: 'vcs', url: 'https://github.com/publicsuffix/list', comment: `commit ${facts.pslCommit}` },
      ],
      properties: [prop('file', 'core/data/psl.js'), prop('upstream-commit', facts.pslCommit)],
    },
    vendoredCspEvaluator(facts.cspEvaluator),
    {
      type: 'data', 'bom-ref': 'data:ruleset', name: 'Schrödinger’s Cop rule set and PQ allowlist', version: facts.ruleSetVersion,
      description: 'Classification rules of section 7 of the specification and the list of key exchange groups that count as PQ.',
      licenses: OWN_LICENCE,
      hashes: [{ alg: 'SHA-256', content: fileDigest('extension', 'core', 'data', 'ruleset.js') }],
      properties: [prop('file', 'core/data/ruleset.js'), prop('pq-allowlist-version', facts.allowlistVersion), prop('pq-allowlist', facts.allowlistGroups.join(' '))],
    },
    {
      type: 'data', 'bom-ref': 'data:catalogue', name: 'Schrödinger’s Cop component catalogue', version: facts.catalogueVersion,
      description: 'Maps hosts and script addresses to product, vendor and category. An original seed list; it contains no third-party tracker data set.',
      licenses: OWN_LICENCE,
      hashes: [{ alg: 'SHA-256', content: fileDigest('extension', 'core', 'data', 'catalogue.js') }],
      properties: [prop('file', 'core/data/catalogue.js')],
    },
    {
      type: 'data', 'bom-ref': 'data:tls-names', name: 'TLS parameter names',
      description: 'Names and properties of TLS groups, cipher suites and signature schemes, written from the public IANA TLS registries and the related RFCs.',
      licenses: OWN_LICENCE,
      hashes: [{ alg: 'SHA-256', content: fileDigest('extension', 'core', 'data', 'tls-names.js') }],
      externalReferences: [{ type: 'documentation', url: 'https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml' }],
      properties: [prop('file', 'core/data/tls-names.js')],
    },
  ];
}

const algorithm = (ref, name, description, algorithmProperties, extra = {}) => ({
  type: 'cryptographic-asset', 'bom-ref': ref, name, description,
  cryptoProperties: { assetType: 'algorithm', algorithmProperties, ...(extra.oid ? { oid: extra.oid } : {}) },
  properties: (extra.properties ?? []),
});

export async function buildExtensionSbom(timestamp) {
  const facts = await coreFacts();
  const manifest = readJson('extension', 'manifest.json');
  const dir = path.join(ROOT, 'extension');
  const files = listFiles(dir, (rel) => rel === 'sbom' || rel.startsWith('sbom/'));
  const own = listFiles(dir, (rel) => rel === 'sbom' || rel.startsWith('sbom/') || rel === 'core' || rel.startsWith('core/'));
  const components = [
    ...coreComponents(facts),
    {
      type: 'library', 'bom-ref': 'pkg:extension-shell', name: 'schrodingers-cop-extension-shell', version: manifest.version,
      description: 'Background worker, side panel, journey recorder, storage and icons of the extension.',
      licenses: OWN_LICENCE,
      hashes: [{ alg: 'SHA-256', content: treeDigest(dir, own) }],
      properties: [prop('origin', SUPPLIER_NOTE), prop('files', own.length)],
    },
  ];
  return finish({
    metadata: {
      lifecycles: [{ phase: 'build' }],
      tools: TOOL,
      component: {
        type: 'application', 'bom-ref': 'app:extension', name: 'schrodingers-cop', version: manifest.version,
        description: 'Schrödinger’s Cop, Chrome extension (Manifest V3). Loaded as plain ES modules; there is no build step. The only third-party code is the vendored CSP Evaluator listed below.',
        licenses: OWN_LICENCE,
        hashes: [{ alg: 'SHA-256', content: treeDigest(dir, files) }],
        properties: [
          prop('manifest-version', manifest.manifest_version),
          prop('permissions', manifest.permissions.join(' ')),
          prop('host-permissions', (manifest.host_permissions ?? []).join(' ') || 'none'),
          prop('minimum-chrome-version', manifest.minimum_chrome_version),
          prop('remote-code', 'none'),
          prop('runtime-dependencies', `none installed; vendored: ${facts.cspEvaluator.name} ${facts.cspEvaluator.version}`),
          prop('files', files.length),
        ],
      },
      properties: [prop('note', 'The extension installs no package at run time. The components below are its own parts, the data it bundles and one vendored registry package, the CSP Evaluator (decision D8).')],
    },
    components,
    dependencies: [
      { ref: 'app:extension', dependsOn: ['pkg:core', 'pkg:extension-shell'] },
      { ref: 'pkg:extension-shell', dependsOn: ['pkg:core'] },
      { ref: 'pkg:core', dependsOn: ['data:catalogue', 'data:public-suffix-list', 'data:ruleset', 'data:tls-names', cspEvaluatorRef(facts.cspEvaluator)].sort() },
      { ref: 'data:catalogue' }, { ref: 'data:public-suffix-list' }, { ref: 'data:ruleset' }, { ref: 'data:tls-names' }, { ref: cspEvaluatorRef(facts.cspEvaluator) },
    ],
  }, timestamp);
}

export async function buildExtensionCbom(timestamp) {
  const manifest = readJson('extension', 'manifest.json');
  const web = [prop('provider', 'Web Crypto API of the browser')];
  const components = [
    algorithm('crypto:aes-256-gcm', 'AES-256-GCM', 'Encrypts every stored recording: under a random device key kept in the extension’s IndexedDB, or under the key derived from the passphrase when the user sets one (SEC-07). Encrypts an exported recording file when the user sets a passphrase for it. 96-bit random nonce per record.',
      { primitive: 'ae', algorithmFamily: 'AES', parameterSetIdentifier: '256', mode: 'gcm', executionEnvironment: 'software-plain-ram', implementationPlatform: 'generic', cryptoFunctions: ['keygen', 'encrypt', 'decrypt'], classicalSecurityLevel: 256, nistQuantumSecurityLevel: 5 },
      { oid: '2.16.840.1.101.3.4.1.46', properties: [...web, prop('source', 'shared/crypto.js, shared/storage.js')] }),
    algorithm('crypto:pbkdf2-hmac-sha-256', 'PBKDF2-HMAC-SHA-256', 'Derives the AES key from the passphrase. 600,000 iterations, 128-bit random salt.',
      { primitive: 'kdf', algorithmFamily: 'PBKDF2', parameterSetIdentifier: '600000 iterations, SHA-256', executionEnvironment: 'software-plain-ram', implementationPlatform: 'generic', cryptoFunctions: ['keyderive'], classicalSecurityLevel: 256, nistQuantumSecurityLevel: 2 },
      { oid: '1.2.840.113549.1.5.12', properties: [...web, prop('source', 'shared/crypto.js'), prop('note', 'The effective strength is that of the passphrase.')] }),
    algorithm('crypto:sha-256', 'SHA-256', 'Pseudorandom function inside PBKDF2. Also names certificates by the fingerprint the browser reports; the extension computes no fingerprint itself.',
      { primitive: 'hash', algorithmFamily: 'SHA-2', parameterSetIdentifier: '256', executionEnvironment: 'software-plain-ram', implementationPlatform: 'generic', cryptoFunctions: ['digest'], classicalSecurityLevel: 128, nistQuantumSecurityLevel: 2 },
      { oid: '2.16.840.1.101.3.4.2.1', properties: web }),
    algorithm('crypto:csprng', 'Browser CSPRNG', 'crypto.getRandomValues, crypto.randomUUID and crypto.subtle.generateKey: salts, nonces, recording identifiers and the device key.',
      { primitive: 'drbg', executionEnvironment: 'software-plain-ram', implementationPlatform: 'generic', cryptoFunctions: ['generate'] },
      { properties: [...web, prop('source', 'shared/crypto.js, core/util.js')] }),
  ];
  return finish({
    metadata: {
      lifecycles: [{ phase: 'build' }],
      tools: TOOL,
      component: { type: 'application', 'bom-ref': 'app:extension', name: 'schrodingers-cop', version: manifest.version, description: 'Schrödinger’s Cop, Chrome extension: the cryptography it uses itself.' },
      properties: [
        prop('scope', 'Cryptography the extension performs. All of it is symmetric or hash-based and runs in the Web Crypto API of the browser; the extension ships no cryptographic code.'),
        prop('transport', 'The extension opens no connection of its own apart from the optional preflight check and user-requested security.txt lookups, which use the TLS stack of the browser.'),
        prop('public-key-cryptography', 'none'),
      ],
    },
    components,
    dependencies: [
      { ref: 'app:extension', dependsOn: components.map((c) => c['bom-ref']).sort() },
      { ref: 'crypto:pbkdf2-hmac-sha-256', dependsOn: ['crypto:sha-256'] },
      { ref: 'crypto:aes-256-gcm', dependsOn: ['crypto:csprng', 'crypto:pbkdf2-hmac-sha-256'] },
      { ref: 'crypto:sha-256' }, { ref: 'crypto:csprng' },
    ],
  }, timestamp);
}

/** The pinned packages of the gate runner, from the lockfile of the repository. */
export function gateLock() {
  const rootLock = readJson('package-lock.json');
  const gatePackage = readJson('gate', 'package.json');
  const wanted = new Set();
  const visit = (name) => {
    const key = `node_modules/${name}`;
    const entry = rootLock.packages[key];
    if (!entry || wanted.has(key)) return;
    wanted.add(key);
    for (const dep of Object.keys({ ...(entry.dependencies ?? {}), ...(entry.optionalDependencies ?? {}) })) visit(dep);
  };
  for (const name of Object.keys(gatePackage.dependencies ?? {})) {
    const entry = rootLock.packages[`node_modules/${name}`];
    if (!entry) throw new Error(`${name} is a dependency of the gate runner but is not in package-lock.json.`);
    if (entry.version !== gatePackage.dependencies[name]) throw new Error(`${name}: the gate runner pins ${gatePackage.dependencies[name]}, the lockfile has ${entry.version}.`);
    visit(name);
  }
  const packages = {
    '': {
      name: gatePackage.name, version: gatePackage.version, license: gatePackage.license,
      dependencies: gatePackage.dependencies, bin: gatePackage.bin, engines: gatePackage.engines,
    },
  };
  for (const key of [...wanted].sort()) {
    const { dev, ...entry } = rootLock.packages[key];
    packages[key] = entry;
  }
  return { name: gatePackage.name, version: gatePackage.version, lockfileVersion: 3, requires: true, packages };
}

export async function buildGateSbom(timestamp) {
  const facts = await coreFacts();
  const gatePackage = readJson('gate', 'package.json');
  const lock = gateLock();
  const dir = path.join(ROOT, 'gate');
  const own = listFiles(dir, (rel) => /^(sbom|core|node_modules)(\/|$)/.test(rel) || rel === 'package-lock.json');
  const npm = Object.entries(lock.packages).filter(([key]) => key).map(([key, entry]) => {
    const name = key.replace(/^node_modules\//, '');
    const component = {
      type: 'library', 'bom-ref': `pkg:npm/${name}@${entry.version}`, name, version: entry.version,
      purl: `pkg:npm/${name}@${entry.version}`,
      scope: entry.optional ? 'optional' : 'required',
      externalReferences: [{ type: 'distribution', url: entry.resolved }],
    };
    if (entry.license) component.licenses = [{ license: /^[A-Za-z0-9.+-]+$/.test(entry.license) ? { id: entry.license } : { name: entry.license } }];
    const match = /^sha512-(.+)$/.exec(entry.integrity ?? '');
    if (match) component.hashes = [{ alg: 'SHA-512', content: Buffer.from(match[1], 'base64').toString('hex') }];
    if (entry.optional) component.properties = [prop('note', 'Optional, installed on macOS only.')];
    return component;
  });
  const browsers = readJson('node_modules', 'playwright-core', 'browsers.json').browsers;
  const chromium = browsers.find((b) => b.name === 'chromium');
  const playwrightRef = npm.find((c) => c.name === 'playwright')['bom-ref'];
  const coreRef = npm.find((c) => c.name === 'playwright-core')['bom-ref'];
  const components = [
    ...coreComponents(facts),
    {
      type: 'library', 'bom-ref': 'pkg:gate-shell', name: 'schrodingers-cop-gate-shell', version: gatePackage.version,
      description: 'Command line, runner, DevTools Protocol client and artefact writers of the gate runner.',
      licenses: OWN_LICENCE,
      hashes: [{ alg: 'SHA-256', content: treeDigest(dir, own) }],
      properties: [prop('origin', SUPPLIER_NOTE), prop('files', own.length)],
    },
    ...npm,
    {
      type: 'application', 'bom-ref': 'app:chromium', name: 'Chromium (Chrome for Testing)', version: chromium.browserVersion,
      description: 'The browser the journey runs in. Not part of the package: Playwright downloads this build at install time (npx playwright install chromium). Its TLS stack is what negotiates the connections the gate judges.',
      licenses: [{ license: { id: 'BSD-3-Clause' } }],
      externalReferences: [{ type: 'website', url: 'https://www.chromium.org/' }],
      properties: [prop('playwright-revision', chromium.revision), prop('delivery', 'downloaded at install time')],
    },
    {
      type: 'platform', 'bom-ref': 'platform:nodejs', name: 'Node.js', version: gatePackage.engines.node,
      description: 'Runtime. Version 22.18 or later is needed to import the exported TypeScript journey directly. Provided by the pipeline image or by the container base image.',
      licenses: [{ license: { id: 'MIT' } }],
      externalReferences: [{ type: 'website', url: 'https://nodejs.org/' }],
    },
  ];
  return finish({
    metadata: {
      lifecycles: [{ phase: 'build' }],
      tools: TOOL,
      component: {
        type: 'application', 'bom-ref': 'app:gate', name: gatePackage.name, version: gatePackage.version,
        description: 'Schrödinger’s Cop gate runner: command-line tool for pipelines.',
        licenses: OWN_LICENCE,
        properties: [prop('network-use', 'The journey and one preflight request. No telemetry, no update check.')],
      },
    },
    components,
    dependencies: [
      { ref: 'app:gate', dependsOn: ['pkg:core', 'pkg:gate-shell', 'platform:nodejs', playwrightRef].sort() },
      { ref: 'pkg:gate-shell', dependsOn: ['pkg:core', playwrightRef].sort() },
      { ref: 'pkg:core', dependsOn: ['data:catalogue', 'data:public-suffix-list', 'data:ruleset', 'data:tls-names', cspEvaluatorRef(facts.cspEvaluator)].sort() },
      { ref: playwrightRef, dependsOn: [coreRef, ...npm.filter((c) => c.scope === 'optional').map((c) => c['bom-ref'])].sort() },
      { ref: coreRef, dependsOn: ['app:chromium'] },
      { ref: 'app:chromium' }, { ref: 'platform:nodejs' },
      ...npm.filter((c) => c.scope === 'optional').map((c) => ({ ref: c['bom-ref'] })),
      { ref: 'data:catalogue' }, { ref: 'data:public-suffix-list' }, { ref: 'data:ruleset' }, { ref: 'data:tls-names' }, { ref: cspEvaluatorRef(facts.cspEvaluator) },
    ],
  }, timestamp);
}

export async function buildGateCbom(timestamp) {
  const gatePackage = readJson('gate', 'package.json');
  const components = [
    algorithm('crypto:csprng', 'Node.js CSPRNG', 'crypto.randomUUID: identifier of the recording of a run.',
      { primitive: 'drbg', executionEnvironment: 'software-plain-ram', implementationPlatform: 'generic', cryptoFunctions: ['generate'] },
      { properties: [prop('provider', 'Node.js (OpenSSL)'), prop('source', 'core/util.js')] }),
    {
      type: 'cryptographic-asset', 'bom-ref': 'crypto:tls-of-chromium', name: 'TLS as negotiated by Chromium',
      description: 'Every connection of the journey and of the preflight check is made by the Chromium that Playwright starts. Version, key exchange group, cipher and server signature scheme are whatever that browser and the server agree on; the runner reads them and does not set them. The CBOM of each run (run.cbom.json) lists what was negotiated.',
      cryptoProperties: { assetType: 'protocol', protocolProperties: { type: 'tls' } },
      properties: [prop('provider', 'Chromium (BoringSSL)'), prop('configured-by-runner', 'no')],
    },
  ];
  return finish({
    metadata: {
      lifecycles: [{ phase: 'build' }],
      tools: TOOL,
      component: { type: 'application', 'bom-ref': 'app:gate', name: gatePackage.name, version: gatePackage.version, description: 'Schrödinger’s Cop gate runner: the cryptography it uses itself.' },
      properties: [
        prop('scope', 'The runner performs no encryption, signing or hashing of its own. It connects to the browser it started over an unencrypted WebSocket on the loopback interface.'),
        prop('loopback-devtools-connection', 'ws://127.0.0.1, no TLS, reachable only on the machine of the run'),
        prop('public-key-cryptography', 'none in the runner; TLS in the browser'),
      ],
    },
    components,
    dependencies: [{ ref: 'app:gate', dependsOn: ['crypto:csprng', 'crypto:tls-of-chromium'] }, { ref: 'crypto:csprng' }, { ref: 'crypto:tls-of-chromium' }],
  }, timestamp);
}

export async function buildAll(timestamp = new Date().toISOString()) {
  return {
    'extension/sbom/sbom.cdx.json': await buildExtensionSbom(timestamp),
    'extension/sbom/cbom.cdx.json': await buildExtensionCbom(timestamp),
    'gate/sbom/sbom.cdx.json': await buildGateSbom(timestamp),
    'gate/sbom/cbom.cdx.json': await buildGateCbom(timestamp),
  };
}

/** Write the four files and the lockfile of the gate runner. Returns the paths written. */
export async function writeAll() {
  const written = [];
  const put = (rel, value) => {
    const file = path.join(ROOT, ...rel.split('/'));
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const text = `${JSON.stringify(value, null, 2)}\n`;
    // Keep the stored file when only the time stamp would change.
    if (fs.existsSync(file)) {
      const old = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (old.serialNumber && old.serialNumber === value.serialNumber) return;
    }
    fs.writeFileSync(file, text, 'utf8');
    written.push(rel);
  };
  // The runner's lockfile first: its own folder is what an image or a package is built from.
  const lockFile = path.join(ROOT, 'gate', 'package-lock.json');
  const lockText = `${JSON.stringify(gateLock(), null, 2)}\n`;
  if (!fs.existsSync(lockFile) || fs.readFileSync(lockFile, 'utf8') !== lockText) { fs.writeFileSync(lockFile, lockText, 'utf8'); written.push('gate/package-lock.json'); }
  for (const [rel, value] of Object.entries(await buildAll())) put(rel, value);
  return written;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const written = await writeAll();
  console.log(written.length ? `Wrote ${written.join(', ')}` : 'The bills of materials are up to date.');
}
