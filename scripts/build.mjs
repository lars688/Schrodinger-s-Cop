#!/usr/bin/env node
// Packages the product into dist/:
//
//   dist/schrodingers-cop-extension-<version>.zip   the extension, ready for the Chrome Web Store
//                                                   or for "Load unpacked" after unzipping
//   dist/schrodingers-cop-gate/                     the gate runner with its copy of the core
//                                                   library: a folder for "npm ci", "npm pack"
//                                                   or "docker build"
//
// The extension itself needs no build: extension/ loads unpacked as it is. This script
// only copies and packs. It refreshes the bills of materials first, and it uses no
// dependency of its own.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { writeAll } from './make-sbom.mjs';
import { bundledText } from './policy-bundle.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const DIST = path.join(ROOT, 'dist');

function listFiles(dir) {
  const out = [];
  const walk = (current, prefix) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(path.join(current, entry.name), rel);
      else out.push(rel);
    }
  };
  walk(dir, '');
  return out;
}

/**
 * A plain ZIP archive (deflate, no extras). File times are fixed, so the same input
 * gives the same archive byte for byte.
 */
function zip(entries) {
  const DOS_TIME = 0;
  const DOS_DATE = (2026 - 1980) << 9 | 1 << 5 | 1; // 2026-01-01
  const chunks = [];
  const central = [];
  let offset = 0;
  for (const { name, data } of entries) {
    const nameBytes = Buffer.from(name, 'utf8');
    const compressed = zlib.deflateRawSync(data, { level: 9 });
    const crc = zlib.crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);        // version needed
    local.writeUInt16LE(0x0800, 6);    // names are UTF-8
    local.writeUInt16LE(8, 8);         // deflate
    local.writeUInt16LE(DOS_TIME, 10);
    local.writeUInt16LE(DOS_DATE, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBytes.length, 26);
    chunks.push(local, nameBytes, compressed);

    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0);
    entry.writeUInt16LE(20, 4);
    entry.writeUInt16LE(20, 6);
    entry.writeUInt16LE(0x0800, 8);
    entry.writeUInt16LE(8, 10);
    entry.writeUInt16LE(DOS_TIME, 12);
    entry.writeUInt16LE(DOS_DATE, 14);
    entry.writeUInt32LE(crc, 16);
    entry.writeUInt32LE(compressed.length, 20);
    entry.writeUInt32LE(data.length, 24);
    entry.writeUInt16LE(nameBytes.length, 28);
    entry.writeUInt32LE(offset, 42);
    central.push(entry, nameBytes);
    offset += local.length + nameBytes.length + compressed.length;
  }
  const centralSize = central.reduce((n, b) => n + b.length, 0);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralSize, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...chunks, ...central, end]);
}

function copyTree(from, to, keep = () => true) {
  for (const rel of listFiles(from)) {
    if (!keep(rel)) continue;
    const target = path.join(to, ...rel.split('/'));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.copyFileSync(path.join(from, ...rel.split('/')), target);
  }
}

const refreshed = await writeAll();
if (refreshed.length) console.log(`Refreshed ${refreshed.join(', ')}`);

fs.rmSync(DIST, { recursive: true, force: true });
fs.mkdirSync(DIST, { recursive: true });

// ---- the policy pack ----------------------------------------------------------------
// The extension carries the reviewed pack as a module. A build from a pack that was
// changed without bundling it again would ship the old one, so it stops instead.
if (fs.readFileSync(path.join(ROOT, 'extension', 'core', 'data', 'policy-pack.generated.js'), 'utf8') !== bundledText(fs.readFileSync(path.join(ROOT, 'policy', 'policy-pack.json'), 'utf8'))) {
  throw new Error('extension/core/data/policy-pack.generated.js differs from policy/policy-pack.json: run node scripts/policy-bundle.mjs');
}

// ---- the extension ------------------------------------------------------------------

const extensionDir = path.join(ROOT, 'extension');
const manifest = JSON.parse(fs.readFileSync(path.join(extensionDir, 'manifest.json'), 'utf8'));
const extensionFiles = listFiles(extensionDir);
for (const rel of extensionFiles) {
  if (/(^|\/)(node_modules|\.git)(\/|$)|\.map$/.test(rel)) throw new Error(`Unexpected file in the extension folder: ${rel}`);
}
// The licence travels with every copy of the product.
const licence = fs.readFileSync(path.join(ROOT, 'LICENSE'));
if (extensionFiles.includes('LICENSE')) throw new Error('extension/LICENSE would shadow the licence of the product.');
const archiveEntries = [
  { name: 'LICENSE', data: licence },
  ...extensionFiles.map((rel) => ({ name: rel, data: fs.readFileSync(path.join(extensionDir, ...rel.split('/'))) })),
];
const archive = zip(archiveEntries);
const zipName = `schrodingers-cop-extension-${manifest.version}.zip`;
fs.writeFileSync(path.join(DIST, zipName), archive);
console.log(`${zipName}  ${archiveEntries.length} files, ${(archive.length / 1024).toFixed(0)} KiB, sha256 ${crypto.createHash('sha256').update(archive).digest('hex')}`);

// ---- the gate runner ----------------------------------------------------------------

const gateOut = path.join(DIST, 'schrodingers-cop-gate');
copyTree(path.join(ROOT, 'gate'), gateOut, (rel) => !/^(node_modules|core)(\/|$)/.test(rel));
// The runner's own copy of the shared core. gate/src/core.mjs prefers it when it is there.
copyTree(path.join(ROOT, 'extension', 'core'), path.join(gateOut, 'core'));
fs.writeFileSync(path.join(gateOut, 'LICENSE'), licence);
const gateFiles = listFiles(gateOut);
console.log(`schrodingers-cop-gate/  ${gateFiles.length} files`);
console.log('  npm ci --omit=dev && npx playwright install chromium   to run it with Node');
console.log('  docker build -t schrodingers-cop-gate dist/schrodingers-cop-gate   to build the container image');
