// Regenerates extension/core/data/psl.js from the Public Suffix List.
//
//   node scripts/update-psl.mjs           use third_party/publicsuffix/public_suffix_list.dat
//   node scripts/update-psl.mjs --fetch   download a fresh copy first (publicsuffix.org only)
//
// The list is MPL-2.0. The generated module is a transformed copy and keeps the notice.

import fs from 'node:fs';
import path from 'node:path';
import { domainToASCII, fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const source = path.join(root, 'third_party', 'publicsuffix', 'public_suffix_list.dat');
const target = path.join(root, 'extension', 'core', 'data', 'psl.js');

if (process.argv.includes('--fetch')) {
  const res = await fetch('https://publicsuffix.org/list/public_suffix_list.dat');
  if (!res.ok) throw new Error(`download failed: ${res.status}`);
  fs.mkdirSync(path.dirname(source), { recursive: true });
  fs.writeFileSync(source, Buffer.from(await res.arrayBuffer()));
}

const text = fs.readFileSync(source, 'utf8');
const version = /\/\/ VERSION: (\S+)/.exec(text)?.[1] ?? 'unknown';
const commit = /\/\/ COMMIT: (\S+)/.exec(text)?.[1] ?? 'unknown';

const exact = [];
const wildcard = [];
const exception = [];

for (const raw of text.split(/\r?\n/)) {
  const line = raw.trim().split(/\s/)[0];
  if (!line || line.startsWith('//')) continue;
  if (line.startsWith('!')) {
    exception.push(domainToASCII(line.slice(1)));
  } else if (line.startsWith('*.')) {
    wildcard.push(domainToASCII(line.slice(2)));
  } else {
    const ascii = domainToASCII(line);
    if (ascii) exact.push(ascii);
  }
}

for (const list of [exact, wildcard, exception]) list.sort();

const body = `// GENERATED FILE. Do not edit by hand; run \`npm run update:psl\`.
//
// Derived from the Public Suffix List, https://publicsuffix.org/
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Transformations: comments removed, names converted to ASCII (punycode),
// rules split into exact, wildcard and exception lists.

export const PSL_VERSION = ${JSON.stringify(version)};
export const PSL_COMMIT = ${JSON.stringify(commit)};
export const PSL_EXACT = ${JSON.stringify(exact.join(','))};
export const PSL_WILDCARD = ${JSON.stringify(wildcard.join(','))};
export const PSL_EXCEPTION = ${JSON.stringify(exception.join(','))};
`;

fs.mkdirSync(path.dirname(target), { recursive: true });
fs.writeFileSync(target, body);
console.log(`psl.js written: version ${version}, ${exact.length} exact, ${wildcard.length} wildcard, ${exception.length} exception rules, ${(body.length / 1024).toFixed(0)} KiB`);
