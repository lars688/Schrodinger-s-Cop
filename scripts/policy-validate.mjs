// Validate policy/policy-pack.json against policy/policy-pack.schema.json (JSON Schema, ajv)
// and against validatePack of the extension. The policy refresh workflow runs it.
//
//   node scripts/policy-validate.mjs [pack.json]

import Ajv from 'ajv';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

import { validatePack } from '../extension/core/crypto-policy.js';

const schemaUrl = new URL('../policy/policy-pack.schema.json', import.meta.url);

/** @returns {string[]} problems; empty when the pack is valid */
export function packErrors(pack) {
  const validate = new Ajv({ allErrors: true, strict: false }).compile(JSON.parse(readFileSync(schemaUrl, 'utf8')));
  const problems = validate(pack) ? [] : validate.errors.map((e) => `schema: ${e.instancePath || '/'} ${e.message}`);
  return [...problems, ...validatePack(pack)];
}

const isMain = process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url;
if (isMain) {
  const file = process.argv[2] ?? new URL('../policy/policy-pack.json', import.meta.url);
  const pack = JSON.parse(readFileSync(file, 'utf8'));
  const problems = packErrors(pack);
  if (problems.length) {
    console.error(`The policy pack is not valid:\n- ${problems.join('\n- ')}`);
    process.exit(1);
  }
  console.log(`Policy pack ${pack.packVersion} is valid.`);
}
