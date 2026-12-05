// CycloneDX 1.7 schema validation, from the schema files kept in third_party/.

import Ajv from 'ajv';
import addFormats from 'ajv-formats';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const schemaDir = fileURLToPath(new URL('../../third_party/cyclonedx/', import.meta.url));
let compiled = null;

export function cbomValidator() {
  if (compiled) return compiled;
  const ajv = new Ajv({ strict: false, allErrors: true, validateFormats: true });
  addFormats(ajv);
  ajv.addFormat('idn-email', true);
  ajv.addFormat('iri-reference', true);
  for (const name of ['spdx.schema.json', 'jsf-0.82.schema.json', 'cryptography-defs.schema.json']) {
    ajv.addSchema(JSON.parse(readFileSync(`${schemaDir}${name}`, 'utf8')));
  }
  compiled = ajv.compile(JSON.parse(readFileSync(`${schemaDir}bom-1.7.schema.json`, 'utf8')));
  return compiled;
}

/** @returns {string[]} schema errors; empty when the document is valid */
export function cbomErrors(document) {
  const validate = cbomValidator();
  if (validate(document)) return [];
  return validate.errors.map((e) => `${e.instancePath} ${e.message}`);
}
