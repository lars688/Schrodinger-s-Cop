// Write test/fixtures/wp10-golden.json: what the classification code gave before the
// policy pack (WP10, docs/wp10-mapping.md §5). Run it once, from the code before the pack;
// the day-one test compares the pack-based code against this file.
//
//   node scripts/wp10-golden.mjs

import { writeFileSync } from 'node:fs';
import { corpusReadings } from '../test/helpers/wp10-corpus.mjs';

const out = new URL('../test/fixtures/wp10-golden.json', import.meta.url);
const data = { madeFrom: 'main at 262f8d4, before the policy pack', ...corpusReadings() };
writeFileSync(out, `${JSON.stringify(data, null, 1)}\n`);
console.log(`${Object.keys(data.cases).length} cases, ${data.owasp.endpoints.length} owasp.org endpoints, ${data.owasp.cbom.length} CBOM assets`);
