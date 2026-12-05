// WP10 day one (docs/wp10-mapping.md §5): the code that reads the policy pack gives what
// the code before the pack gave, over the whole corpus, except for the differences listed
// in AGREED. Each one names the decision that allowed it.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { PROTOCOLS, UNKNOWN_GROUPS, corpusReadings } from '../helpers/wp10-corpus.mjs';

const golden = JSON.parse(readFileSync(fileURLToPath(new URL('../fixtures/wp10-golden.json', import.meta.url)), 'utf8'));
const now = corpusReadings();

/** The group of a "kex <protocol> <group>" case, or null for any other case. */
function groupOf(key) {
  if (!key.startsWith('kex ')) return null;
  const protocol = PROTOCOLS.find((p) => key.startsWith(`kex ${p} `));
  return protocol ? key.slice(`kex ${protocol} `.length) : null;
}

/**
 * D3 (approved 5 December 2026): a key exchange group the pack does not classify is
 * Unknown under R-POLICY-UNKNOWN instead of red under R-KEX-CLASSICAL, and it is no longer
 * flagged as classical key exchange. Nothing else may change.
 */
const AGREED = [
  {
    decision: 'D3',
    applies: (key) => UNKNOWN_GROUPS.has(groupOf(key)),
    patch(reading) {
      for (const r of Object.values(reading)) {
        r.flags = r.flags.filter((f) => f !== 'classical-key-exchange');
        if (r.ruleId === 'R-KEX-CLASSICAL') Object.assign(r, { verdict: 'unknown', ruleId: 'R-POLICY-UNKNOWN' });
      }
    },
  },
];

function expectedCases() {
  const cases = structuredClone(golden.cases);
  for (const [key, reading] of Object.entries(cases)) for (const a of AGREED) if (a.applies(key)) a.patch(reading);
  return cases;
}

test('WP10 day one: every corpus case keeps its colour, rule ID, flags and readings, apart from the agreed differences', () => {
  const expected = expectedCases();
  assert.deepEqual(Object.keys(now.cases), Object.keys(expected), 'the corpus itself is unchanged');
  const differ = Object.keys(expected).filter((k) => JSON.stringify(now.cases[k]) !== JSON.stringify(expected[k]));
  assert.deepEqual(differ.map((k) => [k, now.cases[k], expected[k]]), []);
});

test('WP10 day one: the agreed difference touches unknown groups only, and only where a group decided the colour', () => {
  const changed = Object.keys(golden.cases).filter((k) => JSON.stringify(golden.cases[k]) !== JSON.stringify(expectedCases()[k]));
  assert.ok(changed.length > 0);
  for (const k of changed) assert.ok(UNKNOWN_GROUPS.has(groupOf(k)), k);
});

test('WP10 day one: the lookup tables give the same descriptions, classes and allowlist', () => {
  assert.deepEqual(now.tables, golden.tables);
});

test('WP10 day one: the owasp.org recording keeps every colour, rule, flag, class and CBOM field', () => {
  assert.deepEqual(now.owasp, golden.owasp);
});
