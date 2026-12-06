// Prints one CSV line of the PQ trend from a gate run's diff.json.
//
//   node pq-trend-row.mjs gate-out/diff.json >> pq-trend.csv
//
// Header of the CSV file:
//   date,environment,gate,endpoints,green,red,intercepted,unjudged,failing,warning
//
// "red" counts Red and Inconsistent endpoints; "unjudged" counts Unknown and Not observed.
// Only counts are written: no host names, so the trend file itself reveals little.

import { readFileSync } from 'node:fs';

const diff = JSON.parse(readFileSync(process.argv[2] ?? 'gate-out/diff.json', 'utf8'));
const states = diff.run?.counts?.states ?? {}; // empty when the journey did not run (exit 2 or 3)
const n = (key) => states[key] ?? 0;

console.log([
  String(diff.startedAt ?? '').slice(0, 10),
  diff.environment,
  diff.outcome,
  n('total'),
  n('green'),
  n('red') + n('inconsistent'),
  n('intercepted'),
  n('unknown') + n('not-observed'),
  diff.counts?.fail ?? 0,
  diff.counts?.warn ?? 0,
].join(','));
