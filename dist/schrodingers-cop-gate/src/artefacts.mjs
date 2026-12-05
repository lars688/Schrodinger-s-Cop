// Artefacts of a gate run (GATE-09, GATE-10): a readable summary, JUnit XML, the
// JSON diff against the baseline, a CBOM of the run and a proposed baseline.
// Everything is written under the output folder; the bundle is never touched.

import fs from 'node:fs';
import path from 'node:path';
import core from './core.mjs';
import { simulationJson, simulationMarkdown } from './simulate.mjs';

const { SENSITIVITY_NOTICE, cbomJson, junitXml, summaryMarkdown } = core;

/** @returns {string[]} the files written, relative to the output folder */
export function writeArtefacts(result, outDir) {
  fs.mkdirSync(outDir, { recursive: true });
  const written = [];
  const write = (name, text) => {
    fs.writeFileSync(path.join(outDir, name), text.endsWith('\n') ? text : `${text}\n`, 'utf8');
    written.push(name);
  };

  // The recording and the proposed baseline are artefacts of their own.
  const { recording, proposedBaseline, ...plain } = result;

  write('summary.md', summaryMarkdown(plain));
  write('junit.xml', junitXml(plain));
  write('diff.json', JSON.stringify({
    format: 'schrodingers-cop-gate-diff',
    formatVersion: 1,
    outcome: plain.outcome,
    command: plain.command,
    environment: plain.environment,
    baseURL: plain.baseURL,
    mode: plain.mode,
    vantage: plain.vantage,
    startedAt: plain.startedAt,
    finishedAt: plain.finishedAt,
    attempts: plain.attempts,
    journey: plain.journey,
    preflight: plain.preflight,
    run: plain.run,
    baseline: plain.baseline,
    policy: plain.policy,
    findings: plain.evaluation?.findings ?? [],
    counts: plain.evaluation?.counts ?? { fail: 0, warn: 0, ignore: 0 },
    compared: plain.evaluation?.compared ?? null,
    unconfirmed: plain.evaluation?.unconfirmed ?? [],
    exposure: plain.exposure ?? null,
    infrastructure: plain.infrastructure ?? null,
    versions: plain.versions,
    notes: plain.notes,
    notice: SENSITIVITY_NOTICE,
  }, null, 2));

  if (recording) write('run.cbom.json', cbomJson(recording, { fullUrls: false }));
  if (proposedBaseline) {
    // A proposal, never an approval: a person reviews it and commits it into the bundle.
    write(`proposed-baseline.${result.environment}.json`, JSON.stringify(proposedBaseline, null, 2));
  }
  return written;
}

/**
 * Artefacts of a simulation (work package 9): a report and its data, under names of
 * their own. No CBOM, no diff and no proposed baseline: a run with endpoints blocked on
 * purpose is never a recording and never a baseline.
 * @returns {string[]} the files written, relative to the output folder
 */
export function writeSimulationArtefacts(result, outDir) {
  fs.mkdirSync(outDir, { recursive: true });
  const files = { 'simulation.md': simulationMarkdown(result), 'simulation.json': JSON.stringify(simulationJson(result), null, 2) };
  for (const [name, text] of Object.entries(files)) fs.writeFileSync(path.join(outDir, name), text.endsWith('\n') ? text : `${text}\n`, 'utf8');
  return Object.keys(files);
}
