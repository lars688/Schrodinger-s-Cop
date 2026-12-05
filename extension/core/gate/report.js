// Gate artefacts that are plain text (GATE-09): a readable summary and JUnit XML.
// The JSON diff and the CBOM are built by the runner from the same result object.

import { VERDICT_LABEL } from '../classify.js';
import { LIMITS_STATEMENT, SENSITIVITY_NOTICE } from '../export/csv.js';
import { SHELF_LIFE_LABEL, priorityMappingText } from '../priority.js';
import { FINDING_TEXT, OUTCOME, OUTCOME_TEXT } from './evaluate.js';

/**
 * A page-derived string as plain text in Markdown (SEC-06): one line, no table cell
 * break, no HTML, and no link, image, code span or emphasis syntax. An address in a
 * summary must not render as a link with a label of the page's choosing.
 */
export function mdCell(value) {
  return String(value ?? '')
    .replace(/[\u0000-\u001f\u007f\u2028\u2029]+/g, ' ')
    .replace(/[\\`*[\]|]/g, '\\$&')
    .replace(/[<>]/g, (c) => (c === '<' ? '&lt;' : '&gt;'));
}

function xml(value) {
  return String(value ?? '')
    // Characters XML 1.0 does not allow.
    .replace(/[^\u0009\u000A\u000D\u0020-\uD7FF\uE000-\uFFFD]/g, '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&apos;');
}

/**
 * @param {object} result gate result as the runner assembles it:
 *   { outcome, environment, baseURL, mode, startedAt, finishedAt, durationMs, journey{completed, total, error, failedStep},
 *     preflight, run{verdict, counts, pageVerdict}, baseline{environment, source, createdAt}, evaluation{findings, counts, runs, unconfirmed},
 *     exposure{shelfLife, mapping, findings}, vantage, cryptoPolicy{packVersion, profileId, profileLabel, asOfDate, statusCounts, failOnStatus, failing}, versions{runner, core, ruleSet, pqAllowlist, policyPack, catalogue, chromium, playwright}, notes[] }
 */
export function summaryMarkdown(result) {
  const lines = [];
  const ev = result.evaluation;
  lines.push(`# Schrödinger’s Cop gate: ${OUTCOME_TEXT[result.outcome] ?? result.outcome}`);
  lines.push('');
  lines.push(`- Environment: ${mdCell(result.environment)} (${mdCell(result.baseURL)})`);
  lines.push(`- Mode: ${mdCell(result.mode)}`);
  if (result.vantage) lines.push(`- Vantage: ${mdCell(result.vantage)}`);
  lines.push(`- Started: ${mdCell(result.startedAt)}; duration ${Math.round((result.durationMs ?? 0) / 100) / 10} s`);
  if (result.journey) {
    lines.push(`- Journey: ${result.journey.completed} of ${result.journey.total} step(s) completed${result.journey.skippedRisk ? `, ${result.journey.skippedRisk} risk step(s) skipped` : ''}`);
  }
  if (result.preflight) {
    const p = result.preflight;
    lines.push(`- Preflight: ${p.status === 'pq-ok' ? `PQ negotiated (${mdCell(p.group)}) with ${mdCell(p.endpoint)}` : p.status === 'disabled' ? 'switched off' : `${mdCell(p.status)}${p.group ? ` (${mdCell(p.group)})` : ''} with ${mdCell(p.endpoint)}${p.detail ? `: ${mdCell(p.detail)}` : ''}`}`);
  }
  if (result.run) {
    const c = result.run.counts.endpoints;
    lines.push(`- Run verdict: ${VERDICT_LABEL[result.run.verdict] ?? result.run.verdict}; ${c.total} endpoint(s): ${c.red} red (${result.run.counts.dataCarryingRed} data-carrying), ${c.unknown} unknown, ${c.green} with PQ key exchange observed`);
    if (result.run.pageVerdict) lines.push(`- Page verdict: ${mdCell(result.run.pageVerdict)}`);
  }
  if (result.baseline) {
    lines.push(`- Baseline: environment ${mdCell(result.baseline.environment)}, from recording ${mdCell(result.baseline.source?.recordingId)} of ${mdCell(result.baseline.source?.recordedAt)}`);
  }
  const v = result.versions ?? {};
  if (result.cryptoPolicy) {
    const p = result.cryptoPolicy;
    const kex = Object.entries(p.statusCounts?.kex ?? {}).map(([s, n]) => `${n} ${s}`).join(', ') || 'none observed';
    lines.push(`- Status under ${mdCell(p.profileLabel ?? p.profileId)} on ${mdCell(p.asOfDate)} (policy pack ${mdCell(p.packVersion)}): key exchange of endpoints ${mdCell(kex)}${p.failOnStatus ? `; the gate fails on ${mdCell(p.failOnStatus)} or worse` : '; statuses do not fail the gate'}`);
  }
  lines.push(`- Versions: runner ${mdCell(v.runner)}, rule set ${mdCell(v.ruleSet)}, PQ allowlist ${mdCell(v.pqAllowlist)}, policy pack ${mdCell(v.policyPack ?? '')}, catalogue ${mdCell(v.catalogue)}, Chromium ${mdCell(v.chromium)}`);
  lines.push('');

  if (result.outcome === OUTCOME.JOURNEY_INCOMPLETE) {
    lines.push('## The journey could not complete');
    lines.push('');
    lines.push(`${mdCell(result.journey?.error ?? 'The script stopped before its last step.')}`);
    lines.push('');
    lines.push('A broken journey is not a pass and not a gate failure. Repair the script or the selectors, then run again.');
    lines.push('');
  }
  if (result.outcome === OUTCOME.NO_PQ) {
    lines.push('## The runner cannot negotiate a PQ group');
    lines.push('');
    lines.push('The preflight check ran before the journey and did not see a PQ key exchange group. Every endpoint would read red for a reason that lies with this runner or its network path, so the gate did not judge the site.');
    lines.push('');
  }
  if (result.outcome === OUTCOME.ERROR && result.error) {
    lines.push('## Runner error');
    lines.push('');
    lines.push(mdCell(result.error));
    lines.push('');
  }

  if (ev) {
    lines.push('## Findings');
    lines.push('');
    if (!ev.findings.length) {
      lines.push('None. The run matches the baseline.');
    } else {
      lines.push(`${ev.counts.fail} failing, ${ev.counts.warn} warning, ${ev.counts.ignore} ignored.${ev.runs > 1 ? ` Failing findings were confirmed over ${ev.runs} runs.` : ''}`);
      lines.push('');
      lines.push('| Action | Finding | Subject | Detail |');
      lines.push('| --- | --- | --- | --- |');
      for (const f of ev.findings) {
        lines.push(`| ${f.action} | ${FINDING_TEXT[f.type] ?? f.type} | ${mdCell(f.endpoint ?? f.component ?? f.host ?? f.id)} | ${mdCell(f.message)}${f.priority ? ` Priority ${f.priority}.` : ''} |`);
      }
    }
    lines.push('');
  }
  if (result.exposure) lines.push(...exposureLines(result.exposure));
  for (const note of result.notes ?? []) {
    lines.push(`> ${mdCell(note)}`);
    lines.push('');
  }
  lines.push('---');
  lines.push(LIMITS_STATEMENT);
  lines.push(SENSITIVITY_NOTICE);
  lines.push('The runner never changes a baseline. If this change is intended, review the proposed baseline artefact and commit it.');
  lines.push('');
  return lines.join('\n');
}

/**
 * The EXPOSURE-HNDL findings of the run with their priority (work package 4). They are
 * facts about the run, not about the change: the gate does not act on them.
 */
function exposureLines(exposure) {
  const lines = ['## Exposure and priority', ''];
  lines.push(`Shelf life: ${SHELF_LIFE_LABEL[exposure.shelfLife] ?? mdCell(exposure.shelfLife)} (policy shelfLife). Mapping: ${mdCell(priorityMappingText(exposure.mapping))}.`);
  lines.push('');
  if (!exposure.findings.length) {
    lines.push('No endpoint that receives page data is red or Inconsistent in this run.');
  } else {
    lines.push('Endpoints that receive page data over a connection without PQ key exchange (EXPOSURE-HNDL). Priority shows urgency; it does not change the gate result.');
    lines.push('');
    lines.push('| Priority | Endpoint | Data tier | Rule | Why |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const f of exposure.findings) {
      lines.push(`| ${mdCell(f.priority)} | ${mdCell(f.endpoint)} | ${mdCell(f.tier)} | ${mdCell(f.rule)} | ${mdCell(f.priorityReason)} |`);
    }
  }
  lines.push('');
  return lines;
}

/** JUnit XML: one test case per check, so a pipeline shows the gate like any other test suite. */
export function junitXml(result) {
  const cases = [];
  const seconds = Math.max(0, (result.durationMs ?? 0) / 1000).toFixed(3);
  const ev = result.evaluation;

  const preflight = result.preflight;
  if (preflight && preflight.status !== 'disabled') {
    const ok = preflight.status === 'pq-ok';
    cases.push({
      name: 'preflight: runner negotiates a PQ key exchange group',
      failure: ok ? null : { type: OUTCOME.NO_PQ, message: `Preflight with ${preflight.endpoint}: ${preflight.status}${preflight.group ? ` (${preflight.group})` : ''}` },
    });
  }
  if (result.journey) {
    const ok = result.outcome !== OUTCOME.JOURNEY_INCOMPLETE;
    cases.push({
      name: 'journey: script completes',
      failure: ok ? null : { type: OUTCOME.JOURNEY_INCOMPLETE, message: result.journey.error ?? 'The journey could not complete.' },
      error: !ok,
    });
  }
  if (result.outcome === OUTCOME.ERROR) {
    cases.push({ name: 'runner', failure: { type: OUTCOME.ERROR, message: result.error ?? 'Runner error' }, error: true });
  }
  if (ev) {
    if (!ev.findings.some((f) => f.action === 'fail')) cases.push({ name: 'gate: no failing finding against the baseline', failure: null });
    for (const f of ev.findings) {
      if (f.action === 'ignore') continue;
      cases.push({
        name: `${FINDING_TEXT[f.type] ?? f.type}: ${f.endpoint ?? f.component ?? f.id}`,
        failure: f.action === 'fail' ? { type: f.type, message: f.message } : null,
        systemOut: f.action === 'warn' ? `warning: ${f.message}` : null,
      });
    }
  }

  const failures = cases.filter((c) => c.failure && !c.error).length;
  const errors = cases.filter((c) => c.failure && c.error).length;
  const out = [];
  out.push('<?xml version="1.0" encoding="UTF-8"?>');
  out.push(`<testsuites name="schrodingers-cop-gate" tests="${cases.length}" failures="${failures}" errors="${errors}" time="${seconds}">`);
  out.push(`  <testsuite name="${xml(`schrodingers-cop-gate ${result.environment ?? ''}`.trim())}" tests="${cases.length}" failures="${failures}" errors="${errors}" skipped="0" time="${seconds}" timestamp="${xml(result.startedAt ?? '')}">`);
  out.push('    <properties>');
  const props = {
    outcome: result.outcome, environment: result.environment, baseURL: result.baseURL, mode: result.mode,
    ruleSetVersion: result.versions?.ruleSet, catalogueVersion: result.versions?.catalogue, chromium: result.versions?.chromium,
    runVerdict: result.run?.verdict,
  };
  for (const [k, v] of Object.entries(props)) if (v !== undefined && v !== null) out.push(`      <property name="${xml(k)}" value="${xml(v)}"/>`);
  out.push('    </properties>');
  for (const c of cases) {
    const open = `    <testcase classname="schrodingers-cop-gate" name="${xml(c.name)}" time="0"`;
    if (!c.failure && !c.systemOut) { out.push(`${open}/>`); continue; }
    out.push(`${open}>`);
    if (c.failure) {
      const tag = c.error ? 'error' : 'failure';
      out.push(`      <${tag} type="${xml(c.failure.type)}" message="${xml(c.failure.message)}"/>`);
    }
    if (c.systemOut) out.push(`      <system-out>${xml(c.systemOut)}</system-out>`);
    out.push('    </testcase>');
  }
  out.push('  </testsuite>');
  out.push('</testsuites>');
  out.push('');
  return out.join('\n');
}
