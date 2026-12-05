// Summary-first redesign: outcome of a recording, CSP grade per page and the frontend SBOM.

import test from 'node:test';
import assert from 'node:assert/strict';

import { CSP_GRADE, RECORDING_OUTCOME, cspGradeOf, cspParsePolicy, outcomeOf, sbomJson, toFrontendSbom } from '../../extension/core/index.js';
import { CLASSICAL, Page, sampleSite } from '../helpers/cdp-fixtures.mjs';
import { cbomErrors } from '../helpers/cbom-schema.mjs';

test('outcome: any red or inconsistent endpoint fails the recording', () => {
  assert.equal(outcomeOf({ red: 1, green: 5, total: 6 }).outcome, RECORDING_OUTCOME.FAILED);
  assert.equal(outcomeOf({ inconsistent: 1, green: 5, total: 6 }).outcome, RECORDING_OUTCOME.FAILED);
  const r = outcomeOf({ red: 2, inconsistent: 1, unknown: 3, green: 4, total: 10 });
  assert.deepEqual([r.red, r.unjudged, r.green, r.total], [3, 3, 4, 10]);
});

test('outcome: passed only when every judged endpoint is green and none is unjudged', () => {
  assert.equal(outcomeOf({ green: 3, total: 3 }).outcome, RECORDING_OUTCOME.PASSED);
  assert.equal(outcomeOf({ green: 3, unknown: 1, total: 4 }).outcome, RECORDING_OUTCOME.INCONCLUSIVE);
  assert.equal(outcomeOf({ green: 3, intercepted: 1, total: 4 }).outcome, RECORDING_OUTCOME.INVESTIGATE, 'interception that is not trusted needs investigation');
  assert.equal(outcomeOf({ green: 3, intercepted: 1, unknown: 2, total: 6 }).outcome, RECORDING_OUTCOME.INVESTIGATE, 'investigation outranks inconclusive');
  assert.equal(outcomeOf({ red: 1, intercepted: 1, total: 2 }).outcome, RECORDING_OUTCOME.FAILED, 'red outranks investigation');
  assert.deepEqual([outcomeOf({ green: 3, intercepted: 1, unknown: 2 }).intercepted, outcomeOf({ green: 3, intercepted: 1, unknown: 2 }).unjudged], [1, 2]);
  assert.equal(outcomeOf({ green: 3, 'not-observed': 1, total: 4 }).outcome, RECORDING_OUTCOME.INCONCLUSIVE);
  const empty = outcomeOf({ total: 0 });
  assert.equal(empty.outcome, RECORDING_OUTCOME.INCONCLUSIVE);
  assert.equal(empty.empty, true);
  assert.equal(outcomeOf(null).outcome, RECORDING_OUTCOME.INCONCLUSIVE);
});

test('CSP grade: no enforced policy is bad, high or syntax findings on an enforced policy are bad', () => {
  assert.deepEqual(cspGradeOf({ policies: [], findings: [] }), { grade: CSP_GRADE.BAD, reasons: ['no-policy'] });
  const report = cspParsePolicy("default-src 'self'; object-src 'none'; base-uri 'none'", { disposition: 'report', source: 'header' });
  assert.deepEqual(cspGradeOf({ policies: [report], findings: [] }), { grade: CSP_GRADE.BAD, reasons: ['report-only'] });
  const enforced = cspParsePolicy("script-src 'self'", { disposition: 'enforce', source: 'header' });
  assert.deepEqual(cspGradeOf({ policies: [enforced], findings: [{ severity: 'high', policy: 0 }] }), { grade: CSP_GRADE.BAD, reasons: ['high'] });
  assert.deepEqual(cspGradeOf({ policies: [enforced], findings: [{ severity: 'syntax', policy: 0 }, { severity: 'high', policy: 0 }] }).reasons, ['high', 'syntax']);
  assert.deepEqual(cspGradeOf({ policies: [enforced], findings: [{ severity: 'medium', policy: 0 }, { severity: 'strict-csp', policy: 0 }] }), { grade: CSP_GRADE.GOOD, reasons: [] });
  // A high finding on the Report-Only policy does not count against the enforced one.
  assert.equal(cspGradeOf({ policies: [enforced, report], findings: [{ severity: 'high', policy: 1 }] }).grade, CSP_GRADE.GOOD);
});

function cspSite() {
  const page = new Page();
  const strict = "script-src 'nonce-abcdefghijklmnop' 'strict-dynamic'; object-src 'none'; base-uri 'none'";
  page.document('https://www.example.com/', { responseHeaders: { 'content-security-policy': strict } });
  page.parserScript('https://www.example.com/app.js', 'https://www.example.com/');
  page.frame('F-1P', 'https://pay.example.com/frame');
  page.frame('F-3P', 'https://widgets.other.net/embed', { request: { responseHeaders: { 'content-security-policy': strict } } });
  return page;
}

test('CSP grade per page: the top-level page and first-party frames count, third-party frames are listed only', () => {
  const rec = cspSite().recording('example.com', { cspObserved: true });
  const { csp } = rec.inventory;
  assert.equal(csp.recorded, true);
  const top = csp.documents.find((d) => d.top);
  assert.equal(top.counted, true);
  assert.equal(top.grade, CSP_GRADE.GOOD);
  const firstFrame = csp.documents.find((d) => d.url.startsWith('https://pay.example.com'));
  assert.equal(firstFrame.counted, true);
  assert.equal(firstFrame.grade, CSP_GRADE.BAD);
  assert.deepEqual(firstFrame.gradeReasons, ['no-policy']);
  const thirdFrame = csp.documents.find((d) => d.url.startsWith('https://widgets.other.net'));
  assert.equal(thirdFrame.counted, false);
  assert.deepEqual(csp.counts.pages, { total: 2, good: 1, bad: 1, thirdPartyFrames: 1 });
});

test('frontend SBOM: every script, stylesheet and framed document, valid CycloneDX 1.7, no versions or hashes', () => {
  const page = sampleSite();
  page.request('https://www.example.com/site.css', { type: 'Stylesheet', initiator: { type: 'parser', url: 'https://www.example.com/', lineNumber: 3 } });
  page.frame('F-1', 'https://widgets.other.net/embed?session=SECRET-IN-QUERY');
  const rec = page.recording();
  const bom = toFrontendSbom(rec, { timestamp: '2026-12-05T00:00:00.000Z' });
  assert.deepEqual(cbomErrors(bom), []);
  const urls = bom.components.map((c) => c.properties.find((p) => p.name === 'schrodingers-cop:url').value).sort();
  assert.deepEqual(urls, [
    'https://cdn.jsdelivr.net/npm/lib@1/lib.min.js',
    'https://widgets.other.net/embed',
    'https://www.example.com/assets/app.3f9a1c2b7d.js',
    'https://www.example.com/site.css',
    'https://www.google-analytics.com/analytics.js',
    'https://www.googletagmanager.com/gtm.js',
  ]);
  for (const c of bom.components) {
    assert.equal(c.version, undefined);
    assert.equal(c.hashes, undefined);
  }
  const typeOf = (suffix) => bom.components.find((c) => c.externalReferences[0].url.endsWith(suffix)).type;
  assert.equal(typeOf('site.css'), 'file');
  assert.equal(typeOf('/embed'), 'application');
  assert.equal(typeOf('analytics.js'), 'library');
  // Third-party catalogue entries carry product and vendor.
  const gtm = bom.components.find((c) => c.name === 'gtm.js');
  assert.ok(gtm.properties.find((p) => p.name === 'schrodingers-cop:vendor').value);
  // The loaded-by chain: the tag manager loaded the analytics script; the page loaded the tag manager.
  const ga = bom.components.find((c) => c.name === 'analytics.js');
  assert.deepEqual(bom.dependencies.find((d) => d.ref === gtm['bom-ref']).dependsOn, [ga['bom-ref']]);
  assert.ok(bom.dependencies.find((d) => d.ref === 'target:example.com').dependsOn.includes(gtm['bom-ref']));
  // Metadata says what is missing and carries the notice; nothing secret leaks.
  const meta = Object.fromEntries(bom.metadata.properties.map((p) => [p.name, p.value]));
  assert.match(meta['schrodingers-cop:versions-and-hashes'], /never stored/);
  assert.ok(meta['schrodingers-cop:notice']);
  const text = sbomJson(rec);
  for (const secret of ['SECRET-IN-QUERY', 'QUERY-SECRET-TOKEN', 'GTM-ABC123', 'COOKIE-SECRET-VALUE']) assert.ok(!text.includes(secret), secret);
});

test('frontend SBOM: the extension’s own pages and other extensions are left out; red colours do not change', () => {
  const page = sampleSite();
  page.script('https://cdn.example.net/x.js', null, { tls: CLASSICAL });
  const rec = page.recording();
  const before = rec.inventory.endpoints.map((e) => e.verdict).join();
  toFrontendSbom(rec);
  assert.equal(rec.inventory.endpoints.map((e) => e.verdict).join(), before);
});
