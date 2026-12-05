// End-to-end tests of the pipeline gate runner (GATE-01 to GATE-14, PW-01 to PW-08).
// The extension records the journey and exports the gate bundle; the runner is then
// started as a separate process, the way a pipeline would start it.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startFixture } from '../helpers/fixture-site.mjs';
import { ROOT, launchExtension } from '../helpers/browser.mjs';
import { checkoutJourney, record, writeExport } from '../helpers/journeys.mjs';
import { cbomErrors } from '../helpers/cbom-schema.mjs';

let fx;
let work;
let bundle;
let riskBundle;
let extensionSummary;

// The runner under test: the one in the repository, or a packaged one (npm run test:dist).
const GATE_BIN = process.env.SCC_GATE_BIN ? path.resolve(process.env.SCC_GATE_BIN) : path.join(ROOT, 'gate', 'bin', 'schrodingers-cop-gate.mjs');

const INPUTS = { SCC_INPUT_1_NAME: 'Gate Runner', SCC_INPUT_2_EMAIL: 'gate@example.org', SCC_INPUT_3_PASSWORD: 'gate-pass-not-a-secret' };

/** Start the runner as its own process. Not spawnSync: the fixture servers live in this process. */
function gate(args, { env = {}, chromium = true, cwd = work } = {}) {
  return new Promise((resolve) => {
    // The CNAME check is off here, so that no fixture name goes to the system resolver;
    // gate-policy.test.mjs covers it with a resolver of its own.
    const extra = chromium ? [...fx.browserArgs.flatMap((a) => ['--chromium-arg', a]), '--no-cname-check'] : [];
    const child = spawn(process.execPath, [GATE_BIN, ...args, ...extra], { env: { ...process.env, ...INPUTS, ...env }, cwd });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

const preflight = () => ['--preflight-endpoint', `${fx.origins.check}/cdn-cgi/trace`];
const readJson = (...parts) => JSON.parse(fs.readFileSync(path.join(...parts), 'utf8'));

function treeHash(dir) {
  const hash = crypto.createHash('sha256');
  const walk = (d) => {
    for (const entry of fs.readdirSync(d, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(d, entry.name);
      if (entry.isDirectory()) walk(full);
      else hash.update(path.relative(dir, full)).update(fs.readFileSync(full));
    }
  };
  walk(dir);
  return hash.digest('hex');
}

function copyBundle(from, name, editPolicy) {
  const to = path.join(work, name);
  fs.cpSync(from, to, { recursive: true });
  if (editPolicy) {
    const file = path.join(to, 'policy.json');
    const policy = JSON.parse(fs.readFileSync(file, 'utf8'));
    editPolicy(policy);
    fs.writeFileSync(file, `${JSON.stringify(policy, null, 2)}\n`);
  }
  return to;
}

before(async () => {
  fx = await startFixture();
  work = fs.mkdtempSync(path.join(os.tmpdir(), 'scc-gate-'));
  const ext = await launchExtension({ args: fx.browserArgs });
  try {
    await ext.acceptFirstRun();
    const page = await ext.context.newPage();
    await page.goto(`${fx.origins.www}/`);
    const { id } = await record(ext, page, checkoutJourney);
    bundle = await writeExport(await ext.call('export', { id, kind: 'gate-bundle', options: { environment: 'production' } }), path.join(work, 'exported'));
    riskBundle = await writeExport(await ext.call('export', { id, kind: 'gate-bundle', options: { environment: 'production', includeRisk: true } }), path.join(work, 'exported-risk'));
    extensionSummary = (await ext.call('view', { id })).summary;
  } finally {
    await ext.close();
  }
});

after(async () => {
  await fx?.close();
  if (work) fs.rmSync(work, { recursive: true, force: true });
});

test('the bundle holds the script, the baseline, the policy, the rule set and the policy pack, and no secret (PW-05, PW-03)', () => {
  const files = fs.readdirSync(bundle).sort();
  assert.deepEqual(files, ['README.md', 'baselines', 'journey.spec.ts', 'journey.ts', 'policy-pack.json', 'policy.json', 'ruleset.json']);
  const baseline = readJson(bundle, 'baselines', 'production.baseline.json');
  assert.equal(baseline.environment, 'production');
  assert.ok(baseline.source.recordingId, 'the baseline names its source recording (PW-06)');
  assert.match(baseline.source.recordedAt, /^\d{4}-\d\d-\d\dT/);
  const script = fs.readFileSync(path.join(bundle, 'journey.ts'), 'utf8');
  const gotos = script.split(/\r?\n/).filter((line) => line.includes('page.goto('));
  assert.ok(gotos.length >= 1 && gotos.every((line) => /page\.goto\(url\("[A-Za-z0-9@._-]+", /.test(line)), 'every navigation goes through the base URL parameter (PW-02)');
  for (const secret of ['SECRET1', 'SECRET2', 'SECRET3', 'hunter2', 'secret-token-123']) {
    for (const file of ['journey.ts', 'journey.spec.ts', 'policy.json', 'README.md', path.join('baselines', 'production.baseline.json')]) {
      assert.ok(!fs.readFileSync(path.join(bundle, file), 'utf8').includes(secret), `${file} contains ${secret}`);
    }
  }
  assert.match(script, /process\.env\[?['"]?SCC_INPUT_1_NAME|SCC_INPUT_1_NAME/);
});

test('against the recorded environment the gate passes, with the verdicts the extension gave (GATE-01, GATE-02)', async () => {
  const out = path.join(work, 'out-production');
  const before = treeHash(bundle);
  const r = await gate(['run', '--bundle', bundle, '--env', 'production', '--base-url', fx.origins.www, '--out', out, ...preflight()]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /^Pass · environment production · run verdict red · 0 failing/m);

  // Identical verdicts for the same site from the extension and from the runner.
  const proposed = readJson(out, 'proposed-baseline.production.json');
  const ours = Object.fromEntries(extensionSummary.endpoints.map((e) => [e.key, `${e.verdict} ${e.ruleIds.join(',')}`]));
  const theirs = Object.fromEntries(proposed.endpoints.map((e) => [e.endpoint, `${e.verdict} ${e.ruleIds.join(',')}`]));
  assert.deepEqual(theirs, ours);
  assert.equal(proposed.status, 'proposed');

  // Artefacts (GATE-09).
  assert.deepEqual(fs.readdirSync(out).sort(), ['diff.json', 'junit.xml', 'proposed-baseline.production.json', 'run.cbom.json', 'summary.md']);
  const diff = readJson(out, 'diff.json');
  assert.equal(diff.outcome, 'pass');
  assert.equal(diff.preflight.status, 'pq-ok');
  assert.deepEqual(diff.counts, { fail: 0, warn: 0, ignore: diff.counts.ignore });
  assert.equal(diff.journey.completed, diff.journey.total);
  for (const key of ['runner', 'core', 'ruleSet', 'catalogue', 'chromium', 'playwright']) assert.ok(diff.versions[key], `version of ${key}`);
  const junit = fs.readFileSync(path.join(out, 'junit.xml'), 'utf8');
  assert.match(junit, /^<\?xml version="1\.0" encoding="UTF-8"\?>\s*<testsuites /);
  assert.match(junit, /failures="0"/);
  assert.deepEqual(cbomErrors(readJson(out, 'run.cbom.json')), [], 'the CBOM of the run validates against CycloneDX 1.7');
  // Roles, data tier and integrity attributes: the runner observes them as the extension does (work package 2).
  const runBom = readJson(out, 'run.cbom.json');
  const runProperty = (key, name) => runBom.services.find((s) => s.endpoints[0] === key + '/')?.properties.find((p) => p.name === 'schrodingers-cop:' + name)?.value;
  const keyOf = (host) => extensionSummary.endpoints.find((e) => e.host === host).key;
  assert.equal(runProperty(keyOf(fx.hosts.pinned), 'sri'), 'all', 'the integrity observer ran in the runner and saw the pinned stylesheet');
  assert.equal(runProperty(keyOf(fx.hosts.gtm), 'sri'), 'none');
  assert.equal(runProperty(keyOf(fx.hosts.plain), 'sri'), 'n/a');
  assert.equal(runProperty(keyOf(fx.hosts.ga), 'page-roles'), 'executes receives-data');
  assert.equal(runProperty(keyOf(fx.hosts.chat), 'page-roles'), 'frames');
  const facts = (roles, tier, sri) => [roles, tier, sri].join(' | ');
  const fromExtension = Object.fromEntries(extensionSummary.endpoints.map((e) => [e.key, facts(e.pageRoles.join(' '), e.dataTier, e.sri.status)]));
  const fromRunner = Object.fromEntries(extensionSummary.endpoints.map((e) => [e.key, facts(runProperty(e.key, 'page-roles'), runProperty(e.key, 'data-tier'), runProperty(e.key, 'sri'))]));
  assert.deepEqual(fromRunner, fromExtension, 'the same roles, data tiers and integrity facts from the extension and from the runner');
  for (const e of extensionSummary.endpoints) assert.ok(e.pageRoles.length >= 1, e.host + ' has a role');
  assert.equal(extensionSummary.endpoints.find((e) => e.host === fx.hosts.pinned).sri.status, 'all');
  assert.match(fs.readFileSync(path.join(out, 'summary.md'), 'utf8'), /One client, one network path, one moment/);
  assert.equal(treeHash(bundle), before, 'the bundle is untouched (GATE-10)');
  assert.doesNotMatch(fs.readFileSync(path.join(out, 'summary.md'), 'utf8'), /is not the rule set built into this runner/);
  assert.deepEqual(fs.readdirSync(work).filter((name) => name.includes('gate-profile')), [], 'the browser profile of the run is removed (GATE-14)');
  assert.ok(!r.stdout.includes(INPUTS.SCC_INPUT_3_PASSWORD) && !fs.readFileSync(path.join(out, 'diff.json'), 'utf8').includes(INPUTS.SCC_INPUT_3_PASSWORD), 'an input never reaches the output');
});

test('the same script runs unchanged against a second base URL, compared by role (PW-02, GATE-05)', async () => {
  const staging = copyBundle(bundle, 'bundle-staging', (policy) => { policy.environments.staging = { baseline: 'production' }; });
  assert.equal(fs.readFileSync(path.join(staging, 'journey.ts'), 'utf8'), fs.readFileSync(path.join(bundle, 'journey.ts'), 'utf8'));
  const out = path.join(work, 'out-staging');
  const r = await gate(['run', '--bundle', staging, '--env', 'staging', '--base-url', fx.origins.stagingWww, '--origin', `api=${fx.origins.stagingApi}`, '--out', out, ...preflight()]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const diff = readJson(out, 'diff.json');
  assert.equal(diff.environment, 'staging');
  assert.equal(diff.baseline.environment, 'production');
  assert.equal(diff.counts.fail, 0);
  const proposed = readJson(out, 'proposed-baseline.staging.json');
  assert.ok(proposed.endpoints.some((e) => e.endpoint.includes(fx.hosts.stagingApi) && e.role === 'api'), 'the staging API host is known by its role');
  assert.equal(proposed.source.targetDomain, 'acme-staging.test');
});

test('a third-party script added to staging fails the gate and names the new endpoint (GATE-03)', async () => {
  const staging = copyBundle(bundle, 'bundle-staging-extra', (policy) => { policy.environments.staging = { baseline: 'production' }; });
  const out = path.join(work, 'out-staging-extra');
  fx.variant.staging.extraScript = true;
  let r;
  try {
    r = await gate(['run', '--bundle', staging, '--env', 'staging', '--base-url', fx.origins.stagingWww, '--origin', `api=${fx.origins.stagingApi}`, '--out', out, ...preflight()]);
  } finally {
    fx.variant.staging.extraScript = false;
  }
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.stdout, /^Gate failed/m);
  assert.match(r.stdout, new RegExp(`FAIL .*${fx.hosts.extra.replaceAll('.', '\\.')}`));
  const diff = readJson(out, 'diff.json');
  const failing = diff.findings.filter((f) => f.action === 'fail');
  assert.deepEqual([...new Set(failing.map((f) => new URL(f.endpoint).hostname))], [fx.hosts.extra], 'only the new endpoint fails the gate');
  assert.ok(failing.some((f) => f.type === 'new-endpoint'));
  // The new script runs code in the page: the role-aware kind of new red (work package 8).
  assert.ok(failing.some((f) => f.type === 'new-red-active'));
  const junit = fs.readFileSync(path.join(out, 'junit.xml'), 'utf8');
  assert.match(junit, /<failure /);
  assert.ok(junit.includes(fx.hosts.extra));
  assert.match(fs.readFileSync(path.join(out, 'summary.md'), 'utf8'), new RegExp(fx.hosts.extra.replaceAll('.', '\\.')));
});

test('the policy decides per finding type: fail, warn or ignore (GATE-04, GATE-06)', async () => {
  const lenient = copyBundle(bundle, 'bundle-staging-lenient', (policy) => {
    policy.environments.staging = { baseline: 'production' };
    policy.findings['new-endpoint'] = 'warn';
    policy.findings['new-red'] = 'warn';
    policy.findings['new-red-active'] = 'warn';
    policy.findings['new-component'] = 'ignore';
  });
  const allowed = copyBundle(bundle, 'bundle-staging-allowed', (policy) => {
    policy.environments.staging = { baseline: 'production' };
    policy.allowlist = [{ hosts: ['*.newvendor.test'], reason: 'Rotating widget hosts, approved as one group' }];
    policy.findings['new-red'] = 'warn';
    policy.findings['new-red-active'] = 'warn';
  });
  fx.variant.staging.extraScript = true;
  let warned;
  let waived;
  try {
    warned = await gate(['run', '--bundle', lenient, '--env', 'staging', '--base-url', fx.origins.stagingWww, '--origin', `api=${fx.origins.stagingApi}`, '--out', path.join(work, 'out-lenient'), ...preflight()]);
    waived = await gate(['run', '--bundle', allowed, '--env', 'staging', '--base-url', fx.origins.stagingWww, '--origin', `api=${fx.origins.stagingApi}`, '--out', path.join(work, 'out-allowed'), ...preflight()]);
  } finally {
    fx.variant.staging.extraScript = false;
  }
  assert.equal(warned.status, 0, warned.stdout + warned.stderr);
  assert.match(warned.stdout, /WARN .*widgets\.newvendor\.test/);
  assert.equal(readJson(work, 'out-lenient', 'diff.json').counts.warn, 2, 'new endpoint and new red, both as warnings');
  assert.equal(waived.status, 0, waived.stdout + waived.stderr);
  const diff = readJson(work, 'out-allowed', 'diff.json');
  assert.equal(diff.counts.fail, 0);
  const forExtra = diff.findings.filter((f) => f.endpoint?.includes(fx.hosts.extra));
  assert.deepEqual(forExtra.map((f) => f.type), ['new-red-active'], 'an allowlisted host is not a new endpoint, but a red one is still reported');
  assert.match(forExtra[0].message, /allowlisted pattern \*\.newvendor\.test/);
});

test('a broken selector returns the exit code "journey could not complete" (GATE-08)', async () => {
  const staging = copyBundle(bundle, 'bundle-staging-broken', (policy) => { policy.environments.staging = { baseline: 'production' }; });
  const out = path.join(work, 'out-broken');
  fx.variant.staging.brokenSelector = true;
  let r;
  try {
    r = await gate(['run', '--bundle', staging, '--env', 'staging', '--base-url', fx.origins.stagingWww, '--origin', `api=${fx.origins.stagingApi}`, '--out', out, '--timeout', '3000', ...preflight()]);
  } finally {
    fx.variant.staging.brokenSelector = false;
  }
  assert.equal(r.status, 2, r.stdout + r.stderr);
  assert.match(r.stdout, /^Journey could not complete/m);
  assert.match(r.stdout, /Journey stopped at step \d+/);
  const diff = readJson(out, 'diff.json');
  assert.equal(diff.outcome, 'journey-incomplete');
  assert.ok(diff.journey.completed < diff.journey.total);
  assert.match(fs.readFileSync(path.join(out, 'junit.xml'), 'utf8'), /<error /);
  assert.ok(!fs.existsSync(path.join(out, 'proposed-baseline.staging.json')), 'an incomplete journey proposes no baseline');
});

test('a runner that cannot negotiate PQ key exchange says so with its own exit code (GATE-08)', async () => {
  const out = path.join(work, 'out-no-pq');
  const ordersBefore = fx.hits.length;
  const r = await gate(['run', '--bundle', bundle, '--env', 'production', '--base-url', fx.origins.www, '--out', out, '--preflight-endpoint', `${fx.origins.classicalCheck}/`]);
  assert.equal(r.status, 3, r.stdout + r.stderr);
  assert.match(r.stdout, /^Runner cannot negotiate PQ/m);
  const diff = readJson(out, 'diff.json');
  assert.equal(diff.preflight.status, 'no-pq');
  assert.equal(diff.preflight.group, 'X25519');
  assert.equal(fx.hits.slice(ordersBefore).filter((h) => h.host === fx.hosts.www).length, 0, 'the journey was not run');
});

test('propose writes a baseline proposal and never an approved baseline (GATE-10)', async () => {
  const before = treeHash(bundle);
  const out = path.join(work, 'out-propose');
  const r = await gate(['propose', '--bundle', bundle, '--env', 'staging', '--base-url', fx.origins.stagingWww, '--out', out, ...preflight()]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /commit it as baselines\/staging\.baseline\.json to approve it/);
  const proposed = readJson(out, 'proposed-baseline.staging.json');
  assert.equal(proposed.status, 'proposed');
  assert.equal(proposed.environment, 'staging');
  assert.equal(proposed.source.targetDomain, 'acme-staging.test');
  assert.equal(treeHash(bundle), before, 'the bundle is untouched');
  assert.ok(!fs.existsSync(path.join(bundle, 'baselines', 'staging.baseline.json')));

  // Once a person commits the proposal, the gate compares with it.
  const approved = copyBundle(bundle, 'bundle-approved');
  fs.writeFileSync(path.join(approved, 'baselines', 'staging.baseline.json'), JSON.stringify({ ...proposed, status: 'approved' }, null, 2));
  const again = await gate(['run', '--bundle', approved, '--env', 'staging', '--base-url', fx.origins.stagingWww, '--out', path.join(work, 'out-approved'), ...preflight()]);
  assert.equal(again.status, 0, again.stdout + again.stderr);
  assert.equal(readJson(work, 'out-approved', 'diff.json').baseline.environment, 'staging');
});

test('post-deployment mode skips steps with side-effect risk (GATE-11)', async () => {
  const script = fs.readFileSync(path.join(riskBundle, 'journey.ts'), 'utf8');
  assert.match(script, /if \(!options\.skipRisk\)/);
  const orders = () => fx.hits.filter((h) => h.path === '/order' && h.host === fx.hosts.www).length;

  const start = orders();
  const pre = await gate(['run', '--bundle', riskBundle, '--env', 'production', '--base-url', fx.origins.www, '--out', path.join(work, 'out-risk-pre'), ...preflight()]);
  assert.equal(pre.status, 0, pre.stdout + pre.stderr);
  assert.equal(orders(), start + 1, 'before deployment the order is placed');

  const post = await gate(['run', '--bundle', riskBundle, '--env', 'production', '--base-url', fx.origins.www, '--mode', 'post-deploy', '--out', path.join(work, 'out-risk-post'), ...preflight()]);
  assert.equal(post.status, 0, post.stdout + post.stderr);
  assert.equal(orders(), start + 1, 'after deployment no order is placed');
  const diff = readJson(work, 'out-risk-post', 'diff.json');
  assert.equal(diff.mode, 'post-deploy');
  assert.equal(diff.journey.skippedRisk, 1);

  const scheduled = await gate(['run', '--bundle', riskBundle, '--env', 'production', '--base-url', fx.origins.www, '--mode', 'scheduled', '--quiet', '--out', path.join(work, 'out-risk-scheduled'), ...preflight()]);
  assert.equal(scheduled.status, 0, scheduled.stdout + scheduled.stderr);
  assert.equal(orders(), start + 1, 'a scheduled run places no order either (GATE-12)');
  assert.equal(scheduled.stdout.trim().split('\n').length, 1, '--quiet prints the result line only');
});

test('a changed certificate issuer is a finding of its own (GATE-04)', async () => {
  const strict = copyBundle(bundle, 'bundle-issuer', (policy) => { policy.findings['changed-issuer'] = 'fail'; });
  fx.useAlternateVendorCertificate(true);
  let r;
  try {
    r = await gate(['run', '--bundle', strict, '--env', 'production', '--base-url', fx.origins.www, '--out', path.join(work, 'out-issuer'), ...preflight()]);
  } finally {
    fx.useAlternateVendorCertificate(false);
  }
  assert.equal(r.status, 1, r.stdout + r.stderr);
  const findings = readJson(work, 'out-issuer', 'diff.json').findings.filter((f) => f.action === 'fail');
  assert.ok(findings.length >= 1);
  assert.ok(findings.every((f) => f.type === 'changed-issuer'));
  assert.ok(findings.some((f) => f.endpoint.includes(fx.hosts.cdn)));
});

test('a rule set in the bundle that is not the built-in one is named in the summary', async () => {
  const changed = copyBundle(bundle, 'bundle-ruleset');
  const file = path.join(changed, 'ruleset.json');
  const ruleSet = JSON.parse(fs.readFileSync(file, 'utf8'));
  ruleSet.version = '2099.01-local';
  ruleSet.pqAllowlist.groups.push({ name: 'X25519Kyber768Draft00' });
  fs.writeFileSync(file, JSON.stringify(ruleSet, null, 2));
  const out = path.join(work, 'out-ruleset');
  const r = await gate(['run', '--bundle', changed, '--env', 'production', '--base-url', fx.origins.www, '--out', out, ...preflight()]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /Note: The rule set in the bundle \(version 2099\.01-local, .*X25519Kyber768Draft00.*is not the rule set built into this runner/);
  assert.match(fs.readFileSync(path.join(out, 'summary.md'), 'utf8'), /> The rule set in the bundle \(version 2099\.01-local/);
  assert.equal(readJson(out, 'diff.json').versions.ruleSet, '2099.01-local');
});

test('configuration errors are reported with their own exit code and change nothing', async () => {
  const unknownEnv = await gate(['run', '--bundle', bundle, '--env', 'nowhere', '--base-url', fx.origins.www, '--out', path.join(work, 'out-x')], { chromium: false });
  assert.equal(unknownEnv.status, 4);
  assert.match(unknownEnv.stderr, /Configuration error: .*baseline/i);
  // Nothing is written inside the bundle: not in its baselines folder, not in any other
  // folder of it, and not through another spelling of the same path.
  for (const out of [path.join(bundle, 'baselines'), path.join(bundle, 'gate-out'), bundle, path.join(bundle, 'a', '..', 'deep', 'out')]) {
    const inside = await gate(['run', '--bundle', bundle, '--env', 'production', '--base-url', fx.origins.www, '--out', out], { chromium: false });
    assert.equal(inside.status, 4, out);
    assert.match(inside.stderr, /Configuration error: The output folder .* is inside the bundle/);
    assert.equal(fs.existsSync(path.join(bundle, 'gate-out')), false);
    assert.equal(fs.existsSync(path.join(bundle, 'deep')), false);
  }
  if (process.platform === 'win32') {
    const otherCase = await gate(['run', '--bundle', bundle, '--env', 'production', '--base-url', fx.origins.www, '--out', path.join(bundle.toUpperCase(), 'OUT')], { chromium: false });
    assert.equal(otherCase.status, 4);
  }
  const defaultOut = await gate(['run', '--env', 'production', '--base-url', fx.origins.www], { chromium: false, cwd: bundle });
  assert.equal(defaultOut.status, 4, 'the default output folder is refused when the bundle is the current folder');
  assert.match(defaultOut.stderr, /inside the bundle/);
  const badFlag = await gate(['run', '--bundle', bundle, '--frobnicate'], { chromium: false });
  assert.equal(badFlag.status, 4);
  assert.match(badFlag.stderr, /Unknown option --frobnicate/);
  const noBase = await gate(['run', '--bundle', copyBundle(bundle, 'bundle-nobase', (policy) => { policy.environments = {}; }), '--env', 'production', '--out', path.join(work, 'out-y')], { chromium: false });
  assert.equal(noBase.status, 4);
  const version = await gate(['--version'], { chromium: false });
  assert.equal(version.status, 0);
  assert.match(version.stdout.trim(), /^\d+\.\d+\.\d+$/);
  const help = await gate(['--help'], { chromium: false });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Exit codes/);
});

test('an input placeholder that is not bound stops the journey; no value is guessed (PW-03)', async () => {
  const r = await gate(['run', '--bundle', bundle, '--env', 'production', '--base-url', fx.origins.www, '--out', path.join(work, 'out-noinput'), ...preflight()], { env: { SCC_INPUT_2_EMAIL: undefined } });
  assert.equal(r.status, 2, `exit ${r.status}: ${r.stdout}${r.stderr}`);
  assert.match(r.stdout + r.stderr, /SCC_INPUT_2_EMAIL/);
});

test('with confirmation runs, a finding must repeat before it fails the build (GATE-07)', async () => {
  const staging = copyBundle(bundle, 'bundle-confirm', (policy) => { policy.environments.staging = { baseline: 'production' }; });
  const args = (out) => ['run', '--bundle', staging, '--env', 'staging', '--base-url', fx.origins.stagingWww, '--origin', `api=${fx.origins.stagingApi}`, '--confirmations', '2', '--out', path.join(work, out), ...preflight()];

  // A flaky third party: its script is served to the first run only.
  const from = fx.hits.length;
  fx.variant.staging.extraScript = true;
  const watcher = setInterval(() => { if (fx.hits.slice(from).some((h) => h.host === fx.hosts.extra)) fx.variant.staging.extraScript = false; }, 25);
  let flaky;
  try {
    flaky = await gate(args('out-confirm-flaky'));
  } finally {
    clearInterval(watcher);
    fx.variant.staging.extraScript = false;
  }
  assert.equal(flaky.status, 0, flaky.stdout + flaky.stderr);
  const flakyDiff = readJson(work, 'out-confirm-flaky', 'diff.json');
  assert.equal(flakyDiff.attempts, 2);
  assert.equal(flakyDiff.counts.fail, 0);
  assert.ok(flakyDiff.unconfirmed.some((f) => f.endpoint?.includes(fx.hosts.extra)), 'the unconfirmed finding is reported, not dropped');
  assert.match(flaky.stdout, /seen in one run only/);

  // The same finding in both runs fails the gate.
  fx.variant.staging.extraScript = true;
  let steady;
  try {
    steady = await gate(args('out-confirm-steady'));
  } finally {
    fx.variant.staging.extraScript = false;
  }
  assert.equal(steady.status, 1, steady.stdout + steady.stderr);
  assert.equal(readJson(work, 'out-confirm-steady', 'diff.json').attempts, 2);
});
