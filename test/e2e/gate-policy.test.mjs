// End-to-end tests of work package 8: the gate judges a red endpoint by what it does in
// the page, labels its readings with the vantage ci-runner, still reads a format 1
// baseline, and reports a first-party host on another organisation's infrastructure.
//
// The bundle is written by hand: a one-step journey to /gate-policy, the default policy
// of the core, and a baseline the runner proposes. A small DNS responder on the loopback
// interface answers the CNAME check, so nothing leaves this machine.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import dgram from 'node:dgram';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startFixture } from '../helpers/fixture-site.mjs';
import { FIXTURE_TRUST, ROOT } from '../helpers/browser.mjs';
import { defaultPolicy } from '../../extension/core/index.js';

const GATE_BIN = process.env.SCC_GATE_BIN ? path.resolve(process.env.SCC_GATE_BIN) : path.join(ROOT, 'gate', 'bin', 'schrodingers-cop-gate.mjs');

let fx;
let work;
let bundle;
let dns;

function gate(args) {
  return new Promise((resolve) => {
    const extra = fx.browserArgs.flatMap((a) => ['--chromium-arg', a]);
    const child = spawn(process.execPath, [GATE_BIN, ...args, ...extra], { cwd: work });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

const readJson = (...parts) => JSON.parse(fs.readFileSync(path.join(...parts), 'utf8'));
const common = (out) => ['--bundle', bundle, '--env', 'production', '--base-url', fx.origins.www, '--out', path.join(work, out), '--preflight-endpoint', `${fx.origins.check}/cdn-cgi/trace`];

/** A one-step journey in the shape the extension exports. */
function journeySource(pathname) {
  return `// Hand-written journey for the work package 8 tests.
export const journeyInfo = { steps: 1, riskStepsIncluded: [], recordedOrigins: ${JSON.stringify({ main: fx.origins.www })} };
export async function journey(page, options) {
  await page.goto(new URL(${JSON.stringify(pathname)}, options.baseURL).href, { timeout: options.timeout });
  await page.locator('#state', { hasText: 'done' }).waitFor({ timeout: options.timeout });
  if (options.afterStep) await options.afterStep({ step: 1, description: 'Open the page' });
}
`;
}

/**
 * A DNS responder that answers CNAME questions from a table, and every other question
 * with no answer. Enough for the resolver of node:dns.
 */
function startDns(records) {
  const socket = dgram.createSocket('udp4');
  const asked = [];
  socket.on('message', (msg, rinfo) => {
    let i = 12;
    const labels = [];
    while (i < msg.length && msg[i] !== 0) { labels.push(msg.subarray(i + 1, i + 1 + msg[i]).toString('latin1')); i += msg[i] + 1; }
    const qtype = msg.readUInt16BE(i + 1);
    const name = labels.join('.').toLowerCase();
    asked.push(name);
    const target = qtype === 5 ? records[name] : undefined;
    const header = Buffer.alloc(12);
    msg.copy(header, 0, 0, 2);
    header.writeUInt16BE(0x8180, 2);
    header.writeUInt16BE(1, 4);
    header.writeUInt16BE(target ? 1 : 0, 6);
    const parts = [header, msg.subarray(12, i + 5)];
    if (target) {
      const rdata = Buffer.concat([...target.split('.').map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l, 'latin1')])), Buffer.from([0])]);
      const rr = Buffer.alloc(12);
      rr.writeUInt16BE(0xc00c, 0);
      rr.writeUInt16BE(5, 2);
      rr.writeUInt16BE(1, 4);
      rr.writeUInt32BE(60, 6);
      rr.writeUInt16BE(rdata.length, 10);
      parts.push(rr, rdata);
    }
    socket.send(Buffer.concat(parts), rinfo.port, rinfo.address);
  });
  return new Promise((resolve) => socket.bind(0, '127.0.0.1', () => resolve({ server: `127.0.0.1:${socket.address().port}`, asked, close: () => socket.close() })));
}

before(async () => {
  fx = await startFixture();
  work = fs.mkdtempSync(path.join(os.tmpdir(), 'scc-gate-policy-'));
  bundle = path.join(work, 'bundle');
  fs.mkdirSync(path.join(bundle, 'baselines'), { recursive: true });
  fs.writeFileSync(path.join(bundle, 'journey.ts'), journeySource('/gate-policy'));
  const policy = defaultPolicy();
  policy.environments.production = { baseURL: fx.origins.www, roles: {} };
  // The fixture's own CA signs unrelated hosts; the pipeline trusts it, as a bundle from the extension would.
  policy.trustedInterception = { issuers: FIXTURE_TRUST.trustedInterceptionIssuers };
  fs.writeFileSync(path.join(bundle, 'policy.json'), `${JSON.stringify(policy, null, 2)}\n`);
  dns = await startDns({ [fx.hosts.www]: `shop-edge.${fx.hosts.cdn}` });

  // The approved baseline: what the runner proposes for the page as it is.
  const r = await gate(['propose', ...common('out-propose'), '--no-cname-check']);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const proposed = readJson(work, 'out-propose', 'proposed-baseline.production.json');
  fs.writeFileSync(path.join(bundle, 'baselines', 'production.baseline.json'), JSON.stringify({ ...proposed, status: 'approved' }, null, 2));
});

after(async () => {
  dns?.close();
  await fx?.close();
  if (work) fs.rmSync(work, { recursive: true, force: true });
});

test('the runner labels its readings with the vantage ci-runner and writes a format 2 baseline (WP8)', async () => {
  const proposed = readJson(work, 'out-propose', 'proposed-baseline.production.json');
  assert.equal(proposed.formatVersion, 2);
  assert.equal(proposed.source.producer, 'gate-runner');
  assert.equal(proposed.source.vantage, 'ci-runner');
  const main = proposed.endpoints.find((e) => e.role === 'main');
  assert.deepEqual([main.state, main.pageRoles.includes('executes')], ['green', true]);
  assert.match(proposed.notice, /^Confidential/);

  const r = await gate(['run', ...common('out-same'), '--no-cname-check']);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const diff = readJson(work, 'out-same', 'diff.json');
  assert.equal(diff.vantage, 'ci-runner');
  assert.deepEqual(diff.counts, { fail: 0, warn: 0, ignore: 0 });
  assert.equal(diff.policy.formatVersion, 2);
  assert.match(fs.readFileSync(path.join(work, 'out-same', 'summary.md'), 'utf8'), /- Vantage: ci-runner/);
});

test('acceptance: a classical tracking script added to the page fails the gate (WP8)', async () => {
  fx.variant.gatePolicy.tracker = true;
  let r;
  try {
    r = await gate(['run', ...common('out-tracker'), '--no-cname-check']);
  } finally {
    fx.variant.gatePolicy.tracker = false;
  }
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.stdout, /^Gate failed/m);
  const diff = readJson(work, 'out-tracker', 'diff.json');
  const failing = diff.findings.filter((f) => f.action === 'fail');
  assert.deepEqual([...new Set(failing.map((f) => new URL(f.endpoint).hostname))], [fx.hosts.ga]);
  const red = failing.find((f) => f.type === 'new-red-active');
  assert.ok(red, JSON.stringify(failing));
  assert.deepEqual(red.roles, ['executes', 'receives-data']);
  assert.equal(red.priority, 'P2', 'the exposure finding of the endpoint gives its priority (shelf life not set)');
  assert.ok(diff.exposure.findings.some((f) => f.endpoint === red.endpoint && f.priority === 'P2'));
  const md = fs.readFileSync(path.join(work, 'out-tracker', 'summary.md'), 'utf8');
  assert.match(md, /\| fail \| New red link \|/);
  assert.match(md, /## Exposure and priority/);
});

test('acceptance: a classical image host added to the page only warns (WP8)', async () => {
  fx.variant.gatePolicy.image = true;
  let r;
  try {
    r = await gate(['run', ...common('out-image'), '--no-cname-check']);
  } finally {
    fx.variant.gatePolicy.image = false;
  }
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /^Pass · .* 0 failing, 2 warning/m);
  const diff = readJson(work, 'out-image', 'diff.json');
  assert.deepEqual(diff.findings.map((f) => [f.type, f.action, new URL(f.endpoint).hostname]).sort(), [
    ['new-endpoint', 'warn', fx.hosts.images],
    ['new-red-passive', 'warn', fx.hosts.images],
  ]);
  assert.ok(diff.findings.find((f) => f.type === 'new-endpoint').capped);
});

test('a format 1 baseline and a format 1 policy still load, and decide as before (WP8)', async () => {
  const old = path.join(work, 'bundle-v1');
  fs.cpSync(bundle, old, { recursive: true });
  const file = path.join(old, 'baselines', 'production.baseline.json');
  const v1 = JSON.parse(fs.readFileSync(file, 'utf8'));
  v1.formatVersion = 1;
  for (const key of ['pageVerdict', 'infrastructure', 'notice']) delete v1[key];
  delete v1.source.vantage;
  for (const e of v1.endpoints) for (const key of ['state', 'pageRoles', 'dataTier', 'weakRule', 'chainFindings', 'certFlags']) delete e[key];
  fs.writeFileSync(file, JSON.stringify(v1, null, 2));
  const args = (out) => ['run', '--bundle', old, '--env', 'production', '--base-url', fx.origins.www, '--out', path.join(work, out), '--preflight-endpoint', `${fx.origins.check}/cdn-cgi/trace`, '--no-cname-check'];

  const same = await gate(args('out-v1-same'));
  assert.equal(same.status, 0, same.stdout + same.stderr);
  assert.match(same.stdout, /Note: The baseline is format 1/);

  // With a format 1 policy as well, the classical image fails the gate, as it did before work package 8.
  const policyFile = path.join(old, 'policy.json');
  const policy = JSON.parse(fs.readFileSync(policyFile, 'utf8'));
  fs.writeFileSync(policyFile, JSON.stringify({ format: policy.format, formatVersion: 1, findings: { 'new-endpoint': 'fail', 'new-red': 'fail', 'lost-evidence': 'warn', 'removed-endpoint': 'warn', 'new-component': 'warn', 'changed-issuer': 'warn' }, environments: policy.environments }, null, 2));
  fx.variant.gatePolicy.image = true;
  let image;
  try {
    image = await gate(args('out-v1-image'));
  } finally {
    fx.variant.gatePolicy.image = false;
  }
  assert.equal(image.status, 1, image.stdout + image.stderr);
  assert.match(image.stdout, /Note: The policy is format 1/);
});

test('a first-party host that resolves to another organisation is reported, until a baseline lists it (WP8)', async () => {
  const r = await gate(['run', ...common('out-cname'), '--dns-server', dns.server]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.ok(dns.asked.includes(fx.hosts.www), 'the runner asked the resolver it was given');
  assert.ok(!dns.asked.includes(fx.hosts.ga) && !dns.asked.includes(fx.hosts.images), 'only first-party names are resolved');
  const diff = readJson(work, 'out-cname', 'diff.json');
  const found = diff.findings.filter((f) => f.type === 'foreign-infrastructure');
  assert.deepEqual(found.map((f) => [f.action, f.host, f.target, f.organisation]), [['warn', fx.hosts.www, `shop-edge.${fx.hosts.cdn}`, 'fastcdn.test']]);
  assert.match(r.stdout, /WARN .* is a first-party name, but it resolves through shop-edge\.static\.fastcdn\.test to the infrastructure of fastcdn\.test/);
  assert.deepEqual(diff.infrastructure.foreign.map((f) => f.id), ['role:main']);

  // The proposed baseline lists it; once committed, the same run is quiet.
  const proposed = readJson(work, 'out-cname', 'proposed-baseline.production.json');
  assert.deepEqual(proposed.infrastructure.map((i) => i.organisation), ['fastcdn.test']);
  const approved = path.join(work, 'bundle-cname');
  fs.cpSync(bundle, approved, { recursive: true });
  fs.writeFileSync(path.join(approved, 'baselines', 'production.baseline.json'), JSON.stringify({ ...proposed, status: 'approved' }, null, 2));
  const again = await gate(['run', '--bundle', approved, '--env', 'production', '--base-url', fx.origins.www, '--out', path.join(work, 'out-cname-approved'), '--preflight-endpoint', `${fx.origins.check}/cdn-cgi/trace`, '--dns-server', dns.server]);
  assert.equal(again.status, 0, again.stdout + again.stderr);
  assert.deepEqual(readJson(work, 'out-cname-approved', 'diff.json').findings, []);
});
