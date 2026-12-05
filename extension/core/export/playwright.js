// Playwright export (section 6.4, PW-01 to PW-04, PW-08).
//
// Two plain text files are generated:
//   journey.ts       the recorded journey as one exported async function
//   journey.spec.ts  a Playwright test that calls it
// The gate runner imports journey.ts directly and drives the same function.
//
// Every page-derived string is written through JSON.stringify, and comments are
// single-line with line breaks removed, so nothing recorded on a page can alter
// the structure of the generated script (SEC-06).

import {
  DEFAULT_RISK_PATTERNS, describeStep, inputPlaceholders, isInputStep, selectorCandidates, stepRisk, stepSelectors,
} from '../journey.js';
import { isWithinDomain } from '../psl.js';
import { clamp, parseUrl } from '../util.js';
import { LIMITS_STATEMENT, SENSITIVITY_NOTICE } from './csv.js';

const lit = (value) => JSON.stringify(value).replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
const comment = (text) => clamp(String(text ?? '').replace(/[\r\n\u2028\u2029]+/g, ' '), 300);

function defaultPort(protocol) {
  return protocol === 'https:' ? 443 : protocol === 'http:' ? 80 : 0;
}

function originOf(u) {
  return `${u.protocol}//${u.host}`;
}

function roleSlug(text) {
  return text.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'host';
}

/**
 * Give every first-party origin a role name, so one script and one baseline can be
 * used against several environments (PW-02, GATE-05). The origin of the first
 * navigation is `main`. Another scheme or port on the same host is `<role>@<scheme>:<port>`.
 *
 * @param {string[]} origins first-party origins, scheme://host[:port]
 * @param {string} startOrigin
 * @param {string} targetDomain
 * @returns {Record<string, string>} role -> origin
 */
export function deriveRoles(origins, startOrigin, targetDomain) {
  const roles = {};
  const start = parseUrl(startOrigin);
  if (start) roles.main = originOf(start);
  const hostRole = new Map();
  if (start) hostRole.set(start.hostname, 'main');
  const parsed = [...new Set(origins)].map((o) => parseUrl(o)).filter(Boolean).sort((a, b) => (a.host < b.host ? -1 : a.host > b.host ? 1 : 0));
  // First pass: one role per host, preferring its https origin.
  for (const u of parsed) {
    if (hostRole.has(u.hostname)) continue;
    const domain = String(targetDomain ?? '').toLowerCase();
    let label = u.hostname === domain ? 'apex' : (u.hostname.endsWith(`.${domain}`) ? u.hostname.slice(0, -domain.length - 1) : u.hostname);
    let role = roleSlug(label);
    let n = 2;
    while (Object.hasOwn(roles, role) || role === 'main') role = `${roleSlug(label)}-${n++}`;
    hostRole.set(u.hostname, role);
    const preferred = parsed.find((p) => p.hostname === u.hostname && p.protocol === 'https:' && !p.port) ?? parsed.find((p) => p.hostname === u.hostname && p.protocol === 'https:') ?? u;
    roles[role] = originOf(preferred);
  }
  // Second pass: further schemes and ports on a host that already has a role.
  for (const u of parsed) {
    const origin = originOf(u);
    if (Object.values(roles).includes(origin)) continue;
    const base = hostRole.get(u.hostname);
    const scheme = u.protocol.replace(':', '');
    roles[`${base}@${scheme}:${u.port || defaultPort(u.protocol)}`] = origin;
  }
  return roles;
}

/**
 * Work out the origins of a run from the recorded roles, the base URL and explicit overrides.
 * A role that is not mapped keeps its recorded origin.
 * @param {Record<string, string>} recordedRoles
 * @param {{baseURL?: string, overrides?: Record<string, string>}} run
 */
export function resolveRoles(recordedRoles, { baseURL, overrides = {} } = {}) {
  const out = {};
  const explicit = { ...overrides };
  if (baseURL) {
    const u = parseUrl(baseURL);
    if (!u || !/^https?:$/.test(u.protocol)) throw new Error(`The base URL ${baseURL} is not an http or https URL.`);
    explicit.main = originOf(u);
  }
  for (const [role, origin] of Object.entries(recordedRoles ?? {})) {
    if (role.includes('@')) continue;
    const mapped = explicit[role] ? parseUrl(explicit[role]) : null;
    out[role] = mapped ? originOf(mapped) : origin;
  }
  for (const [role, origin] of Object.entries(recordedRoles ?? {})) {
    if (!role.includes('@')) continue;
    if (explicit[role]) { out[role] = originOf(parseUrl(explicit[role]) ?? parseUrl(origin)); continue; }
    const [base, rest] = role.split('@');
    const [scheme, port] = rest.split(':');
    const recordedBase = parseUrl(recordedRoles[base] ?? '');
    const runBase = parseUrl(out[base] ?? '');
    if (!runBase || !recordedBase || runBase.hostname === recordedBase.hostname) { out[role] = origin; continue; }
    const standard = defaultPort(`${scheme}:`) === Number(port);
    out[role] = `${scheme}://${runBase.hostname}${standard ? '' : `:${port}`}`;
  }
  return out;
}

function roleOfUrl(u, roles) {
  const origin = originOf(u);
  for (const [role, value] of Object.entries(roles)) if (value === origin) return role;
  return null;
}

function candidateLiteral(step) {
  return selectorCandidates(step).map((c) => {
    if (c.kind === 'role') return c.role ? { role: c.role, name: c.name } : { label: c.name };
    if (c.kind === 'text') return { text: c.text };
    if (c.kind === 'xpath') return { xpath: c.xpath };
    return { css: c.selector };
  });
}

function hasNavigation(step) {
  return Array.isArray(step.assertedEvents) && step.assertedEvents.some((e) => e.type === 'navigation');
}

/**
 * Plan the export: which steps are written, which are left out, which need a value.
 * The panel shows this before saving (PW-08).
 */
export function planPlaywrightExport(recording, options = {}) {
  const { meta, steps } = recording;
  const riskPatterns = options.riskPatterns ?? DEFAULT_RISK_PATTERNS;
  const includeRisk = Boolean(options.includeRisk);
  const fullUrls = Boolean(options.fullUrls);
  const placeholders = inputPlaceholders(steps);

  const firstNav = steps.find((s) => s.type === 'navigate');
  const startUrl = parseUrl(firstNav?.url ?? meta.startUrl ?? '');
  const firstPartyOrigins = [];
  for (const s of steps) {
    // A first-party frame a step was recorded in gets a role too, so that the step finds
    // the matching frame on another environment.
    const frame = s.scc?.frameUrl ? parseUrl(s.scc.frameUrl) : null;
    if (frame && isWithinDomain(frame.hostname, meta.targetDomain)) firstPartyOrigins.push(originOf(frame));
    if (s.type !== 'navigate') continue;
    const u = parseUrl(s.url);
    if (u && isWithinDomain(u.hostname, meta.targetDomain)) firstPartyOrigins.push(originOf(u));
  }
  for (const origin of options.firstPartyOrigins ?? []) firstPartyOrigins.push(origin);
  const roles = options.roles ?? deriveRoles(firstPartyOrigins, startUrl ? originOf(startUrl) : '', meta.targetDomain);

  const planned = [];
  const leftOut = [];
  const inputs = [];
  const warnings = [];
  let framed = 0;
  let queryStrings = 0;
  for (const step of steps) {
    const risk = stepRisk(step, riskPatterns);
    const seq = step.scc?.seq ?? planned.length + leftOut.length + 1;
    const entry = { seq, step, risk: risk.risk, reasons: risk.reasons, description: describeStep(step, { redact: !fullUrls }) };
    if (step.scc?.frameUrl) framed += 1;
    if (step.type === 'navigate' && /[?#]/.test(step.url)) queryStrings += 1;
    if (risk.risk && !includeRisk) { leftOut.push(entry); continue; }
    if (isInputStep(step)) {
      entry.placeholder = placeholders.get(step.scc?.seq);
      inputs.push({ seq, name: entry.placeholder, kind: step.scc?.inputKind ?? 'text', description: entry.description });
    }
    planned.push(entry);
  }
  if (!firstNav) warnings.push('The journey has no navigation step, so the script has nowhere to start.');
  if (inputs.length) warnings.push(`${inputs.length} input step(s) need a value from the pipeline secret store. No typed data is in the script.`);
  if (leftOut.length) warnings.push(`${leftOut.length} step(s) with side-effect risk are left out and listed in the script header.`);
  if (includeRisk && planned.some((p) => p.risk)) warnings.push('Steps with side-effect risk are included. They run in pre-deployment mode and are skipped in post-deployment mode.');
  if (fullUrls && queryStrings) warnings.push(`${queryStrings} navigation URL(s) are written with their query string. Check them for tokens before sharing the script.`);
  if (framed) warnings.push(`${framed} step(s) were recorded inside a child frame. The script looks for their elements only in frames of the origin they were recorded in.`);
  return { roles, planned, leftOut, inputs, warnings, includeRisk, fullUrls, riskPatterns };
}

function gotoExpression(url, roles, fullUrls) {
  const u = parseUrl(url);
  if (!u) return null;
  const path = `${u.pathname}${fullUrls ? `${u.search}${u.hash}` : ''}`;
  const role = roleOfUrl(u, roles);
  if (role) return `url(${lit(role)}, ${lit(path)})`;
  return lit(`${originOf(u)}${path}`);
}

/**
 * The extra argument that confines a step recorded in a child frame to frames of that
 * origin. First-party frame hosts go through the role map, so staging frames match.
 */
function frameArgument(step, roles) {
  if (!step.scc?.frameUrl) return '';
  const u = parseUrl(step.scc.frameUrl);
  if (!u) return ', ""'; // an unreadable frame address matches no frame
  const role = roleOfUrl(u, roles);
  return role ? `, frameOrigin(${lit(role)})` : `, ${lit(originOf(u))}`;
}

function stepCode(entry, plan) {
  const { step, seq } = entry;
  const n = seq;
  const lines = [];
  const c = () => `${lit(candidateLiteral(step))}${frameArgument(step, plan.roles)}`;
  const withNav = hasNavigation(step);
  switch (step.type) {
    case 'setViewport':
      lines.push(`await page.setViewportSize({ width: ${Number(step.width) || 1280}, height: ${Number(step.height) || 720} });`);
      break;
    case 'navigate': {
      const target = gotoExpression(step.url, plan.roles, plan.fullUrls);
      if (!target) return null;
      lines.push(`await page.goto(${target}, { waitUntil: 'load' });`);
      break;
    }
    case 'click':
    case 'doubleClick': {
      const action = step.type === 'click' ? 'click' : 'dblclick';
      const button = step.button === 'secondary' ? `{ button: 'right' }` : step.button === 'auxiliary' ? `{ button: 'middle' }` : '';
      if (withNav) {
        lines.push(`await withNavigation(page, async () => { await (await find(page, ${n}, ${c()})).${action}(${button}); });`);
      } else {
        lines.push(`await (await find(page, ${n}, ${c()})).${action}(${button});`);
      }
      break;
    }
    case 'scroll':
      lines.push(`await page.evaluate(([x, y]) => window.scrollTo(x, y), [${Number(step.x) || 0}, ${Number(step.y) || 0}]);`);
      break;
    case 'keyDown':
      if (withNav) lines.push(`await withNavigation(page, async () => { await page.keyboard.press(${lit(step.key)}); });`);
      else lines.push(`await page.keyboard.press(${lit(step.key)});`);
      break;
    case 'change': {
      const kind = step.scc?.inputKind ?? 'text';
      const method = kind === 'select' || kind === 'select-one' || kind === 'select-multiple' ? 'selectOption' : kind === 'file' ? 'setInputFiles' : 'fill';
      lines.push(`await (await find(page, ${n}, ${c()})).${method}(input(${lit(entry.placeholder)}));`);
      break;
    }
    case 'customStep':
      if (!stepSelectors(step).length) return null;
      lines.push(`await focus(page, ${n}, ${c()});`);
      break;
    default:
      return null;
  }
  return lines;
}

/**
 * Generate the Playwright files for a recording.
 *
 * @param {{meta: object, steps: object[]}} recording
 * @param {object} [options]
 * @param {boolean} [options.includeRisk] write steps with side-effect risk (PW-04)
 * @param {boolean} [options.fullUrls] write navigation URLs with query strings (PW-08 warns)
 * @param {string[]} [options.riskPatterns]
 * @param {Record<string,string>} [options.roles] first-party role -> recorded origin
 * @param {string[]} [options.firstPartyOrigins] further first-party origins seen in the recording
 * @param {string} [options.generatedAt]
 * @returns {{files: Array<{name: string, text: string}>, plan: object}}
 */
export function toPlaywright(recording, options = {}) {
  const { meta } = recording;
  const plan = planPlaywrightExport(recording, options);
  const generatedAt = options.generatedAt ?? new Date().toISOString();
  const out = [];
  const push = (line = '') => out.push(line);

  push('// Journey exported by Schrödinger’s Cop. Plain text; review it like any other test.');
  push(`// Target domain: ${comment(meta.targetDomain)}`);
  push(`// Source recording: ${comment(meta.id)}${meta.name ? ` (${comment(meta.name)})` : ''}, recorded ${comment(meta.startedAt)}`);
  push(`// Generated: ${comment(generatedAt)}`);
  push('//');
  push('// The script holds no secrets and no typed data. Every input step reads a named');
  push('// placeholder, which the pipeline binds from its secret store as an environment variable.');
  if (plan.inputs.length) {
    push('// Placeholders:');
    for (const i of plan.inputs) push(`//   ${i.name}  step ${i.seq}: ${comment(i.description)}`);
  } else {
    push('// Placeholders: none.');
  }
  push('//');
  if (plan.leftOut.length) {
    push('// Steps left out because they carry side-effect risk:');
    for (const e of plan.leftOut) push(`//   step ${e.seq}: ${comment(e.description)} [${comment(e.reasons.join('; '))}]`);
    push('// Export again with risk steps included to run them in a pre-deployment environment.');
  } else if (plan.includeRisk && plan.planned.some((p) => p.risk)) {
    push('// Steps with side-effect risk are included and marked. They are skipped when skipRisk is set.');
  } else {
    push('// Steps with side-effect risk: none found.');
  }
  push('//');
  push(`// ${LIMITS_STATEMENT}`);
  push(`// ${SENSITIVITY_NOTICE}`);
  push('');
  push(`import type { Locator, Page } from '@playwright/test';`);
  push('');
  push('export interface JourneyOptions {');
  push('  /** Origin of the environment under test, for example https://staging.example.com */');
  push('  baseURL: string;');
  push('  /** Origins of further first-party hosts, by role. Unmapped roles keep the recorded origin. */');
  push('  origins?: Record<string, string>;');
  push('  /** Values for input placeholders. Environment variables of the same name are the fallback. */');
  push('  inputs?: Record<string, string>;');
  push('  /** Skip steps marked as carrying side-effect risk (post-deployment runs). */');
  push('  skipRisk?: boolean;');
  push('  /** Milliseconds to wait for an element or a navigation. */');
  push('  timeout?: number;');
  push('  /** Called after every step, for example to wait for the network to settle. */');
  push('  afterStep?: (info: { step: number; description: string }) => Promise<void> | void;');
  push('}');
  push('');
  push('export const journeyInfo = {');
  push(`  product: 'schrodingers-cop',`);
  push(`  targetDomain: ${lit(meta.targetDomain)},`);
  push(`  sourceRecording: ${lit(meta.id)},`);
  push(`  recordedAt: ${lit(meta.startedAt ?? '')},`);
  push(`  generatedAt: ${lit(generatedAt)},`);
  push(`  recordedOrigins: ${lit(plan.roles)} as Record<string, string>,`);
  push(`  placeholders: ${lit(plan.inputs.map((i) => i.name))} as string[],`);
  push(`  steps: ${plan.planned.length},`);
  push(`  riskStepsIncluded: ${lit(plan.planned.filter((p) => p.risk).map((p) => p.seq))} as number[],`);
  push(`  riskStepsLeftOut: ${lit(plan.leftOut.map((p) => ({ step: p.seq, description: p.description })))} as Array<{ step: number; description: string }>,`);
  push('};');
  push('');
  push('type Candidate = { role?: string; name?: string; label?: string; text?: string; css?: string; xpath?: string };');
  push('');
  push('export async function journey(page: Page, options: JourneyOptions): Promise<void> {');
  push('  const timeout = options.timeout ?? 15000;');
  push('  const base = new URL(options.baseURL);');
  push('  const origins: Record<string, string> = { ...journeyInfo.recordedOrigins, ...(options.origins ?? {}), main: base.origin };');
  push('  const originOf = (address: string): string => { try { return new URL(address).origin; } catch { return \'\'; } };');
  push('  const frameOrigin = (role: string): string => originOf(origins[role] ?? base.origin);');
  push('  // The path is appended to the origin, never resolved against it: a recorded path that');
  push('  // starts with two slashes must not turn into an address on another host.');
  push('  const url = (role: string, path: string): string => frameOrigin(role) + (path.startsWith(\'/\') ? path : \'/\' + path);');
  push('  const input = (name: string): string => {');
  push('    const value = options.inputs?.[name] ?? process.env[name];');
  push('    if (value === undefined) throw new Error(`Input placeholder ${name} is not bound. Set it in the pipeline secret store.`);');
  push('    return value;');
  push('  };');
  push('  const done = async (step: number, description: string): Promise<void> => {');
  push('    if (options.afterStep) await options.afterStep({ step, description });');
  push('  };');
  push('');
  if (!plan.planned.length) push('  // No steps were exported.');
  for (const entry of plan.planned) {
    const code = stepCode(entry, plan);
    if (!code) continue;
    const description = comment(entry.description);
    push(`  // Step ${entry.seq}: ${description}${entry.risk ? ` [risk: ${comment(entry.reasons.join('; '))}]` : ''}`);
    const indent = entry.risk ? '    ' : '  ';
    if (entry.risk) push('  if (!options.skipRisk) {');
    for (const line of code) push(`${indent}${line}`);
    push(`${indent}await done(${entry.seq}, ${lit(entry.description)});`);
    if (entry.risk) push('  }');
    push('');
  }
  push('  // A step is looked for in the document it was recorded in: the page itself, or a');
  push('  // frame of the recorded origin. No value is ever typed into any other frame.');
  push('  async function find(page: Page, step: number, candidates: Candidate[], frame?: string): Promise<Locator> {');
  push('    const deadline = Date.now() + timeout;');
  push('    for (;;) {');
  push('      const frames = frame === undefined ? [page.mainFrame()] : page.frames().filter((f) => f !== page.mainFrame() && originOf(f.url()) === frame);');
  push('      for (const frame of frames) {');
  push('        for (const c of candidates) {');
  push('          const locator = c.role ? frame.getByRole(c.role as Parameters<Page[\'getByRole\']>[0], c.name ? { name: c.name, exact: true } : {})');
  push('            : c.label ? frame.getByLabel(c.label, { exact: true })');
  push('            : c.text ? frame.getByText(c.text, { exact: true })');
  push('            : c.xpath ? frame.locator(`xpath=${c.xpath}`)');
  push('            : frame.locator(c.css ?? \'html\');');
  push('          try {');
  push('            if (await locator.count() > 0 && await locator.first().isVisible()) return locator.first();');
  push('          } catch { /* the frame navigated; try again */ }');
  push('        }');
  push('      }');
  push('      if (Date.now() > deadline) throw new Error(`Step ${step}: no element matches any recorded selector.`);');
  push('      await page.waitForTimeout(100);');
  push('    }');
  push('  }');
  push('');
  push('  async function focus(page: Page, step: number, candidates: Candidate[], frame?: string): Promise<void> {');
  push('    await (await find(page, step, candidates, frame)).focus();');
  push('  }');
  push('');
  push('  async function withNavigation(page: Page, action: () => Promise<void>): Promise<void> {');
  push('    const navigated = page.waitForEvent(\'framenavigated\', { predicate: (frame) => frame === page.mainFrame(), timeout });');
  push('    navigated.catch(() => undefined);');
  push('    await action();');
  push('    await navigated;');
  push('    await page.waitForLoadState(\'load\', { timeout });');
  push('  }');
  push('}');
  push('');

  const spec = [];
  spec.push('// Playwright test for the journey exported by Schrödinger’s Cop.');
  spec.push('// Run it against any environment:  SCC_BASE_URL=https://staging.example.com npx playwright test');
  spec.push('// The pipeline gate does not use this file; it imports journey.ts and watches the connections itself.');
  spec.push('');
  spec.push(`import { test } from '@playwright/test';`);
  spec.push(`import { journey, journeyInfo } from './journey';`);
  spec.push('');
  spec.push(`const baseURL = process.env.SCC_BASE_URL ?? journeyInfo.recordedOrigins.main;`);
  spec.push('');
  spec.push(`test(${lit(`journey on ${meta.targetDomain}`)}, async ({ page }) => {`);
  spec.push(`  test.skip(!baseURL, 'Set SCC_BASE_URL to the origin of the environment under test.');`);
  spec.push(`  await journey(page, { baseURL, skipRisk: process.env.SCC_SKIP_RISK === '1' });`);
  spec.push('});');
  spec.push('');

  return {
    files: [
      { name: 'journey.ts', text: out.join('\n') },
      { name: 'journey.spec.ts', text: spec.join('\n') },
    ],
    plan,
  };
}
