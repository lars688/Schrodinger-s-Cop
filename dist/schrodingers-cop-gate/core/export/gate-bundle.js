// Gate bundle (PW-05 to PW-07): the script, the baseline, the policy, the rule set and the
// policy pack, all plain text, handed over as a download. The extension calls no pipeline.

import { RULESET } from '../data/ruleset.js';
import { POLICY_PACK } from '../crypto-policy.js';
import { buildBaseline, firstPartyOrigins } from '../gate/baseline.js';
import { defaultPolicy } from '../gate/evaluate.js';
import { mdCell } from '../gate/report.js';
import { shelfLifeOf } from '../priority.js';
import { parseUrl } from '../util.js';
import { LIMITS_STATEMENT } from './csv.js';
import { deriveRoles, toPlaywright } from './playwright.js';

function envSlug(name) {
  return String(name ?? '').toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'default';
}

function json(value) {
  return `${JSON.stringify(value, null, 2)}\n`;
}

function readme({ meta, environment, plan, baselineFile }) {
  const lines = [];
  lines.push('# Schrödinger’s Cop gate bundle');
  lines.push('');
  lines.push(`Target domain: ${meta.targetDomain}`);
  lines.push(`Source recording: ${meta.id}, recorded ${meta.startedAt ?? 'unknown'}`);
  lines.push(`Baseline environment: ${environment}`);
  lines.push('');
  lines.push('## Files');
  lines.push('');
  lines.push('- `journey.ts` is the recorded journey as a Playwright script. It takes the base URL as a parameter.');
  lines.push('- `journey.spec.ts` runs the journey as a plain Playwright test.');
  lines.push(`- \`${baselineFile}\` is the approved endpoint summary with verdicts for the environment named above.`);
  lines.push('- `policy.json` says which findings fail the gate, which warn and which are ignored. By default a new red endpoint that runs code in the page or receives data from it fails the gate; one that only serves passive content or a framed document warns. `trustedInterception` holds the TLS interception products and certificate issuers the extension trusted, so the runner judges interception the same way.');
  lines.push('- `ruleset.json` is the classification rule set and PQ allowlist the baseline was judged with.');
  lines.push(`- \`policy-pack.json\` is the cryptographic policy pack (version ${POLICY_PACK.packVersion}) of the extension that made the bundle: the class of every key exchange group, signature scheme and cipher, and the profiles the report gives a status under. The runner uses it instead of its own and says so when they differ. \`--profile\`, \`--as-of\` and \`--fail-on-status\` choose the status in the report and whether it can fail the gate; a status never changes a colour.`);
  lines.push('');
  lines.push('Commit the bundle next to the product code, so a new dependency and its baseline change sit in one review.');
  lines.push('');
  lines.push('## Run the gate');
  lines.push('');
  // The address is written only when it is a plain origin, and quoted. The command is run
  // from the folder above the bundle, so that the artefacts land outside it.
  const baseUrl = /^https?:\/\/[A-Za-z0-9.-]+(:\d{1,5})?$/.test(plan.roles.main ?? '') ? plan.roles.main : 'https://your-environment.example';
  lines.push('From the folder that holds this bundle:');
  lines.push('');
  lines.push('```');
  lines.push(`npx schrodingers-cop-gate run --bundle <this folder> --env ${environment} --base-url "${baseUrl}" --out gate-out`);
  lines.push('```');
  lines.push('');
  lines.push('The artefacts list the endpoints of the site and are confidential. The runner refuses an output folder inside the bundle, so that they are not committed with it by accident.');
  lines.push('');
  lines.push('Exit codes: 0 pass, 1 gate failed, 2 journey could not complete, 3 runner cannot negotiate PQ, 4 runner or configuration error.');
  lines.push('The runner never changes a baseline. It writes a proposed baseline as an artefact; a person approves it by committing it.');
  lines.push('');
  lines.push('## Inputs');
  lines.push('');
  if (plan.inputs.length) {
    lines.push('The script holds no typed data. Bind these placeholders from the pipeline secret store as environment variables:');
    lines.push('');
    for (const i of plan.inputs) lines.push(`- \`${i.name}\` (step ${i.seq}, ${i.kind})`);
  } else {
    lines.push('The journey has no input step.');
  }
  lines.push('');
  if (plan.leftOut.length) {
    lines.push('## Steps left out');
    lines.push('');
    lines.push('These steps carry side-effect risk and are not in the script:');
    lines.push('');
    for (const e of plan.leftOut) lines.push(`- step ${e.seq}: ${mdCell(e.description)}`);
    lines.push('');
  }
  lines.push('## Other environments');
  lines.push('');
  lines.push('A baseline belongs to one environment. For another environment, either run `schrodingers-cop-gate propose` there and commit the');
  lines.push('reviewed result as `baselines/<environment>.baseline.json`, or map its first-party hosts to the roles of this baseline in `policy.json`:');
  lines.push('');
  lines.push('```json');
  lines.push(JSON.stringify({ environments: { staging: { roles: Object.fromEntries(Object.keys(plan.roles).filter((r) => r !== 'main' && !r.includes('@')).map((r) => [r, `https://${r}.staging.example`])) } } }, null, 2));
  lines.push('```');
  lines.push('');
  lines.push('## Limits');
  lines.push('');
  lines.push(LIMITS_STATEMENT);
  lines.push('The bundle is confidential: it lists where data travels over weak connections.');
  lines.push('');
  return lines.join('\n');
}

/**
 * Build the files of a gate bundle.
 *
 * @param {{meta: object, inventory: object, steps: object[]}} recording
 * @param {object} [options]
 * @param {string} [options.environment] name of the environment the recording was made in
 * @param {boolean} [options.includeRisk]
 * @param {boolean} [options.fullUrls]
 * @param {string[]} [options.riskPatterns]
 * @param {object} [options.ruleSet]
 * @param {string} [options.generatedAt]
 * @returns {{files: Array<{name: string, text: string}>, plan: object, baseline: object, policy: object}}
 */
export function buildGateBundle(recording, options = {}) {
  const { meta, inventory } = recording;
  const environment = envSlug(options.environment ?? 'production');
  const generatedAt = options.generatedAt ?? new Date().toISOString();
  const ruleSet = options.ruleSet ?? meta.ruleSet ?? RULESET;

  const firstNav = recording.steps.find((s) => s.type === 'navigate');
  const start = parseUrl(firstNav?.url ?? meta.startUrl ?? '');
  const origins = firstPartyOrigins(inventory);
  const roles = deriveRoles(origins, start ? `${start.protocol}//${start.host}` : '', meta.targetDomain);

  const script = toPlaywright(recording, { ...options, roles, generatedAt });
  const baseline = buildBaseline(recording, { environment, roles, createdAt: generatedAt, status: 'approved' });
  const policy = defaultPolicy();
  // The shelf life the user gave the recording sets the priority in the gate report too.
  policy.shelfLife = shelfLifeOf(meta.shelfLife);
  if (options.riskPatterns?.length) policy.riskPatterns = [...options.riskPatterns];
  // The runner judges interception with the list the recording was read with.
  if (options.trustedInterception) policy.trustedInterception = { products: [...(options.trustedInterception.products ?? [])], issuers: [...(options.trustedInterception.issuers ?? [])] };
  policy.environments[environment] = { baseURL: roles.main, roles: Object.fromEntries(Object.entries(roles).filter(([r]) => r !== 'main' && !r.includes('@'))) };

  const baselineFile = `baselines/${environment}.baseline.json`;
  const files = [
    ...script.files,
    { name: baselineFile, text: json(baseline) },
    { name: 'policy.json', text: json(policy) },
    { name: 'ruleset.json', text: json(ruleSet) },
    { name: 'README.md', text: readme({ meta, environment, plan: script.plan, baselineFile }) },
    { name: 'policy-pack.json', text: json(POLICY_PACK) },
  ];
  return { files, plan: script.plan, baseline, policy, environment };
}
