// Command line of the gate runner.
//
//   schrodingers-cop-gate run     --bundle <dir> --env <name> [--base-url <url>] [options]
//   schrodingers-cop-gate propose --bundle <dir> --env <name> [--base-url <url>] [options]
//   schrodingers-cop-gate simulate --bundle <dir> --env <name> [--base-url <url>] [options]
//
// Exit codes (GATE-08): 0 pass, 1 gate failed, 2 journey could not complete,
// 3 runner cannot negotiate PQ, 4 runner or configuration error.

import path from 'node:path';
import core from './core.mjs';
import { writeArtefacts, writeSimulationArtefacts } from './artefacts.mjs';
import { ConfigError, MODES, RUNNER_VERSION, loadConfiguration, oneLine, runGate, runSimulation } from './runner.mjs';
import { BREAKAGE, SIMULATION_OUTCOME_TEXT, simulationExitCode } from './simulate.mjs';

const { EXIT, OUTCOME, OUTCOME_TEXT, exitCodeFor } = core;

export const USAGE = `Schrödinger’s Cop gate runner ${RUNNER_VERSION}

Runs an exported journey with Playwright on Chromium, reads the TLS evidence of every
connection, and compares the result with the approved baseline of the environment.

Usage
  schrodingers-cop-gate run     --bundle <dir> --env <name> [--base-url <url>] [options]
  schrodingers-cop-gate propose --bundle <dir> --env <name> [--base-url <url>] [options]
  schrodingers-cop-gate simulate --bundle <dir> --env <name> [--base-url <url>] [options]

Commands
  run       Run the journey and compare with baselines/<env>.baseline.json.
  propose   Run the journey and write a proposed baseline. Compares with nothing.
  simulate  Experimental, report only. Block the red endpoints that run code in the
            page or receive data from it, run the journey again, and report what
            breaks. Never a recording, never a baseline, never a gate result.

Options
  --bundle <dir>          Gate bundle exported by the extension (default: current folder).
  --env <name>            Environment under test, for example staging.
  --base-url <url>        Origin of that environment. Falls back to policy.json.
  --origin <role=url>     Origin of a further first-party host, by role. Repeatable.
  --mode <mode>           ${MODES.join(' | ')} (default pre-deploy).
                          post-deploy and scheduled skip steps with side-effect risk.
  --out <dir>             Folder for the artefacts (default ./schrodingers-cop-gate-out).
  --baseline <file>       Baseline to compare with, instead of the one in the bundle.
  --policy <file>         Policy file, instead of policy.json in the bundle.
  --confirmations <n>     Runs a failing finding must repeat in before it fails the gate.
  --timeout <ms>          Wait for an element or a navigation (default 15000).
  --no-preflight          Skip the check that this runner can negotiate PQ key exchange.
  --preflight-endpoint <url>  Address for that check, instead of the one in policy.json.
  --no-cname-check        Do not resolve the CNAME records of first-party host names.
  --profile <id>          Profile of the policy pack for the statuses in the report
                          (default: the pack's default, nist-ir-8547).
  --as-of <YYYY-MM-DD>    Projection date of those statuses (default: the pack's, 2031-01-01).
  --fail-on-status <s>    Fail the gate when an endpoint's key exchange has status s or worse
                          under the profile at that date: disallowed or deprecated. Off by
                          default. A status never changes a colour.
  --dns-server <ip:port>  Resolver for the CNAME check, instead of the system resolver.
  --headed                Show the browser window.
  --channel <name>        Playwright browser channel (default: bundled Chromium).
  --chromium-arg <arg>    Extra Chromium argument. Repeatable.
  --quiet                 Print the result line only.
  --help, --version

Inputs
  The script holds no typed data. Bind each input placeholder as an environment
  variable of the same name (SCC_INPUT_…), from the pipeline's secret store.

Exit codes
  0 pass · 1 gate failed · 2 journey could not complete ·
  3 runner cannot negotiate PQ · 4 runner or configuration error
  simulate returns 0 when it wrote a report, and never 1: it judges nothing.

Artefacts (in --out)
  run, propose: summary.md, junit.xml, diff.json, run.cbom.json, proposed-baseline.<env>.json
  simulate:     simulation.md, simulation.json
  The runner never changes a baseline in the bundle.
`;

export function parseArguments(argv) {
  const options = { origins: {}, chromiumArgs: [] };
  const args = [...argv];
  const command = args[0] && !args[0].startsWith('-') ? args.shift() : null;
  const value = (flag) => {
    const v = args.shift();
    if (v === undefined || v.startsWith('--')) throw new ConfigError(`${flag} needs a value.`);
    return v;
  };
  const whole = (flag, min, max) => {
    const n = Number(value(flag));
    if (!Number.isInteger(n) || n < min || n > max) throw new ConfigError(`${flag} must be a whole number from ${min} to ${max}.`);
    return n;
  };
  while (args.length) {
    const flag = args.shift();
    switch (flag) {
      case '--help': case '-h': options.help = true; break;
      case '--version': case '-v': options.version = true; break;
      case '--bundle': options.bundle = value(flag); break;
      case '--env': options.environment = value(flag); break;
      case '--base-url': options.baseURL = value(flag); break;
      case '--origin': {
        const pair = value(flag);
        const at = pair.indexOf('=');
        if (at < 1) throw new ConfigError('--origin takes role=url, for example --origin api=https://api.staging.example');
        options.origins[pair.slice(0, at)] = pair.slice(at + 1);
        break;
      }
      case '--mode': options.mode = value(flag); break;
      case '--out': options.out = value(flag); break;
      case '--baseline': options.baseline = value(flag); break;
      case '--policy': options.policy = value(flag); break;
      case '--confirmations': options.confirmations = whole(flag, 0, 5); break;
      case '--timeout': options.timeout = whole(flag, 1000, 600_000); break;
      case '--no-preflight': options.preflight = false; break;
      case '--preflight-endpoint': options.preflightEndpoint = value(flag); break;
      case '--no-cname-check': options.cname = false; break;
      case '--profile': options.profile = value(flag); break;
      case '--as-of': options.asOf = value(flag); break;
      case '--fail-on-status': options.failOnStatus = value(flag); break;
      case '--dns-server': {
        const server = value(flag);
        if (!/^[0-9a-fA-F.:[\]]+$/.test(server)) throw new ConfigError('--dns-server takes an IP address with an optional port, for example 127.0.0.1:5353.');
        options.dnsServer = server;
        break;
      }
      case '--headed': options.headed = true; break;
      case '--channel': options.channel = value(flag); break;
      case '--chromium-arg': options.chromiumArgs.push(args.shift() ?? ''); break;
      case '--quiet': options.quiet = true; break;
      default: throw new ConfigError(`Unknown option ${flag}. See --help.`);
    }
  }
  options.command = command;
  return options;
}

/**
 * @param {string[]} argv arguments after the program name
 * @param {{stdout?: (text: string) => void, stderr?: (text: string) => void}} [io]
 * @returns {Promise<number>} the exit code
 */
export async function main(argv, io = {}) {
  const stdout = io.stdout ?? ((text) => process.stdout.write(`${text}\n`));
  const stderr = io.stderr ?? ((text) => process.stderr.write(`${text}\n`));
  let options;
  try {
    options = parseArguments(argv);
    if (options.version) { stdout(RUNNER_VERSION); return EXIT.PASS; }
    if (options.help || !options.command) { stdout(USAGE); return options.help ? EXIT.PASS : EXIT.ERROR; }
    if (!['run', 'propose', 'simulate'].includes(options.command)) throw new ConfigError(`Unknown command "${options.command}". Use run, propose or simulate.`);
    const config = loadConfiguration({ ...options, log: options.quiet ? undefined : (line) => stderr(`  ${oneLine(line, 600)}`) });
    if (options.command === 'simulate') return await simulate(config, options, { stdout });
    const result = await runGate(config);
    const files = writeArtefacts(result, config.out);
    const ev = result.evaluation;
    const line = [
      `${OUTCOME_TEXT[result.outcome] ?? result.outcome}`,
      `environment ${result.environment}`,
      result.run ? `run verdict ${result.run.verdict}` : null,
      ev ? `${ev.counts.fail} failing, ${ev.counts.warn} warning` : null,
      `journey ${result.journey.completed}/${result.journey.total}`,
    ].filter(Boolean).join(' · ');
    stdout(line);
    if (!options.quiet) {
      for (const f of ev?.findings ?? []) if (f.action !== 'ignore') stdout(`  ${f.action.toUpperCase()} ${oneLine(f.message, 600)}`);
      if (result.journey.error) stdout(`  Journey stopped at step ${result.journey.failedStep}: ${oneLine(result.journey.error)}`);
      for (const note of result.notes) stdout(`  Note: ${oneLine(note, 900)}`);
      stdout(`Artefacts in ${path.relative(process.cwd(), config.out) || '.'}: ${files.join(', ')}`);
      if (options.command === 'propose' && result.outcome === OUTCOME.PASS) {
        stdout(`Review proposed-baseline.${result.environment}.json and commit it as baselines/${result.environment}.baseline.json to approve it.`);
      }
    }
    return exitCodeFor(result.outcome);
  } catch (error) {
    if (error instanceof ConfigError) stderr(`Configuration error: ${error.message}`);
    else stderr(`Runner error: ${error?.stack ?? error}`);
    return EXIT.ERROR;
  }
}

/** The simulate command: its own result line, its own artefacts, its own exit codes. */
async function simulate(config, options, { stdout }) {
  const result = await runSimulation(config);
  const files = writeSimulationArtefacts(result, config.out);
  const broken = result.endpoints.filter((e) => e.result?.verdict === BREAKAGE.BREAKS).length;
  const tested = result.endpoints.filter((e) => e.result).length;
  stdout([
    'Simulation (report only)',
    SIMULATION_OUTCOME_TEXT[result.outcome] ?? result.outcome,
    `environment ${result.environment}`,
    tested ? `${tested} endpoint(s) blocked: ${broken} break, ${tested - broken} no observed breakage` : null,
  ].filter(Boolean).join(' · '));
  if (!options.quiet) {
    for (const e of result.endpoints) {
      const verdict = e.result ? (e.result.verdict === BREAKAGE.BREAKS ? 'BREAKS' : 'NO OBSERVED BREAKAGE') : 'NOT RUN';
      stdout(`  ${verdict} ${oneLine(e.endpoint, 300)} (${e.roles.join(', ')}, ${e.state})${e.result?.signals.length ? `: ${oneLine(e.result.signals.map((s) => s.text).join(' '), 600)}` : ''}`);
    }
    if (result.pageOrigin) stdout(`  The page's own origin ${result.pageOrigin.map((o) => oneLine(o, 300)).join(', ')} is among the endpoints to block; no blocked run was made.`);
    for (const note of result.notes) stdout(`  Note: ${oneLine(note, 900)}`);
    stdout(`Simulation artefacts in ${path.relative(process.cwd(), config.out) || '.'}: ${files.join(', ')}. This is a simulation, never a baseline.`);
  }
  return simulationExitCode(result.outcome);
}
