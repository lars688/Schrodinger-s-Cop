// Build a redacted test fixture from a native recording file (improvement brief, section 2).
//
//   node scripts/make-fixture.mjs <exported-recording.json> [test/fixtures/<name>.json]
//
// The fixture stays in the native recording format, so tests read it with importNative
// like any other file. What is kept is what the rules and the inventory look at:
// hostnames, ports, resource types, methods, TLS results, certificates (public data),
// the five allowlisted infrastructure headers, the yes/no data facts with their counts
// and sizes, the frame each request was made in, the integrity fact, initiator links.
//
// What is removed or replaced:
//   - the journey (steps, pointer trace), the event log, name and notes
//   - the recording ID and the start URL beyond its origin
//   - path segments that look like an identifier, and everything after a "?" or "#"
//   - every remote address, replaced by a documentation address that is stable within
//     the file, so the connection groups of an endpoint stay apart
//   - the tab and target IDs of the browser that made the recording
//
// The verdict and the counts the file's author saw are kept under `recorded`, as
// numbers only, so a test can compare them with what this build derives.

import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ID_LIKE = [
  /^\d{4,}$/, // a number of four digits or more
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, // a UUID
  /^[0-9a-f]{16,}$/i, // a long hexadecimal token
  /@|%40/i, // an e-mail address
];

/** A path segment that could name a person, an account or a session. */
export function looksLikeIdentifier(segment) {
  if (segment.length >= 48) return true;
  return ID_LIKE.some((pattern) => pattern.test(segment));
}

/** The URL without query string and fragment, with identifier-like path segments replaced. */
export function redactFixtureUrl(url) {
  if (typeof url !== 'string' || !url) return url;
  let u;
  try { u = new URL(url); } catch { return url.split(/[?#]/)[0]; }
  if (!u.host) return `${u.protocol}${u.protocol === 'data:' || u.protocol === 'blob:' ? '' : u.pathname.split(/[?#]/)[0]}`;
  const path = u.pathname.split('/').map((segment) => (segment && looksLikeIdentifier(segment) ? '[id]' : segment)).join('/');
  return `${u.protocol}//${u.host}${path}`;
}

/**
 * @param {object} data a parsed native recording file, not encrypted
 * @param {{name?: string}} [options]
 * @returns {object} the fixture, still a native recording file
 */
export function redactRecordingFile(data, options = {}) {
  if (!data || data.format !== 'schrodingers-cop-recording') throw new Error('This is not a native recording file. An encrypted file must be exported again without a passphrase.');
  const m = data.meta ?? {};
  const addresses = new Map();
  const address = (ip) => {
    if (typeof ip !== 'string' || !ip) return ip ?? null;
    if (!addresses.has(ip)) {
      const n = addresses.size + 1;
      // 2001:db8::/32 is reserved for documentation, 198.18.0.0/15 for benchmarks: neither is routed.
      addresses.set(ip, ip.includes(':') ? `2001:db8::${n.toString(16)}` : `198.18.${Math.floor(n / 256)}.${n % 256}`);
    }
    return addresses.get(ip);
  };
  let origin = null;
  try { origin = `${new URL(m.startUrl).origin}/`; } catch { /* no start URL */ }

  const resources = (data.resources ?? []).map((r) => {
    const { fullUrl, ...rest } = r;
    const init = rest.initiator ?? {};
    return {
      ...rest,
      url: redactFixtureUrl(rest.url),
      ...(typeof rest.documentUrl === 'string' ? { documentUrl: redactFixtureUrl(rest.documentUrl) } : {}),
      remoteIp: address(rest.remoteIp),
      initiator: {
        ...init,
        url: redactFixtureUrl(init.url ?? ''),
        stack: Array.isArray(init.stack) ? init.stack.map(redactFixtureUrl) : [],
      },
    };
  });

  const started = String(m.startedAt ?? '').slice(0, 10) || 'undated';
  return {
    format: data.format,
    formatVersion: data.formatVersion,
    fixture: {
      name: options.name ?? `${m.targetDomain}-${started}`,
      note: 'Redacted from a real recording by scripts/make-fixture.mjs. Journey, names, identifiers in paths and remote addresses are removed or replaced.',
    },
    exportedAt: data.exportedAt ?? null,
    urls: 'redacted',
    limits: data.limits ?? '',
    recorded: { verdict: m.verdict ?? null, counts: m.counts ?? null },
    meta: {
      schema: m.schema,
      id: `fixture-${m.targetDomain}-${started}`,
      targetDomain: m.targetDomain,
      startUrl: origin,
      startedAt: m.startedAt,
      stoppedAt: m.stoppedAt,
      stopReason: m.stopReason,
      fullUrls: false,
      excursionHosts: m.excursionHosts ?? [],
      preflight: m.preflight ?? null,
      versions: m.versions ?? {},
      ruleSet: m.ruleSet ? { version: m.ruleSet.version, pqAllowlist: { version: m.ruleSet.pqAllowlist?.version } } : undefined,
      producer: m.producer,
      capture: m.capture,
      tiers: m.tiers,
      verdict: m.verdict,
    },
    resources,
    certs: data.certs ?? [],
    steps: [],
    events: [],
    pointerTrace: [],
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [input, output] = process.argv.slice(2);
  if (!input) {
    console.error('Usage: node scripts/make-fixture.mjs <exported-recording.json> [output.json]');
    process.exit(2);
  }
  const data = JSON.parse(readFileSync(input, 'utf8'));
  const fixture = redactRecordingFile(data);
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const target = resolve(output ?? `${root}/test/fixtures/${fixture.fixture.name}.json`);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, `${JSON.stringify(fixture, null, 1)}\n`);
  const hosts = new Set(fixture.resources.map((r) => r.endpoint).filter(Boolean));
  console.log(`Wrote ${target}`);
  console.log(`${fixture.resources.length} requests, ${hosts.size} endpoints, ${fixture.certs.length} certificates.`);
  console.log('Read the file once before you commit it: the script removes what it recognises, not everything a site can put in a path.');
}
