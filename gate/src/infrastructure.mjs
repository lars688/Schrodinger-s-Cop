// CNAME check (work package 8): a host that is first party by name can be third party
// by infrastructure. The runner asks the system resolver, or the one named with
// --dns-server, for the CNAME chain of each first-party host name of the run, and names
// the organisation behind a target that lies outside the site.
//
// This lives in the runner only (decision D5). The extension resolves no names: that
// would need DNS over HTTPS, a host permission and a looser content security policy.
// Only host names are kept: no address, no other record type.

import dns from 'node:dns';
import core from './core.mjs';

const { CATALOGUE, isIpAddress, matchHost, registrableDomain } = core;

/** Longest CNAME chain followed; a longer one is cut and said to be cut. */
export const MAX_CHAIN = 8;
const LOOKUP_TIMEOUT_MS = 2000;

/**
 * A resolver for the check.
 * @param {{server?: string}} [options] `host:port` of a resolver to ask instead of the system's
 * @returns {{resolveCname: (host: string) => Promise<string[]>}}
 */
export function createResolver({ server } = {}) {
  const resolver = new dns.promises.Resolver({ timeout: LOOKUP_TIMEOUT_MS, tries: 1 });
  if (server) resolver.setServers([server]);
  return resolver;
}

/**
 * The CNAME chain of one host: the names it points to, in order. Empty when it has no
 * CNAME record.
 * @returns {Promise<{chain: string[], error: string|null, cut: boolean}>}
 */
export async function cnameChain(host, resolver, max = MAX_CHAIN) {
  const chain = [];
  let name = host;
  for (let i = 0; i < max; i++) {
    let targets;
    try {
      targets = await resolver.resolveCname(name);
    } catch (error) {
      // No CNAME record at this name: the chain ends here.
      if (error?.code === 'ENODATA') return { chain, error: null, cut: false };
      return { chain, error: String(error?.code ?? 'lookup failed'), cut: false };
    }
    const next = String(targets?.[0] ?? '').toLowerCase().replace(/\.$/, '');
    // A name seen before closes a loop: stop there.
    if (!next || next === host || chain.includes(next)) return { chain, error: null, cut: false };
    chain.push(next);
    name = next;
  }
  return { chain, error: null, cut: true };
}

/**
 * The organisation behind a chain that leaves the site, or null when every name in it
 * belongs to the site. The catalogue names the operator where it knows the domain;
 * otherwise the registrable domain stands for it.
 * @param {string[]} chain
 * @param {Set<string>} ownDomains registrable domains of the site
 */
export function foreignTarget(chain, ownDomains) {
  const outside = chain.filter((name) => {
    const domain = registrableDomain(name) || name;
    return !ownDomains.has(domain);
  });
  if (!outside.length) return null;
  const named = [...outside].reverse().map((name) => ({ name, match: matchHost(name, CATALOGUE) })).find((x) => x.match);
  const target = named?.name ?? outside[0];
  return { target, organisation: named?.match.vendor ?? (registrableDomain(target) || target) };
}

/**
 * Check the first-party host names of a run.
 *
 * @param {object[]} endpoints endpoints of the run's inventory
 * @param {object} options
 * @param {string} options.targetDomain
 * @param {Record<string, string>} [options.roles] role -> origin of the run, to name a host by its role
 * @param {{resolveCname: Function}} options.resolver
 * @param {Map<string, object>} [options.cache] results already known, by host
 * @returns {Promise<{checked: number, unresolved: string[], foreign: object[]}>}
 */
export async function checkInfrastructure(endpoints, { targetDomain, roles = {}, resolver, cache = new Map() }) {
  const hosts = [...new Set(endpoints.filter((e) => e.party === 'first' && e.host && !isIpAddress(e.host)).map((e) => e.host))].sort();
  const ownDomains = new Set([registrableDomain(targetDomain) || targetDomain]);
  for (const host of hosts) ownDomains.add(registrableDomain(host) || host);
  const roleOfHost = new Map();
  for (const [role, origin] of Object.entries(roles)) {
    try { if (!roleOfHost.has(new URL(origin).hostname)) roleOfHost.set(new URL(origin).hostname, role); } catch { /* not an origin */ }
  }

  const unresolved = [];
  const foreign = [];
  for (const host of hosts) {
    if (!cache.has(host)) cache.set(host, await cnameChain(host, resolver));
    const { chain, error, cut } = cache.get(host);
    if (error) { unresolved.push(host); continue; }
    const outside = foreignTarget(chain, ownDomains);
    if (!outside) continue;
    const role = roleOfHost.get(host);
    foreign.push({ id: role ? `role:${role}` : host, host, chain, cut, ...outside });
  }
  return { checked: hosts.length, unresolved, foreign };
}
