// Owner and fix options (improvement brief, work package 7).
//
// Who can act on a weak endpoint, and what they can do, from a fixed catalogue. Everything
// here reads fields the inventory already has (party, organisation, roles, state, SRI) and
// adds fields of its own after the colours are set. It never changes a colour.

import { POLICY_PACK } from './crypto-policy.js';

// The group the advice names comes from the policy pack (WP10), with its basis there.
const PREFERRED_GROUP = POLICY_PACK.advice.preferredGroup;

export const OWNER_TYPE = Object.freeze({ FIRST_PARTY: 'first-party', VENDOR: 'vendor', UNATTRIBUTED: 'unattributed' });
export const OWNER_TYPES = Object.freeze(Object.values(OWNER_TYPE));

export const OWNER_TYPE_LABEL = Object.freeze({
  'first-party': 'First party',
  'vendor': 'Vendor',
  'unattributed': 'Unattributed third party',
});

/** The fixed catalogue of fix options (brief, WP7). The order is the order shown. */
export const FIX = Object.freeze({
  ENABLE_HYBRID_KEX: 'enable-hybrid-kex',
  FIX_EDGE_CONFIG: 'fix-edge-config',
  PIN_SRI: 'pin-sri',
  SELF_HOST: 'self-host',
  ROUTE_FIRST_PARTY: 'route-first-party',
  REDUCE_PAYLOAD: 'reduce-payload',
  ASK_VENDOR: 'ask-vendor',
  REMOVE: 'remove',
});
export const FIXES = Object.freeze(Object.values(FIX));

export const FIX_TEXT = Object.freeze({
  'enable-hybrid-kex': `Enable hybrid key exchange (${PREFERRED_GROUP}) on the endpoint or its CDN.`,
  'fix-edge-config': 'Make the edge configuration consistent: some handshakes of this endpoint got PQ key exchange and some did not.',
  'pin-sri': 'Pin the script or stylesheet with Subresource Integrity, where the vendor publishes versioned files.',
  'self-host': 'Host the file on a first-party endpoint that offers hybrid key exchange.',
  'route-first-party': 'Route the data through a first-party endpoint that offers hybrid key exchange.',
  'reduce-payload': 'Reduce what is sent to this endpoint.',
  'ask-vendor': `Ask the vendor to enable hybrid key exchange (${PREFERRED_GROUP}).`,
  'remove': 'Remove the dependency.',
});

/** First party, vendor with a known organisation, or unattributed. */
export function ownerTypeOf(ep) {
  if (ep.party === 'first') return OWNER_TYPE.FIRST_PARTY;
  if (ep.organisation && ep.organisation !== 'unattributed') return OWNER_TYPE.VENDOR;
  return OWNER_TYPE.UNATTRIBUTED;
}

/** An endpoint that needs a fix: red, or inconsistent across its handshakes. */
export function needsFix(ep) {
  return ep.verdict === 'red' || ep.state === 'inconsistent';
}

/** Fix options of one endpoint, from the catalogue. Empty for an endpoint that needs none. */
export function fixOptionsOf(ep) {
  if (!needsFix(ep)) return [];
  if (ownerTypeOf(ep) === OWNER_TYPE.FIRST_PARTY) {
    return ep.state === 'inconsistent' ? [FIX.FIX_EDGE_CONFIG, FIX.ENABLE_HYBRID_KEX] : [FIX.ENABLE_HYBRID_KEX];
  }
  const roles = ep.pageRoles ?? [];
  const out = [];
  if (roles.includes('executes')) {
    // Pinning helps only where something is left to pin.
    if (ep.sri?.status !== 'all' && ep.sri?.status !== 'n/a') out.push(FIX.PIN_SRI);
    out.push(FIX.SELF_HOST);
  }
  if (roles.includes('receives-data')) out.push(FIX.ROUTE_FIRST_PARTY, FIX.REDUCE_PAYLOAD, FIX.ASK_VENDOR);
  if (!roles.includes('executes') && !roles.includes('receives-data')) out.push(FIX.ASK_VENDOR);
  out.push(FIX.REMOVE);
  return [...new Set(out)];
}

/** Adds `owner` and `fixes` to every endpoint and finding, and counts by owner type. */
export function applyOwnership(inventory) {
  const byKey = new Map();
  for (const ep of inventory.endpoints) {
    ep.owner = { type: ownerTypeOf(ep), organisation: ep.party === 'first' ? null : (ep.organisation && ep.organisation !== 'unattributed' ? ep.organisation : null) };
    ep.fixes = fixOptionsOf(ep);
    byKey.set(ep.key, ep);
  }
  for (const f of inventory.findings ?? []) {
    const ep = byKey.get(f.endpoint);
    f.owner = ep?.owner ?? null;
    f.fixes = ep?.fixes?.length ? ep.fixes : [FIX.REMOVE];
  }
  const counts = Object.fromEntries(OWNER_TYPES.map((t) => [t, 0]));
  for (const ep of inventory.endpoints) if (needsFix(ep)) counts[ep.owner.type] += 1;
  inventory.counts.owners = counts;
  return inventory;
}

const roleList = (ep) => (ep.pageRoles ? ep.pageRoles.join(' ') : 'not recorded');

/**
 * The vendor ask list: weak third-party endpoints grouped by organisation. Hostnames, roles,
 * rule IDs, findings and counts only: no address path, no query, no payload.
 */
export function vendorAskList(inventory) {
  const groups = new Map();
  for (const ep of inventory.endpoints) {
    if (!needsFix(ep) || ownerTypeOf(ep) === OWNER_TYPE.FIRST_PARTY) continue;
    const name = ownerTypeOf(ep) === OWNER_TYPE.VENDOR ? ep.organisation : 'Unattributed';
    if (!groups.has(name)) groups.set(name, { organisation: name, ownerType: ownerTypeOf(ep), endpoints: [] });
    groups.get(name).endpoints.push({
      host: ep.host,
      port: ep.port,
      state: ep.state,
      roles: roleList(ep),
      ruleIds: [...ep.ruleIds],
      findings: [...(ep.findings ?? [])],
      requests: ep.requestCount,
      fixes: fixOptionsOf(ep),
    });
  }
  return [...groups.values()]
    .map((g) => ({ ...g, requests: g.endpoints.reduce((n, e) => n + e.requests, 0) }))
    .sort((a, b) => (a.ownerType === OWNER_TYPE.UNATTRIBUTED) - (b.ownerType === OWNER_TYPE.UNATTRIBUTED) || b.endpoints.length - a.endpoints.length || a.organisation.localeCompare(b.organisation));
}

export const VENDOR_ASK_HEADER = Object.freeze(['organisation', 'owner_type', 'host', 'port', 'endpoint_state', 'roles', 'rule_ids', 'findings', 'request_count', 'fix_options', 'notice']);

/** Rows of the vendor ask list export. */
export function vendorAskRows(inventory, notice) {
  return vendorAskList(inventory).flatMap((g) => g.endpoints.map((e) => [
    g.organisation, g.ownerType, e.host, e.port, e.state, e.roles, e.ruleIds.join(' '), e.findings.join(' '), e.requests, e.fixes.join(' '), notice,
  ]));
}

/**
 * What the history keeps per recording for the view by organisation: per organisation the
 * hosts and roles of its weak endpoints. Stored in the metadata when a recording stops.
 */
export function organisationSummaryOf(inventory) {
  return vendorAskList(inventory).map((g) => ({
    organisation: g.organisation,
    ownerType: g.ownerType,
    hosts: g.endpoints.map((e) => e.host),
    roles: [...new Set(g.endpoints.flatMap((e) => (e.roles === 'not recorded' ? [] : e.roles.split(' '))))].sort(),
  }));
}

/**
 * The history by organisation over many recordings: sites affected, endpoints and roles.
 * A recording stopped before this existed has no summary and is counted as not recorded.
 */
export function organisationHistory(metas) {
  const orgs = new Map();
  let notRecorded = 0;
  for (const m of metas) {
    if (m.status === 'recording') continue;
    if (!Array.isArray(m.organisations)) { notRecorded += 1; continue; }
    for (const o of m.organisations) {
      if (!orgs.has(o.organisation)) orgs.set(o.organisation, { organisation: o.organisation, ownerType: o.ownerType, sites: new Set(), hosts: new Set(), roles: new Set(), recordings: 0 });
      const entry = orgs.get(o.organisation);
      entry.recordings += 1;
      if (m.targetDomain) entry.sites.add(m.targetDomain);
      for (const host of o.hosts ?? []) entry.hosts.add(host);
      for (const role of o.roles ?? []) entry.roles.add(role);
    }
  }
  const rows = [...orgs.values()].map((e) => ({ organisation: e.organisation, ownerType: e.ownerType, sites: [...e.sites].sort(), hosts: [...e.hosts].sort(), roles: [...e.roles].sort(), recordings: e.recordings }))
    .sort((a, b) => b.sites.length - a.sites.length || b.hosts.length - a.hosts.length || a.organisation.localeCompare(b.organisation));
  return { rows, notRecorded };
}
