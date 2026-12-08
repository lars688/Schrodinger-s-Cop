// Owner and fix options (improvement brief, work package 7).
//
// Who can act on a weak endpoint, and what they can do, from a fixed catalogue. Everything
// here reads fields the inventory already has (party, organisation, roles, state, SRI) and
// adds fields of its own after the colours are set. It never changes a colour.

import { CERT_FLAG, caKeyText } from './agility.js';
import { POLICY_PACK } from './crypto-policy.js';
import { unprotectedRuleOf } from './verdict.js';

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
  SERVE_HTTPS: 'serve-https',
  USE_HTTPS: 'use-https',
  FIX_CERTIFICATE: 'fix-certificate',
  ASK_VENDOR_FIX_CERTIFICATE: 'ask-vendor-fix-certificate',
  ENABLE_HYBRID_KEX: 'enable-hybrid-kex',
  FIX_EDGE_CONFIG: 'fix-edge-config',
  PIN_SRI: 'pin-sri',
  SELF_HOST: 'self-host',
  ROUTE_FIRST_PARTY: 'route-first-party',
  REDUCE_PAYLOAD: 'reduce-payload',
  ASK_VENDOR: 'ask-vendor',
  REPLACE_CERTIFICATE: 'replace-certificate',
  ASK_VENDOR_CERTIFICATE: 'ask-vendor-certificate',
  REMOVE: 'remove',
});
export const FIXES = Object.freeze(Object.values(FIX));

export const FIX_TEXT = Object.freeze({
  'serve-https': 'Serve the endpoint over https, or wss for a WebSocket, and load it by that address: over http or ws nothing is encrypted today.',
  'use-https': 'Load it by an https address, or wss for a WebSocket, where the vendor offers one. Where it does not, ask the vendor for one.',
  'fix-certificate': 'Serve a certificate the browser accepts: valid today, issued for this host name, from a CA the browser trusts, with its full chain.',
  'ask-vendor-fix-certificate': 'Ask the vendor to serve a certificate the browser accepts: valid today, issued for this host name, from a CA the browser trusts, with its full chain.',
  'enable-hybrid-kex': `Enable hybrid key exchange (${PREFERRED_GROUP}) on the endpoint or its CDN.`,
  'fix-edge-config': 'Make the edge configuration consistent: some handshakes of this endpoint got PQ key exchange and some did not.',
  'pin-sri': 'Pin the script or stylesheet with Subresource Integrity, where the vendor publishes versioned files.',
  'self-host': 'Host the file on a first-party endpoint that offers hybrid key exchange.',
  'route-first-party': 'Route the data through a first-party endpoint that offers hybrid key exchange.',
  'reduce-payload': 'Reduce what is sent to this endpoint.',
  'ask-vendor': `Ask the vendor to enable hybrid key exchange (${PREFERRED_GROUP}).`,
  'replace-certificate': 'Replace the certificate with one from a CA chain without a CA key that has a block date, and check that your CA issues from such a chain by default before the next renewal.',
  'ask-vendor-certificate': 'Ask the vendor to serve a certificate from a CA chain without a CA key that has a block date.',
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

/**
 * An endpoint whose certificate has to be replaced: it was issued under a CA key that a
 * browser plans to block (the CA key reading of the certificate lens). This is about the
 * certificate, not the key exchange, so it can be true of a green endpoint.
 */
export function needsCertificate(ep) {
  return (ep.certFlags ?? []).includes(CERT_FLAG.CA_KEY);
}

/**
 * What to do first about a red endpoint that is unprotected today: the option for its
 * reason, by owner. Null for every other endpoint.
 */
function unprotectedFix(ep) {
  const rule = unprotectedRuleOf(ep);
  if (!rule) return null;
  const firstParty = ownerTypeOf(ep) === OWNER_TYPE.FIRST_PARTY;
  if (rule === 'R-CLEARTEXT') return firstParty ? FIX.SERVE_HTTPS : FIX.USE_HTTPS;
  return firstParty ? FIX.FIX_CERTIFICATE : FIX.ASK_VENDOR_FIX_CERTIFICATE;
}

/**
 * What to do about a red or inconsistent endpoint. One that is unprotected today gets the
 * option for its reason first: without encryption, or with a certificate the browser does
 * not accept, there is no key exchange to improve yet.
 */
function weaknessFixes(ep) {
  const first = unprotectedFix(ep);
  return first ? [first, ...keyExchangeFixes(ep)] : keyExchangeFixes(ep);
}

/** What to do about the key exchange of a red or inconsistent endpoint. */
function keyExchangeFixes(ep) {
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

/**
 * Fix options of one endpoint, from the catalogue. Empty for an endpoint that needs none.
 * The option for an endpoint that is unprotected today comes first. The option for a
 * certificate under a CA key with a block date comes after the key exchange options and
 * before “remove”.
 */
export function fixOptionsOf(ep) {
  const out = weaknessFixes(ep);
  if (needsCertificate(ep)) {
    const fix = ownerTypeOf(ep) === OWNER_TYPE.FIRST_PARTY ? FIX.REPLACE_CERTIFICATE : FIX.ASK_VENDOR_CERTIFICATE;
    const last = out.indexOf(FIX.REMOVE);
    if (last < 0) out.push(fix); else out.splice(last, 0, fix);
  }
  return out;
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
 * The vendor ask list: third-party endpoints a vendor has to act on, grouped by
 * organisation. Those are the weak ones (red or inconsistent) and, unless `certificates`
 * is false, the ones whose certificate was issued under a CA key a browser plans to block.
 * Hostnames, roles, rule IDs, findings, flags and counts only: no address path, no query,
 * no payload.
 * @param {object} inventory
 * @param {{certificates?: boolean}} [options]
 */
export function vendorAskList(inventory, { certificates = true } = {}) {
  const groups = new Map();
  for (const ep of inventory.endpoints) {
    const certificate = certificates && needsCertificate(ep);
    if ((!needsFix(ep) && !certificate) || ownerTypeOf(ep) === OWNER_TYPE.FIRST_PARTY) continue;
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
      fixes: certificates ? fixOptionsOf(ep) : weaknessFixes(ep),
      certFlags: certificate ? [CERT_FLAG.CA_KEY] : [],
      caKey: certificate ? caKeyText(ep.agility?.caKey) : '',
      // The rule that makes a red endpoint unprotected today, or empty: no encryption, or a certificate problem.
      unprotected: unprotectedRuleOf(ep) ?? '',
    });
  }
  return [...groups.values()]
    .map((g) => ({ ...g, requests: g.endpoints.reduce((n, e) => n + e.requests, 0) }))
    .sort((a, b) => (a.ownerType === OWNER_TYPE.UNATTRIBUTED) - (b.ownerType === OWNER_TYPE.UNATTRIBUTED) || b.endpoints.length - a.endpoints.length || a.organisation.localeCompare(b.organisation));
}

export const VENDOR_ASK_HEADER = Object.freeze(['organisation', 'owner_type', 'host', 'port', 'endpoint_state', 'roles', 'rule_ids', 'findings', 'request_count', 'fix_options', 'notice', 'cert_flags', 'ca_key', 'unprotected_now']);

/** Rows of the vendor ask list export. Columns added later come last, so the columns before them keep their place. */
export function vendorAskRows(inventory, notice) {
  return vendorAskList(inventory).flatMap((g) => g.endpoints.map((e) => [
    g.organisation, g.ownerType, e.host, e.port, e.state, e.roles, e.ruleIds.join(' '), e.findings.join(' '), e.requests, e.fixes.join(' '), notice, e.certFlags.join(' '), e.caKey, e.unprotected,
  ]));
}

/**
 * What the history keeps per recording for the view by organisation: per organisation the
 * hosts and roles of its weak endpoints, weak in their key exchange. Stored in the metadata
 * when a recording stops.
 */
export function organisationSummaryOf(inventory) {
  return vendorAskList(inventory, { certificates: false }).map((g) => ({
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
