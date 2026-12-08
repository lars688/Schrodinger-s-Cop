// Inventory: rolls resources up into endpoints, connection observations and components,
// applies the roll-up and sort rules of section 7 and raises endpoint-level flags.
// Requests that another browser extension caused are kept apart from those of the site.

import { CATALOGUE } from './data/catalogue.js';
import { RULESET } from './data/ruleset.js';
import { interceptionTrust, isPublicCaIssuer, normaliseTrustedInterception, signatureScheme } from './data/tls-names.js';
import {
  CATEGORIES, ChainResolver, ExtensionResolver, TRACKER_CATEGORIES, UNATTRIBUTED,
  detectTlsTerminator, inferCategory, matchHost, matchUrl,
} from './attribution.js';
import {
  FLAG, VERDICT, VERDICT_LABEL, authenticationReading, rollupEndpoint, rollupRecording, sortRank,
} from './classify.js';
import { isWithinDomain, registrableDomain } from './psl.js';
import {
  ROLE, ROLES, ROLE_LABEL, TIER, TIERS, dataFactsOf, hasRoleFacts, higherTier, normaliseTierThresholds, requestRole, sortRoles, sriOf,
} from './roles.js';
import {
  LOCAL_SOURCE, STATE, STATE_LABEL, STATE_RULE, describeMix, emptyEndpointCounts, emptyRequestCounts, endpointStateOf,
  evidenceQualityOf, isClassicalKeyExchange, keyExchangeMix, requestState, stateColour, stateRank,
} from './state.js';
import { byString, endpointOf, matchesHostPattern, schemeOf } from './util.js';
import { CHAIN_FINDINGS, UNPROTECTED_LABEL, UNPROTECTED_REASON, chainFindingsOf, isUnprotectedNow, pageVerdictOf, unprotectedCounts, unprotectedRuleOf, weakRuleOf } from './verdict.js';
import { CA_KEY_STATUS, CERT_FLAG, DEFAULT_CERT_EXPIRING_DAYS, agilityCounts, caKeyText, endpointAgility, issuerKeysOf } from './agility.js';
import { CERT_CAPS_VERSION } from './data/cert-caps.js';
import { FIX_TEXT, OWNER_TYPE_LABEL, applyOwnership } from './ownership.js';
import { applyCspLens } from './csp/lens.js';
import { outcomeOf } from './outcome.js';
import {
  DEFAULT_POLICY_PROFILE, DEFAULT_PROJECTION_DATE, POLICY_KINDS, activePolicyPack, derivedAllowlist, evaluateHandshake, longDate, normaliseProjectionDate,
  policyProfile, profileLabel, worstStatus,
} from './crypto-policy.js';

const COMPONENT_TYPES = new Set(['Document', 'Script']);

function partyOf(host, targetDomain) {
  return isWithinDomain(host, targetDomain) ? 'first' : 'third';
}

function connectionKey(r) {
  if (!r.tls) return `${r.remoteIp ?? ''}|${r.httpProtocol ?? ''}|cleartext`;
  const t = r.tls;
  return `${r.remoteIp ?? ''}|${r.httpProtocol ?? ''}|${t.protocol}|${t.group}|${t.cipher}|${t.sigScheme ?? ''}|${t.ech ? 1 : 0}|${r.certKey ?? ''}`;
}

function hasHandshake(r) {
  return Boolean(r.tls) && !r.fromServiceWorker && !r.fromDiskCache && !r.fromMemoryCache && !r.fromPrefetchCache;
}

function mostCommon(counts) {
  return [...counts.entries()].sort((a, b) => b[1] - a[1] || byString(a[0], b[0])).map(([k]) => k);
}

function count(n, one) {
  return `${n} ${one}${n === 1 ? '' : 's'}`;
}

/** What the browser said about a request that failed, as one short text. */
function failureText(failure) {
  return [failure.errorText, failure.blockedReason && `blocked: ${failure.blockedReason}`, failure.corsError && `CORS: ${failure.corsError}`].filter(Boolean).join(', ');
}

/**
 * Build the inventory of one recording.
 *
 * @param {object} input
 * @param {string} input.targetDomain
 * @param {Iterable<object>} input.resources
 * @param {Iterable<object>|Map<string, object>} [input.certs]
 * @param {string[]} [input.excursionHosts]
 * @param {object} [input.ruleSet]
 * @param {object} [input.catalogue]
 * @param {object|null} [input.preflight]
 * @param {object|null} [input.tiers] data tier thresholds the recording was made with; the defaults when absent
 * @param {boolean} [input.integrityObserved] true when the integrity observer ran during the recording
 * @param {boolean} [input.roleFacts] false for a recording of a schema that did not capture the
 *   facts a role is decided from: its requests then show no role, whatever the records hold
 * @returns {object} inventory without user labels; see applyLabels
 */
export function buildInventory(input) {
  const targetDomain = String(input.targetDomain ?? '').toLowerCase();
  const thresholds = normaliseTierThresholds(input.tiers);
  // The interception products and issuers the user trusts (Settings › Advanced).
  const trust = normaliseTrustedInterception(input.trustedInterception);
  const integrityObserved = input.integrityObserved === true;
  // The schema a recording was made with decides what it can show.
  const hasFacts = input.roleFacts === false ? () => false : hasRoleFacts;
  const catalogue = input.catalogue ?? CATALOGUE;
  const ruleSet = input.ruleSet ?? RULESET;
  const excursionHosts = input.excursionHosts ?? [];
  const certs = input.certs instanceof Map ? input.certs : new Map([...(input.certs ?? [])].map((c) => [c.key, c]));

  const byId = new Map();
  for (const r of input.resources) byId.set(r.id, r);
  const chains = new ChainResolver(byId);
  const extensionOf = new ExtensionResolver(byId);

  const endpointMap = new Map();
  /** Extension ID → the endpoints its requests reached. */
  const extensionMaps = new Map();
  const componentMap = new Map();
  const resourceInfo = {};
  let siteRequests = 0;

  const componentFor = (url, sourceResource) => {
    if (!url) return null;
    let component = componentMap.get(url);
    if (!component) {
      const endpoint = endpointOf(url);
      const match = matchUrl(url, catalogue);
      const party = endpoint ? partyOf(endpoint.host, targetDomain) : 'third';
      component = {
        key: url,
        url,
        type: sourceResource?.type ?? 'Script',
        host: endpoint?.host ?? '',
        party,
        product: match?.product ?? null,
        vendor: match?.vendor ?? null,
        category: match?.category ?? (party === 'first' ? 'first-party' : 'unknown'),
        catalogueId: match?.id ?? null,
        attributed: Boolean(match) || party === 'first',
        parent: null,
        depth: 0,
        requestCount: 0,
        endpoints: [],
      };
      componentMap.set(url, component);
    }
    if (sourceResource) {
      const info = chains.info(sourceResource.id);
      component.type = sourceResource.type;
      component.depth = info.depth;
      component.parent = info.componentUrl || null;
    }
    return component;
  };

  /** Add one request to its endpoint in `map`. */
  const accumulate = (map, r, info, initiating) => {
    let ep = map.get(r.endpoint);
    if (!ep) {
      ep = {
        key: r.endpoint,
        scheme: r.scheme,
        host: r.host,
        port: r.port,
        party: partyOf(r.host, targetDomain),
        site: registrableDomain(r.host),
        excursion: excursionHosts.some((p) => matchesHostPattern(r.host, p)),
        resources: [],
        connections: new Map(),
        componentCounts: new Map(),
        ruleCounts: new Map(),
        reasonCounts: new Map(),
        failureCounts: new Map(),
        flags: new Set(),
        certKeys: new Set(),
        sens: { cookies: false, auth: false, body: false },
        minDepth: Infinity,
        maxDepth: 0,
        firstSeen: r.t,
        lastSeen: r.t,
      };
      map.set(r.endpoint, ep);
    }
    ep.resources.push(r);
    ep.firstSeen = Math.min(ep.firstSeen, r.t);
    ep.lastSeen = Math.max(ep.lastSeen, r.t);
    ep.minDepth = Math.min(ep.minDepth, info.depth);
    ep.maxDepth = Math.max(ep.maxDepth, info.depth);
    ep.ruleCounts.set(r.ruleId, (ep.ruleCounts.get(r.ruleId) ?? 0) + 1);
    if (r.evidenceReason) ep.reasonCounts.set(r.evidenceReason, (ep.reasonCounts.get(r.evidenceReason) ?? 0) + 1);
    if (r.failure && r.verdict === VERDICT.UNKNOWN) {
      const what = failureText(r.failure);
      if (what) ep.failureCounts.set(what, (ep.failureCounts.get(what) ?? 0) + 1);
    }
    for (const f of r.flags ?? []) ep.flags.add(f);
    if (r.sens?.cookies) ep.sens.cookies = true;
    if (r.sens?.auth) ep.sens.auth = true;
    if (r.sens?.body) ep.sens.body = true;
    if (r.certKey) ep.certKeys.add(r.certKey);
    if (initiating) {
      ep.componentCounts.set(initiating.key, (ep.componentCounts.get(initiating.key) ?? 0) + 1);
      if (!initiating.endpoints.includes(r.endpoint)) initiating.endpoints.push(r.endpoint);
    }

    if (hasHandshake(r) || r.scheme === 'http' || r.scheme === 'ws') {
      const key = connectionKey(r);
      let conn = ep.connections.get(key);
      if (!conn) {
        const scheme = r.tls ? signatureScheme(r.tls.sigScheme) : null;
        conn = {
          key,
          remoteIp: r.remoteIp,
          httpProtocol: r.httpProtocol,
          tlsProtocol: r.tls?.protocol ?? null,
          keyExchange: r.tls?.keyExchange ?? null,
          group: r.tls?.group ?? null,
          cipher: r.tls?.cipher ?? null,
          mac: r.tls?.mac ?? null,
          sigScheme: r.tls?.sigScheme ?? null,
          sigSchemeName: scheme?.name ?? null,
          ech: r.tls ? Boolean(r.tls.ech) : null,
          certKey: r.certKey ?? null,
          authReading: r.tls ? authenticationReading(r.tls, r.certKey ? certs.get(r.certKey) : null) : 'unknown',
          verdicts: [],
          ruleCounts: new Map(),
          count: 0,
          connectionIds: new Set(),
          firstSeen: r.t,
          lastSeen: r.t,
        };
        ep.connections.set(key, conn);
      }
      conn.count += 1;
      conn.verdicts.push(r.verdict);
      conn.ruleCounts.set(r.ruleId, (conn.ruleCounts.get(r.ruleId) ?? 0) + 1);
      if (r.connectionId !== null && r.connectionId !== undefined) conn.connectionIds.add(r.connectionId);
      conn.firstSeen = Math.min(conn.firstSeen, r.t);
      conn.lastSeen = Math.max(conn.lastSeen, r.t);
    }
  };

  for (const r of byId.values()) {
    const info = chains.info(r.id);

    const extension = extensionOf.of(r.id);
    if (extension) {
      // Another extension's request, not the site's: no component, no place in the counts.
      resourceInfo[r.id] = { d: info.depth, c: null, x: extension };
      let map = extensionMaps.get(extension);
      if (!map) extensionMaps.set(extension, map = new Map());
      if (r.verdict !== VERDICT.EXCLUDED && r.endpoint) accumulate(map, r, info, null);
      continue;
    }

    siteRequests += 1;
    resourceInfo[r.id] = { d: info.depth, c: info.componentUrl || null };

    // Every script and frame document is a component, whether or not it called anything yet.
    if (COMPONENT_TYPES.has(r.type) && r.initiator?.link !== 'navigation' && r.verdict !== VERDICT.EXCLUDED && r.url) {
      componentFor(r.url, r);
    }
    let initiating = null;
    if (info.componentUrl) {
      initiating = componentFor(info.componentUrl, info.component ? byId.get(info.component) : null);
      initiating.requestCount += 1;
    }

    if (r.verdict === VERDICT.EXCLUDED || !r.endpoint) continue;
    accumulate(endpointMap, r, info, initiating);
  }

  // ---- TLS interception (CLS-06, R-INTERCEPTED) ------------------------------
  // Decided before the endpoints are finished, because it changes how their evidence
  // is read. Certificates from an interception product, or from one private issuer
  // across unrelated sites (a proxy, probably), mean the browser's handshake was with
  // that product, not with the endpoint.
  //   - A product or issuer the user trusts: its endpoints are judged by that handshake,
  //     like any other connection. The flag and the interception note stay.
  //   - Anything else: its requests are Intercepted, shown in yellow, to investigate.

  const warnings = [];
  const byIssuer = new Map();
  for (const ep of endpointMap.values()) {
    for (const key of ep.certKeys) {
      const cert = certs.get(key);
      if (!cert?.issuer) continue;
      let group = byIssuer.get(cert.issuer);
      if (!group) {
        group = { issuer: cert.issuer, sites: new Set(), endpoints: new Set(), certKeys: new Set(), ctCompliant: false };
        byIssuer.set(cert.issuer, group);
      }
      group.sites.add(ep.site);
      group.endpoints.add(ep.key);
      group.certKeys.add(key);
      if (cert.ct === 'compliant') group.ctCompliant = true;
    }
  }
  /** Certificate key → the untrusted interception behind it: these requests are Intercepted. */
  const interceptedCerts = new Map();
  /** Certificate key → any interception behind it, trusted or not. */
  const interceptionOf = new Map();
  /** Keys of the endpoints that carry the interception flag. */
  const flaggedEndpoints = new Set();
  let trustedInterceptionRequests = 0;
  for (const group of byIssuer.values()) {
    const { product, trusted, by } = interceptionTrust(group.issuer, trust);
    const privateAcrossSites = !isPublicCaIssuer(group.issuer) && !group.ctCompliant && group.sites.size >= 3;
    if (!product && !privateAcrossSites) continue;
    const entry = { issuer: group.issuer, product, trusted };
    for (const key of group.certKeys) {
      interceptionOf.set(key, entry);
      if (!trusted) interceptedCerts.set(key, entry);
    }
    for (const key of group.endpoints) flaggedEndpoints.add(key);
    const named = product ? `“${group.issuer}” (${product})` : `“${group.issuer}”`;
    let message;
    if (trusted) {
      message = `Certificates issued by ${named} were seen. ${by === 'issuer' ? 'This issuer' : product} is on your list of trusted interception products, so those endpoints are judged by the handshake the browser made with it. What it negotiated with each endpoint is not seen. Certificate details are not valid behind interception.`;
    } else if (product) {
      message = `Certificates issued by ${named} were seen. A product on this device or network terminates TLS, and ${product} is not on your list of trusted interception products. Those endpoints are shown as Intercepted in yellow: find out why it intercepts. If it is expected, add it under Settings › Advanced; to judge the endpoints themselves, record again with HTTPS scanning switched off in that product, or from a device without it.`;
    } else {
      message = `One private issuer, ${named}, signed certificates for ${group.sites.size} unrelated sites. A proxy probably terminates TLS, so the handshakes describe the proxy, not the endpoints. Those endpoints are shown as Intercepted in yellow: find out what the issuer is. If it is your organisation's or a test certificate authority, add it to the trusted issuers under Settings › Advanced.`;
    }
    warnings.push({
      code: FLAG.INTERCEPTION,
      issuer: group.issuer,
      product,
      trusted,
      state: trusted ? null : STATE.INTERCEPTED,
      sites: [...group.sites].sort(),
      endpoints: [...group.endpoints].sort(),
      message,
    });
  }

  // ---- request states: every request of the site in exactly one bucket --------

  const requestCounts = emptyRequestCounts();
  const unknownReasons = {};
  const notObserved = { [LOCAL_SOURCE.CACHE]: 0, [LOCAL_SOURCE.SERVICE_WORKER]: 0, [LOCAL_SOURCE.PREFETCH]: 0 };
  /** Requests to an endpoint that lack the facts a role is decided from (an earlier schema). */
  let withoutRole = 0;
  for (const r of byId.values()) {
    const info = resourceInfo[r.id];
    if (!info || info.x) continue;
    const s = requestState(r, interceptedCerts);
    info.s = s.state;
    // A trusted product still means the handshake was not with the endpoint. An issuer the
    // user listed that is no known product is their own CA (a company or test CA): no degradation.
    if (r.certKey && interceptionOf.get(r.certKey)?.trusted && interceptionOf.get(r.certKey).product) trustedInterceptionRequests += 1;
    // Roles (section 3.2). An address that is not a network request reaches no endpoint and has none.
    if (r.verdict !== VERDICT.EXCLUDED && r.endpoint) {
      if (hasFacts(r)) {
        const role = requestRole(r, partyOf(r.host, targetDomain), thresholds);
        info.r = role.roles;
        info.t = role.tier;
      } else {
        withoutRole += 1;
      }
    }
    requestCounts[s.state] += 1;
    requestCounts.total += 1;
    if (s.state === STATE.UNKNOWN) unknownReasons[s.reason] = (unknownReasons[s.reason] ?? 0) + 1;
    if (s.state === STATE.NOT_OBSERVED) notObserved[s.reason] = (notObserved[s.reason] ?? 0) + 1;
  }

  // ---- finish endpoints ------------------------------------------------------

  const finish = (ep) => {
    const stateCounts = emptyEndpointCounts();
    const stateRuleCounts = new Map();
    let classicalKex = 0;
    let interception = null;
    const redRules = [];
    for (const r of ep.resources) {
      const s = requestState(r, interceptedCerts);
      stateCounts[s.state] += 1;
      if (s.state === STATE.RED) redRules.push(s.ruleId);
      stateRuleCounts.set(s.ruleId, (stateRuleCounts.get(s.ruleId) ?? 0) + 1);
      if (s.state === STATE.RED && isClassicalKeyExchange(r)) classicalKex += 1;
      if (!interception && r.certKey && interceptionOf.has(r.certKey)) interception = interceptionOf.get(r.certKey);
    }
    const state = endpointStateOf(stateCounts, classicalKex);
    // The colour follows from the state: red for Red and Inconsistent, green for Green,
    // unknown for everything that could not be judged.
    const verdict = stateColour(state);
    const verdictCounts = {
      red: stateCounts[STATE.RED],
      green: stateCounts[STATE.GREEN],
      unknown: stateCounts[STATE.UNKNOWN] + stateCounts[STATE.NOT_OBSERVED] + stateCounts[STATE.INTERCEPTED],
    };
    const ruleIds = mostCommon(stateRuleCounts);
    if (state === STATE.INCONSISTENT) ruleIds.unshift(STATE_RULE.MIXED);
    if (flaggedEndpoints.has(ep.key)) ep.flags.add(FLAG.INTERCEPTION);
    const sensitive = ep.sens.cookies || ep.sens.auth || ep.sens.body;

    // Roles and data tier of the endpoint: the set of what its requests do, and the
    // highest tier any of them reached. Null when the recording did not capture the facts.
    // “Passive” says that an endpoint does nothing else, so it is a role of the endpoint
    // only when it is the only one; `roleCounts` still counts the passive requests.
    let pageRoles = null;
    let roleCounts = null;
    let dataTier = null;
    let tierCounts = null;
    // What runs code from this endpoint, and how much of it is a script with an integrity
    // attribute (work package 3). A document runs code too and cannot be pinned.
    let codePinned = null;
    if (ep.resources.length && ep.resources.every(hasFacts)) {
      const seen = new Set();
      roleCounts = Object.fromEntries(ROLES.map((role) => [role, 0]));
      tierCounts = Object.fromEntries(TIERS.map((tier) => [tier, 0]));
      codePinned = { pinned: 0, total: 0, documents: 0 };
      dataTier = TIER.NONE;
      for (const r of ep.resources) {
        const role = requestRole(r, ep.party, thresholds);
        for (const name of role.roles) {
          seen.add(name);
          roleCounts[name] += 1;
        }
        if (role.roles.includes(ROLE.EXECUTES)) {
          codePinned.total += 1;
          if (r.type === 'Document') codePinned.documents += 1;
          else if (r.type === 'Script' && r.sri === true) codePinned.pinned += 1;
        }
        tierCounts[role.tier] += 1;
        dataTier = higherTier(dataTier, role.tier);
      }
      pageRoles = sortRoles(seen);
      if (pageRoles.length > 1) pageRoles = pageRoles.filter((role) => role !== ROLE.PASSIVE);
    }
    const sri = integrityObserved ? sriOf(ep.resources) : null;

    const connections = [...ep.connections.values()].map((c) => ({
      key: c.key,
      remoteIp: c.remoteIp,
      httpProtocol: c.httpProtocol,
      tlsProtocol: c.tlsProtocol,
      keyExchange: c.keyExchange,
      group: c.group,
      cipher: c.cipher,
      mac: c.mac ?? null,
      sigScheme: c.sigScheme,
      sigSchemeName: c.sigSchemeName,
      ech: c.ech,
      certKey: c.certKey,
      authReading: c.authReading,
      verdict: rollupEndpoint(c.verdicts),
      ruleId: mostCommon(c.ruleCounts)[0] ?? null,
      intercepted: Boolean(c.certKey && interceptedCerts.has(c.certKey)),
      // Made with an interception product the user trusts: judged like any other handshake.
      trustedVia: (c.certKey && interceptionOf.get(c.certKey)?.trusted && (interceptionOf.get(c.certKey).product ?? interceptionOf.get(c.certKey).issuer)) || null,
      count: c.count,
      connectionCount: c.connectionIds.size,
      firstSeen: c.firstSeen,
      lastSeen: c.lastSeen,
    })).sort((a, b) => sortRank(a.verdict, false) - sortRank(b.verdict, false) || b.count - a.count || byString(a.key, b.key));

    const authReadings = new Set(connections.filter((c) => c.tlsProtocol).map((c) => c.authReading));
    let authReading = 'unknown';
    if (authReadings.has('classical')) authReading = 'classical';
    else if (authReadings.has('pq')) authReading = authReadings.has('unknown') ? 'unknown' : 'pq';

    let category = 'unknown';
    let categorySource = 'none';
    let organisation = UNATTRIBUTED;
    let organisationSource = 'none';
    let product = null;
    let catalogueId = null;
    if (ep.party === 'first') {
      category = 'first-party';
      categorySource = 'first-party';
      organisation = targetDomain;
      organisationSource = 'first-party';
    } else {
      const match = matchHost(ep.host, catalogue);
      if (match) {
        category = match.category;
        categorySource = 'catalogue';
        organisation = match.vendor;
        organisationSource = 'catalogue';
        product = match.product;
        catalogueId = match.id;
      } else {
        const guess = inferCategory(ep.resources);
        if (guess) {
          category = guess;
          categorySource = 'inferred';
        }
      }
    }
    if (TRACKER_CATEGORIES.has(category)) ep.flags.add(FLAG.TRACKER);

    return {
      key: ep.key,
      scheme: ep.scheme,
      host: ep.host,
      port: ep.port,
      party: ep.party,
      site: ep.site,
      excursion: ep.excursion,
      category,
      categorySource,
      organisation,
      organisationSource,
      product,
      catalogueId,
      tlsTerminator: detectTlsTerminator(ep.resources),
      verdict,
      state,
      ruleIds,
      observedRuleIds: mostCommon(ep.ruleCounts),
      flags: [...ep.flags].sort(),
      dataCarrying: verdict === VERDICT.RED && sensitive,
      sens: ep.sens,
      pageRoles,
      roleCounts,
      dataTier,
      tierCounts,
      sri,
      codePinned,
      // The rule that makes a red endpoint weak, and the findings it raises (section 3.5).
      weakRule: weakRuleOf(state, redRules),
      findings: [],
      requestCount: ep.resources.length,
      verdictCounts,
      stateCounts,
      interception,
      mix: keyExchangeMix(connections),
      evidenceReasons: Object.fromEntries(ep.reasonCounts),
      failures: mostCommon(ep.failureCounts).slice(0, 3),
      connections,
      authReading,
      certKeys: [...ep.certKeys],
      components: mostCommon(ep.componentCounts),
      minDepth: Number.isFinite(ep.minDepth) ? ep.minDepth : 0,
      maxDepth: ep.maxDepth,
      firstSeen: ep.firstSeen,
      lastSeen: ep.lastSeen,
      label: null,
      contact: null,
    };
  };

  const endpoints = [...endpointMap.values()].map(finish);

  const preflight = input.preflight ?? null;
  if (preflight && preflight.status === 'no-pq') {
    warnings.push({
      code: 'preflight-no-pq',
      message: `The preflight check did not negotiate a PQ group with ${preflight.endpoint} (got ${preflight.group || 'no group'}). Red verdicts may describe this browser or network path rather than the endpoints.`,
    });
  }
  const greenSeen = endpoints.some((e) => e.verdict === VERDICT.GREEN);
  if (preflight && preflight.status === 'no-pq' && greenSeen) {
    warnings[warnings.length - 1].message += ' At least one endpoint in this recording did negotiate a PQ group, so the path can carry it.';
  }

  // ---- traffic of other browser extensions -----------------------------------
  // It says something about this browser, nothing about the site, so it never
  // reaches the verdict, the endpoint list or an export. The user is told instead.

  const extensions = [];
  for (const [id, map] of extensionMaps) {
    if (!map.size) continue;
    const list = sortEndpoints([...map.values()].map(finish));
    extensions.push({
      id,
      verdict: rollupEndpoint(list.map((e) => e.verdict)),
      dataCarrying: list.some((e) => e.dataCarrying),
      requestCount: list.reduce((n, e) => n + e.requestCount, 0),
      endpoints: list,
    });
  }
  extensions.sort((a, b) => sortRank(a.verdict, a.dataCarrying) - sortRank(b.verdict, b.dataCarrying) || b.requestCount - a.requestCount || byString(a.id, b.id));
  const extensionCounts = {
    count: extensions.length,
    requests: extensions.reduce((n, x) => n + x.requestCount, 0),
    endpoints: extensions.reduce((n, x) => n + x.endpoints.length, 0),
    red: extensions.filter((x) => x.verdict === VERDICT.RED).length,
  };
  if (extensions.length) {
    warnings.push({
      code: 'extension-traffic',
      extensions: extensions.map((x) => x.id),
      message: `${count(extensions.length, 'other browser extension')} sent ${count(extensionCounts.requests, 'request')} to ${count(extensionCounts.endpoints, 'endpoint')} from this page. That traffic is not part of ${targetDomain || 'the site'}: it is left out of the verdict, the endpoint list and the exports, and it is listed under “Traffic from other extensions”.`,
    });
    const red = extensions.filter((x) => x.verdict === VERDICT.RED);
    if (red.length) {
      const hosts = [...new Set(red.flatMap((x) => x.endpoints.filter((e) => e.verdict === VERDICT.RED).map((e) => e.host)))];
      const shown = `${hosts.slice(0, 4).join(', ')}${hosts.length > 4 ? ` and ${hosts.length - 4} more` : ''}`;
      const carried = red.some((x) => x.dataCarrying) ? ', and sent cookies, credentials or a request body over them' : '';
      warnings.push({
        code: 'extension-traffic-red',
        severity: 'risk',
        scope: 'browser', // about this browser, not about the site: shown in the panel, kept out of exports
        extensions: red.map((x) => x.id),
        hosts,
        message: `Risk: ${red.length === 1 ? 'an extension in this browser' : `${red.length} extensions in this browser`} made connections without PQ key exchange (${shown})${carried}. This traffic comes from your browser, not from ${targetDomain || 'the site'}. Remove the extension, or ask your IT department to find out why this traffic exists.`,
      });
    }
  }

  sortEndpoints(endpoints);

  const components = [...componentMap.values()].sort((a, b) => b.requestCount - a.requestCount || byString(a.key, b.key));
  const counts = summarise(endpoints, requestCounts);
  counts.unknownReasons = unknownReasons;
  counts.notObserved = notObserved;
  counts.extensions = extensionCounts;
  // Endpoints by the role that ranks first among their roles, so that each endpoint is
  // counted once and the numbers add up; the same for the red ones, and endpoints by
  // their highest data tier. `notRecorded` are endpoints of a recording without the facts.
  const emptyRoles = () => ({ ...Object.fromEntries(ROLES.map((role) => [role, 0])), notRecorded: 0, total: 0 });
  const roleCounts = emptyRoles();
  const redRoleCounts = emptyRoles();
  const tierCounts = Object.fromEntries(TIERS.map((tier) => [tier, 0]));
  for (const e of endpoints) {
    const first = e.pageRoles?.[0] ?? 'notRecorded';
    roleCounts[first] += 1;
    roleCounts.total += 1;
    if (e.verdict === VERDICT.RED) {
      redRoleCounts[first] += 1;
      redRoleCounts.total += 1;
    }
    if (e.dataTier) tierCounts[e.dataTier] += 1;
  }
  counts.roles = { recorded: withoutRole === 0, ...roleCounts };
  counts.redRoles = redRoleCounts;
  counts.dataTiers = tierCounts;
  if (requestCounts.total !== siteRequests) throw new Error('Request accounting does not add up.');

  // Page verdict and findings (sections 3.4 and 3.5). A recording without the facts the
  // roles come from has neither: it shows “not recorded”.
  const rolesRecorded = input.roleFacts !== false && withoutRole === 0;
  const pageVerdict = pageVerdictOf(endpoints, { rolesRecorded });
  const findings = chainFindingsOf(endpoints, { rolesRecorded, integrityObserved });
  for (const f of findings) endpoints.find((e) => e.key === f.endpoint)?.findings.push(f.id);
  counts.findings = rolesRecorded ? Object.fromEntries(CHAIN_FINDINGS.map((id) => [id, findings.filter((f) => f.id === id).length])) : null;

  // Certificate and signature agility (work package 5): read after every colour is set,
  // into fields of its own. Remaining days count from the end of the recording.
  const agility = {
    atMs: Number.isFinite(input.atMs) ? input.atMs : Date.now(),
    expiringDays: Number.isFinite(input.certExpiringDays) && input.certExpiringDays >= 0 ? input.certExpiringDays : DEFAULT_CERT_EXPIRING_DAYS,
    capsVersion: CERT_CAPS_VERSION,
  };
  // The CA keys the chains of this recording showed, by name: an endpoint without a chain
  // of its own is matched against them by the name of its issuer.
  const issuerKeys = issuerKeysOf(certs);
  for (const ep of endpoints) {
    ep.agility = endpointAgility(ep, certs, { atMs: agility.atMs, expiringDays: agility.expiringDays, issuerKeys });
    ep.certFlags = ep.agility.flags;
  }
  counts.agility = agilityCounts(endpoints);
  // Owner and fix options (work package 7), also after every colour is set.
  applyOwnership({ endpoints, findings, counts });
  // Content Security Policy, declared versus observed (work package 6), also after every colour.
  const csp = applyCspLens({ resources: byId, endpoints, resourceInfo, observed: input.cspObserved === true, isFirstParty: (host) => partyOf(host, targetDomain) === 'first' });
  counts.csp = csp.counts;
  // Status under a profile of the policy pack (WP10), after every colour is set and into
  // fields of its own: a status never changes a colour.
  const cryptoPolicy = applyCryptoPolicy(endpoints, { profileId: input.policyProfile, asOfDate: input.asOfDate });

  return {
    targetDomain,
    verdict: rollupRecording(endpoints.map((e) => e.verdict)),
    evidenceQuality: evidenceQualityOf(requestCounts, trustedInterceptionRequests),
    pageVerdict,
    findings,
    agility,
    csp,
    counts,
    tiers: thresholds,
    integrityObserved,
    endpoints,
    extensions,
    components,
    certs: Object.fromEntries(certs),
    resourceInfo,
    warnings,
    ruleSetVersion: ruleSet.version,
    pqAllowlistVersion: ruleSet.pqAllowlist?.version ?? null,
    packVersion: cryptoPolicy.packVersion,
    cryptoPolicy,
    catalogueVersion: catalogue.version,
  };
}

/**
 * Evaluate every connection under one profile at one date and roll the statuses up per
 * endpoint, worst first (WP10). Classes come from the pack in force (the recording's own
 * excerpt when it has one); nothing here reads or changes a colour.
 */
export function applyCryptoPolicy(endpoints, { profileId, asOfDate } = {}) {
  const pack = activePolicyPack();
  const profile = policyProfile(profileId, pack) ?? policyProfile(pack.defaultProfile, pack) ?? policyProfile(DEFAULT_POLICY_PROFILE, pack);
  const asOf = normaliseProjectionDate(asOfDate) ?? pack.defaultProjectionDate ?? DEFAULT_PROJECTION_DATE;
  const statusCounts = Object.fromEntries(POLICY_KINDS.map((k) => [k, {}]));
  for (const ep of endpoints) {
    const byKind = Object.fromEntries(POLICY_KINDS.map((k) => [k, []]));
    for (const c of ep.connections) {
      c.policy = c.tlsProtocol ? evaluateHandshake({ protocol: c.tlsProtocol, group: c.group, sigScheme: c.sigScheme, cipher: c.cipher }, profile?.id, asOf, pack) : null;
      for (const kind of POLICY_KINDS) if (c.policy?.[kind]) byKind[kind].push(c.policy[kind].status);
    }
    ep.policy = Object.fromEntries(POLICY_KINDS.map((k) => [k, worstStatus(byKind[k])]));
    for (const kind of POLICY_KINDS) {
      const s = ep.policy[kind];
      if (s) statusCounts[kind][s] = (statusCounts[kind][s] ?? 0) + 1;
    }
  }
  return {
    packVersion: pack.packVersion,
    profileId: profile?.id ?? null,
    profileLabel: profileLabel(profile),
    profileTitle: profile?.title ?? null,
    assumption: profile?.assumption ?? null,
    asOfDate: asOf,
    statusCounts,
  };
}

/** A step of a chain as a host: the host of its address, or its scheme when it has none. */
function hostLabel(url) {
  const endpoint = endpointOf(url ?? '');
  if (endpoint?.host) return endpoint.host;
  const scheme = schemeOf(url ?? '');
  return scheme ? `${scheme}:` : 'inline code';
}

/** Host of the initiator of a request: the script or document that asked for it. Empty when none was reported. */
export function initiatorHostOf(resource) {
  const url = resource?.initiator?.url;
  return url ? hostLabel(url) : '';
}

/**
 * What a request was loaded by: the hosts on the path from the top-level document down
 * to the request, without the request itself, each once in a row. For an analytics beacon
 * that is `www.example.com > www.googletagmanager.com > www.google-analytics.com`: the
 * page loaded the tag manager, which loaded the analytics script, which sent the beacon.
 * Empty for the top-level document and for a request no initiator was reported for.
 * @param {ChainResolver} chains
 * @param {number} id
 * @returns {string[]}
 */
export function hostPathOf(chains, id) {
  const hosts = [];
  for (const node of chains.chain(id).slice(0, -1)) {
    const host = hostLabel(node.url);
    if (hosts[hosts.length - 1] !== host) hosts.push(host);
  }
  return hosts;
}

/**
 * “Loaded by” (work package 3): per endpoint, the host paths its requests were loaded
 * through, with the number of requests on each path, most requests first. This is where
 * the fan-out of a tag manager shows: one path per host it loads from.
 * @param {Iterable<object>|Map<number, object>} resources
 * @param {{endpointKey?: string|null, resourceInfo?: object, limit?: number}} [options]
 * @returns {Map<string, {paths: Array<{hosts: string[], requests: number}>, distinct: number}>}
 */
export function loadedByIndex(resources, { endpointKey = null, resourceInfo = {}, limit = 10 } = {}) {
  const byId = resources instanceof Map ? resources : new Map([...resources].map((r) => [r.id, r]));
  const chains = new ChainResolver(byId);
  const perEndpoint = new Map();
  for (const r of byId.values()) {
    if (!r.endpoint || r.verdict === VERDICT.EXCLUDED || resourceInfo[r.id]?.x) continue;
    if (endpointKey && r.endpoint !== endpointKey) continue;
    let paths = perEndpoint.get(r.endpoint);
    if (!paths) perEndpoint.set(r.endpoint, paths = new Map());
    const key = hostPathOf(chains, r.id).join('\n');
    paths.set(key, (paths.get(key) ?? 0) + 1);
  }
  const out = new Map();
  for (const [key, paths] of perEndpoint) {
    const list = [...paths.entries()].sort((a, b) => b[1] - a[1] || byString(a[0], b[0]));
    out.set(key, { paths: list.slice(0, limit).map(([path, requests]) => ({ hosts: path ? path.split('\n') : [], requests })), distinct: list.length });
  }
  return out;
}

/** The requests of the site itself: everything but what another browser extension caused. */
export function siteResources(recording) {
  const info = recording.inventory?.resourceInfo ?? {};
  return recording.resources.filter((r) => !info[r.id]?.x);
}

/**
 * The order of the endpoint list (UI-02): red first, and among red the endpoints that
 * carried data first. Where UI-02 ranks two endpoints alike, one that is unprotected today
 * (no encryption, or a certificate problem) comes before one that is not; then the one
 * with more requests; then the key.
 */
export function sortEndpoints(endpoints) {
  return endpoints.sort((a, b) => stateRank(a.state, a.dataCarrying) - stateRank(b.state, b.dataCarrying)
    || Number(isUnprotectedNow(b)) - Number(isUnprotectedNow(a))
    || b.requestCount - a.requestCount
    || byString(a.key, b.key));
}

/**
 * Counts of a recording.
 *
 * `states` and `requests` are the full accounting: every endpoint in one endpoint
 * state, every request of the site in one request state, each adding up to its total.
 * `endpoints` and `resources` are the same numbers folded into the three colours, in
 * the shape earlier builds stored: red includes Inconsistent, unknown includes
 * Intercepted and Not observed, excluded is “not a network request”.
 */
function summarise(endpoints, requestCounts) {
  const states = { total: endpoints.length };
  for (const state of [STATE.RED, STATE.INCONSISTENT, STATE.INTERCEPTED, STATE.NOT_OBSERVED, STATE.UNKNOWN, STATE.GREEN]) states[state] = 0;
  const counts = {
    endpoints: { red: 0, green: 0, unknown: 0, total: endpoints.length },
    states,
    resources: {
      red: requestCounts[STATE.RED],
      green: requestCounts[STATE.GREEN],
      unknown: requestCounts[STATE.UNKNOWN] + requestCounts[STATE.NOT_OBSERVED] + requestCounts[STATE.INTERCEPTED],
      excluded: requestCounts[STATE.NOT_NETWORK],
      total: requestCounts.total,
    },
    requests: requestCounts,
    dataCarryingRed: 0,
    // Red endpoints without encryption or with a certificate problem: a part of the red
    // count, never a count beside it. No outcome, state or finding reads it.
    unprotectedNow: unprotectedCounts(endpoints),
    firstParty: 0,
    thirdParty: 0,
  };
  for (const e of endpoints) {
    counts.endpoints[e.verdict] += 1;
    states[e.state] += 1;
    if (e.dataCarrying) counts.dataCarryingRed += 1;
    if (e.party === 'first') counts.firstParty += 1;
    else counts.thirdParty += 1;
  }
  return counts;
}

/**
 * Overlay user labels on an inventory (ATT-06). Labels persist per endpoint across
 * recordings, so they are applied when a recording is viewed or exported, never stored in it.
 *
 * @param {object} inventory result of buildInventory
 * @param {Record<string, {vendor?: string, category?: string, contact?: string, note?: string}>} labels keyed by endpoint key
 * @returns {object} a new inventory object; the input is not modified
 */
export function applyLabels(inventory, labels) {
  if (!labels || !Object.keys(labels).length) return inventory;
  const endpoints = inventory.endpoints.map((ep) => {
    const label = labels[ep.key];
    if (!label) return ep;
    const next = { ...ep, label: { ...label } };
    if (label.vendor) {
      next.organisation = label.vendor;
      next.organisationSource = 'label';
    }
    if (label.category && (CATEGORIES.includes(label.category) || label.category === 'first-party')) {
      next.category = label.category;
      next.categorySource = 'label';
      const flags = new Set(ep.flags.filter((f) => f !== FLAG.TRACKER));
      if (TRACKER_CATEGORIES.has(label.category)) flags.add(FLAG.TRACKER);
      next.flags = [...flags].sort();
    }
    if (label.contact) next.contact = label.contact;
    return next;
  });
  return { ...inventory, endpoints };
}

/**
 * Lightweight copy for the live panel: endpoints without bulky parts.
 * The panel asks for the details of one endpoint when it is expanded (PER-02).
 */
export function summaryOf(inventory) {
  return {
    targetDomain: inventory.targetDomain,
    verdict: inventory.verdict,
    outcome: outcomeOf(inventory.counts?.states),
    evidenceQuality: inventory.evidenceQuality,
    pageVerdict: inventory.pageVerdict ?? null,
    findings: inventory.findings ?? [],
    priority: inventory.priority ?? null,
    agility: inventory.agility ?? null,
    csp: inventory.csp ?? { recorded: false, documents: [], counts: null },
    counts: inventory.counts,
    tiers: inventory.tiers,
    integrityObserved: inventory.integrityObserved,
    warnings: inventory.warnings,
    endpoints: inventory.endpoints.map((e) => ({
      key: e.key, scheme: e.scheme, host: e.host, port: e.port, party: e.party, excursion: e.excursion,
      category: e.category, categorySource: e.categorySource,
      organisation: e.organisation, organisationSource: e.organisationSource, product: e.product,
      tlsTerminator: e.tlsTerminator, verdict: e.verdict, state: e.state, ruleIds: e.ruleIds, flags: e.flags,
      dataCarrying: e.dataCarrying, sens: e.sens, pageRoles: e.pageRoles, dataTier: e.dataTier, sri: e.sri,
      weakRule: e.weakRule ?? null, findings: e.findings ?? [], priority: e.priority ?? null,
      certFlags: e.certFlags ?? [],
      owner: e.owner ?? null, fixes: e.fixes ?? [],
      csp: e.csp ?? null,
      agility: e.agility ? {
        status: e.agility.status, signatureClass: e.agility.signatureClass ?? null, band: e.agility.leaf?.band ?? null, remainingDays: e.agility.leaf?.remainingDays ?? null,
        caKey: e.agility.caKey ? { status: e.agility.caKey.status, basis: e.agility.caKey.basis, from: e.agility.caKey.from } : null,
      } : null,
      requestCount: e.requestCount, verdictCounts: e.verdictCounts,
      stateCounts: e.stateCounts, interception: e.interception, mix: e.state === STATE.INCONSISTENT ? e.mix : [],
      authReading: e.authReading, components: e.components.slice(0, 6), maxDepth: e.maxDepth,
      groups: [...new Set(e.connections.map((c) => c.group).filter(Boolean))],
      protocols: [...new Set(e.connections.map((c) => c.tlsProtocol).filter(Boolean))],
      evidenceReasons: e.evidenceReasons, failures: e.failures ?? [],
      label: e.label, contact: e.contact,
    })),
    extensions: (inventory.extensions ?? []).map((x) => ({
      id: x.id, verdict: x.verdict, dataCarrying: x.dataCarrying, requestCount: x.requestCount,
      endpoints: x.endpoints.slice(0, 100).map((e) => ({
        key: e.key, scheme: e.scheme, host: e.host, port: e.port, organisation: e.organisation, product: e.product,
        verdict: e.verdict, state: e.state, ruleIds: e.ruleIds, dataCarrying: e.dataCarrying, sens: e.sens, requestCount: e.requestCount,
        groups: [...new Set(e.connections.map((c) => c.group).filter(Boolean))],
        protocols: [...new Set(e.connections.map((c) => c.tlsProtocol).filter(Boolean))],
        evidenceReasons: e.evidenceReasons, failures: e.failures ?? [],
      })),
      endpointCount: x.endpoints.length,
    })),
    components: inventory.components.filter((c) => c.requestCount > 0).slice(0, 300).map((c) => ({
      key: c.key, product: c.product, vendor: c.vendor, party: c.party, requestCount: c.requestCount,
    })),
    ruleSetVersion: inventory.ruleSetVersion,
    catalogueVersion: inventory.catalogueVersion,
  };
}

/** One endpoint with everything the expanded row shows (UI-03). */
export function endpointDetail(inventory, resources, endpointKey, { limit = 200, offset = 0 } = {}) {
  const endpoint = inventory.endpoints.find((e) => e.key === endpointKey);
  if (!endpoint) return null;
  const byId = resources instanceof Map ? resources : new Map([...resources].map((r) => [r.id, r]));
  const chains = new ChainResolver(byId);
  const mine = [];
  for (const r of byId.values()) if (r.endpoint === endpointKey && r.verdict !== VERDICT.EXCLUDED && !inventory.resourceInfo[r.id]?.x) mine.push(r);
  mine.sort((a, b) => sortRank(a.verdict, false) - sortRank(b.verdict, false) || a.id - b.id);
  const componentIndex = new Map(inventory.components.map((c) => [c.key, c]));
  const page = mine.slice(offset, offset + limit).map((r) => ({
    ...r,
    state: inventory.resourceInfo[r.id]?.s ?? requestState(r).state,
    roles: inventory.resourceInfo[r.id]?.r ?? null,
    tier: inventory.resourceInfo[r.id]?.t ?? null,
    dataFacts: dataFactsOf(r),
    initiatorHost: initiatorHostOf(r),
    depth: inventory.resourceInfo[r.id]?.d ?? chains.info(r.id).depth,
    chain: chains.chain(r.id).map((node) => {
      const component = componentIndex.get(node.url);
      return { ...node, product: component?.product ?? null, vendor: component?.vendor ?? null, party: component?.party ?? null };
    }),
  }));
  return {
    endpoint,
    certs: endpoint.certKeys.map((k) => inventory.certs[k]).filter(Boolean),
    components: endpoint.components.map((k) => componentIndex.get(k)).filter(Boolean),
    loadedBy: loadedByIndex(byId, { endpointKey, resourceInfo: inventory.resourceInfo }).get(endpointKey) ?? { paths: [], distinct: 0 },
    findings: (inventory.findings ?? []).filter((f) => f.endpoint === endpointKey),
    resources: page,
    total: mine.length,
    offset,
    limit,
  };
}

/** Evidence summary for one red third party, to send to the supplier (UI-07). */
export function contactPack(inventory, endpointKey, meta = {}) {
  const ep = inventory.endpoints.find((e) => e.key === endpointKey);
  if (!ep) return null;
  const lines = [];
  lines.push(`Endpoint: ${ep.scheme}://${ep.host}:${ep.port}`);
  lines.push(`Organisation: ${ep.organisation}${ep.product ? ` (${ep.product})` : ''}`);
  if (ep.tlsTerminator) lines.push(`TLS terminated by: ${ep.tlsTerminator.organisation} (signal: ${ep.tlsTerminator.signal})`);
  lines.push(`Observed while browsing: ${inventory.targetDomain}`);
  if (meta.startedAt) lines.push(`Observed at: ${meta.startedAt}`);
  lines.push(`Verdict: ${ep.verdict === 'red' ? 'Red' : ep.verdict}; rule ${ep.ruleIds.join(', ')}`);
  // Why within red: no encryption, or a certificate problem. The first thing to ask for.
  const unprotected = unprotectedRuleOf(ep);
  if (unprotected) lines.push(`${UNPROTECTED_LABEL}: ${UNPROTECTED_REASON[unprotected]}`);
  if (ep.state === STATE.INCONSISTENT) lines.push(`State: ${STATE_LABEL[ep.state]}. The endpoint negotiated PQ key exchange on some connections and classical key exchange on others: ${describeMix(ep.mix)}.`);
  for (const c of ep.connections) {
    if (c.tlsProtocol) {
      lines.push(`  ${c.tlsProtocol}, key exchange group ${c.group || 'not reported'}, cipher ${c.cipher || 'not reported'}, signature ${c.sigSchemeName || 'not reported'}, ${c.httpProtocol || 'protocol not reported'}, ${c.count} request(s)`);
    } else {
      lines.push(`  cleartext ${c.httpProtocol || ''}, ${c.count} request(s)`.replace('  cleartext ,', '  cleartext,'));
    }
  }
  if (ep.dataCarrying) {
    const what = [ep.sens.cookies && 'cookies', ep.sens.auth && 'an Authorization header', ep.sens.body && 'a request body'].filter(Boolean).join(', ');
    lines.push(`Data-carrying: requests to this endpoint sent ${what}.`);
  }
  if (ep.pageRoles) lines.push(`Role in the page: ${ep.pageRoles.map((role) => ROLE_LABEL[role] ?? role).join(', ')}${ep.dataTier && ep.dataTier !== TIER.NONE ? `; data tier ${ep.dataTier}` : ''}.`);
  const leaf = ep.agility?.leaf;
  if (ep.agility?.status === 'intercepted') lines.push('Certificate: not valid behind interception.');
  else if (leaf) lines.push(`Certificate: lifetime ${leaf.lifetimeDays} days (${leaf.band}), ${leaf.remainingDays} days left when the recording ended${leaf.flags.length ? `; ${leaf.flags.join(', ')}` : ''}. Handshake signature: ${ep.agility.signatureClass ?? 'not reported'}.`);
  const caKey = ep.agility?.caKey;
  if (caKey?.status === CA_KEY_STATUS.AFFECTED) {
    lines.push(`CA key (${CERT_FLAG.CA_KEY}): ${caKeyText(caKey)}`);
    lines.push(`  Source: ${caKey.rule.title}, ${caKey.rule.citation.document}${caKey.rule.url ? `, ${caKey.rule.url}` : ''}.`);
  }
  for (const f of (inventory.findings ?? []).filter((x) => x.endpoint === ep.key)) lines.push(`Finding ${f.id}${f.priority ? ` (priority ${f.priority})` : ''}: ${f.text}`);
  if (ep.owner && ep.fixes?.length) {
    lines.push(`Owner: ${OWNER_TYPE_LABEL[ep.owner.type]}${ep.owner.organisation ? ` (${ep.owner.organisation})` : ''}. Options:`);
    for (const fix of ep.fixes) lines.push(`  - ${FIX_TEXT[fix]}`);
  }
  lines.push('');
  if (unprotected === 'R-CLEARTEXT') lines.push('Request: serve this endpoint over https, or wss for a WebSocket. Over http or ws nothing is encrypted today.');
  if (unprotected === 'R-CERT') lines.push('Request: serve a certificate the browser accepts: valid today, issued for this host name, from a CA the browser trusts, with its full chain.');
  lines.push(`Request: ${unprotected ? 'then ' : ''}enable a hybrid post-quantum key exchange group for TLS 1.3 on this endpoint.`);
  if (caKey?.status === CA_KEY_STATUS.AFFECTED) lines.push(`Request: serve a certificate from a CA chain without such a CA key${caKey.inForce ? '' : ` before ${longDate(caKey.from)}`}.`);
  const allowlist = derivedAllowlist();
  const recommended = new Set((activePolicyPack().groups ?? []).filter((g) => g.iana.recommended === 'Y').map((g) => g.iana.name));
  lines.push(`Groups that count as PQ key exchange (${allowlist.source}, policy pack ${activePolicyPack().packVersion}): ${allowlist.groups.map((g) => `${g.name}${recommended.has(g.name) ? ' (IANA Recommended)' : ''}`).join(', ')}.`);
  lines.push('NIST IR 8547 deprecates quantum-vulnerable public-key cryptography after 2030 and disallows it after 2035.');
  lines.push('');
  lines.push('Limits of this evidence: one client, one network path, one moment. It shows what this browser negotiated, not everything the server supports.');
  return {
    endpoint: ep.key,
    organisation: ep.organisation,
    contact: ep.contact,
    subject: unprotected === 'R-CLEARTEXT' ? `No encryption on ${ep.host}` : unprotected === 'R-CERT' ? `Certificate problem on ${ep.host}` : `Post-quantum key exchange not negotiated on ${ep.host}`,
    text: lines.join('\n'),
  };
}

/**
 * What other browser extensions sent from the recorded page, as plain text the user can
 * keep or hand to an IT department. Null when no such traffic was seen.
 * @param {object} inventory
 * @param {Iterable<object>} resources
 * @param {object} [meta]
 */
export function extensionReport(inventory, resources, meta = {}) {
  const extensions = inventory.extensions ?? [];
  if (!extensions.length) return null;
  const urls = new Map();
  for (const r of resources) {
    const id = inventory.resourceInfo[r.id]?.x;
    if (!id || !r.endpoint) continue;
    const key = `${id}|${r.endpoint}`;
    const list = urls.get(key) ?? [];
    const line = `${r.method} ${r.url}`;
    if (list.length < 5 && !list.includes(line)) list.push(line);
    urls.set(key, list);
  }
  const lines = [];
  lines.push('Traffic from other browser extensions');
  lines.push(`Seen while recording: ${inventory.targetDomain}`);
  if (meta.startedAt) lines.push(`Recorded at: ${meta.startedAt}`);
  if (meta.versions?.chrome) lines.push(`Browser: ${meta.versions.chrome}`);
  lines.push('');
  lines.push('These requests were caused by extensions installed in the browser, not by the site.');
  lines.push('They are not part of the verdict for the site.');
  for (const x of extensions) {
    lines.push('');
    lines.push(`Extension ID: ${x.id}`);
    lines.push(`  To see its name, open chrome://extensions/?id=${x.id} in the browser.`);
    lines.push(`  ${count(x.requestCount, 'request')} to ${count(x.endpoints.length, 'endpoint')}`);
    for (const ep of x.endpoints) {
      const who = ep.organisation && ep.organisation !== UNATTRIBUTED ? ` (${ep.organisation}${ep.product ? `, ${ep.product}` : ''})` : '';
      lines.push(`  ${VERDICT_LABEL[ep.verdict] ?? ep.verdict}: ${ep.scheme}://${ep.host}:${ep.port}${who}, rule ${ep.ruleIds.join(', ')}, ${count(ep.requestCount, 'request')}`);
      if (unprotectedRuleOf(ep)) lines.push(`    ${UNPROTECTED_LABEL}: ${UNPROTECTED_REASON[unprotectedRuleOf(ep)]}`);
      for (const c of ep.connections) {
        if (c.tlsProtocol) lines.push(`    ${c.tlsProtocol}, key exchange group ${c.group || 'not reported'}, cipher ${c.cipher || 'not reported'}, ${c.httpProtocol || 'protocol not reported'}`);
        else lines.push(`    cleartext ${c.httpProtocol || ''}`.trimEnd());
      }
      if (ep.dataCarrying) {
        const what = [ep.sens.cookies && 'cookies', ep.sens.auth && 'an Authorization header', ep.sens.body && 'a request body'].filter(Boolean).join(', ');
        lines.push(`    Data-carrying: the requests sent ${what}.`);
      }
      for (const url of urls.get(`${x.id}|${ep.key}`) ?? []) lines.push(`    ${url}`);
    }
  }
  lines.push('');
  if (extensions.some((x) => x.verdict === VERDICT.RED)) {
    lines.push('Red means: at least one connection ran without PQ key exchange. Data sent over such a');
    lines.push('connection can be stored today and decrypted once a large quantum computer exists.');
    lines.push('What to do: remove the extension, or ask the IT department to find out why this traffic exists.');
    lines.push('');
  }
  lines.push('Limits of this evidence: one client, one network path, one moment. It shows what this browser negotiated, not everything a server supports.');
  lines.push('');
  return { text: lines.join('\n'), extensions: extensions.map((x) => x.id) };
}
