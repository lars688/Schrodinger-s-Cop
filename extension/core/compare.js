// Compare two recordings of the same target domain (section 6.2).

import { siteResources } from './inventory.js';
import { compareJourneys } from './journey.js';
import { byString, normaliseUrl, parseUrl } from './util.js';

function setOf(values) {
  return [...new Set(values.filter((v) => v !== null && v !== undefined && v !== ''))].sort();
}

function validityOf(cert) {
  if (!cert?.validTo) return null;
  return new Date(cert.validTo * 1000).toISOString().slice(0, 10);
}

/** The TLS facts of an endpoint that CMP-03 compares, each as a sorted list. */
export function endpointTlsFacts(endpoint, certs) {
  const cs = endpoint.connections ?? [];
  const endpointCerts = (endpoint.certKeys ?? []).map((k) => certs?.[k]).filter(Boolean);
  return {
    tlsProtocol: setOf(cs.map((c) => c.tlsProtocol)),
    keyExchangeGroup: setOf(cs.map((c) => c.group)),
    cipher: setOf(cs.map((c) => c.cipher)),
    certificateIssuer: setOf(endpointCerts.map((c) => c.issuer)),
    certificateValidTo: setOf(endpointCerts.map(validityOf)),
  };
}

const FACT_LABEL = Object.freeze({
  tlsProtocol: 'TLS protocol',
  keyExchangeGroup: 'Key exchange group',
  cipher: 'Cipher',
  certificateIssuer: 'Certificate issuer',
  certificateValidTo: 'Certificate valid to',
});

function componentKey(url, foldHashes) {
  return normaliseUrl(url, { foldHashes });
}

function componentChain(component, index, foldHashes) {
  const chain = [];
  const seen = new Set();
  let cursor = component;
  while (cursor && !seen.has(cursor.key) && chain.length < 32) {
    seen.add(cursor.key);
    chain.unshift(componentKey(cursor.url, foldHashes));
    cursor = cursor.parent ? index.get(cursor.parent) : null;
  }
  return chain;
}

function componentTable(inventory, foldHashes) {
  const index = new Map(inventory.components.map((c) => [c.key, c]));
  const table = new Map();
  for (const component of inventory.components) {
    const key = componentKey(component.url, foldHashes);
    if (table.has(key)) continue;
    table.set(key, {
      key,
      product: component.product,
      vendor: component.vendor,
      party: component.party,
      chain: componentChain(component, index, foldHashes),
    });
  }
  return table;
}

function resourceSet(resources, foldHashes) {
  const set = new Map();
  for (const r of resources) {
    if (r.verdict === 'excluded') continue;
    const key = `${r.method} ${normaliseUrl(r.fullUrl ?? r.url, { foldHashes })}`;
    set.set(key, (set.get(key) ?? 0) + 1);
  }
  return set;
}

function describe(recording) {
  const m = recording.meta;
  return { id: m.id, name: m.name ?? '', startedAt: m.startedAt, stoppedAt: m.stoppedAt ?? null, verdict: recording.inventory.verdict, ruleSetVersion: m.versions?.ruleSet ?? null };
}

/**
 * @param {{meta: object, inventory: object, resources: object[], steps: object[]}} first  the earlier or baseline recording
 * @param {{meta: object, inventory: object, resources: object[], steps: object[]}} second the later recording
 * @param {{foldHashes?: boolean}} [options]
 */
export function compareRecordings(first, second, options = {}) {
  const foldHashes = options.foldHashes !== false;
  const a = first.inventory;
  const b = second.inventory;
  const notes = [];
  const sameDomain = first.meta.targetDomain === second.meta.targetDomain;
  if (!sameDomain) notes.push(`The recordings are of different target domains (${first.meta.targetDomain} and ${second.meta.targetDomain}).`);
  if ((first.meta.versions?.ruleSet ?? null) !== (second.meta.versions?.ruleSet ?? null)) {
    notes.push(`The recordings were classified with different rule set versions (${first.meta.versions?.ruleSet} and ${second.meta.versions?.ruleSet}). A verdict change can come from the rules.`);
  }

  const epA = new Map(a.endpoints.map((e) => [e.key, e]));
  const epB = new Map(b.endpoints.map((e) => [e.key, e]));
  const brief = (e) => ({ key: e.key, host: e.host, port: e.port, scheme: e.scheme, party: e.party, category: e.category, organisation: e.organisation, verdict: e.verdict, dataCarrying: e.dataCarrying, requestCount: e.requestCount });

  const added = [];
  const removed = [];
  const changed = [];
  let unchanged = 0;
  for (const [key, e] of epB) if (!epA.has(key)) added.push(brief(e));
  for (const [key, e] of epA) {
    const other = epB.get(key);
    if (!other) { removed.push(brief(e)); continue; }
    const factsA = endpointTlsFacts(e, a.certs);
    const factsB = endpointTlsFacts(other, b.certs);
    const changes = [];
    for (const field of Object.keys(FACT_LABEL)) {
      const from = factsA[field].join(' | ');
      const to = factsB[field].join(' | ');
      if (from !== to) changes.push({ field, label: FACT_LABEL[field], from, to });
    }
    const verdict = e.verdict !== other.verdict ? { from: e.verdict, to: other.verdict } : null;
    const dataCarrying = e.dataCarrying !== other.dataCarrying ? { from: e.dataCarrying, to: other.dataCarrying } : null;
    if (verdict || changes.length || dataCarrying) {
      changed.push({ ...brief(other), verdictChange: verdict, dataCarryingChange: dataCarrying, changes });
    } else {
      unchanged += 1;
    }
  }
  const order = (x, y) => byString(x.key, y.key);
  added.sort(order);
  removed.sort(order);
  changed.sort(order);

  const compA = componentTable(a, foldHashes);
  const compB = componentTable(b, foldHashes);
  const componentsAdded = [];
  const componentsRemoved = [];
  const chainsChanged = [];
  for (const [key, c] of compB) {
    const before = compA.get(key);
    if (!before) { componentsAdded.push({ key, product: c.product, vendor: c.vendor, party: c.party, chain: c.chain }); continue; }
    if (before.chain.join(' > ') !== c.chain.join(' > ')) chainsChanged.push({ key, product: c.product, from: before.chain, to: c.chain });
  }
  for (const [key, c] of compA) if (!compB.has(key)) componentsRemoved.push({ key, product: c.product, vendor: c.vendor, party: c.party, chain: c.chain });
  componentsAdded.sort(order);
  componentsRemoved.sort(order);
  chainsChanged.sort(order);

  const resA = resourceSet(siteResources(first), foldHashes);
  const resB = resourceSet(siteResources(second), foldHashes);
  const resourcesAdded = [...resB.keys()].filter((k) => !resA.has(k)).sort();
  const resourcesRemoved = [...resA.keys()].filter((k) => !resB.has(k)).sort();

  const journey = compareJourneys(first.steps ?? [], second.steps ?? [], { foldHashes });
  if (!journey.same) {
    notes.push('The two journeys differ. Differences below may come from a different click path rather than a change in the site.');
  }

  return {
    format: 'schrodingers-cop-comparison',
    formatVersion: 1,
    targetDomain: second.meta.targetDomain,
    sameDomain,
    options: { foldHashes },
    first: describe(first),
    second: describe(second),
    verdictChange: a.verdict !== b.verdict ? { from: a.verdict, to: b.verdict } : null,
    notes,
    endpoints: { added, removed, changed, unchanged },
    components: { added: componentsAdded, removed: componentsRemoved },
    chains: { changed: chainsChanged },
    resources: {
      added: resourcesAdded.length,
      removed: resourcesRemoved.length,
      addedSample: resourcesAdded.slice(0, 200),
      removedSample: resourcesRemoved.slice(0, 200),
    },
    journey,
    limits: 'Each recording is what one client negotiated on one network path at one moment.',
  };
}

/** Flat rows for the comparison CSV (CMP-07). */
export function comparisonRows(diff) {
  const header = ['section', 'change', 'subject', 'field', 'from', 'to', 'detail'];
  const rows = [];
  const host = (e) => `${e.scheme}://${e.host}:${e.port}`;
  rows.push(['recording', 'first', diff.first.id, 'started_at', diff.first.startedAt, '', diff.first.name]);
  rows.push(['recording', 'second', diff.second.id, 'started_at', diff.second.startedAt, '', diff.second.name]);
  if (diff.verdictChange) rows.push(['recording', 'verdict', diff.targetDomain, 'verdict', diff.verdictChange.from, diff.verdictChange.to, '']);
  for (const note of diff.notes) rows.push(['note', '', '', '', '', '', note]);
  for (const e of diff.endpoints.added) rows.push(['endpoint', 'added', host(e), 'verdict', '', e.verdict, `${e.party} party; ${e.organisation}`]);
  for (const e of diff.endpoints.removed) rows.push(['endpoint', 'removed', host(e), 'verdict', e.verdict, '', `${e.party} party; ${e.organisation}`]);
  for (const e of diff.endpoints.changed) {
    if (e.verdictChange) rows.push(['endpoint', 'changed', host(e), 'verdict', e.verdictChange.from, e.verdictChange.to, '']);
    if (e.dataCarryingChange) rows.push(['endpoint', 'changed', host(e), 'data_carrying', String(e.dataCarryingChange.from), String(e.dataCarryingChange.to), '']);
    for (const c of e.changes) rows.push(['endpoint', 'changed', host(e), c.field, c.from, c.to, '']);
  }
  for (const c of diff.components.added) rows.push(['component', 'added', c.key, 'product', '', c.product ?? 'unattributed', c.chain.join(' > ')]);
  for (const c of diff.components.removed) rows.push(['component', 'removed', c.key, 'product', c.product ?? 'unattributed', '', c.chain.join(' > ')]);
  for (const c of diff.chains.changed) rows.push(['chain', 'changed', c.key, 'initiator_chain', c.from.join(' > '), c.to.join(' > '), '']);
  for (const d of diff.journey.differences) rows.push(['journey', d.op, d.step, 'step', '', '', `position ${d.index + 1}`]);
  rows.push(['limits', '', '', '', '', '', diff.limits]);
  return { header, rows };
}

/** Host of a component key, for compact display. */
export function hostOfKey(key) {
  return parseUrl(key)?.host ?? key;
}
