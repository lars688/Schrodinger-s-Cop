// Declared versus observed in a recording (work package 6): which document's policy
// governs each request, the status of the request under it, the weakest status of each
// endpoint, and the documents with their policies, evaluator findings and latent hosts.
// Read after every colour is set, into fields of its own: a CSP never changes a colour.

import { CSP_STATUS, cspStatus, latentHosts, linkKind } from './status.js';

// Weakest first: an endpoint is as loosely governed as its most loosely governed request.
const RANK = Object.freeze({ 'broadly-allowed': 3, 'delegated': 2, 'allowlisted': 1, 'not-allowed': 0 });

export const CSP_STATUS_TEXT = Object.freeze({
  'allowlisted': 'Allowlisted: the policy names this host, or the request is same-origin under \'self\'.',
  'delegated': 'Delegated: allowed through a nonce or hash, so the policy vouches for the element, not for the host.',
  'broadly-allowed': 'Broadly allowed: matched only by * or a bare scheme, or no policy governs the request.',
  'not-allowed': 'Not allowed: the enforced policy would block this request; it was made all the same, for example under Report-Only.',
});

export const CSP_LINK_TEXT = Object.freeze({
  'accepted-weak-link': 'Accepted weak link: red, and the policy names this host. The site chose to trust it.',
  'unmanaged-weak-link': 'Unmanaged weak link: red, and the policy does not restrict it.',
});

const weakest = (statuses) => statuses.reduce((w, s) => (s && (w === null || RANK[s] > RANK[w]) ? s : w), null);

/**
 * @param {{resources: Map<number, object>, endpoints: object[], resourceInfo: object, observed: boolean}} input
 * @returns {{recorded: boolean, documents: object[], counts: object|null}}
 */
export function applyCspLens({ resources, endpoints, resourceInfo, observed }) {
  if (!observed) {
    for (const ep of endpoints) ep.csp = null;
    return { recorded: false, documents: [], counts: null };
  }
  const counted = (r) => r.endpoint && r.verdict !== 'excluded' && !resourceInfo[r.id]?.x;
  const docs = [...resources.values()].filter((r) => r.type === 'Document' && counted(r));
  // A redirect keeps its loader: the last hop is the document that was shown.
  const byLoader = new Map();
  for (const d of docs) if (d.loaderId) byLoader.set(d.loaderId, d);
  const shown = new Set([...byLoader.values()].map((d) => d.id));
  for (const d of docs) if (!d.loaderId) shown.add(d.id);
  const tops = docs.filter((d) => d.initiator?.link === 'navigation' && shown.has(d.id)).sort((a, b) => a.t - b.t);
  const topAt = (t) => { let found = null; for (const d of tops) if (d.t <= t) found = d; return found ?? tops[0] ?? null; };
  const ancestorDoc = (r) => {
    let seen = 0;
    for (let p = resources.get(r.initiator?.parent); p && seen < 50; p = resources.get(p.initiator?.parent), seen += 1) {
      if (p.type === 'Document') return byLoader.get(p.loaderId) ?? p;
    }
    return null;
  };
  const governing = (r) => {
    if (r.type === 'Document') {
      if (r.initiator?.link === 'navigation') return null; // nothing governs the top-level document
      return ancestorDoc(r) ?? topAt(r.t); // a framed document: the policy of the document around it
    }
    return (r.loaderId && byLoader.get(r.loaderId)) || ancestorDoc(r) || topAt(r.t);
  };

  const governed = new Map(); // document id → URLs of the requests it governs
  const byEndpoint = new Map();
  for (const r of resources.values()) {
    if (!counted(r)) continue;
    const doc = governing(r);
    if (!doc) continue;
    const result = cspStatus({ url: r.url, type: r.type }, doc.csp?.policies ?? [], { documentUrl: doc.url });
    if (!result.status) continue;
    const info = resourceInfo[r.id] ?? (resourceInfo[r.id] = {});
    info.p = result.status;
    if (result.reportOnly) info.pr = result.reportOnly.status;
    if (!governed.has(doc.id)) governed.set(doc.id, []);
    governed.get(doc.id).push(r.url);
    if (!byEndpoint.has(r.endpoint)) byEndpoint.set(r.endpoint, { statuses: [], report: [], directives: new Set(), documents: new Set() });
    const e = byEndpoint.get(r.endpoint);
    e.statuses.push(result.status);
    if (result.reportOnly) e.report.push(result.reportOnly.status);
    if (result.directive) e.directives.add(result.directive);
    e.documents.add(doc.id);
  }

  const counts = { endpoints: Object.fromEntries(Object.values(CSP_STATUS).filter((s) => s !== 'latent').map((s) => [s, 0])), 'accepted-weak-link': 0, 'unmanaged-weak-link': 0, latent: 0, documents: 0, withPolicy: 0 };
  for (const ep of endpoints) {
    const e = byEndpoint.get(ep.key);
    if (!e) { ep.csp = null; continue; }
    const status = weakest(e.statuses);
    const link = linkKind(ep.state, status);
    ep.csp = {
      status,
      statusCounts: Object.fromEntries([...new Set(e.statuses)].map((s) => [s, e.statuses.filter((x) => x === s).length])),
      directives: [...e.directives].sort(),
      reportOnly: e.report.length ? weakest(e.report) : null,
      link,
      documents: e.documents.size,
    };
    counts.endpoints[status] += 1;
    if (link) counts[link] += 1;
  }

  const documents = docs.filter((d) => shown.has(d.id)).map((d) => {
    const policies = d.csp?.policies ?? [];
    const latent = policies.length ? latentHosts(policies, governed.get(d.id) ?? [], { documentUrl: d.url }) : [];
    return { id: d.id, url: d.url, top: d.initiator?.link === 'navigation', policies, findings: d.csp?.findings ?? [], latent, requests: (governed.get(d.id) ?? []).length };
  });
  counts.documents = documents.length;
  counts.withPolicy = documents.filter((d) => d.policies.length).length;
  counts.latent = documents.reduce((n, d) => n + d.latent.length, 0);
  return { recorded: true, documents, counts };
}
