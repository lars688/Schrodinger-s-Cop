// Attribution: who caused a request, and who is behind an endpoint (section 5.3).

import { CATALOGUE } from './data/catalogue.js';
import { TLS_TERMINATORS } from './data/tls-names.js';
import { extensionIdOf, parseUrl } from './util.js';

export const CATEGORIES = Object.freeze([
  'cdn', 'analytics', 'advertising', 'tag-manager', 'fonts', 'media',
  'payment', 'identity', 'support', 'social', 'api', 'unknown',
]);

export const CATEGORY_LABEL = Object.freeze({
  'first-party': 'First party',
  'cdn': 'CDN',
  'analytics': 'Analytics and tracking',
  'advertising': 'Advertising',
  'tag-manager': 'Tag manager',
  'fonts': 'Fonts',
  'media': 'Media',
  'payment': 'Payment',
  'identity': 'Identity',
  'support': 'Support and chat',
  'social': 'Social',
  'api': 'API',
  'unknown': 'Unknown',
});

/** Categories that raise the tracker flag (CLS-04). */
export const TRACKER_CATEGORIES = Object.freeze(new Set(['analytics', 'advertising']));

export const UNATTRIBUTED = 'unattributed';

// ---- catalogue index --------------------------------------------------------

const indexCache = new WeakMap();

function indexOf(catalogue) {
  let index = indexCache.get(catalogue);
  if (!index) {
    index = new Map();
    for (const entry of catalogue.entries ?? []) {
      for (const domain of entry.domains ?? []) {
        const key = String(domain).toLowerCase();
        const list = index.get(key);
        if (list) list.push(entry);
        else index.set(key, [entry]);
      }
    }
    indexCache.set(catalogue, index);
  }
  return index;
}

/**
 * Catalogue entries whose domain matches the host, most specific domain first.
 * @returns {Array<{entry: object, domain: string}>}
 */
function candidates(host, catalogue) {
  const index = indexOf(catalogue);
  const out = [];
  const labels = String(host).toLowerCase().split('.');
  for (let i = 0; i < labels.length - 1; i++) {
    const domain = labels.slice(i).join('.');
    for (const entry of index.get(domain) ?? []) out.push({ entry, domain });
  }
  return out;
}

/**
 * Best catalogue match for a URL: an entry with a matching path prefix wins,
 * then the entry with the longest matching domain (ATT-03).
 */
export function matchUrl(url, catalogue = CATALOGUE) {
  const u = typeof url === 'string' ? parseUrl(url) : url;
  if (!u || !u.hostname) return null;
  const found = candidates(u.hostname, catalogue);
  if (!found.length) return null;
  let best = null;
  let bestScore = -1;
  for (const { entry, domain } of found) {
    let score = domain.length;
    if (entry.paths?.length) {
      const hit = entry.paths.filter((p) => u.pathname.startsWith(p)).sort((a, b) => b.length - a.length)[0];
      if (!hit) continue;
      score += 10_000 + hit.length;
    }
    if (score > bestScore) {
      best = entry;
      bestScore = score;
    }
  }
  return best;
}

/** Best host-level match: entries tied to a path are skipped, so one script does not label a whole host. */
export function matchHost(host, catalogue = CATALOGUE) {
  const found = candidates(host, catalogue).filter(({ entry }) => !entry.paths?.length);
  if (!found.length) return null;
  return found.sort((a, b) => b.domain.length - a.domain.length)[0].entry;
}

// ---- TLS terminator ---------------------------------------------------------

/**
 * Name the party that terminates TLS, from the allowlisted response headers (ATT-05).
 * @param {Array<object>} resources resources of one endpoint
 */
export function detectTlsTerminator(resources) {
  for (const rule of TLS_TERMINATORS) {
    for (const r of resources) {
      if (rule.header) {
        const value = r.headers?.[rule.header[0]];
        if (value && rule.header[1].test(value)) return { organisation: rule.organisation, signal: `${rule.header[0]}: ${value}` };
      } else if (rule.present && r.headerPresence?.includes(rule.present)) {
        return { organisation: rule.organisation, signal: `${rule.present} header` };
      }
    }
  }
  return null;
}

// ---- heuristics for endpoints the catalogue does not know -------------------

const API_TYPES = new Set(['XHR', 'Fetch', 'EventSource', 'WebSocket', 'WebTransport', 'Preflight', 'Ping']);

/** A cautious category guess from resource types alone. Always marked as inferred. */
export function inferCategory(resources) {
  const counted = resources.filter((r) => r.type !== 'Preflight');
  if (!counted.length) return null;
  if (counted.every((r) => r.type === 'Font')) return 'fonts';
  if (counted.every((r) => r.type === 'Media')) return 'media';
  if (counted.every((r) => API_TYPES.has(r.type))) return 'api';
  return null;
}

// ---- initiator chains -------------------------------------------------------

const MAX_CHAIN = 64;

/**
 * Walks parent links for a set of resources and memoises the result.
 * A chain runs from the top-level document down to the resource (ATT-01).
 */
export class ChainResolver {
  /** @param {Map<number, object>} resourcesById */
  constructor(resourcesById) {
    this.resources = resourcesById;
    this.cache = new Map();
  }

  /**
   * @returns {{depth: number, component: number|null, componentUrl: string, root: number|null}}
   *   depth      number of initiator links between the top-level document and the resource;
   *              redirect and preflight hops are not counted
   *   component  id of the resource that initiated this one (redirect hops skipped)
   */
  info(id) {
    const cached = this.cache.get(id);
    if (cached) return cached;
    // Iterative walk so a hostile or cyclic graph cannot overflow the stack.
    const path = [];
    const seen = new Set();
    let cursor = id;
    let base = null;
    while (cursor !== null && cursor !== undefined) {
      const hit = this.cache.get(cursor);
      if (hit) { base = hit; break; }
      if (seen.has(cursor) || path.length >= MAX_CHAIN) break;
      seen.add(cursor);
      const resource = this.resources.get(cursor);
      if (!resource) break;
      path.push(resource);
      cursor = resource.initiator?.parent ?? null;
    }
    let parentInfo = base;
    let parentResource = base ? this.resources.get(cursor) : null;
    for (let i = path.length - 1; i >= 0; i--) {
      const resource = path[i];
      const link = resource.initiator?.link;
      const transparent = link === 'redirect' || link === 'preflight';
      let info;
      if (!parentResource) {
        // No recorded parent. Either this is the top-level document, or the initiating
        // script never appeared as a request (inline, injected or evaluated code).
        const orphan = resource.initiator?.link !== 'navigation' && resource.initiator?.url && resource.initiator.url !== resource.url;
        info = { depth: orphan ? 1 : 0, component: null, componentUrl: orphan ? resource.initiator.url : '', root: resource.id };
      } else if (transparent) {
        info = { depth: parentInfo.depth, component: parentInfo.component, componentUrl: parentInfo.componentUrl, root: parentInfo.root };
      } else {
        info = { depth: parentInfo.depth + 1, component: parentResource.id, componentUrl: parentResource.url, root: parentInfo.root };
      }
      this.cache.set(resource.id, info);
      parentInfo = info;
      parentResource = resource;
    }
    return this.cache.get(id) ?? { depth: 0, component: null, componentUrl: '', root: null };
  }

  /** The chain as a list of nodes, top-level document first. */
  chain(id) {
    const nodes = [];
    const seen = new Set();
    let cursor = id;
    while (cursor !== null && cursor !== undefined && !seen.has(cursor) && nodes.length < MAX_CHAIN) {
      seen.add(cursor);
      const resource = this.resources.get(cursor);
      if (!resource) break;
      nodes.push({
        id: resource.id,
        url: resource.url,
        type: resource.type,
        link: resource.initiator?.link ?? 'other',
        line: resource.initiator?.line ?? null,
      });
      cursor = resource.initiator?.parent ?? null;
    }
    const last = this.resources.get(nodes[nodes.length - 1]?.id);
    if (last && last.initiator?.parent == null && last.initiator?.url && last.initiator.link !== 'navigation' && last.initiator.url !== last.url) {
      // The initiating script never appeared as a request (for example an injected or inline script).
      nodes.push({ id: null, url: last.initiator.url, type: 'Script', link: 'other', line: null });
    }
    return nodes.reverse();
  }
}

/**
 * Extensions that are part of Chrome and act for the browser itself. Their requests are
 * not those of “another extension”: nobody installed them and nobody can remove them.
 */
const BROWSER_COMPONENTS = new Set([
  'mhjfbmdgcfjbbpaeojofohoefgiehjai', // the PDF viewer
]);

/** ID of the extension an address belongs to, when it is one a person installed. */
function otherExtension(url) {
  const id = extensionIdOf(url);
  return id && !BROWSER_COMPONENTS.has(id) ? id : null;
}

/**
 * Tells requests that another browser extension caused apart from those of the page.
 *
 * A request is an extension's when it loads from the extension itself, when every script
 * on its initiator stack belongs to one extension, or when the request that started it
 * is an extension's (a script the extension put into the page, a frame it opened, a
 * redirect hop). A stack that holds a script of the page as well stays with the page:
 * an extension that wraps fetch for every caller must not take the site's own traffic
 * out of the result. In doubt the request counts for the site.
 */
export class ExtensionResolver {
  /** @param {Map<number, object>} resourcesById */
  constructor(resourcesById) {
    this.resources = resourcesById;
    this.cache = new Map();
  }

  /**
   * What the resource says by itself.
   * @returns {string|null|undefined} extension ID, null for "the page", undefined for "ask the initiating request"
   */
  own(resource) {
    // A file of an extension. A file of the browser's own viewer counts as the page.
    if (extensionIdOf(resource.url)) return otherExtension(resource.url);
    const stack = resource.initiator?.stack ?? [];
    if (stack.length) {
      const ids = stack.map(otherExtension);
      if (ids.every(Boolean)) return ids.every((id) => id === ids[0]) ? ids[0] : null;
      if (ids.some(Boolean)) return null;
      return undefined;
    }
    return otherExtension(resource.initiator?.url) ?? undefined;
  }

  /** @returns {string|null} ID of the extension that caused the request, or null */
  of(id) {
    if (this.cache.has(id)) return this.cache.get(id);
    const path = [];
    const seen = new Set();
    let cursor = id;
    let answer = null;
    while (cursor !== null && cursor !== undefined && !seen.has(cursor) && path.length < MAX_CHAIN) {
      if (this.cache.has(cursor)) { answer = this.cache.get(cursor); break; }
      seen.add(cursor);
      const resource = this.resources.get(cursor);
      if (!resource) break;
      path.push(cursor);
      const own = this.own(resource);
      if (own !== undefined) { answer = own; break; }
      cursor = resource.initiator?.parent ?? null;
    }
    for (const step of path) this.cache.set(step, answer);
    return answer;
  }
}

/** Short display name for a component URL: file name, falling back to host. */
export function componentDisplayName(url) {
  const u = parseUrl(url);
  if (!u) return url || UNATTRIBUTED;
  if (!u.hostname) return url;
  const file = u.pathname.split('/').filter(Boolean).pop();
  return file ? `${u.hostname}/…/${file}`.replace('/…/', u.pathname.split('/').filter(Boolean).length > 1 ? '/…/' : '/') : u.hostname;
}
