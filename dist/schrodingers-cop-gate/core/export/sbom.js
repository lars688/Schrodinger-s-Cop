// Frontend SBOM: every script, stylesheet and framed document a recorded journey loaded,
// as a CycloneDX 1.7 bill of materials (summary-first redesign). Product and vendor come
// from the local catalogue, the loaded-by chain becomes the dependency graph.
//
// Bodies are never stored, so no version and no hash is known for any component. The
// metadata says so. URLs lose their query string and fragment unless the recording holds
// full URLs and the user asks for them.

import { CATALOGUE } from '../data/catalogue.js';
import { matchUrl } from '../attribution.js';
import { isWithinDomain } from '../psl.js';
import { fnv1a, redactUrl } from '../util.js';
import { SENSITIVITY_NOTICE } from './csv.js';
import { serialNumberFor } from './cbom-1.7.js';
import { schemaOf } from '../recording.js';

const NS = 'schrodingers-cop';
const prop = (name, value) => ({ name: `${NS}:${name}`, value: value === null || value === undefined ? '' : String(value) });

/** Resource types that make up the front end, with the CycloneDX component type of each. */
const SBOM_TYPES = Object.freeze({ Script: 'library', Stylesheet: 'file', Document: 'application' });

export const SBOM_LIMITS = 'Lists what the browser loaded during one recorded journey, by address. Response bodies are never stored, so no component has a version or a hash; the same address can serve different code at different times. Inline scripts and styles, and code loaded before the recording started, are not listed.';

/** Last path segment of a URL, or its host. */
function fileNameOf(url) {
  try {
    const u = new URL(url);
    const last = u.pathname.split('/').filter(Boolean).pop();
    return last ? decodeURIComponent(last) : u.hostname;
  } catch {
    return url;
  }
}

/**
 * @param {{meta: object, inventory: object, resources: object[]}} recording
 * @param {{fullUrls?: boolean, serialNumber?: string, timestamp?: string, catalogue?: object}} [options]
 */
export function toFrontendSbom(recording, options = {}) {
  const { meta, inventory } = recording;
  const catalogue = options.catalogue ?? CATALOGUE;
  const fullUrls = Boolean(options.fullUrls);
  const urlOf = (url) => (fullUrls ? url : redactUrl(url));
  const resourceInfo = inventory.resourceInfo ?? {};
  const integrityObserved = inventory.integrityObserved === true;
  const targetDomain = meta.targetDomain;
  const targetRef = `target:${targetDomain}`;

  const components = new Map(); // URL → component
  const loads = new Map(); // URL → Set of loader URLs ('' for the page)
  const pages = new Set();
  for (const r of recording.resources ?? []) {
    if (!r.url || resourceInfo[r.id]?.x || r.verdict === 'excluded' || !/^https?:/i.test(r.url)) continue;
    if (r.type === 'Document' && r.initiator?.link === 'navigation') { pages.add(urlOf(r.url)); continue; }
    const kind = SBOM_TYPES[r.type];
    if (!kind) continue;
    const url = urlOf(r.url);
    let c = components.get(url);
    if (!c) {
      const match = matchUrl(r.url, catalogue);
      let host = '';
      try { host = new URL(r.url).hostname; } catch { /* kept empty */ }
      const party = host && isWithinDomain(host, targetDomain) ? 'first' : 'third';
      c = { url, kind, resourceType: r.type, host, party, match, loads: 0, sri: { pinned: 0, total: 0 } };
      components.set(url, c);
      loads.set(url, new Set());
    }
    c.loads += 1;
    if (r.type !== 'Document') {
      c.sri.total += 1;
      if (r.sri === true) c.sri.pinned += 1;
    }
    const loader = resourceInfo[r.id]?.c;
    loads.get(url).add(loader ? urlOf(loader) : '');
  }

  const refOf = new Map([...components.keys()].map((url) => [url, `frontend:${components.get(url).resourceType.toLowerCase()}:${fnv1a(url)}`]));
  const sriText = (c) => {
    if (c.resourceType === 'Document') return 'not applicable';
    if (!integrityObserved) return 'not recorded';
    return c.sri.pinned === c.sri.total ? 'pinned' : c.sri.pinned === 0 ? 'not pinned' : `pinned ${c.sri.pinned} of ${c.sri.total}`;
  };

  const partyRank = { first: 0, third: 1 };
  const list = [...components.values()].sort((a, b) => partyRank[a.party] - partyRank[b.party] || (a.host < b.host ? -1 : a.host > b.host ? 1 : 0) || (a.url < b.url ? -1 : 1));
  const bomComponents = list.map((c) => {
    const out = {
      type: c.kind,
      'bom-ref': refOf.get(c.url),
      name: fileNameOf(c.url),
      description: c.match?.product ? `${c.match.product}, loaded as a ${c.resourceType.toLowerCase()}` : `${c.resourceType === 'Document' ? 'Framed document' : c.resourceType} loaded by the page`,
      externalReferences: [{ type: 'distribution', url: c.url }],
      properties: [
        prop('url', c.url),
        prop('host', c.host),
        prop('party', c.party),
        prop('resource-type', c.resourceType),
        prop('product', c.match?.product ?? ''),
        prop('vendor', c.match?.vendor ?? ''),
        prop('category', c.match?.category ?? (c.party === 'first' ? 'first-party' : 'unknown')),
        prop('catalogue-id', c.match?.id ?? ''),
        prop('sri', sriText(c)),
        prop('loads', c.loads),
        prop('loaded-by', [...loads.get(c.url)].map((u) => u || 'page').sort().join(' ')),
      ],
    };
    if (c.match?.vendor) out.supplier = { name: c.match.vendor };
    return out;
  });

  // The loaded-by chain: a component depends on what it loaded. What the page itself, an
  // inline script or code outside the list loaded hangs off the target.
  const dependsOn = new Map([[targetRef, new Set()], ...list.map((c) => [refOf.get(c.url), new Set()])]);
  for (const c of list) {
    const ref = refOf.get(c.url);
    for (const loader of loads.get(c.url)) {
      const parent = loader && refOf.get(loader);
      if (parent && parent !== ref) dependsOn.get(parent).add(ref);
      else dependsOn.get(targetRef).add(ref);
    }
  }

  const v = meta.versions ?? {};
  const counts = {
    scripts: list.filter((c) => c.resourceType === 'Script').length,
    stylesheets: list.filter((c) => c.resourceType === 'Stylesheet').length,
    frames: list.filter((c) => c.resourceType === 'Document').length,
    thirdParty: list.filter((c) => c.party === 'third').length,
  };
  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.7.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.7',
    serialNumber: options.serialNumber ?? serialNumberFor(`${meta.id}:sbom`),
    version: 1,
    metadata: {
      timestamp: options.timestamp ?? new Date().toISOString(),
      lifecycles: [{ phase: 'discovery' }],
      tools: {
        components: [{
          type: 'application',
          'bom-ref': 'tool:schrodingers-cop',
          name: 'Schrödinger’s Cop',
          version: String(v.extension || v.core || 'unknown'),
          description: 'Records the scripts, stylesheets and frames a site loads while it is used.',
        }],
      },
      component: {
        type: 'application',
        'bom-ref': targetRef,
        name: targetDomain,
        description: 'Front end of the target domain as loaded in one browser recording',
        properties: [
          prop('recording-id', meta.id),
          prop('recording-name', meta.name ?? ''),
          prop('started-at', meta.startedAt),
          prop('stopped-at', meta.stoppedAt ?? ''),
          prop('pages', [...pages].sort().join(' ')),
          prop('scripts', counts.scripts),
          prop('stylesheets', counts.stylesheets),
          prop('frames', counts.frames),
          prop('third-party-components', counts.thirdParty),
        ],
      },
      properties: [
        prop('limits', SBOM_LIMITS),
        prop('versions-and-hashes', 'not recorded: response bodies are never stored'),
        prop('sri', integrityObserved ? 'recorded' : 'not recorded in this recording'),
        prop('notice', SENSITIVITY_NOTICE),
        prop('schema', schemaOf(meta)),
        prop('catalogue-version', v.catalogue ?? catalogue.version ?? ''),
        prop('extension-version', v.extension ?? ''),
        prop('core-version', v.core ?? ''),
        prop('urls', fullUrls ? 'full' : 'query strings and fragments removed'),
      ],
    },
    components: bomComponents,
    dependencies: [...dependsOn.entries()].map(([ref, set]) => (set.size ? { ref, dependsOn: [...set].sort() } : { ref })),
  };
}

export function sbomJson(recording, options = {}) {
  return `${JSON.stringify(toFrontendSbom(recording, options), null, 2)}\n`;
}
