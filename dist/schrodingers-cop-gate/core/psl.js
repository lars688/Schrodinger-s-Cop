// Registrable domain (eTLD+1) lookup against the bundled Public Suffix List.
// Both the ICANN and the private section are used, as browsers do, so that
// two tenants of github.io or azurewebsites.net count as different parties.

import { PSL_EXACT, PSL_WILDCARD, PSL_EXCEPTION, PSL_VERSION } from './data/psl.js';

let exact;
let wildcard;
let exception;

function load() {
  if (exact) return;
  exact = new Set(PSL_EXACT.split(','));
  wildcard = new Set(PSL_WILDCARD.split(','));
  exception = new Set(PSL_EXCEPTION.split(','));
}

export { PSL_VERSION };

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

export function isIpAddress(host) {
  return IPV4.test(host) || host.includes(':') || (host.startsWith('[') && host.endsWith(']'));
}

/**
 * The public suffix of a host name, per the PSL algorithm.
 * @param {string} host lower-case ASCII host name
 */
export function publicSuffix(host) {
  load();
  const labels = host.split('.');
  // Walk from the longest candidate to the shortest; the first hit is the longest rule.
  for (let i = 0; i < labels.length; i++) {
    const candidate = labels.slice(i).join('.');
    if (exception.has(candidate)) return labels.slice(i + 1).join('.');
    if (exact.has(candidate)) return candidate;
    if (i + 1 < labels.length && wildcard.has(labels.slice(i + 1).join('.'))) return candidate;
  }
  // Default rule "*": the last label is the suffix.
  return labels[labels.length - 1];
}

/**
 * The registrable domain of a host (eTLD+1). Hosts without one, such as IP addresses,
 * single labels and bare public suffixes, are returned unchanged, so every host maps
 * to exactly one site.
 */
export function registrableDomain(host) {
  if (!host) return '';
  let h = String(host).toLowerCase().replace(/\.$/, '');
  if (isIpAddress(h)) return h;
  const labels = h.split('.');
  if (labels.length < 2) return h;
  const suffix = publicSuffix(h);
  if (suffix === h) return h;
  const suffixLabels = suffix.split('.').length;
  return labels.slice(labels.length - suffixLabels - 1).join('.');
}

/** True when `host` is the domain itself or one of its subdomains. */
export function isWithinDomain(host, domain) {
  if (!host || !domain) return false;
  const h = String(host).toLowerCase();
  const d = String(domain).toLowerCase();
  return h === d || h.endsWith(`.${d}`);
}

/** True when both hosts share a registrable domain. */
export function sameSite(a, b) {
  return registrableDomain(a) === registrableDomain(b);
}
