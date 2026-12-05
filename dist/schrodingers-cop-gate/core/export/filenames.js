// Export file names: target domain and UTC timestamp (EXP-10), ASCII form of the product name.

import { utcStamp } from '../util.js';

export const FILE_PREFIX = 'schrodingers-cop';

function safeDomain(domain) {
  return String(domain ?? 'unknown').toLowerCase().replace(/[^a-z0-9.-]+/g, '-').replace(/^[.-]+|[.-]+$/g, '').slice(0, 80) || 'unknown';
}

/**
 * @param {{targetDomain: string, startedAt?: string, startedAtMs?: number}} meta
 * @param {string} kind for example 'cbom', 'resources', 'endpoints', 'recording'
 * @param {string} extension without the dot
 */
export function exportFileName(meta, kind, extension) {
  const when = meta.startedAtMs ?? (Date.parse(meta.startedAt ?? '') || Date.now());
  return `${FILE_PREFIX}_${safeDomain(meta.targetDomain)}_${utcStamp(when)}_${kind}.${extension}`;
}

/** File name of a contact pack. The host comes from the page: an IPv6 literal or an odd name must still give a valid file name. */
export function contactFileName(host) {
  return `${FILE_PREFIX}_contact_${safeDomain(host)}.txt`;
}

/** Folder name for a gate bundle download. */
export function bundleFolderName(meta) {
  const when = meta.startedAtMs ?? (Date.parse(meta.startedAt ?? '') || Date.now());
  return `${FILE_PREFIX}-gate_${safeDomain(meta.targetDomain)}_${utcStamp(when)}`;
}

export function comparisonFileName(first, second, extension) {
  const a = utcStamp(first.startedAtMs ?? (Date.parse(first.startedAt ?? '') || Date.now()));
  const b = utcStamp(second.startedAtMs ?? (Date.parse(second.startedAt ?? '') || Date.now()));
  return `${FILE_PREFIX}_${safeDomain(second.targetDomain)}_${a}_vs_${b}_comparison.${extension}`;
}
