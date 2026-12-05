// Export file names (EXP-10). A name starts with what was tested and when, so the files of
// one recording sort together in the downloads folder:
//
//   example.com_2026-12-04_10-05_cbom.cdx.json
//   example.com_2026-12-04_10-05_endpoints.csv
//   example.com_2026-12-04_10-05_playwright/            (a folder of files)
//   example.com_2026-12-04_10-05_vs_2026-12-05_14-30_comparison.csv
//   example.com_2026-12-04_10-05_contact-pack_cdn.vendor.net.txt
//
// The time is when the recording started, in the local time of this browser, the way the
// panel shows it. The exact UTC time is inside every file. Only ASCII letters, digits, dot,
// hyphen and underscore are used, so a name is valid on every operating system.

/** What each export is called in its file name, and its extension. */
export const EXPORT_FILE_KINDS = Object.freeze({
  cbom: { label: 'cbom', extension: 'cdx.json' },
  sbom: { label: 'sbom', extension: 'cdx.json' },
  'resources-csv': { label: 'resources', extension: 'csv' },
  'endpoints-csv': { label: 'endpoints', extension: 'csv' },
  'vendor-asks': { label: 'vendor-asks', extension: 'csv' },
  native: { label: 'recording', extension: 'json' },
  'native-encrypted': { label: 'recording-encrypted', extension: 'json' },
  recorder: { label: 'devtools-recorder', extension: 'json' },
  'other-extensions': { label: 'other-extensions', extension: 'txt' },
  playwright: { label: 'playwright' },
  'gate-bundle': { label: 'gate-bundle' },
});

/** A host or domain as a safe part of a file name. */
function safeDomain(domain) {
  return String(domain ?? '').toLowerCase().replace(/[^a-z0-9.-]+/g, '-').replace(/^[.-]+|[.-]+$/g, '').slice(0, 80) || 'unknown';
}

function startOf(meta) {
  return meta?.startedAtMs ?? (Date.parse(meta?.startedAt ?? '') || Date.now());
}

const two = (n) => String(n).padStart(2, '0');

/** Date and time for a file name, in local time: 2026-12-04_10-05. */
export function fileStamp(input = Date.now()) {
  const d = input instanceof Date ? input : new Date(input);
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}_${two(d.getHours())}-${two(d.getMinutes())}`;
}

/** The start of every name of one recording: domain and start time. */
function baseName(meta) {
  return `${safeDomain(meta?.targetDomain)}_${fileStamp(startOf(meta))}`;
}

/**
 * File name of an export.
 * @param {{targetDomain: string, startedAt?: string, startedAtMs?: number}} meta
 * @param {keyof typeof EXPORT_FILE_KINDS} kind
 */
export function exportFileName(meta, kind) {
  const spec = EXPORT_FILE_KINDS[kind];
  if (!spec?.extension) throw new Error(`No file name for the export kind “${kind}”.`);
  return `${baseName(meta)}_${spec.label}.${spec.extension}`;
}

/** Folder name for an export of several files: the Playwright test and the gate bundle. */
export function exportFolderName(meta, kind) {
  const spec = EXPORT_FILE_KINDS[kind];
  if (!spec || spec.extension) throw new Error(`The export kind “${kind}” is not a folder.`);
  return `${baseName(meta)}_${spec.label}`;
}

/**
 * File name of a contact pack: the recording it comes from, then the endpoint it is about.
 * The host comes from the page: an IPv6 literal or an odd name must still give a valid file name.
 */
export function contactFileName(host, meta) {
  const about = `contact-pack_${safeDomain(host)}.txt`;
  return meta?.targetDomain ? `${baseName(meta)}_${about}` : about;
}

/** File name of a comparison: the domain, then both start times in the order compared. */
export function comparisonFileName(first, second, extension) {
  return `${safeDomain(second?.targetDomain)}_${fileStamp(startOf(first))}_vs_${fileStamp(startOf(second))}_comparison.${extension}`;
}
