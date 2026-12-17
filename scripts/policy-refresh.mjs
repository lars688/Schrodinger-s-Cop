// Refresh the registry inputs of the policy pack (WP10): fetch the IANA TLS Supported Groups
// and SignatureScheme registries and the CycloneDX cryptography registry, add every IANA entry
// the pack does not hold yet as class "unknown" (nobody reviewed it), record the new source
// hashes and dates, bump packVersion, rebundle, and write a pull request body for review.
//
// It never classifies anything. A class other than "unknown" comes only from a reviewer, and
// IANA's Recommended column is copied as a field of its own, never read as a class. Existing
// entries keep their class; only their iana fields follow IANA. An entry IANA no longer lists
// is kept and reported.
//
//   node scripts/policy-refresh.mjs [--summary <file>] [--dry-run] [--offline <dir>]
//
//   --summary <file>  write the Markdown pull request body to <file>
//   --dry-run         print the summary, write nothing
//   --offline <dir>   read tls-parameters-8.csv, tls-signaturescheme.csv, tls-parameters.xml
//                     and cryptography-defs.json from <dir> instead of the network
//
// Exits 0 and prints "no changes" when the registries match policy/sources/.

import { createHash } from 'node:crypto';
import { appendFileSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

import { bundledText } from './policy-bundle.mjs';

export const SOURCE_IDS = Object.freeze({
  groups: 'iana-tls-groups',
  sigs: 'iana-tls-signaturescheme',
  cyclonedx: 'cyclonedx-cryptography-defs',
});
export const IANA_XML_URL = 'https://www.iana.org/assignments/tls-parameters/tls-parameters.xml';
const OFFLINE_FILES = Object.freeze({
  groupsCsv: 'tls-parameters-8.csv',
  sigsCsv: 'tls-signaturescheme.csv',
  ianaXml: 'tls-parameters.xml',
  cyclonedxText: 'cryptography-defs.json',
});
const USER_AGENT = 'policy-refresh/1.0 (+https://github.com/lars688/Schrodinger-s-Cop)';
const ALLOWED_HOSTS = new Set(['www.iana.org', 'raw.githubusercontent.com']);

/** Text as stored in policy/sources/: no byte order mark, LF line endings. */
export function normaliseText(text) {
  return String(text).replace(/^﻿/, '').replace(/\r\n?/g, '\n');
}

export function sha256(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/** RFC 4180 CSV: quoted fields may hold commas, doubled quotes and line breaks. */
export function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = '';
  let quoted = false;
  const s = normaliseText(text);
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quoted) {
      if (c === '"' && s[i + 1] === '"') { field += '"'; i++; }
      else if (c === '"') quoted = false;
      else field += c;
    } else if (c === '"') quoted = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\n') { row.push(field); rows.push(row); row = []; field = ''; }
    else field += c;
  }
  if (field !== '' || row.length) { row.push(field); rows.push(row); }
  return rows.filter((r) => r.some((f) => f !== ''));
}

function csvRecords(text) {
  const [header, ...rows] = parseCsv(text);
  if (!header) return [];
  const names = header.map((h) => h.trim());
  return rows.map((r) => Object.fromEntries(names.map((n, i) => [n, (r[i] ?? '').trim()])));
}

const isUnassigned = (description) => /^(Unassigned|Reserved)/i.test(description);
const stripObsolete = (description) => description.replace(/\s*\(OBSOLETE\)\s*$/i, '');
const RECOMMENDED = new Set(['Y', 'N', 'D', '']);
const recommendedOf = (r) => (RECOMMENDED.has(r) ? r : '');

/**
 * Assigned rows of the IANA TLS Supported Groups CSV (decimal values), as pack iana blocks.
 * Range rows, Unassigned and Reserved rows are skipped.
 */
export function parseGroupsCsv(text) {
  const out = [];
  for (const r of csvRecords(text)) {
    if (!/^\d+$/.test(r.Value ?? '')) continue;
    const description = r.Description ?? '';
    if (!description || isUnassigned(description)) continue;
    const value = Number(r.Value);
    if (value > 0xffff) continue;
    out.push({
      value,
      codePoint: `0x${value.toString(16).toUpperCase().padStart(4, '0')}`,
      name: stripObsolete(description),
      description,
      recommended: recommendedOf(r.Recommended ?? ''),
      reference: r.Reference ?? '',
      comment: r.Comment ?? '',
    });
  }
  return out.sort((a, b) => a.value - b.value);
}

/**
 * Assigned rows of the IANA TLS SignatureScheme CSV (0x hex values), as pack iana blocks.
 * Code points are lower case, as in the existing entries. The description is kept only when
 * it differs from the name, for example when IANA marks a scheme OBSOLETE.
 */
export function parseSigsCsv(text) {
  const out = [];
  for (const r of csvRecords(text)) {
    if (!/^0x[0-9A-Fa-f]{4}$/.test(r.Value ?? '')) continue;
    const description = r.Description ?? '';
    if (!description || isUnassigned(description)) continue;
    const name = stripObsolete(description);
    const iana = { value: Number.parseInt(r.Value.slice(2), 16), codePoint: r.Value.toLowerCase(), name };
    if (name !== description) iana.description = description;
    Object.assign(iana, { recommended: recommendedOf(r.Recommended ?? ''), reference: r.Reference ?? '', comment: r.Comment ?? '' });
    out.push(iana);
  }
  return out.sort((a, b) => a.value - b.value);
}

/** The registry date of tls-parameters.xml: its first <updated> element. */
export function ianaUpdatedFromXml(xml) {
  const m = /<updated>\s*(\d{4}-\d{2}-\d{2})\s*<\/updated>/.exec(String(xml));
  return m ? m[1] : null;
}

function cyclonedxLastUpdated(text) {
  try {
    const v = JSON.parse(text).lastUpdated;
    return typeof v === 'string' && /^\d{4}-\d{2}-\d{2}/.test(v) ? v.slice(0, 10) : null;
  } catch {
    return null;
  }
}

/** Next packVersion: same month as today → N+1, otherwise YYYY.MM.0 of today's month. */
export function nextPackVersion(current, today) {
  const month = `${today.slice(0, 4)}.${today.slice(5, 7)}`;
  const m = /^(\d{4})\.(\d{2})\.(\d+)$/.exec(String(current ?? ''));
  if (m && `${m[1]}.${m[2]}` === month) return `${month}.${Number(m[3]) + 1}`;
  return `${month}.0`;
}

const IANA_FIELDS = ['name', 'description', 'recommended', 'reference', 'comment'];

function newGroup(iana) {
  return { iana, aliases: [], class: 'unknown', kexCounts: false, cyclonedx: null, review: null };
}
function newSig(iana) {
  return { iana, class: 'unknown', cyclonedx: null, review: null };
}

/** Rebuild an iana block in the pack's key order, keeping description only where it belongs. */
function updatedIana(old, fresh, kind) {
  const out = { value: old.value, codePoint: old.codePoint, name: fresh.name };
  if (kind === 'group' || fresh.description !== undefined || old.description !== undefined) {
    out.description = fresh.description ?? fresh.name;
  }
  out.recommended = fresh.recommended;
  out.reference = fresh.reference;
  out.comment = fresh.comment;
  return out;
}

function mergeEntries(entries, fresh, kind, make, changes) {
  const byValue = new Map(fresh.map((f) => [f.value, f]));
  const known = new Set();
  const merged = [];
  for (const entry of entries) {
    known.add(entry.iana.value);
    const f = byValue.get(entry.iana.value);
    if (!f) {
      changes.vanished.push({ kind, value: entry.iana.value, codePoint: entry.iana.codePoint, name: entry.iana.name, class: entry.class });
      merged.push(entry);
      continue;
    }
    const iana = updatedIana(entry.iana, f, kind);
    const fields = [];
    for (const k of IANA_FIELDS) {
      if ((entry.iana[k] ?? undefined) !== (iana[k] ?? undefined)) fields.push({ field: k, from: entry.iana[k] ?? null, to: iana[k] ?? null });
    }
    if (fields.length) {
      changes.changed.push({ kind, value: entry.iana.value, codePoint: entry.iana.codePoint, name: entry.iana.name, class: entry.class, fields });
      merged.push({ ...entry, iana });
    } else {
      merged.push(entry);
    }
  }
  for (const f of fresh) {
    if (known.has(f.value)) continue;
    const entry = make(f);
    changes.added.push({ kind, value: f.value, codePoint: f.codePoint, name: f.name, recommended: f.recommended, reference: f.reference });
    merged.push(entry);
  }
  return merged.sort((a, b) => a.iana.value - b.iana.value);
}

/**
 * Merge fresh registry inputs into a pack. Pure: the pack passed in is not changed.
 * @param {object} pack the current policy pack
 * @param {{groupsCsv: string, sigsCsv: string, ianaUpdated: string|null, cyclonedxText: string}} inputs
 * @param {{today: string}} options today as YYYY-MM-DD
 * @returns {{pack: object, changes: {any: boolean, added: object[], changed: object[], vanished: object[],
 *   cyclonedx: {from: string|null, to: string|null}|null, sources: object[], files: Record<string, string>,
 *   packVersion: {from: string, to: string}}}}
 *   files maps a pack source file path (sources/...) to its new LF text, for each file that changed.
 */
export function mergeRegistry(pack, inputs, { today }) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(today))) throw new Error('mergeRegistry needs today as YYYY-MM-DD.');
  const next = structuredClone(pack);
  const text = {
    [SOURCE_IDS.groups]: normaliseText(inputs.groupsCsv),
    [SOURCE_IDS.sigs]: normaliseText(inputs.sigsCsv),
    [SOURCE_IDS.cyclonedx]: normaliseText(inputs.cyclonedxText),
  };
  const changes = { any: false, added: [], changed: [], vanished: [], cyclonedx: null, sources: [], files: {}, packVersion: { from: pack.packVersion, to: pack.packVersion } };

  const groups = parseGroupsCsv(text[SOURCE_IDS.groups]);
  const sigs = parseSigsCsv(text[SOURCE_IDS.sigs]);
  if (!groups.length) throw new Error('The IANA TLS Supported Groups CSV has no assigned rows.');
  if (!sigs.length) throw new Error('The IANA TLS SignatureScheme CSV has no assigned rows.');
  try { JSON.parse(text[SOURCE_IDS.cyclonedx]); } catch { throw new Error('The CycloneDX cryptography registry is not JSON.'); }

  for (const source of next.sources) {
    if (!(source.id in text)) continue;
    const body = text[source.id];
    const hash = sha256(body);
    if (hash === source.sha256) continue;
    const isCdx = source.id === SOURCE_IDS.cyclonedx;
    const registryUpdated = isCdx ? cyclonedxLastUpdated(body) : inputs.ianaUpdated ?? null;
    changes.sources.push({ id: source.id, file: source.file, sha256: { from: source.sha256 ?? null, to: hash }, registryUpdated: { from: source.registryUpdated ?? null, to: registryUpdated ?? source.registryUpdated ?? null } });
    if (isCdx) changes.cyclonedx = { from: source.registryUpdated ?? null, to: registryUpdated };
    source.sha256 = hash;
    source.fetched = today;
    if (registryUpdated) source.registryUpdated = registryUpdated;
    if (source.file) changes.files[source.file] = body;
  }

  next.groups = mergeEntries(next.groups, groups, 'group', newGroup, changes);
  next.signatureSchemes = mergeEntries(next.signatureSchemes, sigs, 'signatureScheme', newSig, changes);

  changes.any = Boolean(changes.sources.length || changes.added.length || changes.changed.length);
  if (!changes.any) return { pack: structuredClone(pack), changes };

  next.packVersion = nextPackVersion(pack.packVersion, today);
  next.published = today;
  changes.packVersion.to = next.packVersion;
  return { pack: next, changes };
}

const KIND_TEXT = { group: 'Supported Group', signatureScheme: 'SignatureScheme' };
const oneLine = (s) => String(s ?? '').replace(/[\r\n]+/g, ' ');
// Registry text in running Markdown: every character that Markdown or GitHub reads as markup
// is escaped, the backslash included, so a backslash in the input cannot undo the next escape.
const md = (s) => oneLine(s).replace(/[\\`*_[\]<>|~]/g, '\\$&');
// Registry text as a code span, shown as it is. CommonMark knows no escapes inside a code span,
// so the fence is one backtick longer than the longest run of backticks in the text.
const code = (s) => {
  const text = oneLine(s);
  const fence = '`'.repeat(Math.max(0, ...(text.match(/`+/g) ?? []).map((run) => run.length)) + 1);
  const pad = /^`|`$/.test(text) ? ' ' : '';
  return `${fence}${pad}${text}${pad}${fence}`;
};
const shown = (v) => (v === null || v === undefined ? '(none)' : v === '' ? '(empty)' : code(v));

/** The Markdown pull request body for a refresh. */
export function summaryMarkdown(changes, { today } = {}) {
  const lines = [];
  if (!changes.any) return 'Policy registry refresh: no changes.\n';
  lines.push(`# Policy pack ${changes.packVersion.to}: registry refresh`);
  lines.push('');
  lines.push(`Automated refresh of the IANA TLS registries and the CycloneDX cryptography registry${today ? ` on ${today}` : ''}. packVersion ${changes.packVersion.from} → ${changes.packVersion.to}.`);
  lines.push('The script classifies nothing: every new entry is `class: "unknown"` with `review: null` until a reviewer classifies it. IANA\'s Recommended column is stored as a field and is never a class.');
  lines.push('');

  lines.push(`## New IANA entries (${changes.added.length})`);
  lines.push('');
  if (!changes.added.length) lines.push('None.');
  for (const a of changes.added) {
    lines.push(`- ${KIND_TEXT[a.kind]} ${a.codePoint} (${a.value}) ${code(a.name)}: added as class unknown, needs review. IANA Recommended: ${shown(a.recommended)}; reference: ${md(a.reference) || '(none)'}.`);
  }
  lines.push('');

  lines.push(`## Changed IANA fields of existing entries (${changes.changed.length})`);
  lines.push('');
  if (!changes.changed.length) lines.push('None.');
  for (const c of changes.changed) {
    lines.push(`- ${KIND_TEXT[c.kind]} ${c.codePoint} ${code(c.name)} (class ${c.class}, unchanged):`);
    for (const f of c.fields) lines.push(`  - ${f.field}: ${shown(f.from)} → ${shown(f.to)}`);
    if (c.kind === 'group' && c.fields.some((f) => f.field === 'name')) {
      lines.push('  - The name changed: the extension looks groups up by name and aliases. Consider adding the old name to `aliases`.');
    }
  }
  lines.push('');

  lines.push(`## Entries IANA no longer lists (${changes.vanished.length})`);
  lines.push('');
  if (!changes.vanished.length) lines.push('None.');
  for (const v of changes.vanished) {
    lines.push(`- ${KIND_TEXT[v.kind]} ${v.codePoint} ${code(v.name)} (class ${v.class}): kept in the pack. Decide whether it should stay.`);
  }
  lines.push('');

  lines.push('## CycloneDX cryptography registry');
  lines.push('');
  if (changes.cyclonedx) {
    lines.push(`- Registry changed: lastUpdated ${changes.cyclonedx.from ?? '(none)'} → ${changes.cyclonedx.to ?? '(none)'}. The pack does not derive classes from it; check whether the \`cyclonedx\` fields of reviewed entries still match its names.`);
  } else {
    lines.push('Unchanged.');
  }
  lines.push('');

  lines.push('## Source files');
  lines.push('');
  if (!changes.sources.length) lines.push('Unchanged.');
  for (const s of changes.sources) {
    lines.push(`- \`policy/${s.file}\`: sha256 ${String(s.sha256.from).slice(0, 12)}… → ${s.sha256.to.slice(0, 12)}…, registry updated ${s.registryUpdated.from ?? '(none)'} → ${s.registryUpdated.to ?? '(none)'}.`);
  }
  lines.push('');

  lines.push('## Reviewer checklist');
  lines.push('');
  lines.push('- [ ] Each new entry: classify it (classical, pq, hybrid or symmetric) from a primary document (an RFC, a NIST FIPS or SP, the defining draft), or leave it `unknown`.');
  lines.push('- [ ] For each entry you classify: set `review.by`, `review.date` and `review.basis` (document and section), and fill `cyclonedx` with names from the CycloneDX registry.');
  lines.push('- [ ] Never derive a class from IANA\'s Recommended column: it is an IETF endorsement, not a class.');
  lines.push('- [ ] If you set `kexCounts` on a group (only a pq or hybrid group may count), or change the set of groups that count, bump `allowlist.version`.');
  lines.push('- [ ] Changed IANA fields: check that the class of each changed entry still holds (a name or reference change can mean a different construction).');
  lines.push('- [ ] Vanished entries: decide whether to keep them.');
  lines.push('- [ ] After edits: `node scripts/policy-bundle.mjs`, `npm run build`, then `npm test`, and commit `dist/` and the bills of materials too.');
  lines.push('');
  return lines.join('\n');
}

// ---------------------------------------------------------------- CLI

async function fetchText(url) {
  const host = new URL(url).host;
  if (!ALLOWED_HOSTS.has(host)) throw new Error(`Refusing to fetch from ${host}: only ${[...ALLOWED_HOSTS].join(' and ')} are used.`);
  const res = await fetch(url, { headers: { 'User-Agent': USER_AGENT, Accept: '*/*' }, redirect: 'follow', signal: AbortSignal.timeout(60_000) });
  if (!res.ok) throw new Error(`GET ${url}: HTTP ${res.status}`);
  return res.text();
}

async function readInputs(pack, offlineDir) {
  const url = (id) => {
    const s = pack.sources.find((x) => x.id === id);
    if (!s?.url) throw new Error(`The pack has no source ${id}.`);
    return s.url;
  };
  let raw;
  if (offlineDir) {
    raw = Object.fromEntries(Object.entries(OFFLINE_FILES).map(([k, f]) => [k, readFileSync(join(offlineDir, f), 'utf8')]));
  } else {
    const [groupsCsv, sigsCsv, ianaXml, cyclonedxText] = await Promise.all([
      fetchText(url(SOURCE_IDS.groups)), fetchText(url(SOURCE_IDS.sigs)), fetchText(IANA_XML_URL), fetchText(url(SOURCE_IDS.cyclonedx)),
    ]);
    raw = { groupsCsv, sigsCsv, ianaXml, cyclonedxText };
  }
  const ianaUpdated = ianaUpdatedFromXml(raw.ianaXml);
  if (!ianaUpdated) throw new Error('tls-parameters.xml has no <updated> date.');
  return { groupsCsv: raw.groupsCsv, sigsCsv: raw.sigsCsv, ianaUpdated, cyclonedxText: raw.cyclonedxText };
}

function argValue(args, name) {
  const i = args.indexOf(name);
  if (i < 0) return null;
  const v = args[i + 1];
  if (!v || v.startsWith('--')) throw new Error(`${name} needs a value.`);
  return v;
}

async function main(args) {
  const policyDir = new URL('../policy/', import.meta.url);
  const packUrl = new URL('policy-pack.json', policyDir);
  const generatedUrl = new URL('../extension/core/data/policy-pack.generated.js', import.meta.url);
  const dryRun = args.includes('--dry-run');
  const summaryFile = argValue(args, '--summary');
  const offline = argValue(args, '--offline');
  const today = new Date().toISOString().slice(0, 10);

  const pack = JSON.parse(readFileSync(packUrl, 'utf8'));
  const inputs = await readInputs(pack, offline);
  const { pack: merged, changes } = mergeRegistry(pack, inputs, { today });
  const summary = summaryMarkdown(changes, { today });

  if (process.env.GITHUB_OUTPUT && !dryRun) {
    appendFileSync(process.env.GITHUB_OUTPUT, `changed=${changes.any}\npackVersion=${merged.packVersion}\n`);
  }
  if (!changes.any) {
    console.log(`no changes (pack ${pack.packVersion}; IANA registry updated ${inputs.ianaUpdated})`);
    return;
  }
  if (dryRun) {
    process.stdout.write(summary);
    console.log(`\n(dry run: nothing written; would write pack ${merged.packVersion})`);
    return;
  }
  for (const [file, body] of Object.entries(changes.files)) writeFileSync(new URL(file, policyDir), body);
  const packText = `${JSON.stringify(merged, null, 1)}\n`;
  writeFileSync(packUrl, packText);
  writeFileSync(generatedUrl, bundledText(packText));
  if (summaryFile) writeFileSync(summaryFile, summary);
  console.log(`Policy pack ${changes.packVersion.from} → ${merged.packVersion}: ${changes.added.length} added as unknown, ${changes.changed.length} changed, ${changes.vanished.length} no longer listed by IANA${changes.cyclonedx ? ', CycloneDX registry changed' : ''}.`);
  if (summaryFile) console.log(`Pull request body written to ${summaryFile}.`);
}

const isMain = process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url;
if (isMain) {
  main(process.argv.slice(2)).catch((err) => {
    console.error(`policy-refresh: ${err.message}`);
    process.exit(1);
  });
}
