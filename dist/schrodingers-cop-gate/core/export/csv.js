// CSV exports (EXP-02 to EXP-07, section 8.3).

import { CA_KEY_BASIS_TEXT, caKeyNames, caKeyRuleLabel } from '../agility.js';
import { EVIDENCE_REASON_TEXT, sortRank, VERDICT } from '../classify.js';
import { ChainResolver, UNATTRIBUTED } from '../attribution.js';
import { hostPathOf, initiatorHostOf, loadedByIndex, siteResources } from '../inventory.js';
import { priorityMappingText, shelfLifeOf } from '../priority.js';
import { schemaOf } from '../recording.js';
import { dataFactsOf } from '../roles.js';
import { describeMix, requestState } from '../state.js';
import { signatureScheme } from '../data/tls-names.js';
import { byString, redactUrl } from '../util.js';
import { unprotectedRuleOf } from '../verdict.js';
import { linkKind as cspLinkKind } from '../csp/status.js';
import { citationText, evaluateHandshake, withPolicyPack } from '../crypto-policy.js';

export const LIMITS_STATEMENT = 'One client, one network path, one moment: this shows what one browser negotiated when it was recorded, not everything a server supports.';

/** Travels with every export: a recording is sensitive data (improvement brief, section 6). */
export const SENSITIVITY_NOTICE = 'Confidential: a recording is sensitive data. It lists the endpoints a site talks to and where data travels over weak connections.';

const FORMULA_START = /^[=+\-@\t\r]/;

/**
 * One CSV cell. Strings that a spreadsheet would run as a formula are neutralised
 * with a leading apostrophe (EXP-05), also when white space precedes the trigger.
 */
export function csvCell(value, delimiter = ',') {
  if (value === null || value === undefined) return '';
  if (typeof value === 'number') return Number.isFinite(value) ? String(value) : '';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  let s = String(value).replace(/\r\n|\r|\n/g, ' ');
  if (FORMULA_START.test(s) || FORMULA_START.test(s.trimStart())) s = `'${s}`;
  if (s.includes('"') || s.includes(delimiter) || s.includes(',') || s.includes(';') || /^\s|\s$/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

/**
 * Serialise rows. UTF-8 with a byte order mark and CRLF line ends, so Excel opens
 * the file cleanly in any locale (EXP-06).
 */
export function toCsv(header, rows, { delimiter = ',', bom = true } = {}) {
  const d = delimiter === ';' ? ';' : ',';
  const lines = [header.map((h) => csvCell(h, d)).join(d)];
  for (const row of rows) lines.push(row.map((cell) => csvCell(cell, d)).join(d));
  return `${bom ? '\uFEFF' : ''}${lines.join('\r\n')}\r\n`;
}

const RECORDING_COLUMNS = ['recording_id', 'target_domain', 'started_at', 'stopped_at', 'stop_reason', 'recording_verdict'];
const ENDPOINT_COLUMNS = ['host', 'port', 'party', 'category', 'organisation', 'tls_terminator', 'endpoint_verdict', 'flags', 'data_carrying'];
const RESOURCE_COLUMNS = ['url', 'resource_type', 'method', 'status', 'requested_at', 'initiator_type', 'initiator_url', 'component', 'vendor', 'chain_depth'];
const TLS_COLUMNS = ['http_protocol', 'tls_protocol', 'key_exchange_group', 'cipher', 'signature_scheme', 'auth_reading', 'cert_subject', 'cert_issuer', 'cert_valid_to', 'ech', 'remote_ip'];
const EVIDENCE_COLUMNS = ['verdict', 'rule_id', 'evidence_reason', 'contact'];
// Recording metadata and the limits statement travel with every row (EXP-07),
// so a row pasted into a supplier email still says what it is.
const META_COLUMNS = ['scheme', 'recording_name', 'chrome_version', 'extension_version', 'ruleset_version', 'pq_allowlist_version', 'catalogue_version', 'preflight', 'limits'];
// Columns added after the first release go to the end, so a column keeps its position.
// endpoint_verdict is the colour; endpoint_state says how the evidence is to be read.
const STATE_COLUMNS = ['endpoint_state', 'rule_ids', 'key_exchange_mix', 'evidence_quality', 'schema'];
const NOTICE_COLUMNS = ['notice'];
// Roles, data tier and Subresource Integrity of the endpoint (improvement brief, work
// package 2). Empty when the recording did not capture them.
const ROLE_COLUMNS = ['page_roles', 'data_tier', 'sri'];
// The same for one request, with its data facts: yes/no, counts and sizes, never a value.
const REQUEST_FACT_COLUMNS = ['request_roles', 'request_data_tier', 'transport', 'has_body', 'body_bytes', 'has_cookie_header', 'has_authorization_header', 'query_param_count', 'frame', 'integrity'];
// The page verdict of the recording, the findings of the endpoint and the hosts it was
// loaded through (improvement brief, work package 3). Empty when the recording did not
// capture roles. Per request, `loaded_by` is the path of that request; per endpoint, the
// path most of its requests took.
const CHAIN_COLUMNS = ['page_verdict', 'findings', 'loaded_by'];
const REQUEST_CHAIN_COLUMNS = ['initiator_host'];
// The shelf life of the recording, the priority of the endpoint (its most pressing
// finding) and the mapping that gave it (work package 4). The priority is empty for an
// endpoint without a finding that has one.
const PRIORITY_COLUMNS = ['shelf_life', 'priority', 'priority_mapping'];
// Certificate and signature agility of the endpoint (work package 5): the weakest class
// of its handshake signatures, and the leaf that runs out first. “not valid behind
// interception” in the band column for an intercepted endpoint.
const AGILITY_COLUMNS = ['signature_class', 'cert_lifetime_days', 'cert_remaining_days', 'cert_lifetime_band', 'cert_flags'];
// Who can act on the endpoint and what they can do (work package 7). Fix options are empty
// for an endpoint that needs none.
const OWNER_COLUMNS = ['owner_type', 'fix_options'];
// What the policy of the governing document says (work package 6): per endpoint its most
// loosely governed request, per request its own status. Empty when the recording did not
// capture policies, or for the top-level document, which no policy governs.
const CSP_COLUMNS = ['csp_status', 'csp_link'];
// The policy pack (WP10): its version, the profile and projection date of the statuses,
// the class of the key exchange (the only one that decides a colour), the statuses under the
// profile and the citation for the key exchange status. A status never changes a colour.
const POLICY_COLUMNS = ['policy_pack', 'policy_profile', 'policy_as_of', 'kex_class', 'kex_status', 'signature_status', 'cipher_status', 'policy_citation'];
// The CA keys above the certificate of the endpoint, read against the dated rules of browser
// vendors in the policy pack: the reading (affected, clear, not-read), the keys with how
// they were read, and the rule with its date. Empty when the recording was read with a pack
// that has no such rule, or the endpoint presented no certificate. They come last, so every
// column before them keeps its place. The reading never changes a colour.
const CA_KEY_COLUMNS = ['ca_key_status', 'ca_key', 'ca_key_rule'];
// The rule that makes a red endpoint unprotected today: R-CLEARTEXT (no encryption) or
// R-CERT (a certificate problem). Empty for every other endpoint. It says why within red
// and changes no colour. Added last, so every column before it keeps its place.
const UNPROTECTED_COLUMNS = ['unprotected_now'];

function policyHead(inventory) {
  const p = inventory.cryptoPolicy;
  return [p?.packVersion ?? '', p?.profileId ?? '', p?.asOfDate ?? ''];
}

function requestPolicyCells(r, handshake, inventory) {
  const p = inventory.cryptoPolicy;
  const reading = handshake && p ? evaluateHandshake({ protocol: r.tls.protocol, group: r.tls.group, sigScheme: r.tls.sigScheme, cipher: r.tls.cipher }, p.profileId, p.asOfDate) : null;
  return [...policyHead(inventory), reading?.kex?.class ?? '', reading?.kex?.status ?? '', reading?.signature?.status ?? '', reading?.cipher?.status ?? '', citationText(reading?.kex?.citation)];
}

function endpointPolicyCells(ep, inventory) {
  const kex = ep.connections.map((c) => c.policy?.kex).filter(Boolean);
  const worst = kex.find((k) => k.status === ep.policy?.kex) ?? null;
  return [...policyHead(inventory), join(kex.map((k) => k.class)), ep.policy?.kex ?? '', ep.policy?.signature ?? '', ep.policy?.cipher ?? '', citationText(worst?.citation)];
}

function cspCells(ep, info) {
  if (info) return [info.p ?? '', info.p && ep ? (cspLinkKind(ep.state, info.p) ?? '') : ''];
  return [ep?.csp?.status ?? '', ep?.csp?.link ?? ''];
}

function ownerCells(ep) {
  return [ep?.owner?.type ?? '', (ep?.fixes ?? []).join(' ')];
}

export const RESOURCE_CSV_HEADER = Object.freeze([...RECORDING_COLUMNS, ...ENDPOINT_COLUMNS, ...RESOURCE_COLUMNS, ...TLS_COLUMNS, ...EVIDENCE_COLUMNS, ...META_COLUMNS, 'request_state', ...STATE_COLUMNS, ...NOTICE_COLUMNS, ...ROLE_COLUMNS, ...REQUEST_FACT_COLUMNS, ...CHAIN_COLUMNS, ...REQUEST_CHAIN_COLUMNS, ...PRIORITY_COLUMNS, ...AGILITY_COLUMNS, ...OWNER_COLUMNS, ...CSP_COLUMNS, ...POLICY_COLUMNS, ...CA_KEY_COLUMNS, ...UNPROTECTED_COLUMNS]);
export const ENDPOINT_CSV_HEADER = Object.freeze([...RECORDING_COLUMNS, ...ENDPOINT_COLUMNS, ...TLS_COLUMNS, 'request_count', ...META_COLUMNS, ...STATE_COLUMNS, ...NOTICE_COLUMNS, ...ROLE_COLUMNS, ...CHAIN_COLUMNS, ...PRIORITY_COLUMNS, ...AGILITY_COLUMNS, ...OWNER_COLUMNS, ...CSP_COLUMNS, ...POLICY_COLUMNS, ...CA_KEY_COLUMNS, ...UNPROTECTED_COLUMNS]);

function recordingCells(meta, inventory) {
  return [meta.id, meta.targetDomain, meta.startedAt, meta.stoppedAt ?? '', meta.stopReason ?? '', inventory.verdict];
}

function preflightText(preflight) {
  if (!preflight) return 'not run';
  if (preflight.status === 'disabled') return 'disabled';
  if (preflight.status === 'pq-ok') return `PQ negotiated (${preflight.group}) with ${preflight.endpoint}`;
  if (preflight.status === 'no-pq') return `PQ not negotiated (${preflight.group || 'no group'}) with ${preflight.endpoint}`;
  return `${preflight.status}${preflight.endpoint ? ` with ${preflight.endpoint}` : ''}`;
}

function metaCells(meta, scheme) {
  const v = meta.versions ?? {};
  return [scheme, meta.name ?? '', v.chrome ?? '', v.extension ?? '', v.ruleSet ?? '', v.pqAllowlist ?? '', v.catalogue ?? '', preflightText(meta.preflight), LIMITS_STATEMENT];
}

function stateCells(ep, meta, inventory) {
  return [
    ep?.state ?? '',
    ep ? ep.ruleIds.join(' ') : '',
    ep?.state === 'inconsistent' ? describeMix(ep.mix) : '',
    inventory.evidenceQuality ?? '',
    schemaOf(meta),
  ];
}

function roleCells(ep) {
  return [
    ep?.pageRoles ? ep.pageRoles.join(' ') : '',
    ep?.dataTier ?? '',
    ep?.sri?.status ?? '',
  ];
}

/** Roles and data facts of one request. `info` is its entry in the inventory. */
function requestFactCells(r, info, integrityObserved) {
  const f = dataFactsOf(r);
  const pinnable = r.type === 'Script' || r.type === 'Stylesheet';
  return [
    info.r ? info.r.join(' ') : '',
    info.t ?? '',
    f.transport,
    f.hasBody,
    f.bodyBytes ?? '',
    f.hasCookieHeader,
    f.hasAuthorizationHeader,
    f.queryParamCount ?? '',
    r.frame ?? '',
    !integrityObserved || !pinnable ? '' : r.sri === true ? 'pinned' : 'not pinned',
  ];
}

/** Page verdict, findings and host path. `path` is a list of hosts. */
function chainCells(inventory, ep, path) {
  return [
    inventory.pageVerdict?.verdict ?? '',
    ep?.findings?.length ? ep.findings.join(' ') : '',
    path?.length ? path.join(' > ') : '',
  ];
}

/** Shelf life, priority of the endpoint and the mapping used. */
function priorityCells(inventory, meta, ep) {
  return [
    inventory.priority?.shelfLife ?? shelfLifeOf(meta?.shelfLife),
    ep?.priority ?? '',
    inventory.priority ? priorityMappingText(inventory.priority.mapping) : '',
  ];
}

/** Signature class and the leaf that runs out first. */
function agilityCells(ep) {
  const a = ep?.agility;
  if (!a) return ['', '', '', '', ''];
  if (a.status === 'intercepted') return ['', '', '', 'not valid behind interception', ''];
  return [a.signatureClass ?? '', a.leaf?.lifetimeDays ?? '', a.leaf?.remainingDays ?? '', a.leaf?.band ?? '', (a.flags ?? []).join(' ')];
}

function caKeyCells(ep) {
  const k = ep?.agility?.caKey;
  if (!k) return ['', '', ''];
  const keys = k.keys.length ? `${caKeyNames(k)}, ${CA_KEY_BASIS_TEXT[k.basis]}` : '';
  return [k.status, keys, caKeyRuleLabel(k)];
}

function endpointCells(ep) {
  return [
    ep.host, ep.port, ep.party, ep.category, ep.organisation,
    ep.tlsTerminator?.organisation ?? '',
    ep.verdict, ep.flags.join(' '), ep.dataCarrying,
  ];
}

function certDate(cert) {
  return cert?.validTo ? new Date(cert.validTo * 1000).toISOString() : '';
}

function join(values) {
  return [...new Set(values.filter((v) => v !== null && v !== undefined && v !== ''))].join(' | ');
}

/**
 * Resource-level rows, sorted red first and green last (EXP-03).
 * @param {{meta: object, inventory: object, resources: object[]}} recording
 * @param {{fullUrls?: boolean}} [options] full URLs only when the recording holds them (EXP-04)
 */
export function resourceRows(recording, options = {}) {
  // Read with the pack excerpt the recording is read with, as the view is (WP10).
  return withPolicyPack(recording.policyPack ?? null, () => resourceRowsOf(recording, options));
}

function resourceRowsOf(recording, { fullUrls = false } = {}) {
  const { meta, inventory } = recording;
  const endpoints = new Map(inventory.endpoints.map((e, i) => [e.key, { ep: e, order: i }]));
  const components = new Map(inventory.components.map((c) => [c.key, c]));
  const recCells = recordingCells(meta, inventory);
  const chains = new ChainResolver(new Map(recording.resources.map((r) => [r.id, r])));

  // Requests that another browser extension caused are not the site's and stay out.
  const sorted = siteResources(recording).sort((x, y) => {
    const ex = endpoints.get(x.endpoint);
    const ey = endpoints.get(y.endpoint);
    return sortRank(x.verdict, ex?.ep.dataCarrying) - sortRank(y.verdict, ey?.ep.dataCarrying)
      || (ex?.order ?? 1e9) - (ey?.order ?? 1e9)
      || x.id - y.id;
  });

  const rows = sorted.map((r) => {
    const entry = endpoints.get(r.endpoint);
    const ep = entry?.ep;
    const info = inventory.resourceInfo[r.id] ?? { d: 0, c: null };
    const component = info.c ? components.get(info.c) : null;
    const cert = r.certKey ? inventory.certs[r.certKey] : null;
    const handshake = r.tls && !r.fromServiceWorker && !r.fromDiskCache && !r.fromMemoryCache && !r.fromPrefetchCache;
    const conn = handshake && ep ? ep.connections.find((c) => c.tlsProtocol === r.tls.protocol && c.group === r.tls.group && c.certKey === r.certKey) : null;
    const url = fullUrls && r.fullUrl ? r.fullUrl : redactUrl(r.url);
    return [
      ...recCells,
      ...(ep ? endpointCells(ep) : [r.host, r.port || '', '', '', '', '', r.verdict === VERDICT.EXCLUDED ? 'excluded' : '', '', false]),
      url, r.type, r.method, r.status ?? '', r.at,
      r.initiator?.type ?? '', r.initiator?.url ?? '',
      component ? (component.product ?? component.url) : (info.c ?? ''),
      component ? (component.vendor ?? (component.party === 'first' ? 'first party' : UNATTRIBUTED)) : '',
      info.d,
      r.httpProtocol ?? '',
      handshake ? r.tls.protocol : '',
      handshake ? r.tls.group : '',
      handshake ? r.tls.cipher : '',
      handshake ? (signatureScheme(r.tls.sigScheme)?.name ?? '') : '',
      conn?.authReading ?? (handshake ? 'unknown' : ''),
      handshake ? (cert?.subject ?? '') : '',
      handshake ? (cert?.issuer ?? '') : '',
      handshake ? certDate(cert) : '',
      handshake ? Boolean(r.tls.ech) : '',
      r.remoteIp ?? '',
      r.verdict, r.ruleId,
      r.evidenceReason ?? '',
      ep?.contact ?? '',
      ...metaCells(meta, r.scheme),
      info.s ?? requestState(r).state,
      ...stateCells(ep, meta, inventory),
      SENSITIVITY_NOTICE,
      ...roleCells(ep),
      ...requestFactCells(r, info, inventory.integrityObserved === true),
      ...chainCells(inventory, ep, r.endpoint ? hostPathOf(chains, r.id) : null),
      initiatorHostOf(r),
      ...priorityCells(inventory, meta, ep),
      ...agilityCells(ep),
      ...ownerCells(ep),
      ...cspCells(ep, info),
      ...requestPolicyCells(r, handshake, inventory),
      ...caKeyCells(ep),
      unprotectedRuleOf(ep) ?? '',
    ];
  });
  return { header: [...RESOURCE_CSV_HEADER], rows };
}

/** Endpoint summary rows: the Recording, Endpoint and TLS groups plus a request count. */
export function endpointRows(recording) {
  return withPolicyPack(recording.policyPack ?? null, () => endpointRowsOf(recording));
}

function endpointRowsOf(recording) {
  const { meta, inventory } = recording;
  const recCells = recordingCells(meta, inventory);
  const loadedBy = loadedByIndex(recording.resources ?? [], { resourceInfo: inventory.resourceInfo, limit: 1 });
  const rows = inventory.endpoints.map((ep) => {
    const cs = ep.connections;
    const certs = ep.certKeys.map((k) => inventory.certs[k]).filter(Boolean);
    return [
      ...recCells,
      ...endpointCells(ep),
      join(cs.map((c) => c.httpProtocol)),
      join(cs.map((c) => c.tlsProtocol)),
      join(cs.map((c) => c.group)),
      join(cs.map((c) => c.cipher)),
      join(cs.map((c) => c.sigSchemeName)),
      ep.authReading,
      join(certs.map((c) => c.subject)),
      join(certs.map((c) => c.issuer)),
      join(certs.map(certDate)),
      join(cs.filter((c) => c.ech !== null).map((c) => String(c.ech))),
      join(cs.map((c) => c.remoteIp)),
      ep.requestCount,
      ...metaCells(meta, ep.scheme),
      ...stateCells(ep, meta, inventory),
      SENSITIVITY_NOTICE,
      ...roleCells(ep),
      ...chainCells(inventory, ep, loadedBy.get(ep.key)?.paths[0]?.hosts),
      ...priorityCells(inventory, meta, ep),
      ...agilityCells(ep),
      ...ownerCells(ep),
      ...cspCells(ep, null),
      ...endpointPolicyCells(ep, inventory),
      ...caKeyCells(ep),
      unprotectedRuleOf(ep) ?? '',
    ];
  });
  return { header: [...ENDPOINT_CSV_HEADER], rows };
}

export function resourceCsv(recording, options = {}) {
  const { header, rows } = resourceRows(recording, options);
  return toCsv(header, rows, options);
}

export function endpointCsv(recording, options = {}) {
  const { header, rows } = endpointRows(recording);
  return toCsv(header, rows, options);
}

export function evidenceReasonText(code) {
  return EVIDENCE_REASON_TEXT[code] ?? code ?? '';
}

export { byString };
