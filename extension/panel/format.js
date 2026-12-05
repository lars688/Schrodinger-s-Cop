// Wording and formatting shared by the panel views.
// Green is labelled "PQ key exchange observed" everywhere (UI-08).

import { EVIDENCE_QUALITY_TEXT, STATE_LABEL, stateColour } from '../core/index.js';
import { h, icon } from './dom.js';

export const VERDICT_LABEL = Object.freeze({
  red: 'Red',
  green: 'Green',
  unknown: 'Unknown',
  incomplete: 'Incomplete',
  excluded: 'Excluded',
});

export const VERDICT_MEANING = Object.freeze({
  red: 'No PQ key exchange',
  green: 'PQ key exchange observed',
  unknown: 'No TLS evidence',
  incomplete: 'Not everything could be judged',
  excluded: 'Not a network request',
});

/** Verdict shown three ways at once: icon, text and colour (UI-06). */
export function badge(verdict, { long = false } = {}) {
  const v = VERDICT_LABEL[verdict] ? verdict : 'unknown';
  return h('span', { class: `badge badge-${v}` }, icon(v), h('span', { text: long ? `${VERDICT_LABEL[v]}: ${VERDICT_MEANING[v]}` : VERDICT_LABEL[v] }));
}

/**
 * State shown three ways at once, like a verdict: icon, text and colour (UI-06).
 * The first badge class is the colour, so red, unknown and green stay what they were;
 * the state class adds the shape and the border that tell the states of one colour apart.
 */
export function stateBadge(state) {
  const s = STATE_LABEL[state] ? state : 'unknown';
  const colour = stateColour(s);
  return h('span', { class: `badge badge-${colour} state-${s}` }, icon(s === 'not-network' ? 'excluded' : s), h('span', { text: STATE_LABEL[s] }));
}

/** One line on the evidence quality of a recording, or null when nothing was recorded about it. */
export function evidenceQualityLine(quality) {
  if (!quality) return null;
  const name = { 'clean': 'Clean', 'degraded-interception': 'Degraded by interception', 'partial-cache': 'Partial' }[quality] ?? quality;
  return `${name}. ${EVIDENCE_QUALITY_TEXT[quality] ?? ''}`.trim();
}

export function plural(n, one, many = `${one}s`) {
  return `${n} ${n === 1 ? one : many}`;
}

export function recordingHeadline(verdict, counts) {
  const e = counts?.endpoints ?? { red: 0, green: 0, unknown: 0, total: 0 };
  if (verdict === 'red') return `Red: ${plural(e.red, 'endpoint')} without PQ key exchange`;
  if (verdict === 'green') return 'Green: PQ key exchange observed on every endpoint';
  if (!e.total) return 'Incomplete: nothing has been observed yet';
  const s = counts?.states;
  if (s?.intercepted) return `Incomplete: no red endpoint, ${plural(s.intercepted, 'endpoint')} intercepted by a product that is not trusted`;
  if (s && (s.intercepted || s['not-observed'])) return `Incomplete: no red endpoint, ${plural(e.unknown, 'endpoint')} could not be judged`;
  return `Incomplete: no red endpoint, ${plural(e.unknown, 'endpoint')} without TLS evidence`;
}

export function formatDateTime(ms) {
  if (!Number.isFinite(ms)) return '';
  return new Date(ms).toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

/** A <time> element: local time to read, ISO 8601 with offset as the machine value. */
export function timeEl(ms, iso) {
  return h('time', { datetime: iso ?? new Date(ms).toISOString(), title: iso ?? '', text: formatDateTime(ms) });
}

export function formatDuration(ms) {
  if (!Number.isFinite(ms) || ms < 0) return '';
  const s = Math.floor(ms / 1000);
  const hh = Math.floor(s / 3600);
  const mm = Math.floor((s % 3600) / 60);
  const ss = s % 60;
  const two = (n) => String(n).padStart(2, '0');
  return hh ? `${hh}:${two(mm)}:${two(ss)}` : `${two(mm)}:${two(ss)}`;
}

export function formatBytes(n) {
  if (!Number.isFinite(n)) return 'not reported';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

export function formatUnixDate(seconds) {
  if (!Number.isFinite(seconds) || !seconds) return 'not reported';
  return new Date(seconds * 1000).toISOString().slice(0, 10);
}

/** host[:port], leaving out the default port of the scheme. */
export function hostLabel(ep) {
  const standard = { https: 443, wss: 443, http: 80, ws: 80 }[ep.scheme];
  return ep.port && ep.port !== standard ? `${ep.host}:${ep.port}` : ep.host;
}

export function schemeNote(ep) {
  return ep.scheme === 'https' ? '' : ep.scheme;
}

export function preflightText(preflight) {
  if (!preflight) return null;
  const where = hostOf(preflight.endpoint);
  switch (preflight.status) {
    case 'pq-ok': return { kind: 'ok', text: `Preflight: this browser and network negotiated ${preflight.group} with ${where}.` };
    case 'no-pq': return { kind: 'warn', text: `Preflight: this browser or network did not negotiate a PQ group with ${where} (${preflight.group || 'no group reported'}). Red verdicts may describe this browser, a proxy or the network rather than the site.` };
    case 'pending': return { kind: 'info', text: `Preflight: checking whether this browser can negotiate PQ key exchange with ${where}…` };
    case 'disabled': return { kind: 'info', text: 'Preflight is switched off. Nothing confirms that this browser and network can negotiate PQ key exchange.' };
    default: return { kind: 'warn', text: `Preflight could not be completed (${preflight.detail || 'no detail'}). Nothing confirms that this browser and network can negotiate PQ key exchange.` };
  }
}

export function hostOf(url) {
  try { return new URL(url).host; } catch { return String(url ?? ''); }
}

export function yesNo(value) {
  return value ? 'yes' : 'no';
}
