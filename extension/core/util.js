// Small shared helpers. No chrome.* and no node:* imports anywhere in core,
// so the same code runs in the extension service worker, the panel and the gate runner.

/** Longest page-derived string the product keeps. Guards storage against hostile pages. */
export const MAX_URL_LENGTH = 2048;
export const MAX_TEXT_LENGTH = 512;

const DEFAULT_PORTS = { 'http:': 80, 'https:': 443, 'ws:': 80, 'wss:': 443, 'ftp:': 21 };

/** Clamp any value to a bounded string. Never throws. */
export function clamp(value, max = MAX_TEXT_LENGTH) {
  if (value === null || value === undefined) return '';
  const s = typeof value === 'string' ? value : String(value);
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

/** Parse a URL without throwing. */
export function parseUrl(url) {
  try {
    return new URL(url);
  } catch {
    return null;
  }
}

/** Lower-case scheme without the colon, or '' when the URL has none. */
export function schemeOf(url) {
  const m = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(url ?? '');
  return m ? m[1].toLowerCase() : '';
}

/**
 * Split a URL into the endpoint it addresses.
 * @returns {{scheme: string, host: string, port: number, key: string} | null}
 */
export function endpointOf(url) {
  const u = parseUrl(url);
  if (!u || !u.hostname) return null;
  const scheme = u.protocol.slice(0, -1);
  const port = u.port ? Number(u.port) : (DEFAULT_PORTS[u.protocol] ?? 0);
  const host = u.hostname.toLowerCase();
  return { scheme, host, port, key: `${scheme}://${host}:${port}` };
}

/**
 * Remove everything from a URL that can carry a secret: user info, query and fragment.
 * Non-hierarchical URLs are reduced to a short label so no content is kept:
 * `data:image/png;base64,AAAA` becomes `data:image/png`.
 */
export function redactUrl(url) {
  if (typeof url !== 'string' || !url) return '';
  const scheme = schemeOf(url);
  if (scheme === 'data') {
    const head = url.slice(5, 120);
    const mime = /^[a-zA-Z0-9.+-]+\/[a-zA-Z0-9.+-]+/.exec(head)?.[0] ?? '';
    return `data:${mime}`;
  }
  if (scheme === 'blob') {
    const inner = parseUrl(url.slice(5));
    return inner ? `blob:${inner.origin}` : 'blob:';
  }
  if (scheme === 'about' || scheme === 'javascript') return `${scheme}:${scheme === 'about' ? clamp(url.slice(6), 32).replace(/[?#].*$/, '') : ''}`;
  const u = parseUrl(url);
  if (!u) return clamp(url.replace(/[?#].*$/, ''), MAX_URL_LENGTH);
  if (!u.host) return clamp(`${u.protocol}${u.pathname}`, MAX_URL_LENGTH);
  return clamp(`${u.protocol}//${u.host}${u.pathname}`, MAX_URL_LENGTH);
}

const EXTENSION_SCHEME = 'chrome-extension://';

/** The ID of the browser extension a URL belongs to, or null for any other URL. */
export function extensionIdOf(url) {
  const text = typeof url === 'string' ? url : '';
  if (!text.toLowerCase().startsWith(EXTENSION_SCHEME)) return null;
  const end = EXTENSION_SCHEME.length + 32;
  const id = text.slice(EXTENSION_SCHEME.length, end).toLowerCase();
  const after = text.charAt(end);
  return /^[a-p]{32}$/.test(id) && (after === '' || after === '/' || after === '?' || after === '#') ? id : null;
}

/** Full URL kept only when the user switched full-URL capture on. User info is always removed. */
export function fullUrlForStorage(url) {
  const scheme = schemeOf(url);
  if (scheme === 'data' || scheme === 'blob' || scheme === 'about' || scheme === 'javascript') return redactUrl(url);
  const u = parseUrl(url);
  if (!u) return redactUrl(url);
  u.username = '';
  u.password = '';
  return clamp(u.href, MAX_URL_LENGTH * 2);
}

const HEX_TOKEN = /^(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{8,}$/i;
const LONG_DIGITS = /^\d{10,}$/;
const MIXED_TOKEN = /^(?=.*\d)(?=.*[a-zA-Z])[A-Za-z0-9_-]{16,}$/;

function isHashToken(token) {
  return HEX_TOKEN.test(token) || LONG_DIGITS.test(token) || MIXED_TOKEN.test(token);
}

/**
 * Replace build hashes in a path with a placeholder so `main.3f2a9c1b.js` and
 * `main.77c0de12.js` compare as the same resource (CMP-05).
 */
export function foldHashedNames(pathname) {
  return pathname.split('/').map((segment) => {
    if (!segment) return segment;
    if (isHashToken(segment)) return '[hash]';
    return segment.split(/([._~-])/).map((part) => (isHashToken(part) ? '[hash]' : part)).join('')
      // "chunk-[hash]" style names written with a single separator are handled above;
      // collapse doubled placeholders that the split can produce
      .replace(/(\[hash\])(?:[._~-]\[hash\])+/g, '$1');
  }).join('/');
}

/** Normalised URL used to match resources between two recordings. */
export function normaliseUrl(url, { foldHashes = false } = {}) {
  const redacted = redactUrl(url);
  if (!foldHashes) return redacted;
  const u = parseUrl(redacted);
  if (!u || !u.host) return redacted;
  return `${u.protocol}//${u.host}${foldHashedNames(u.pathname)}`;
}

/** ISO 8601 local time with UTC offset, for example 2026-12-04T10:15:00.123+01:00 (HIS-01). */
export function isoWithOffset(input = Date.now()) {
  const d = input instanceof Date ? input : new Date(input);
  if (Number.isNaN(d.getTime())) return '';
  const offsetMin = -d.getTimezoneOffset();
  const sign = offsetMin >= 0 ? '+' : '-';
  const abs = Math.abs(offsetMin);
  const p = (n, w = 2) => String(n).padStart(w, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}${sign}${p(Math.floor(abs / 60))}:${p(abs % 60)}`;
}

/** Compact UTC stamp for file names: 20261204T091500Z (EXP-10). */
export function utcStamp(input = Date.now()) {
  const d = input instanceof Date ? input : new Date(input);
  return d.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
}

/** FNV-1a 32-bit hash as 8 hex characters. Used for compact, stable keys; not for security. */
export function fnv1a(text) {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, '0');
}

/** Stable key built from two FNV passes; enough to deduplicate certificates inside one recording. */
export function stableKey(text) {
  return fnv1a(text) + fnv1a(`${text.length}:${text.split('').reverse().join('')}`);
}

/** RFC 4122 version 4 UUID using Web Crypto, available in workers, pages and Node. */
export function uuid() {
  if (globalThis.crypto?.randomUUID) return globalThis.crypto.randomUUID();
  const b = new Uint8Array(16);
  globalThis.crypto.getRandomValues(b);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const hex = [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** Case-insensitive header lookup on a plain object. */
export function headerValue(headers, name) {
  if (!headers) return undefined;
  const wanted = name.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === wanted) return headers[key];
  }
  return undefined;
}

/** Group an array into a Map by key function. */
export function groupBy(items, keyOf) {
  const map = new Map();
  for (const item of items) {
    const key = keyOf(item);
    const list = map.get(key);
    if (list) list.push(item);
    else map.set(key, [item]);
  }
  return map;
}

/** Compare for deterministic output. */
export function byString(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** A host pattern with `*` wildcards (policy allowlists, excursion hosts) as an anchored RegExp. */
export function hostPatternToRegExp(pattern) {
  const escaped = String(pattern).toLowerCase().trim()
    .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '[^/:]*');
  return new RegExp(`^${escaped}$`);
}

export function matchesHostPattern(host, pattern) {
  if (!pattern) return false;
  const p = String(pattern).toLowerCase().trim();
  const h = String(host).toLowerCase();
  if (!p.includes('*')) return h === p;
  return hostPatternToRegExp(p).test(h);
}

/** Human-readable byte size. */
export function formatBytes(n) {
  if (!Number.isFinite(n) || n < 0) return 'unknown';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
}

/** mm:ss or h:mm:ss for the recording indicator. */
export function formatElapsed(ms) {
  const total = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const p = (n) => String(n).padStart(2, '0');
  return h > 0 ? `${h}:${p(m)}:${p(s)}` : `${p(m)}:${p(s)}`;
}
