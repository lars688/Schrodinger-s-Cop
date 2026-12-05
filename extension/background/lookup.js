// Network requests the extension makes on its own (SEC-04). There are exactly two,
// both visible to the user and both optional:
//   - the preflight check before a recording (LC-12), which can be switched off
//   - a security.txt lookup for one host, on the user's request (UI-07)
//
// Both load one URL in a background tab that the extension opens and closes itself,
// and read the result through the debugger with the "lookup" command profile. The
// extension holds no host permission, so it cannot fetch these URLs directly and
// read the TLS details or the response.
//
// The tab is a browser tab: it follows redirects, and once a document has loaded the
// browser may ask the same host for /favicon.ico. The extension intercepts no request
// (SEC-03), so it cannot stop that; it closes the tab as early as it can instead. The
// preflight needs only the handshake and closes the tab at the first response.

import { createGuard, isPqGroup, registrableDomain, clamp } from '../core/index.js';

const PROTOCOL_VERSION = '1.3';
const MAX_BODY = 32_768;

/** Tabs opened by lookups, so the recording code can ignore their events. */
export const lookupTabs = new Set();

/**
 * Load one https URL in a temporary background tab.
 * @returns {Promise<{ok: boolean, status?: number, url?: string, mimeType?: string, tls?: object, body?: string, error?: string}>}
 */
export async function lookup(url, { wantBody = false, timeoutMs = 10_000 } = {}) {
  const guard = createGuard('lookup');
  let target;
  try {
    target = guard.command('Page.navigate', { url }).url;
  } catch (error) {
    return { ok: false, error: error.message };
  }

  let tab;
  try {
    tab = await chrome.tabs.create({ url: 'about:blank', active: false });
  } catch (error) {
    return { ok: false, error: `Could not open a tab for the check: ${error.message}` };
  }
  const debuggee = { tabId: tab.id };
  lookupTabs.add(tab.id);
  let listener = null;
  let timer = 0;
  try {
    await chrome.debugger.attach(debuggee, PROTOCOL_VERSION);
    const send = (method, params) => chrome.debugger.sendCommand(debuggee, method, guard.command(method, params));

    const result = await new Promise((resolve) => {
      let mainRequest = null;
      let response = null;
      timer = setTimeout(() => resolve({ ok: false, error: 'The check timed out.' }), timeoutMs);
      listener = (source, method, params) => {
        if (source.tabId !== tab.id || !guard.event(method, params)) return;
        if (method === 'Network.requestWillBeSent' && params.type === 'Document' && (!mainRequest || params.requestId === mainRequest)) {
          mainRequest = params.requestId;
        } else if (method === 'Network.responseReceived' && params.requestId === mainRequest) {
          response = params.response;
          // Without the body, the handshake details in the response are all that is needed.
          if (!wantBody) resolve({ ok: true, response, requestId: mainRequest });
        } else if (method === 'Network.loadingFinished' && params.requestId === mainRequest && response) {
          resolve({ ok: true, response, requestId: mainRequest });
        } else if (method === 'Network.loadingFailed' && params.requestId === mainRequest) {
          resolve({ ok: false, error: params.errorText || 'The request failed.' });
        }
      };
      chrome.debugger.onEvent.addListener(listener);
      Promise.resolve()
        .then(() => send('Network.enable', {}))
        .then(() => send('Network.setCacheDisabled', { cacheDisabled: true }))
        .then(() => send('Page.enable', {}))
        .then(() => send('Page.setDownloadBehavior', {}).catch(() => null))
        .then(() => send('Page.navigate', { url: target }))
        .then((nav) => { if (nav?.errorText) resolve({ ok: false, error: nav.errorText }); })
        .catch((error) => resolve({ ok: false, error: error.message }));
    });
    clearTimeout(timer);
    if (!result.ok) return result;

    const r = result.response;
    const details = r.securityDetails;
    const out = {
      ok: true,
      status: r.status,
      url: clamp(r.url ?? target, 2048),
      mimeType: clamp(r.mimeType ?? '', 100),
      tls: details ? { protocol: clamp(details.protocol ?? '', 24), group: clamp(details.keyExchangeGroup ?? '', 64), cipher: clamp(details.cipher ?? '', 64), issuer: clamp(details.issuer ?? '', 255) } : null,
    };
    if (wantBody && r.status === 200 && /^text\/plain\b/i.test(r.mimeType ?? '')) {
      try {
        const body = await send('Network.getResponseBody', { requestId: result.requestId });
        const text = body?.base64Encoded ? atob(body.body ?? '') : String(body?.body ?? '');
        out.body = text.slice(0, MAX_BODY);
      } catch {
        out.body = '';
      }
    }
    return out;
  } catch (error) {
    return { ok: false, error: error.message };
  } finally {
    clearTimeout(timer);
    if (listener) chrome.debugger.onEvent.removeListener(listener);
    try { await chrome.debugger.detach(debuggee); } catch { /* not attached */ }
    try { await chrome.tabs.remove(tab.id); } catch { /* already closed */ }
    lookupTabs.delete(tab.id);
  }
}

/**
 * Preflight (LC-12): can this browser, on this network path, negotiate a PQ hybrid group?
 * @returns {Promise<{status: 'pq-ok'|'no-pq'|'error'|'disabled', endpoint: string, group: string, protocol: string, checkedAt: string, detail: string|null}>}
 */
export async function runPreflight(settings, ruleSet) {
  const endpoint = settings.preflightEndpoint;
  const checkedAt = new Date().toISOString();
  if (!settings.preflightEnabled) return { status: 'disabled', endpoint, group: '', protocol: '', checkedAt, detail: null };
  const result = await lookup(endpoint, { timeoutMs: 8000 });
  if (!result.ok) return { status: 'error', endpoint, group: '', protocol: '', checkedAt, detail: clamp(result.error ?? 'The check failed.', 300) };
  if (!result.tls) return { status: 'error', endpoint, group: '', protocol: '', checkedAt, detail: 'The check endpoint did not report a TLS handshake.' };
  const pq = isPqGroup(result.tls.group, ruleSet);
  return { status: pq ? 'pq-ok' : 'no-pq', endpoint, group: result.tls.group, protocol: result.tls.protocol, checkedAt, detail: null };
}

const FIELD = /^([A-Za-z-]{1,40}):\s*(.{1,500})$/;
const KNOWN_FIELDS = new Set(['contact', 'expires', 'encryption', 'acknowledgments', 'preferred-languages', 'canonical', 'policy', 'hiring', 'csaf']);

/** Parse a security.txt body (RFC 9116). The text is untrusted; only known fields with plain values are kept. */
export function parseSecurityTxt(text) {
  const fields = {};
  for (const rawLine of String(text ?? '').split(/\r?\n/).slice(0, 400)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith('-----')) continue;
    const m = FIELD.exec(line);
    if (!m) continue;
    const name = m[1].toLowerCase();
    if (!KNOWN_FIELDS.has(name)) continue;
    // No control characters.
    const value = m[2].replace(/[\x00-\x1f\x7f]/g, '').trim();
    if (!value) continue;
    if (['contact', 'encryption', 'acknowledgments', 'canonical', 'policy', 'hiring', 'csaf'].includes(name) && !/^(https:\/\/|mailto:|tel:)/i.test(value)) continue;
    (fields[name] ??= []).push(value);
    if (fields[name].length > 10) fields[name].length = 10;
  }
  return fields;
}

/**
 * Look up the security.txt of a host, falling back to its registrable domain (UI-07).
 * @returns {Promise<{found: boolean, source?: string, contacts: string[], expires?: string, policy?: string[], expired?: boolean, error?: string}>}
 */
export async function lookupSecurityTxt(host, { port } = {}) {
  const clean = String(host ?? '').toLowerCase().replace(/[^a-z0-9.-]/g, '');
  if (!clean) return { found: false, contacts: [], error: 'No host given.' };
  // An endpoint on a port of its own (a test system, for example) is asked on that port
  // first. RFC 9116 places the file on the default port, so that is asked next.
  const p = Number(port);
  const own = Number.isInteger(p) && p > 0 && p < 65536 && p !== 443 && p !== 80 ? [`${clean}:${p}`] : [];
  const candidates = [...new Set([...own, clean, registrableDomain(clean)])].filter(Boolean);
  let lastError = 'No security.txt was found.';
  for (const candidate of candidates) {
    const source = `https://${candidate}/.well-known/security.txt`;
    const result = await lookup(source, { wantBody: true });
    if (!result.ok) { lastError = result.error ?? lastError; continue; }
    if (result.status !== 200 || !result.body) { lastError = `No security.txt at ${candidate} (status ${result.status}).`; continue; }
    const fields = parseSecurityTxt(result.body);
    if (!fields.contact?.length) { lastError = `The security.txt at ${candidate} lists no contact.`; continue; }
    const expires = fields.expires?.[0];
    const expiresAt = expires ? Date.parse(expires) : NaN;
    return {
      found: true,
      source,
      contacts: fields.contact,
      expires,
      expired: Number.isFinite(expiresAt) ? expiresAt < Date.now() : undefined,
      policy: fields.policy ?? [],
      languages: fields['preferred-languages']?.[0],
    };
  }
  return { found: false, contacts: [], error: lastError };
}
