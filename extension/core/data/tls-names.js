// Reference data for reading TLS evidence. The crypto classification itself (groups,
// signature schemes, ciphers) lives in the reviewed policy pack (WP10, ../crypto-policy.js);
// the functions here describe what Chrome reported in the shape the CBOM and the panel
// use. The heuristics further down (public CAs, interception products, terminators,
// infrastructure headers) are about who sits on the path, not about crypto, and stay here.

import { POLICY_CLASS, normaliseGroupName, packCipher, packGroup, packSignatureScheme } from '../crypto-policy.js';

export { normaliseGroupName };

const pqOf = (cls) => (cls === POLICY_CLASS.PQ || cls === POLICY_CLASS.HYBRID ? true : cls === POLICY_CLASS.CLASSICAL ? false : null);

/**
 * Describe a TLS SignatureScheme code point (IANA registry, as Chrome reports it in
 * `serverSignatureAlgorithm`). `pq` follows the class in the policy pack: true for pq or
 * hybrid, false for classical, null when the pack has not classified it.
 * Unknown code points keep their number as their name.
 */
export function signatureScheme(code) {
  if (code === null || code === undefined || code === '') return null;
  const n = Number(code);
  if (!Number.isFinite(n)) return null;
  const e = packSignatureScheme(n);
  if (!e) return { code: n, name: `0x${n.toString(16).padStart(4, '0')}`, family: null, pq: null };
  if (!e.cyclonedx) return { code: n, name: e.iana.name, family: null, pq: null };
  return { code: n, name: e.iana.name, ...e.cyclonedx, pq: pqOf(e.class) };
}

/** A key exchange group Chrome reported, with what it means for a CBOM; null when the pack has not classified it. */
export function describeGroup(name) {
  const e = packGroup(name);
  if (!e?.cyclonedx) return null;
  const { family, primitive, parameterSet, curve, ...levels } = e.cyclonedx;
  return {
    family, primitive,
    ...(e.class === POLICY_CLASS.HYBRID ? { hybrid: true } : {}),
    ...(parameterSet !== undefined ? { parameterSet } : {}),
    ...(curve !== undefined ? { curve } : {}),
    ...levels,
    ...(e.note ? { note: e.note } : {}),
  };
}

/** A symmetric cipher as Chrome names it; null when the pack does not know it. */
export function describeCipher(name) {
  const e = packCipher(name);
  return e?.cyclonedx ? { ...e.cyclonedx } : null;
}

/**
 * Issuer common names of publicly trusted certificate authorities, as patterns.
 * A hit means "this issuer is an ordinary public CA", so it is never reported as a
 * TLS-inspecting proxy. The list is a heuristic, kept broad on purpose.
 */
export const PUBLIC_CA_PATTERNS = Object.freeze([
  /^(R|E|YR|YE)\d{1,2}$/, // Let's Encrypt intermediates
  /let'?s encrypt|ISRG/i,
  /^W[RE]\d{1,2}$/, /^GTS /i, /Google Trust Services/i, /^AE\d$/,
  /DigiCert/i, /GeoTrust/i, /Thawte/i, /RapidSSL/i, /Encryption Everywhere/i, /Symantec Class 3/i,
  /Sectigo/i, /COMODO/i, /USERTrust/i, /GEANT/i, /Gandi/i, /cPanel/i, /ZeroSSL/i, /InCommon/i,
  /GlobalSign/i, /AlphaSSL/i,
  /^Amazon( |$)/i, /Starfield/i, /Go ?Daddy/i,
  /Microsoft (Azure|RSA|ECC|TLS)/i, /^Microsoft IT/i,
  /Entrust/i, /Buypass/i, /Cloudflare (Inc|TLS)/i, /^Apple (Public|IST)/i,
  /Certum/i, /SSL\.com/i, /Actalis/i, /HARICA/i, /SwissSign/i, /Telia/i, /QuoVadis/i,
  /TrustAsia/i, /Trustwave/i, /SecureTrust/i, /Network Solutions/i, /WoTrus/i,
  /D-TRUST/i, /T-TeleSec|Telekom Security/i, /DFN-Verein/i, /Atos TrustedRoot/i, /Izenpe/i,
  /Certigna/i, /certSIGN/i, /NetLock/i, /e-Szigno|Microsec/i, /TWCA/i, /HiPKI|Chunghwa/i,
  /SECOM/i, /Cybertrust/i, /emSign/i, /GDCA/i, /CFCA/i, /vTrus/i, /BJCA/i, /IdenTrust/i,
  /Naver/i, /Fina /i, /Commscope/i, /Viking Cloud/i, /OISTE|WISeKey/i, /Disig/i, /TunTrust/i,
]);

/**
 * Issuer names used by products that terminate TLS on the client or the network.
 * One hit is enough to suspect interception (CLS-06).
 */
export const INTERCEPTION_ISSUER_PATTERNS = Object.freeze([
  { pattern: /Bitdefender/i, product: 'Bitdefender' },
  { pattern: /Kaspersky/i, product: 'Kaspersky' },
  { pattern: /ESET SSL Filter/i, product: 'ESET' },
  { pattern: /avast!? |Avast Web/i, product: 'Avast' },
  { pattern: /AVG (Web|Technologies)/i, product: 'AVG' },
  { pattern: /Norton|Symantec Web Security/i, product: 'Norton' },
  { pattern: /McAfee|Skyhigh/i, product: 'McAfee / Skyhigh' },
  { pattern: /Sophos/i, product: 'Sophos' },
  { pattern: /Zscaler/i, product: 'Zscaler' },
  { pattern: /Netskope|goskope/i, product: 'Netskope' },
  { pattern: /Forti(net|Gate)/i, product: 'Fortinet' },
  { pattern: /Palo Alto|PAN-OS|GlobalProtect/i, product: 'Palo Alto Networks' },
  { pattern: /Blue ?Coat/i, product: 'Symantec ProxySG' },
  { pattern: /Cisco Umbrella|OpenDNS|Cisco Secure Web/i, product: 'Cisco Umbrella' },
  { pattern: /Forcepoint|Websense/i, product: 'Forcepoint' },
  { pattern: /Check Point/i, product: 'Check Point' },
  { pattern: /Barracuda/i, product: 'Barracuda' },
  { pattern: /WatchGuard/i, product: 'WatchGuard' },
  { pattern: /SonicWall/i, product: 'SonicWall' },
  { pattern: /Trend Micro/i, product: 'Trend Micro' },
  { pattern: /Dr\.? ?Web/i, product: 'Dr.Web' },
  { pattern: /G DATA/i, product: 'G DATA' },
  { pattern: /Avira/i, product: 'Avira' },
  { pattern: /Webroot/i, product: 'Webroot' },
  { pattern: /iboss/i, product: 'iboss' },
  { pattern: /Menlo Security/i, product: 'Menlo Security' },
  { pattern: /Gateway CA - Cloudflare|Cloudflare for Teams/i, product: 'Cloudflare Gateway' },
  { pattern: /mitmproxy/i, product: 'mitmproxy' },
  { pattern: /DO_NOT_TRUST|Fiddler/i, product: 'Fiddler' },
  { pattern: /Charles Proxy/i, product: 'Charles' },
  { pattern: /PortSwigger/i, product: 'Burp Suite' },
  { pattern: /Squid/i, product: 'Squid' },
  { pattern: /NetNanny|Qustodio|Covenant Eyes/i, product: 'Content filter' },
  { pattern: /AdGuard/i, product: 'AdGuard' },
]);

export function isPublicCaIssuer(issuer) {
  const name = String(issuer ?? '');
  return PUBLIC_CA_PATTERNS.some((p) => p.test(name));
}

export function interceptionProduct(issuer) {
  const name = String(issuer ?? '');
  return INTERCEPTION_ISSUER_PATTERNS.find((p) => p.pattern.test(name))?.product ?? null;
}

/**
 * Signals that show which party terminates TLS in front of an endpoint (ATT-05).
 * `header` tests an allowlisted response header value, `present` tests that a header exists,
 * `issuer` tests the certificate issuer. First match wins.
 */
export const TLS_TERMINATORS = Object.freeze([
  { organisation: 'Cloudflare', header: ['server', /^cloudflare/i] },
  { organisation: 'Cloudflare', present: 'cf-ray' },
  { organisation: 'Amazon CloudFront', header: ['via', /cloudfront/i] },
  { organisation: 'Amazon CloudFront', header: ['x-cache', /cloudfront/i] },
  { organisation: 'Amazon CloudFront', present: 'x-amz-cf-id' },
  { organisation: 'Amazon CloudFront', header: ['server', /^CloudFront/i] },
  { organisation: 'Fastly', present: 'x-fastly-request-id' },
  { organisation: 'Fastly', header: ['x-served-by', /^cache-/i] },
  { organisation: 'Akamai', header: ['server', /Akamai/i] },
  { organisation: 'Akamai', present: 'x-akamai-request-id' },
  { organisation: 'Akamai', present: 'akamai-grn' },
  { organisation: 'Vercel', present: 'x-vercel-id' },
  { organisation: 'Vercel', header: ['server', /^Vercel/i] },
  { organisation: 'Netlify', present: 'x-nf-request-id' },
  { organisation: 'Netlify', header: ['server', /^Netlify/i] },
  { organisation: 'Microsoft Azure Front Door', present: 'x-azure-ref' },
  { organisation: 'Microsoft', present: 'x-msedge-ref' },
  { organisation: 'Google', header: ['via', /\bgoogle\b/i] },
  { organisation: 'Google', header: ['server', /^(gws|ESF|GSE|sffe|Google Frontend|gfe|scaffolding on HTTPServer2|UploadServer|cafe|ClientMapServer|Playlog|fife|tsa_[a-z]|Golfe2)/i] },
  { organisation: 'Edgio', header: ['server', /^(ECS|ECAcc|ECD)\b/i] },
  { organisation: 'Fly.io', present: 'fly-request-id' },
  { organisation: 'bunny.net', header: ['server', /^BunnyCDN/i] },
  { organisation: 'KeyCDN', header: ['server', /^keycdn/i] },
  { organisation: 'Imperva', present: 'x-iinfo' },
  { organisation: 'GitHub', present: 'x-github-request-id' },
  { organisation: 'Amazon S3', header: ['server', /^AmazonS3/i] },
  { organisation: 'Amazon Web Services', header: ['server', /^awselb/i] },
  { organisation: 'Varnish', header: ['via', /varnish/i] },
]);

/** Response headers kept with their value. Everything else is dropped at capture (CAP-05). */
export const INFRA_HEADERS_WITH_VALUE = Object.freeze(['server', 'via', 'alt-svc', 'x-cache', 'x-served-by']);

/** Response headers of which only the presence is kept. */
export const INFRA_HEADERS_PRESENCE = Object.freeze([
  'cf-ray', 'x-amz-cf-id', 'x-amz-cf-pop', 'x-fastly-request-id', 'x-akamai-request-id', 'akamai-grn',
  'x-vercel-id', 'x-nf-request-id', 'x-azure-ref', 'x-msedge-ref', 'fly-request-id', 'x-iinfo',
  'x-github-request-id', 'strict-transport-security',
]);
