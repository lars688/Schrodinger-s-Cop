// Reference data for reading TLS evidence. All of it is versioned with the catalogue.

/**
 * TLS SignatureScheme code points (IANA TLS registry) that Chrome reports as
 * `serverSignatureAlgorithm`. `pq` drives the authentication reading.
 */
export const SIGNATURE_SCHEMES = Object.freeze({
  0x0201: { name: 'rsa_pkcs1_sha1', family: 'RSASSA-PKCS1', pq: false },
  0x0203: { name: 'ecdsa_sha1', family: 'ECDSA', pq: false },
  0x0401: { name: 'rsa_pkcs1_sha256', family: 'RSASSA-PKCS1', pq: false },
  0x0403: { name: 'ecdsa_secp256r1_sha256', family: 'ECDSA', curve: 'secg/secp256r1', pq: false },
  0x0420: { name: 'rsa_pkcs1_sha256_legacy', family: 'RSASSA-PKCS1', pq: false },
  0x0501: { name: 'rsa_pkcs1_sha384', family: 'RSASSA-PKCS1', pq: false },
  0x0503: { name: 'ecdsa_secp384r1_sha384', family: 'ECDSA', curve: 'secg/secp384r1', pq: false },
  0x0520: { name: 'rsa_pkcs1_sha384_legacy', family: 'RSASSA-PKCS1', pq: false },
  0x0601: { name: 'rsa_pkcs1_sha512', family: 'RSASSA-PKCS1', pq: false },
  0x0603: { name: 'ecdsa_secp521r1_sha512', family: 'ECDSA', curve: 'secg/secp521r1', pq: false },
  0x0620: { name: 'rsa_pkcs1_sha512_legacy', family: 'RSASSA-PKCS1', pq: false },
  0x0804: { name: 'rsa_pss_rsae_sha256', family: 'RSASSA-PSS', pq: false },
  0x0805: { name: 'rsa_pss_rsae_sha384', family: 'RSASSA-PSS', pq: false },
  0x0806: { name: 'rsa_pss_rsae_sha512', family: 'RSASSA-PSS', pq: false },
  0x0807: { name: 'ed25519', family: 'EdDSA', curve: 'other/Ed25519', pq: false },
  0x0808: { name: 'ed448', family: 'EdDSA', curve: 'other/Ed448', pq: false },
  0x0809: { name: 'rsa_pss_pss_sha256', family: 'RSASSA-PSS', pq: false },
  0x080a: { name: 'rsa_pss_pss_sha384', family: 'RSASSA-PSS', pq: false },
  0x080b: { name: 'rsa_pss_pss_sha512', family: 'RSASSA-PSS', pq: false },
  0x081a: { name: 'ecdsa_brainpoolP256r1tls13_sha256', family: 'ECDSA', curve: 'brainpool/brainpoolP256r1', pq: false },
  0x081b: { name: 'ecdsa_brainpoolP384r1tls13_sha384', family: 'ECDSA', curve: 'brainpool/brainpoolP384r1', pq: false },
  0x081c: { name: 'ecdsa_brainpoolP512r1tls13_sha512', family: 'ECDSA', pq: false },
  0x0904: { name: 'mldsa44', family: 'ML-DSA', parameterSet: '44', pq: true },
  0x0905: { name: 'mldsa65', family: 'ML-DSA', parameterSet: '65', pq: true },
  0x0906: { name: 'mldsa87', family: 'ML-DSA', parameterSet: '87', pq: true },
});

/** Describe a signature scheme code point. Unknown code points keep their number. */
export function signatureScheme(code) {
  if (code === null || code === undefined || code === '') return null;
  const n = Number(code);
  if (!Number.isFinite(n)) return null;
  const known = SIGNATURE_SCHEMES[n];
  if (known) return { code: n, ...known };
  return { code: n, name: `0x${n.toString(16).padStart(4, '0')}`, family: null, pq: null };
}

/** Key exchange groups Chrome can report, with what they mean for a CBOM. */
export const KEY_EXCHANGE_GROUPS = Object.freeze({
  X25519MLKEM768: { family: 'ML-KEM', primitive: 'kem', hybrid: true, parameterSet: 'X25519MLKEM768', nistQuantumSecurityLevel: 3, classicalSecurityLevel: 128 },
  SECP256R1MLKEM768: { family: 'ML-KEM', primitive: 'kem', hybrid: true, parameterSet: 'SecP256r1MLKEM768', nistQuantumSecurityLevel: 3, classicalSecurityLevel: 128 },
  SECP384R1MLKEM1024: { family: 'ML-KEM', primitive: 'kem', hybrid: true, parameterSet: 'SecP384r1MLKEM1024', nistQuantumSecurityLevel: 5, classicalSecurityLevel: 192 },
  X25519KYBER768DRAFT00: { family: null, primitive: 'kem', hybrid: true, parameterSet: 'X25519Kyber768Draft00', nistQuantumSecurityLevel: 0, classicalSecurityLevel: 128, note: 'Pre-standard Kyber draft, withdrawn.' },
  X25519: { family: 'ECDH', primitive: 'key-agree', curve: 'other/Curve25519', nistQuantumSecurityLevel: 0, classicalSecurityLevel: 128 },
  X448: { family: 'ECDH', primitive: 'key-agree', curve: 'other/Curve448', nistQuantumSecurityLevel: 0, classicalSecurityLevel: 224 },
  P256: { family: 'ECDH', primitive: 'key-agree', curve: 'secg/secp256r1', nistQuantumSecurityLevel: 0, classicalSecurityLevel: 128 },
  P384: { family: 'ECDH', primitive: 'key-agree', curve: 'secg/secp384r1', nistQuantumSecurityLevel: 0, classicalSecurityLevel: 192 },
  P521: { family: 'ECDH', primitive: 'key-agree', curve: 'secg/secp521r1', nistQuantumSecurityLevel: 0, classicalSecurityLevel: 256 },
  FFDHE2048: { family: 'FFDH', primitive: 'key-agree', parameterSet: 'ffdhe2048', nistQuantumSecurityLevel: 0, classicalSecurityLevel: 112 },
  FFDHE3072: { family: 'FFDH', primitive: 'key-agree', parameterSet: 'ffdhe3072', nistQuantumSecurityLevel: 0, classicalSecurityLevel: 128 },
});

/** Canonical form used to compare group names: upper case, letters and digits only. */
export function normaliseGroupName(name) {
  return String(name ?? '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}

export function describeGroup(name) {
  return KEY_EXCHANGE_GROUPS[normaliseGroupName(name)] ?? null;
}

/** Symmetric ciphers as Chrome names them. */
export const CIPHERS = Object.freeze({
  AES_128_GCM: { family: 'AES', parameterSet: '128', mode: 'gcm', primitive: 'ae', classicalSecurityLevel: 128, nistQuantumSecurityLevel: 1 },
  AES_256_GCM: { family: 'AES', parameterSet: '256', mode: 'gcm', primitive: 'ae', classicalSecurityLevel: 256, nistQuantumSecurityLevel: 5 },
  CHACHA20_POLY1305: { family: 'ChaCha20', parameterSet: '256', primitive: 'ae', classicalSecurityLevel: 256, nistQuantumSecurityLevel: 5 },
  AES_128_CBC: { family: 'AES', parameterSet: '128', mode: 'cbc', primitive: 'block-cipher', classicalSecurityLevel: 128, nistQuantumSecurityLevel: 1 },
  AES_256_CBC: { family: 'AES', parameterSet: '256', mode: 'cbc', primitive: 'block-cipher', classicalSecurityLevel: 256, nistQuantumSecurityLevel: 5 },
  '3DES_EDE_CBC': { family: '3DES', parameterSet: '168', mode: 'cbc', primitive: 'block-cipher', classicalSecurityLevel: 112, nistQuantumSecurityLevel: 0 },
});

export function describeCipher(name) {
  return CIPHERS[String(name ?? '').toUpperCase()] ?? null;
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
