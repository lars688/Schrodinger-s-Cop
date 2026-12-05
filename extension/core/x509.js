// Minimal DER reader for X.509 certificates (CAP-09).
// It extracts the public key algorithm and the signature algorithm of each
// certificate in a chain. Nothing here verifies a certificate; Chrome does that.

const OID_NAMES = Object.freeze({
  // public key algorithms
  '1.2.840.113549.1.1.1': { name: 'RSA', kind: 'key', family: 'RSA', pq: false },
  '1.2.840.113549.1.1.10': { name: 'RSASSA-PSS', kind: 'both', family: 'RSASSA-PSS', pq: false },
  '1.2.840.10045.2.1': { name: 'EC', kind: 'key', family: 'ECDSA', pq: false },
  '1.3.101.112': { name: 'Ed25519', kind: 'both', family: 'EdDSA', pq: false },
  '1.3.101.113': { name: 'Ed448', kind: 'both', family: 'EdDSA', pq: false },
  '1.2.840.10040.4.1': { name: 'DSA', kind: 'key', family: 'DSA', pq: false },
  '2.16.840.1.101.3.4.3.17': { name: 'ML-DSA-44', kind: 'both', family: 'ML-DSA', pq: true },
  '2.16.840.1.101.3.4.3.18': { name: 'ML-DSA-65', kind: 'both', family: 'ML-DSA', pq: true },
  '2.16.840.1.101.3.4.3.19': { name: 'ML-DSA-87', kind: 'both', family: 'ML-DSA', pq: true },
  // signature algorithms
  '1.2.840.113549.1.1.5': { name: 'sha1WithRSAEncryption', kind: 'sig', family: 'RSASSA-PKCS1', pq: false },
  '1.2.840.113549.1.1.11': { name: 'sha256WithRSAEncryption', kind: 'sig', family: 'RSASSA-PKCS1', pq: false },
  '1.2.840.113549.1.1.12': { name: 'sha384WithRSAEncryption', kind: 'sig', family: 'RSASSA-PKCS1', pq: false },
  '1.2.840.113549.1.1.13': { name: 'sha512WithRSAEncryption', kind: 'sig', family: 'RSASSA-PKCS1', pq: false },
  '1.2.840.10045.4.1': { name: 'ecdsa-with-SHA1', kind: 'sig', family: 'ECDSA', pq: false },
  '1.2.840.10045.4.3.2': { name: 'ecdsa-with-SHA256', kind: 'sig', family: 'ECDSA', pq: false },
  '1.2.840.10045.4.3.3': { name: 'ecdsa-with-SHA384', kind: 'sig', family: 'ECDSA', pq: false },
  '1.2.840.10045.4.3.4': { name: 'ecdsa-with-SHA512', kind: 'sig', family: 'ECDSA', pq: false },
});

// SLH-DSA parameter sets occupy 2.16.840.1.101.3.4.3.20 to .31 (FIPS 205).
function slhDsa(oid) {
  const m = /^2\.16\.840\.1\.101\.3\.4\.3\.(\d+)$/.exec(oid);
  if (!m) return null;
  const n = Number(m[1]);
  return n >= 20 && n <= 31 ? { name: `SLH-DSA (${oid})`, kind: 'both', family: 'SLH-DSA', pq: true } : null;
}

const CURVES = Object.freeze({
  '1.2.840.10045.3.1.7': 'P-256',
  '1.3.132.0.34': 'P-384',
  '1.3.132.0.35': 'P-521',
  '1.3.132.0.10': 'secp256k1',
  '1.3.36.3.3.2.8.1.1.7': 'brainpoolP256r1',
  '1.3.36.3.3.2.8.1.1.11': 'brainpoolP384r1',
});

export function describeOid(oid) {
  return OID_NAMES[oid] ?? slhDsa(oid) ?? { name: oid, kind: 'unknown', family: null, pq: null };
}

/** Read one TLV at `offset`. */
function readTlv(bytes, offset) {
  if (offset + 2 > bytes.length) throw new Error('DER: truncated');
  const tag = bytes[offset];
  let length = bytes[offset + 1];
  let header = 2;
  if (length & 0x80) {
    const n = length & 0x7f;
    if (n === 0 || n > 4 || offset + 2 + n > bytes.length) throw new Error('DER: bad length');
    length = 0;
    for (let i = 0; i < n; i++) length = (length * 256) + bytes[offset + 2 + i];
    header = 2 + n;
  }
  const start = offset + header;
  const end = start + length;
  if (end > bytes.length) throw new Error('DER: value runs past the end');
  return { tag, start, end, next: end };
}

function children(bytes, tlv) {
  const out = [];
  let offset = tlv.start;
  while (offset < tlv.end) {
    const child = readTlv(bytes, offset);
    out.push(child);
    offset = child.next;
  }
  return out;
}

function readOid(bytes, tlv) {
  if (tlv.tag !== 0x06) throw new Error('DER: expected OID');
  const parts = [];
  let value = 0;
  for (let i = tlv.start; i < tlv.end; i++) {
    value = (value * 128) + (bytes[i] & 0x7f);
    if (!(bytes[i] & 0x80)) {
      if (!parts.length) {
        const first = Math.min(2, Math.floor(value / 40));
        parts.push(first, value - first * 40);
      } else {
        parts.push(value);
      }
      value = 0;
    }
  }
  return parts.join('.');
}

function readString(bytes, tlv) {
  const slice = bytes.subarray(tlv.start, tlv.end);
  if (tlv.tag === 0x1e) { // BMPString
    let s = '';
    for (let i = 0; i + 1 < slice.length; i += 2) s += String.fromCharCode((slice[i] << 8) | slice[i + 1]);
    return s;
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(slice);
}

function readTime(bytes, tlv) {
  const s = readString(bytes, tlv);
  let m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s);
  if (tlv.tag === 0x17 && m) {
    const year = Number(m[1]) + (Number(m[1]) >= 50 ? 1900 : 2000);
    return Date.UTC(year, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6])) / 1000;
  }
  m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s);
  if (m) return Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6])) / 1000;
  return null;
}

const NAME_ATTRIBUTES = { '2.5.4.3': 'CN', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.6': 'C' };

function readName(bytes, tlv) {
  const out = {};
  for (const rdn of children(bytes, tlv)) {
    for (const attr of children(bytes, rdn)) {
      const [type, value] = children(bytes, attr);
      if (!type || !value) continue;
      const key = NAME_ATTRIBUTES[readOid(bytes, type)];
      if (key && !out[key]) out[key] = readString(bytes, value).slice(0, 255);
    }
  }
  return out;
}

function base64ToBytes(b64) {
  if (b64 instanceof Uint8Array) return b64;
  const bin = atob(String(b64).replace(/\s+/g, ''));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

/**
 * Describe one DER certificate.
 * @param {Uint8Array|string} der bytes or base64 text
 */
export function describeCertificate(der) {
  const bytes = base64ToBytes(der);
  const certificate = readTlv(bytes, 0);
  const [tbs, signatureAlgorithm] = children(bytes, certificate);
  if (!tbs || !signatureAlgorithm) throw new Error('DER: not a certificate');
  const fields = children(bytes, tbs);
  let i = 0;
  if (fields[0]?.tag === 0xa0) i = 1; // explicit version
  const issuer = fields[i + 2];
  const validity = fields[i + 3];
  const subject = fields[i + 4];
  const spki = fields[i + 5];
  if (!spki) throw new Error('DER: certificate fields missing');

  const sigOid = readOid(bytes, children(bytes, signatureAlgorithm)[0]);
  const sig = describeOid(sigOid);

  const [spkiAlgorithm, spkiKey] = children(bytes, spki);
  const algorithmParts = children(bytes, spkiAlgorithm);
  const keyOid = readOid(bytes, algorithmParts[0]);
  const key = describeOid(keyOid);
  let curve = null;
  let bits = null;
  if (keyOid === '1.2.840.10045.2.1' && algorithmParts[1]?.tag === 0x06) {
    const curveOid = readOid(bytes, algorithmParts[1]);
    curve = CURVES[curveOid] ?? curveOid;
  }
  if (keyOid === '1.2.840.113549.1.1.1' && spkiKey?.tag === 0x03) {
    try {
      const rsaKey = readTlv(bytes, spkiKey.start + 1); // skip the unused-bits octet
      const modulus = children(bytes, rsaKey)[0];
      let length = modulus.end - modulus.start;
      if (bytes[modulus.start] === 0) length -= 1;
      bits = length * 8;
    } catch { /* leave the size unknown */ }
  }

  const [notBefore, notAfter] = children(bytes, validity);
  const subjectName = readName(bytes, subject);
  const issuerName = readName(bytes, issuer);

  return {
    subject: subjectName.CN ?? subjectName.O ?? '',
    issuer: issuerName.CN ?? issuerName.O ?? '',
    issuerOrganisation: issuerName.O ?? null,
    notBefore: readTime(bytes, notBefore),
    notAfter: readTime(bytes, notAfter),
    publicKeyAlgorithm: key.name,
    publicKeyFamily: key.family,
    publicKeyCurve: curve,
    publicKeyBits: bits,
    pqPublicKey: key.pq,
    signatureAlgorithm: sig.name,
    signatureFamily: sig.family,
    pqSignature: sig.pq,
    selfSigned: JSON.stringify(subjectName) === JSON.stringify(issuerName),
  };
}

/**
 * Describe a chain as returned by Network.getCertificate (leaf first).
 * Certificates that cannot be parsed are skipped rather than failing the chain.
 */
export function describeChain(certificates) {
  const out = [];
  for (const der of certificates ?? []) {
    try {
      out.push(describeCertificate(der));
    } catch { /* unreadable certificate: no reading */ }
  }
  return out;
}
