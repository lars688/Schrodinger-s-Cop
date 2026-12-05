// Test-only X.509 certificate generator. Pure Node, no openssl binary needed.
// It writes just enough DER for Chromium to accept a leaf certificate that is
// pinned with --ignore-certificate-errors-spki-list. Never use it outside tests.

import crypto from 'node:crypto';

function derLength(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  while (n > 0) { bytes.unshift(n & 0xff); n >>>= 8; }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tlv(tag, ...parts) {
  const body = Buffer.concat(parts.map((p) => (Buffer.isBuffer(p) ? p : Buffer.from(p))));
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
}

const seq = (...p) => tlv(0x30, ...p);
const set = (...p) => tlv(0x31, ...p);
const octets = (b) => tlv(0x04, b);
const utf8 = (s) => tlv(0x0c, Buffer.from(s, 'utf8'));
const bool = (v) => tlv(0x01, Buffer.from([v ? 0xff : 0x00]));
const nullValue = () => Buffer.from([0x05, 0x00]);

function integer(buf) {
  let b = Buffer.isBuffer(buf) ? buf : Buffer.from([buf]);
  while (b.length > 1 && b[0] === 0 && !(b[1] & 0x80)) b = b.subarray(1);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return tlv(0x02, b);
}

function oid(dotted) {
  const parts = dotted.split('.').map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (const value of parts.slice(2)) {
    const chunk = [value & 0x7f];
    let v = Math.floor(value / 128);
    while (v > 0) { chunk.unshift((v & 0x7f) | 0x80); v = Math.floor(v / 128); }
    out.push(...chunk);
  }
  return tlv(0x06, Buffer.from(out));
}

function utcTime(date) {
  const p = (n) => String(n).padStart(2, '0');
  const s = `${p(date.getUTCFullYear() % 100)}${p(date.getUTCMonth() + 1)}${p(date.getUTCDate())}` +
    `${p(date.getUTCHours())}${p(date.getUTCMinutes())}${p(date.getUTCSeconds())}Z`;
  return tlv(0x17, Buffer.from(s, 'ascii'));
}

function bitString(buf) {
  return tlv(0x03, Buffer.from([0]), buf);
}

function name(commonName, organisation) {
  const rdns = [];
  if (organisation) rdns.push(set(seq(oid('2.5.4.10'), utf8(organisation))));
  rdns.push(set(seq(oid('2.5.4.3'), utf8(commonName))));
  return seq(...rdns);
}

function extension(id, critical, value) {
  return critical ? seq(oid(id), bool(true), octets(value)) : seq(oid(id), octets(value));
}

/**
 * @param {object} opts
 * @param {string[]} opts.hosts DNS names for the subjectAltName extension
 * @param {'ec'|'rsa'} [opts.keyType]
 * @param {string} [opts.commonName]
 * @param {string} [opts.issuerName] issuer common name (the certificate is self-signed either way)
 * @param {string} [opts.issuerOrganisation]
 * @param {number} [opts.days]
 * @returns {{ key: string, cert: string, der: Buffer, spkiHash: string }}
 */
export function makeCert(opts) {
  const keyType = opts.keyType ?? 'ec';
  const { publicKey, privateKey } = keyType === 'rsa'
    ? crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
    : crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });

  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const sigAlg = keyType === 'rsa'
    ? seq(oid('1.2.840.113549.1.1.11'), nullValue())
    : seq(oid('1.2.840.10045.4.3.2'));

  const notBefore = new Date(Date.now() - 24 * 3600 * 1000);
  const notAfter = new Date(Date.now() + (opts.days ?? 30) * 24 * 3600 * 1000);
  const subject = name(opts.commonName ?? opts.hosts[0]);
  const issuer = opts.issuerName ? name(opts.issuerName, opts.issuerOrganisation) : subject;

  const san = seq(...opts.hosts.map((h) => (/^\d+\.\d+\.\d+\.\d+$/.test(h)
    ? tlv(0x87, Buffer.from(h.split('.').map(Number)))
    : tlv(0x82, Buffer.from(h, 'ascii')))));

  const extensions = tlv(0xa3, seq(
    extension('2.5.29.19', true, seq()),
    extension('2.5.29.15', true, tlv(0x03, Buffer.from([0x07, 0x80]))),
    extension('2.5.29.37', false, seq(oid('1.3.6.1.5.5.7.3.1'))),
    extension('2.5.29.17', false, san),
  ));

  const tbs = seq(
    tlv(0xa0, integer(2)),
    integer(crypto.randomBytes(12)),
    sigAlg,
    issuer,
    seq(utcTime(notBefore), utcTime(notAfter)),
    subject,
    spki,
    extensions,
  );

  const signature = crypto.sign('sha256', tbs, privateKey);
  const der = seq(tbs, sigAlg, bitString(signature));
  const pem = `-----BEGIN CERTIFICATE-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;

  return {
    key: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    cert: pem,
    der,
    spkiHash: crypto.createHash('sha256').update(spki).digest('base64'),
  };
}
