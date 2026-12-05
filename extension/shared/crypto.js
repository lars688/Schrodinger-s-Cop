// Encryption of what is stored and of exported files: AES-256-GCM. The key is derived
// from a passphrase by PBKDF2-SHA-256 (SEC-07) or, for stored recordings without a
// passphrase, is the random device key made here.
// Uses the Web Crypto API only, in the extension and in Node alike.

const ITERATIONS = 600_000;
const VERIFIER_TEXT = 'schrodingers-cop-vault-v1';

const b64 = (bytes) => {
  let s = '';
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s);
};
const unb64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

export function randomSalt() {
  return b64(crypto.getRandomValues(new Uint8Array(16)));
}

/** @returns {Promise<CryptoKey>} an extractable AES-256-GCM key */
export async function deriveKey(passphrase, saltB64, iterations = ITERATIONS) {
  const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(passphrase.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: unb64(saltB64), iterations },
    material, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt'],
  );
}

/**
 * A random AES-256-GCM key that cannot be exported: script can use it, and can store it
 * in IndexedDB, but cannot read its bytes.
 * @returns {Promise<CryptoKey>}
 */
export function generateDeviceKey() {
  return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export function exportKeyJwk(key) {
  return crypto.subtle.exportKey('jwk', key);
}

/** @returns {Promise<{iv: string, ct: string}>} */
export async function encryptText(key, text) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(text));
  return { iv: b64(iv), ct: b64(ct) };
}

export async function decryptText(key, box) {
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv) }, key, unb64(box.ct));
  return new TextDecoder().decode(plain);
}

export async function encryptJson(key, value) {
  return encryptText(key, JSON.stringify(value ?? null));
}

export async function decryptJson(key, box) {
  return JSON.parse(await decryptText(key, box));
}

export function makeVerifier(key) {
  return encryptText(key, VERIFIER_TEXT);
}

export async function checkVerifier(key, verifier) {
  try {
    return (await decryptText(key, verifier)) === VERIFIER_TEXT;
  } catch {
    return false;
  }
}

export const ENCRYPTED_FILE_FORMAT = 'schrodingers-cop-encrypted';

/** Wrap a file's text in a passphrase-encrypted envelope, for exports that leave the device. */
export async function encryptFile(text, passphrase) {
  if (typeof passphrase !== 'string' || passphrase.length < 8) throw new Error('Choose a passphrase of at least 8 characters.');
  const salt = randomSalt();
  const key = await deriveKey(passphrase, salt);
  const box = await encryptText(key, text);
  return `${JSON.stringify({ format: ENCRYPTED_FILE_FORMAT, formatVersion: 1, cipher: 'AES-256-GCM', kdf: 'PBKDF2-SHA-256', iterations: ITERATIONS, salt, ...box }, null, 1)}\n`;
}

export function isEncryptedFile(text) {
  try {
    return JSON.parse(text)?.format === ENCRYPTED_FILE_FORMAT;
  } catch {
    return false;
  }
}

/** @throws {Error} with a message fit for the user when the passphrase is wrong */
export async function decryptFile(text, passphrase) {
  let envelope;
  try { envelope = JSON.parse(text); } catch { throw new Error('The file is not valid JSON.'); }
  if (envelope?.format !== ENCRYPTED_FILE_FORMAT || envelope.formatVersion !== 1) throw new Error('This is not an encrypted Schrödinger’s Cop file.');
  const iterations = Number.isInteger(envelope.iterations) && envelope.iterations >= 100_000 && envelope.iterations <= 5_000_000 ? envelope.iterations : ITERATIONS;
  const key = await deriveKey(String(passphrase ?? ''), envelope.salt, iterations);
  try {
    return await decryptText(key, { iv: envelope.iv, ct: envelope.ct });
  } catch {
    throw new Error('The passphrase is not correct, or the file is damaged.');
  }
}
