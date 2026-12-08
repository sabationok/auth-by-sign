import { decodeBase64Url, encodeBase64Url, type Bytes } from './base64url.js';
import type { PasswordCredential } from './types.js';

const encoder = new TextEncoder();

export const KDF_MIN_ITERATIONS = 600_000;
export const KDF_MAX_ITERATIONS = 2_000_000;
export const KDF_MIN_SALT_BYTES = 16;
const SEED_LABEL = 'auth-by-sign:ed25519:v1';
/** PKCS#8 DER prefix for a raw 32-byte Ed25519 private key (RFC 8410). */
const PKCS8_ED25519 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);

/** PBKDF2-SHA256 → 32 bytes. Bounds are checked, so a server can't lower the browser's work factor. */
export async function derivePasswordRoot(password: string, salt: Uint8Array, iterations: number): Promise<Bytes> {
  if (!password) throw new RangeError('Empty password');
  if (!Number.isInteger(iterations) || iterations < KDF_MIN_ITERATIONS || iterations > KDF_MAX_ITERATIONS ||
      salt.length < KDF_MIN_SALT_BYTES) {
    throw new RangeError('Invalid KDF parameters');
  }
  const material = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: new Uint8Array(salt), iterations }, material, 256,
  ));
}

export interface PasswordKeyPair {
  privateKey: CryptoKey;
  /** base64url of the raw 32-byte public key. */
  publicKey: string;
}

/** root → Ed25519 seed (HKDF) → key pair. Deterministic: the same password and salt give the same pair. */
export async function deriveKeyPair(root: Uint8Array): Promise<PasswordKeyPair> {
  if (root.length !== 32) throw new RangeError('Invalid root');
  const material = await crypto.subtle.importKey('raw', new Uint8Array(root), 'HKDF', false, ['deriveBits']);
  const seed = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: encoder.encode(SEED_LABEL) }, material, 256,
  ));
  const der = new Uint8Array(PKCS8_ED25519.length + 32);
  der.set(PKCS8_ED25519);
  der.set(seed, PKCS8_ED25519.length);
  seed.fill(0);
  const extractable = await crypto.subtle.importKey('pkcs8', der, { name: 'Ed25519' }, true, ['sign']);
  const jwk = await crypto.subtle.exportKey('jwk', extractable);
  const privateKey = await crypto.subtle.importKey('pkcs8', der, { name: 'Ed25519' }, false, ['sign']);
  der.fill(0);
  if (!jwk.x) throw new TypeError('Ed25519 export failed');
  return { privateKey, publicKey: jwk.x };
}

/** Browser: sign-up / set password. Send the result to the server; the password stays here. */
export async function createCredential(password: string, iterations = KDF_MIN_ITERATIONS): Promise<PasswordCredential> {
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const root = await derivePasswordRoot(password, salt, iterations);
  try {
    const { publicKey } = await deriveKeyPair(root);
    return { publicKey, salt: encodeBase64Url(salt), iterations };
  } finally {
    root.fill(0);
  }
}

/** Server: shape check of a credential a client sent (sign-up, password change). */
export function isCredential(value: unknown): value is PasswordCredential {
  if (!value || typeof value !== 'object') return false;
  const c = value as Record<string, unknown>;
  try {
    return typeof c.publicKey === 'string' && decodeBase64Url(c.publicKey).length === 32 &&
      typeof c.salt === 'string' && decodeBase64Url(c.salt).length >= KDF_MIN_SALT_BYTES &&
      Number.isInteger(c.iterations) && (c.iterations as number) >= KDF_MIN_ITERATIONS &&
      (c.iterations as number) <= KDF_MAX_ITERATIONS;
  } catch {
    return false;
  }
}
