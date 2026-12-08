import { decodeBase64Url, encodeBase64Url, type Bytes } from './base64url.js';
import type { OwnerKey } from './types.js';

const encoder = new TextEncoder();

export const KDF_MIN_ITERATIONS = 600_000;
export const KDF_MAX_ITERATIONS = 2_000_000;
export const KDF_MIN_SALT_BYTES = 16;
const PROOF_LABEL = 'auth-by-sign:proof:v1';

/** PBKDF2-SHA256 → 32-byte root. Bounds are checked, so a server can't downgrade the browser's work factor. */
export async function deriveRootKey(password: string, salt: Uint8Array, iterations: number): Promise<Bytes> {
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

/** HMAC key bound to one challenge nonce: HKDF(root, salt = nonce, info = label). */
export async function deriveProofKey(root: Uint8Array, nonce: Uint8Array): Promise<CryptoKey> {
  if (root.length !== 32 || nonce.length !== 32) throw new RangeError('Invalid proof key material');
  const material = await crypto.subtle.importKey('raw', new Uint8Array(root), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(nonce), info: encoder.encode(PROOF_LABEL) },
    material, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign', 'verify'],
  );
}

/** Setup: turn a password into the stored owner key (run where the password is typed: a form or a CLI). */
export async function createOwnerKey(password: string, iterations = KDF_MIN_ITERATIONS): Promise<OwnerKey> {
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const root = await deriveRootKey(password, salt, iterations);
  const key = { key: encodeBase64Url(root), salt: encodeBase64Url(salt), iterations };
  root.fill(0);
  return key;
}

export function decodeOwnerKey(owner: OwnerKey): Bytes {
  const root = decodeBase64Url(owner.key);
  if (root.length !== 32) throw new RangeError('Invalid owner key');
  return root;
}
