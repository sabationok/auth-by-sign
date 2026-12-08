import { type Bytes } from './base64url.js';
import type { OwnerKey } from './types.js';
export declare const KDF_MIN_ITERATIONS = 600000;
export declare const KDF_MAX_ITERATIONS = 2000000;
export declare const KDF_MIN_SALT_BYTES = 16;
/** PBKDF2-SHA256 → 32-byte root. Bounds are checked, so a server can't downgrade the browser's work factor. */
export declare function deriveRootKey(password: string, salt: Uint8Array, iterations: number): Promise<Bytes>;
/** HMAC key bound to one challenge nonce: HKDF(root, salt = nonce, info = label). */
export declare function deriveProofKey(root: Uint8Array, nonce: Uint8Array): Promise<CryptoKey>;
/** Setup: turn a password into the stored owner key (run where the password is typed: a form or a CLI). */
export declare function createOwnerKey(password: string, iterations?: number): Promise<OwnerKey>;
export declare function decodeOwnerKey(owner: OwnerKey): Bytes;
