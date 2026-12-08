import { type Bytes } from './base64url.js';
import type { PasswordCredential } from './types.js';
export declare const KDF_MIN_ITERATIONS = 600000;
export declare const KDF_MAX_ITERATIONS = 2000000;
export declare const KDF_MIN_SALT_BYTES = 16;
/** PBKDF2-SHA256 → 32 bytes. Bounds are checked, so a server can't lower the browser's work factor. */
export declare function derivePasswordRoot(password: string, salt: Uint8Array, iterations: number): Promise<Bytes>;
export interface PasswordKeyPair {
    privateKey: CryptoKey;
    /** base64url of the raw 32-byte public key. */
    publicKey: string;
}
/** root → Ed25519 seed (HKDF) → key pair. Deterministic: the same password and salt give the same pair. */
export declare function deriveKeyPair(root: Uint8Array): Promise<PasswordKeyPair>;
/** Browser: sign-up / set password. Send the result to the server; the password stays here. */
export declare function createCredential(password: string, iterations?: number): Promise<PasswordCredential>;
/** Server: shape check of a credential a client sent (sign-up, password change). */
export declare function isCredential(value: unknown): value is PasswordCredential;
