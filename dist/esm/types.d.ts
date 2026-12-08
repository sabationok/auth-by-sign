export interface PasswordKdf {
    alg: 'PBKDF2-SHA256';
    iterations: number;
    /** base64url, at least 16 bytes. */
    salt: string;
}
/**
 * What the server stores per user. Nothing in it lets anyone sign in: `publicKey` only verifies.
 * Created in the browser (sign-up, set or change password); the password never leaves it.
 */
export interface PasswordCredential {
    /** base64url of the 32-byte Ed25519 public key. */
    publicKey: string;
    salt: string;
    iterations: number;
}
/** What the server sends before a sign-in. Nothing in it is secret. */
export interface SignChallenge {
    /** base64url of 32 random bytes; the one-time handle. */
    id: string;
    /** base64url of 32 random bytes. */
    nonce: string;
    /** Which server issued it ('hub', 'api'); a proof for one server never passes on another. */
    server: string;
    /** What the proof is for ('signin', 'action.delete'). */
    purpose: string;
    /** Whose credential signs it: the app's normalized login (email, username, 'owner'). Bound into the signature. */
    subject: string;
    /** Epoch milliseconds. */
    expiresAt: number;
    kdf: PasswordKdf;
}
