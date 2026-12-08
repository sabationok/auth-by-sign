export interface SignKdf {
    alg: 'PBKDF2-SHA256';
    iterations: number;
    /** base64url, at least 16 bytes. */
    salt: string;
}
/** What the server sends to the browser. Nothing in it is secret. */
export interface SignChallenge {
    /** base64url of 32 random bytes; the one-time handle. */
    id: string;
    /** base64url of 32 random bytes; HKDF salt for this challenge's proof key. */
    nonce: string;
    /** Which server issued it (e.g. 'hub', 'api'); a proof for one server never passes on another. */
    server: string;
    /** What the proof is for (e.g. 'admin.signin', 'action.delete'); checked by the server. */
    purpose: string;
    /** Epoch milliseconds. */
    expiresAt: number;
    kdf: SignKdf;
}
/** The owner's stored secret: never the password, only the PBKDF2 root it derives. */
export interface OwnerKey {
    /** base64url of the 32-byte PBKDF2 root. Secret: whoever holds it can sign. */
    key: string;
    /** base64url salt. */
    salt: string;
    iterations: number;
}
