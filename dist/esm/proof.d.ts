import type { PasswordCredential, PasswordKdf, SignChallenge } from './types.js';
/** Suggested header; the proof is a plain string and may travel in a body field just as well. */
export declare const PROOF_HEADER = "x-auth-sign";
export interface CreateChallengeInput {
    server: string;
    purpose: string;
    subject: string;
    /** The user's stored kdf, or `decoyKdf(...)` when the subject is unknown. */
    kdf: Pick<PasswordKdf, 'salt' | 'iterations'>;
    /** Default 120 000 (two minutes). */
    ttlMs?: number;
    now?: number;
}
/** Server: a fresh challenge. Store it by id for one use (Redis GETDEL, or delete-on-read in memory). */
export declare function createChallenge(input: CreateChallengeInput): SignChallenge;
/**
 * Server: a stable fake kdf for a subject that has no credential, so a challenge never reveals
 * whether the account exists. `secret` is a server secret (≥ 32 bytes, from config).
 */
export declare function decoyKdf(secret: Uint8Array, subject: string, iterations?: number): Promise<{
    salt: string;
    iterations: number;
}>;
export interface SignOptions {
    /** The client refuses to sign for anything else. */
    expectServer?: string;
    expectPurpose?: string;
    expectSubject?: string;
    now?: number;
}
/** Browser: the password stays here; returns the proof string (`v1.<id>.<signature>`). */
export declare function signChallenge(password: string, challenge: SignChallenge, options?: SignOptions): Promise<string>;
export declare function parseProof(value: string | null | undefined): {
    id: string;
    signature: string;
} | null;
export interface VerifyInput {
    /** The subject's stored credential; null when unknown (the check then fails like a wrong password). */
    credential: PasswordCredential | null | undefined;
    /** The challenge as the server stored it, taken by `parseProof(proof).id` (one use). */
    challenge: SignChallenge | null | undefined;
    proof: string | null | undefined;
    server: string;
    purpose: string;
    /** The subject this request claims (from the body, or 'owner'). */
    subject: string;
    now?: number;
}
/** Server: true only for a fresh matching challenge signed by this credential's key. Never throws. */
export declare function verifyProof(input: VerifyInput): Promise<boolean>;
