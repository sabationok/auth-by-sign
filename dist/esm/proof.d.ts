import type { OwnerKey, SignChallenge } from './types.js';
export declare const PROOF_HEADER = "x-auth-sign";
export interface CreateChallengeInput {
    server: string;
    purpose: string;
    owner: Pick<OwnerKey, 'salt' | 'iterations'>;
    /** Default 120 000 (two minutes). */
    ttlMs?: number;
    now?: number;
}
/** Server: a fresh challenge. Store it by id for one use (GETDEL, or delete-on-read in memory). */
export declare function createChallenge(input: CreateChallengeInput): SignChallenge;
/** Low level: proof value (`v1.<id>.<mac>`) from an already derived root. */
export declare function signWithRoot(root: Uint8Array, challenge: SignChallenge): Promise<string>;
export interface SignOptions {
    /** The client refuses to sign for anything else (a hostile page can't reuse the form for another purpose). */
    expectServer?: string;
    expectPurpose?: string;
    now?: number;
}
/** Browser: the password stays here; returns the value for the `x-auth-sign` header. */
export declare function signChallenge(password: string, challenge: SignChallenge, options?: SignOptions): Promise<string>;
export declare function parseProof(value: string | null | undefined): {
    id: string;
    mac: string;
} | null;
export interface VerifyInput {
    owner: OwnerKey;
    /** The challenge as the server stored it, taken by `parseProof(...).id` (one use). */
    challenge: SignChallenge | null | undefined;
    proof: string | null | undefined;
    server: string;
    purpose: string;
    now?: number;
}
/** Server: true only for a fresh, matching challenge and a valid MAC. Never throws on bad input. */
export declare function verifyProof(input: VerifyInput): Promise<boolean>;
