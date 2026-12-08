import { decodeBase64Url, encodeBase64Url, randomBase64Url } from './base64url.js';
import { decodeOwnerKey, deriveProofKey, deriveRootKey } from './kdf.js';
import type { OwnerKey, SignChallenge } from './types.js';

const encoder = new TextEncoder();

export const PROOF_HEADER = 'x-auth-sign';
const PROOF_PATTERN = /^v1\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{43})$/;

function proofInput(challenge: SignChallenge): Uint8Array<ArrayBuffer> {
  return encoder.encode(JSON.stringify(['auth-by-sign', challenge.id, challenge.nonce, challenge.server, challenge.purpose]));
}

export interface CreateChallengeInput {
  server: string;
  purpose: string;
  owner: Pick<OwnerKey, 'salt' | 'iterations'>;
  /** Default 120 000 (two minutes). */
  ttlMs?: number;
  now?: number;
}

/** Server: a fresh challenge. Store it by id for one use (GETDEL, or delete-on-read in memory). */
export function createChallenge(input: CreateChallengeInput): SignChallenge {
  return {
    id: randomBase64Url(),
    nonce: randomBase64Url(),
    server: input.server,
    purpose: input.purpose,
    expiresAt: (input.now ?? Date.now()) + (input.ttlMs ?? 120_000),
    kdf: { alg: 'PBKDF2-SHA256', iterations: input.owner.iterations, salt: input.owner.salt },
  };
}

/** Low level: proof value (`v1.<id>.<mac>`) from an already derived root. */
export async function signWithRoot(root: Uint8Array, challenge: SignChallenge): Promise<string> {
  const key = await deriveProofKey(root, decodeBase64Url(challenge.nonce));
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, proofInput(challenge)));
  return `v1.${challenge.id}.${encodeBase64Url(mac)}`;
}

export interface SignOptions {
  /** The client refuses to sign for anything else (a hostile page can't reuse the form for another purpose). */
  expectServer?: string;
  expectPurpose?: string;
  now?: number;
}

/** Browser: the password stays here; returns the value for the `x-auth-sign` header. */
export async function signChallenge(password: string, challenge: SignChallenge, options: SignOptions = {}): Promise<string> {
  if (challenge.kdf.alg !== 'PBKDF2-SHA256') throw new TypeError('Unsupported KDF');
  if (options.expectServer !== undefined && challenge.server !== options.expectServer) throw new TypeError('Unexpected server');
  if (options.expectPurpose !== undefined && challenge.purpose !== options.expectPurpose) throw new TypeError('Unexpected purpose');
  if (challenge.expiresAt <= (options.now ?? Date.now())) throw new RangeError('Challenge expired');
  const root = await deriveRootKey(password, decodeBase64Url(challenge.kdf.salt), challenge.kdf.iterations);
  try {
    return await signWithRoot(root, challenge);
  } finally {
    root.fill(0);
  }
}

export function parseProof(value: string | null | undefined): { id: string; mac: string } | null {
  const match = value?.match(PROOF_PATTERN);
  return match ? { id: match[1], mac: match[2] } : null;
}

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
export async function verifyProof(input: VerifyInput): Promise<boolean> {
  const parsed = parseProof(input.proof);
  const challenge = input.challenge;
  if (!parsed || !challenge) return false;
  if (challenge.id !== parsed.id || challenge.server !== input.server || challenge.purpose !== input.purpose ||
      challenge.expiresAt <= (input.now ?? Date.now()) || challenge.kdf.salt !== input.owner.salt ||
      challenge.kdf.iterations !== input.owner.iterations) {
    return false;
  }
  try {
    const key = await deriveProofKey(decodeOwnerKey(input.owner), decodeBase64Url(challenge.nonce));
    return await crypto.subtle.verify('HMAC', key, decodeBase64Url(parsed.mac), proofInput(challenge));
  } catch {
    return false;
  }
}
