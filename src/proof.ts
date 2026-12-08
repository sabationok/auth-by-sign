import { decodeBase64Url, encodeBase64Url, randomBase64Url } from './base64url.js';
import { deriveKeyPair, derivePasswordRoot, KDF_MIN_ITERATIONS } from './keys.js';
import type { PasswordCredential, PasswordKdf, SignChallenge } from './types.js';

const encoder = new TextEncoder();

/** Suggested header; the proof is a plain string and may travel in a body field just as well. */
export const PROOF_HEADER = 'x-auth-sign';
const PROOF_PATTERN = /^v1\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{86})$/;

function proofInput(c: SignChallenge): Uint8Array<ArrayBuffer> {
  return encoder.encode(JSON.stringify(['auth-by-sign:v1', c.id, c.nonce, c.server, c.purpose, c.subject]));
}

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
export function createChallenge(input: CreateChallengeInput): SignChallenge {
  return {
    id: randomBase64Url(),
    nonce: randomBase64Url(),
    server: input.server,
    purpose: input.purpose,
    subject: input.subject,
    expiresAt: (input.now ?? Date.now()) + (input.ttlMs ?? 120_000),
    kdf: { alg: 'PBKDF2-SHA256', iterations: input.kdf.iterations, salt: input.kdf.salt },
  };
}

/**
 * Server: a stable fake kdf for a subject that has no credential, so a challenge never reveals
 * whether the account exists. `secret` is a server secret (≥ 32 bytes, from config).
 */
export async function decoyKdf(secret: Uint8Array, subject: string, iterations = KDF_MIN_ITERATIONS) {
  const key = await crypto.subtle.importKey('raw', new Uint8Array(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const salt = new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(`auth-by-sign:decoy:${subject}`)));
  return { salt: encodeBase64Url(salt), iterations };
}

export interface SignOptions {
  /** The client refuses to sign for anything else. */
  expectServer?: string;
  expectPurpose?: string;
  expectSubject?: string;
  now?: number;
}

/** Browser: the password stays here; returns the proof string (`v1.<id>.<signature>`). */
export async function signChallenge(password: string, challenge: SignChallenge, options: SignOptions = {}): Promise<string> {
  if (challenge.kdf.alg !== 'PBKDF2-SHA256') throw new TypeError('Unsupported KDF');
  if (options.expectServer !== undefined && challenge.server !== options.expectServer) throw new TypeError('Unexpected server');
  if (options.expectPurpose !== undefined && challenge.purpose !== options.expectPurpose) throw new TypeError('Unexpected purpose');
  if (options.expectSubject !== undefined && challenge.subject !== options.expectSubject) throw new TypeError('Unexpected subject');
  if (challenge.expiresAt <= (options.now ?? Date.now())) throw new RangeError('Challenge expired');
  const root = await derivePasswordRoot(password, decodeBase64Url(challenge.kdf.salt), challenge.kdf.iterations);
  try {
    const { privateKey } = await deriveKeyPair(root);
    const signature = new Uint8Array(await crypto.subtle.sign('Ed25519', privateKey, proofInput(challenge)));
    return `v1.${challenge.id}.${encodeBase64Url(signature)}`;
  } finally {
    root.fill(0);
  }
}

export function parseProof(value: string | null | undefined): { id: string; signature: string } | null {
  const match = typeof value === 'string' ? value.match(PROOF_PATTERN) : null;
  return match ? { id: match[1], signature: match[2] } : null;
}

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
export async function verifyProof(input: VerifyInput): Promise<boolean> {
  const parsed = parseProof(input.proof);
  const { challenge, credential } = input;
  if (!parsed || !challenge || !credential) return false;
  if (challenge.id !== parsed.id || challenge.server !== input.server || challenge.purpose !== input.purpose ||
      challenge.subject !== input.subject || challenge.expiresAt <= (input.now ?? Date.now()) ||
      challenge.kdf.salt !== credential.salt || challenge.kdf.iterations !== credential.iterations) {
    return false;
  }
  try {
    const key = await crypto.subtle.importKey('raw', decodeBase64Url(credential.publicKey), { name: 'Ed25519' }, false, ['verify']);
    return await crypto.subtle.verify('Ed25519', key, decodeBase64Url(parsed.signature), proofInput(challenge));
  } catch {
    return false;
  }
}
