"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.PROOF_HEADER = void 0;
exports.createChallenge = createChallenge;
exports.decoyKdf = decoyKdf;
exports.signChallenge = signChallenge;
exports.parseProof = parseProof;
exports.verifyProof = verifyProof;
const base64url_js_1 = require("./base64url.js");
const keys_js_1 = require("./keys.js");
const encoder = new TextEncoder();
/** Suggested header; the proof is a plain string and may travel in a body field just as well. */
exports.PROOF_HEADER = 'x-auth-sign';
const PROOF_PATTERN = /^v1\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{86})$/;
function proofInput(c) {
    return encoder.encode(JSON.stringify(['auth-by-sign:v1', c.id, c.nonce, c.server, c.purpose, c.subject]));
}
/** Server: a fresh challenge. Store it by id for one use (Redis GETDEL, or delete-on-read in memory). */
function createChallenge(input) {
    return {
        id: (0, base64url_js_1.randomBase64Url)(),
        nonce: (0, base64url_js_1.randomBase64Url)(),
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
async function decoyKdf(secret, subject, iterations = keys_js_1.KDF_MIN_ITERATIONS) {
    const key = await crypto.subtle.importKey('raw', new Uint8Array(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const salt = new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(`auth-by-sign:decoy:${subject}`)));
    return { salt: (0, base64url_js_1.encodeBase64Url)(salt), iterations };
}
/** Browser: the password stays here; returns the proof string (`v1.<id>.<signature>`). */
async function signChallenge(password, challenge, options = {}) {
    if (challenge.kdf.alg !== 'PBKDF2-SHA256')
        throw new TypeError('Unsupported KDF');
    if (options.expectServer !== undefined && challenge.server !== options.expectServer)
        throw new TypeError('Unexpected server');
    if (options.expectPurpose !== undefined && challenge.purpose !== options.expectPurpose)
        throw new TypeError('Unexpected purpose');
    if (options.expectSubject !== undefined && challenge.subject !== options.expectSubject)
        throw new TypeError('Unexpected subject');
    if (challenge.expiresAt <= (options.now ?? Date.now()))
        throw new RangeError('Challenge expired');
    const root = await (0, keys_js_1.derivePasswordRoot)(password, (0, base64url_js_1.decodeBase64Url)(challenge.kdf.salt), challenge.kdf.iterations);
    try {
        const { privateKey } = await (0, keys_js_1.deriveKeyPair)(root);
        const signature = new Uint8Array(await crypto.subtle.sign('Ed25519', privateKey, proofInput(challenge)));
        return `v1.${challenge.id}.${(0, base64url_js_1.encodeBase64Url)(signature)}`;
    }
    finally {
        root.fill(0);
    }
}
function parseProof(value) {
    const match = typeof value === 'string' ? value.match(PROOF_PATTERN) : null;
    return match ? { id: match[1], signature: match[2] } : null;
}
/** Server: true only for a fresh matching challenge signed by this credential's key. Never throws. */
async function verifyProof(input) {
    const parsed = parseProof(input.proof);
    const { challenge, credential } = input;
    if (!parsed || !challenge || !credential)
        return false;
    if (challenge.id !== parsed.id || challenge.server !== input.server || challenge.purpose !== input.purpose ||
        challenge.subject !== input.subject || challenge.expiresAt <= (input.now ?? Date.now()) ||
        challenge.kdf.salt !== credential.salt || challenge.kdf.iterations !== credential.iterations) {
        return false;
    }
    try {
        const key = await crypto.subtle.importKey('raw', (0, base64url_js_1.decodeBase64Url)(credential.publicKey), { name: 'Ed25519' }, false, ['verify']);
        return await crypto.subtle.verify('Ed25519', key, (0, base64url_js_1.decodeBase64Url)(parsed.signature), proofInput(challenge));
    }
    catch {
        return false;
    }
}
