"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.KDF_MIN_SALT_BYTES = exports.KDF_MAX_ITERATIONS = exports.KDF_MIN_ITERATIONS = void 0;
exports.derivePasswordRoot = derivePasswordRoot;
exports.deriveKeyPair = deriveKeyPair;
exports.createCredential = createCredential;
exports.isCredential = isCredential;
const base64url_js_1 = require("./base64url.js");
const encoder = new TextEncoder();
exports.KDF_MIN_ITERATIONS = 600_000;
exports.KDF_MAX_ITERATIONS = 2_000_000;
exports.KDF_MIN_SALT_BYTES = 16;
const SEED_LABEL = 'auth-by-sign:ed25519:v1';
/** PKCS#8 DER prefix for a raw 32-byte Ed25519 private key (RFC 8410). */
const PKCS8_ED25519 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);
/** PBKDF2-SHA256 → 32 bytes. Bounds are checked, so a server can't lower the browser's work factor. */
async function derivePasswordRoot(password, salt, iterations) {
    if (!password)
        throw new RangeError('Empty password');
    if (!Number.isInteger(iterations) || iterations < exports.KDF_MIN_ITERATIONS || iterations > exports.KDF_MAX_ITERATIONS ||
        salt.length < exports.KDF_MIN_SALT_BYTES) {
        throw new RangeError('Invalid KDF parameters');
    }
    const material = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: new Uint8Array(salt), iterations }, material, 256));
}
/** root → Ed25519 seed (HKDF) → key pair. Deterministic: the same password and salt give the same pair. */
async function deriveKeyPair(root) {
    if (root.length !== 32)
        throw new RangeError('Invalid root');
    const material = await crypto.subtle.importKey('raw', new Uint8Array(root), 'HKDF', false, ['deriveBits']);
    const seed = new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: encoder.encode(SEED_LABEL) }, material, 256));
    const der = new Uint8Array(PKCS8_ED25519.length + 32);
    der.set(PKCS8_ED25519);
    der.set(seed, PKCS8_ED25519.length);
    seed.fill(0);
    const extractable = await crypto.subtle.importKey('pkcs8', der, { name: 'Ed25519' }, true, ['sign']);
    const jwk = await crypto.subtle.exportKey('jwk', extractable);
    const privateKey = await crypto.subtle.importKey('pkcs8', der, { name: 'Ed25519' }, false, ['sign']);
    der.fill(0);
    if (!jwk.x)
        throw new TypeError('Ed25519 export failed');
    return { privateKey, publicKey: jwk.x };
}
/** Browser: sign-up / set password. Send the result to the server; the password stays here. */
async function createCredential(password, iterations = exports.KDF_MIN_ITERATIONS) {
    const salt = crypto.getRandomValues(new Uint8Array(32));
    const root = await derivePasswordRoot(password, salt, iterations);
    try {
        const { publicKey } = await deriveKeyPair(root);
        return { publicKey, salt: (0, base64url_js_1.encodeBase64Url)(salt), iterations };
    }
    finally {
        root.fill(0);
    }
}
/** Server: shape check of a credential a client sent (sign-up, password change). */
function isCredential(value) {
    if (!value || typeof value !== 'object')
        return false;
    const c = value;
    try {
        return typeof c.publicKey === 'string' && (0, base64url_js_1.decodeBase64Url)(c.publicKey).length === 32 &&
            typeof c.salt === 'string' && (0, base64url_js_1.decodeBase64Url)(c.salt).length >= exports.KDF_MIN_SALT_BYTES &&
            Number.isInteger(c.iterations) && c.iterations >= exports.KDF_MIN_ITERATIONS &&
            c.iterations <= exports.KDF_MAX_ITERATIONS;
    }
    catch {
        return false;
    }
}
