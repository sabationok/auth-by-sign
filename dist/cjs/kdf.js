"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.KDF_MIN_SALT_BYTES = exports.KDF_MAX_ITERATIONS = exports.KDF_MIN_ITERATIONS = void 0;
exports.deriveRootKey = deriveRootKey;
exports.deriveProofKey = deriveProofKey;
exports.createOwnerKey = createOwnerKey;
exports.decodeOwnerKey = decodeOwnerKey;
const base64url_js_1 = require("./base64url.js");
const encoder = new TextEncoder();
exports.KDF_MIN_ITERATIONS = 600_000;
exports.KDF_MAX_ITERATIONS = 2_000_000;
exports.KDF_MIN_SALT_BYTES = 16;
const PROOF_LABEL = 'auth-by-sign:proof:v1';
/** PBKDF2-SHA256 → 32-byte root. Bounds are checked, so a server can't downgrade the browser's work factor. */
async function deriveRootKey(password, salt, iterations) {
    if (!password)
        throw new RangeError('Empty password');
    if (!Number.isInteger(iterations) || iterations < exports.KDF_MIN_ITERATIONS || iterations > exports.KDF_MAX_ITERATIONS ||
        salt.length < exports.KDF_MIN_SALT_BYTES) {
        throw new RangeError('Invalid KDF parameters');
    }
    const material = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: new Uint8Array(salt), iterations }, material, 256));
}
/** HMAC key bound to one challenge nonce: HKDF(root, salt = nonce, info = label). */
async function deriveProofKey(root, nonce) {
    if (root.length !== 32 || nonce.length !== 32)
        throw new RangeError('Invalid proof key material');
    const material = await crypto.subtle.importKey('raw', new Uint8Array(root), 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(nonce), info: encoder.encode(PROOF_LABEL) }, material, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign', 'verify']);
}
/** Setup: turn a password into the stored owner key (run where the password is typed: a form or a CLI). */
async function createOwnerKey(password, iterations = exports.KDF_MIN_ITERATIONS) {
    const salt = crypto.getRandomValues(new Uint8Array(32));
    const root = await deriveRootKey(password, salt, iterations);
    const key = { key: (0, base64url_js_1.encodeBase64Url)(root), salt: (0, base64url_js_1.encodeBase64Url)(salt), iterations };
    root.fill(0);
    return key;
}
function decodeOwnerKey(owner) {
    const root = (0, base64url_js_1.decodeBase64Url)(owner.key);
    if (root.length !== 32)
        throw new RangeError('Invalid owner key');
    return root;
}
