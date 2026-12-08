"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.encodeBase64Url = encodeBase64Url;
exports.decodeBase64Url = decodeBase64Url;
exports.randomBase64Url = randomBase64Url;
function encodeBase64Url(bytes) {
    let binary = '';
    for (const byte of bytes)
        binary += String.fromCharCode(byte);
    return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}
/** Strict: only the base64url alphabet, canonical form (re-encodes to the same string). */
function decodeBase64Url(value) {
    if (!/^[A-Za-z0-9_-]*$/.test(value))
        throw new TypeError('Invalid base64url');
    const bytes = Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), char => char.charCodeAt(0));
    if (encodeBase64Url(bytes) !== value)
        throw new TypeError('Noncanonical base64url');
    return bytes;
}
function randomBase64Url(length = 32) {
    return encodeBase64Url(crypto.getRandomValues(new Uint8Array(length)));
}
