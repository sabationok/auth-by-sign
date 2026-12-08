export type Bytes = Uint8Array<ArrayBuffer>;

export function encodeBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

/** Strict: only the base64url alphabet, canonical form (re-encodes to the same string). */
export function decodeBase64Url(value: string): Bytes {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) throw new TypeError('Invalid base64url');
  const bytes = Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), char => char.charCodeAt(0));
  if (encodeBase64Url(bytes) !== value) throw new TypeError('Noncanonical base64url');
  return bytes;
}

export function randomBase64Url(length = 32): string {
  return encodeBase64Url(crypto.getRandomValues(new Uint8Array(length)));
}
