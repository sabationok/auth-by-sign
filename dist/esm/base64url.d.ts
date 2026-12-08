export type Bytes = Uint8Array<ArrayBuffer>;
export declare function encodeBase64Url(bytes: Uint8Array): string;
/** Strict: only the base64url alphabet, canonical form (re-encodes to the same string). */
export declare function decodeBase64Url(value: string): Bytes;
export declare function randomBase64Url(length?: number): string;
