# auth-by-sign v1 — protocol

## Keys

- `root = PBKDF2-SHA256(password, salt, iterations, 32 bytes)`; salt ≥ 16 bytes (setup uses 32);
  `600 000 ≤ iterations ≤ 2 000 000`. The browser refuses parameters outside these bounds, so a server cannot
  lower the work factor.
- The server stores `{ key: base64url(root), salt, iterations }`. Whoever holds `key` can sign: store it as a secret
  (env, or encrypted by a server secret in a file / DB).
- Per challenge: `proofKey = HKDF-SHA256(ikm = root, salt = nonce, info = "auth-by-sign:proof:v1", 32 bytes)` as an
  HMAC-SHA256 key.

## Challenge

`{ id, nonce, server, purpose, expiresAt, kdf: { alg: "PBKDF2-SHA256", iterations, salt } }`. `id` and `nonce` are
base64url of 32 random bytes. `server` names the issuing server; `purpose` names what the proof is for
(`admin.signin`, `action.<name>`). Default TTL two minutes. Stored by `id` and taken once (Redis GETDEL, or
delete-on-read in memory for a single instance).

## Proof

`mac = HMAC(proofKey, UTF-8(JSON.stringify(["auth-by-sign", id, nonce, server, purpose])))`, sent as
`x-auth-sign: v1.<id>.<base64url(mac)>`.

## Server checks, all must pass

Header matches `^v1\.[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}$`; the stored challenge exists and is taken once; its `id`
equals the header's; `server` and `purpose` equal what this route expects; not expired; its `kdf` equals the owner
key's; the MAC verifies (constant time, WebCrypto). Any failure is the same generic 401.

## Not in this lib

Where the owner key lives (env, Envify, file, DB), rate limits, sessions after sign-in, and UI. Those belong to the
kits (`@my-nestjs-kit/*`, the Next.js kit) and the consuming app.

## Ports

A second implementation must pass `test/vectors.json` byte for byte.
