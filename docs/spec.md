# auth-by-sign v1 — protocol (since 0.2.0)

## Credential

- `root = PBKDF2-SHA256(password, salt, iterations, 32 bytes)`; salt ≥ 16 bytes (setup uses 32, random per user);
  `600 000 ≤ iterations ≤ 2 000 000`. The browser refuses parameters outside these bounds, so a server cannot
  lower the work factor.
- `seed = HKDF-SHA256(ikm = root, salt = 32 zero bytes, info = "auth-by-sign:ed25519:v1", 32 bytes)`; the Ed25519
  private key is that seed (PKCS8 prefix `302e020100300506032b657004220420`).
- The server stores `{ publicKey: base64url(raw 32 bytes), salt, iterations }` per user. None of it is secret.
- A new or changed password sends a fresh credential (new salt). Changing an existing one is a protected action:
  the request also carries a proof made with the old password (purpose `password.change`).

## Challenge

`{ id, nonce, server, purpose, subject, expiresAt, kdf: { alg: "PBKDF2-SHA256", iterations, salt } }`. `id` and
`nonce` are base64url of 32 random bytes. `server` names the issuing server; `purpose` names what the proof is for
(`signin`, `action.<name>`, `password.change`); `subject` is the account (email or id). Default TTL two minutes.
Stored by `id` and taken once (Redis GETDEL, or delete-on-read in memory for a single instance).

For an unknown subject the server still answers, with `kdf = decoyKdf(secret, subject)`: salt =
`HMAC-SHA256(secret, "auth-by-sign:decoy:" + subject)`, stable per subject, so the reply looks like a real account.

## Proof

`signature = Ed25519(privateKey, UTF-8(JSON.stringify(["auth-by-sign:v1", id, nonce, server, purpose, subject])))`,
sent as the string `v1.<id>.<base64url(signature)>` — in the `x-auth-sign` header or a body field, as the route
defines.

## Server checks, all must pass

The proof matches `^v1\.[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{86}$`; the stored challenge exists and is taken once; its
`id` equals the proof's; `server`, `purpose` and `subject` equal what this request expects; not expired; its `kdf`
equals the stored credential's; the Ed25519 signature verifies against the stored public key. Any failure is the
same generic 401.

## Not in this lib

Where credentials live (env, Envify, file, DB), rate limits, sessions after sign-in, and UI. Those belong to the
kits (`@my-nestjs-kit/*`, the Next.js kit) and the consuming app.

## Ports

A second implementation must pass `test/vectors.json` byte for byte. Tag v0.1.0 used an HMAC format whose
vectors are void.
