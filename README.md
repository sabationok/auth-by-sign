# auth-by-sign

`[lib · package]` — consumed as a git dependency pinned to a tag (not on npm yet):

```json
"auth-by-sign": "github:sabationok/auth-by-sign#v0.1.0"
```

Owner password sign-in by signature. The password never leaves the browser and never reaches the server: the
browser derives a key from it (PBKDF2), signs the server's one-time challenge (HKDF + HMAC), and sends only the
proof in the `x-auth-sign` header. The server keeps the derived owner key and checks the proof.

Zero dependencies, WebCrypto only: the same code runs in the browser, Node (>= 20), Next.js and NestJS. ESM and
CJS builds are committed in `dist/`, so installing from git needs no build step.

## Flow

1. Setup, where the password is typed (a form or a CLI): `createOwnerKey(password)` → `{ key, salt, iterations }`.
   The server stores it (env, file, DB, Redis — the consumer's choice). `key` is secret.
2. Server: `createChallenge({ server, purpose, owner })`, store it by `id` for one use, send it to the browser.
3. Browser: `signChallenge(password, challenge, { expectServer, expectPurpose })` → header value.
4. Server: take the stored challenge by `parseProof(header).id` (atomically, one use), then
   `verifyProof({ owner, challenge, proof, server, purpose })` → `true` / `false`. Answer a generic 401 on `false`.

## API

| Export | Side | What |
| --- | --- | --- |
| `createOwnerKey(password, iterations?)` | setup | password → stored owner key |
| `createChallenge(input)` | server | fresh challenge (2 min TTL by default) |
| `signChallenge(password, challenge, options?)` | browser | proof `v1.<id>.<mac>` |
| `parseProof(value)` | server | `{ id, mac }` or `null` |
| `verifyProof(input)` | server | boolean, never throws |
| `deriveRootKey`, `deriveProofKey`, `signWithRoot` | low level | the steps above |
| `encodeBase64Url`, `decodeBase64Url`, `randomBase64Url` | both | strict base64url |
| `PROOF_HEADER`, `KDF_MIN_ITERATIONS`, `KDF_MAX_ITERATIONS` | both | constants |
| `auth-by-sign/vectors.json` | ports | fixed test vectors every implementation must pass |

Protocol details: [docs/spec.md](docs/spec.md).

## Develop

```bash
npm install
npm test      # builds, then runs node --test against dist (ESM and CJS)
```

Commit `dist/` with every source change; release = bump version, CHANGELOG, tag `vX.Y.Z`.
