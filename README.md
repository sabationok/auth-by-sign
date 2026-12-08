# auth-by-sign

`[lib · package]` — consumed as a git dependency pinned to a tag (not on npm):

```json
"auth-by-sign": "github:sabationok/auth-by-sign#v0.2.0"
```

Password sign-in by signature, for any user. The password never leaves the browser: the browser derives the
user's own Ed25519 key pair from it (PBKDF2 with the user's own salt, then HKDF), signs the server's one-time
challenge, and sends only the proof. The server stores only the public key, salt and iteration count, so a leaked
database gives nobody a way to sign in.

The proof is one string, `v1.<id>.<signature>`. Send it the way the route likes: the `x-auth-sign` header, or a
body field next to the email. The transport changes nothing in the checks.

Zero dependencies, WebCrypto only: the same code runs in the browser, Node (>= 20), Next.js and NestJS. ESM and
CJS builds are committed in `dist/`, so installing from git needs no build step.

## Flow

1. Set or change a password, in the browser: `createCredential(password)` → `{ publicKey, salt, iterations }`.
   Send it to the server (a change also sends a proof made with the old password). Nothing in it is secret.
2. Sign-in start, server: look up the user's credential by `subject` (email or id) and answer
   `createChallenge({ server, purpose, subject, kdf: credential })`; store it by `id` for one use. For an unknown
   subject answer a challenge with `decoyKdf(serverSecret, subject)`, so nobody can tell which accounts exist.
3. Browser: `signChallenge(password, challenge, { expectServer, expectPurpose, expectSubject })` → proof.
4. Server: take the stored challenge by `parseProof(proof).id` (atomically, one use), then
   `verifyProof({ credential, challenge, proof, server, purpose, subject })` → `true` / `false`. Answer the same
   generic 401 on every `false`.

## API

| Export | Side | What |
| --- | --- | --- |
| `createCredential(password, iterations?)` | browser | password → public credential to store |
| `isCredential(value)` | server | shape check of a stored or received credential |
| `createChallenge(input)` | server | fresh challenge bound to server, purpose, subject (2 min TTL by default) |
| `decoyKdf(secret, subject, iterations?)` | server | stable fake kdf for unknown subjects |
| `signChallenge(password, challenge, options?)` | browser | proof `v1.<id>.<signature>` |
| `parseProof(value)` | server | `{ id, signature }` or `null` |
| `verifyProof(input)` | server | boolean, never throws |
| `derivePasswordRoot`, `deriveKeyPair` | low level | the key steps |
| `encodeBase64Url`, `decodeBase64Url`, `randomBase64Url` | both | strict base64url |
| `PROOF_HEADER`, `KDF_MIN_ITERATIONS`, `KDF_MAX_ITERATIONS`, `KDF_MIN_SALT_BYTES` | both | constants |
| `auth-by-sign/vectors.json` | ports | fixed test vectors every implementation must pass |

Protocol details: [docs/spec.md](docs/spec.md).

## Develop

```bash
npm install
npm test      # builds, then runs node --test against dist (ESM and CJS) and a node:crypto cross-check
```

Commit `dist/` with every source change; release = bump version, CHANGELOG, tag `vX.Y.Z`.
