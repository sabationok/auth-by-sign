# Changelog

## 0.2.0 — 2026-12-08

- Breaking: per-user asymmetric credentials. The password derives an Ed25519 key pair (PBKDF2 → HKDF seed); the
  server stores only `{ publicKey, salt, iterations }` and verifies signatures, so a database leak allows no
  sign-in. Replaces the 0.1 HMAC owner key (`createOwnerKey`, `owner`, `mac`).
- The challenge carries `subject` (the account), bound into the signature; a proof cannot move to another account.
- `decoyKdf` gives unknown subjects a stable fake kdf against account enumeration.
- The proof string works in a header or a body field; the vectors changed (0.1.0 vectors are void).
