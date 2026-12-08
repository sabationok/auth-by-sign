import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, hkdfSync, pbkdf2Sync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  createChallenge, createCredential, decodeBase64Url, decoyKdf, encodeBase64Url, isCredential, parseProof,
  signChallenge, verifyProof,
} from '../dist/esm/index.js';
import * as cjs from '../dist/cjs/index.js';

const { v1: [v] } = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));
const credential = { publicKey: v.publicKey, salt: v.salt, iterations: v.iterations };
const base = { credential, server: 'hub', purpose: 'signin', subject: 'owner@example.com', now: 0 };

test('vector: browser signing gives the pinned proof', async () => {
  assert.equal(await signChallenge(v.password, v.challenge, { now: 0 }), v.proof);
});

test('vector: independent node:crypto computation agrees', () => {
  const root = pbkdf2Sync(v.password, Buffer.from(v.salt, 'base64url'), v.iterations, 32, 'sha256');
  assert.equal(root.toString('base64url'), v.root);
  const seed = Buffer.from(hkdfSync('sha256', root, Buffer.alloc(32), 'auth-by-sign:ed25519:v1', 32));
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
  const privateKey = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  assert.equal(createPublicKey(privateKey).export({ format: 'jwk' }).x, v.publicKey);
  const c = v.challenge;
  const input = JSON.stringify(['auth-by-sign:v1', c.id, c.nonce, c.server, c.purpose, c.subject]);
  assert.equal(`v1.${c.id}.${sign(null, Buffer.from(input), privateKey).toString('base64url')}`, v.proof);
});

test('vector: the server accepts it with the public key only', async () => {
  assert.equal(await verifyProof({ ...base, challenge: v.challenge, proof: v.proof }), true);
});

test('rejects a wrong password', async () => {
  const proof = await signChallenge('wrong', v.challenge, { now: 0 });
  assert.equal(await verifyProof({ ...base, challenge: v.challenge, proof }), false);
});

test('rejects another server, purpose, subject, expiry, id, missing credential', async () => {
  const c = v.challenge;
  const p = v.proof;
  assert.equal(await verifyProof({ ...base, server: 'api', challenge: c, proof: p }), false);
  assert.equal(await verifyProof({ ...base, purpose: 'action.delete', challenge: c, proof: p }), false);
  assert.equal(await verifyProof({ ...base, subject: 'other@example.com', challenge: c, proof: p }), false);
  assert.equal(await verifyProof({ ...base, now: c.expiresAt, challenge: c, proof: p }), false);
  assert.equal(await verifyProof({ ...base, challenge: { ...c, id: 'B'.repeat(43) }, proof: p }), false);
  assert.equal(await verifyProof({ ...base, credential: null, challenge: c, proof: p }), false);
  assert.equal(await verifyProof({ ...base, challenge: null, proof: p }), false);
});

test('a proof cannot move to another account (subject is signed)', async () => {
  const c = { ...v.challenge, subject: 'other@example.com' };
  assert.equal(await verifyProof({ ...base, subject: 'other@example.com', challenge: c, proof: v.proof }), false);
});

test('rejects malformed proofs without throwing', async () => {
  for (const proof of [null, undefined, 42, '', 'v1.x.y', `v2.${v.proof.slice(3)}`, v.proof + 'A', v.proof.replace(/.$/, '+')]) {
    assert.equal(await verifyProof({ ...base, challenge: v.challenge, proof }), false);
  }
  assert.equal(parseProof('nope'), null);
});

test('client refuses a downgraded or unexpected challenge', async () => {
  const c = v.challenge;
  await assert.rejects(signChallenge('x', { ...c, kdf: { ...c.kdf, iterations: 1000 } }, { now: 0 }), RangeError);
  await assert.rejects(signChallenge('x', c, { now: 0, expectPurpose: 'action.delete' }), TypeError);
  await assert.rejects(signChallenge('x', c, { now: 0, expectServer: 'api' }), TypeError);
  await assert.rejects(signChallenge('x', c, { now: 0, expectSubject: 'other@example.com' }), TypeError);
  await assert.rejects(signChallenge('x', c, { now: c.expiresAt }), RangeError);
});

test('round trip per user; CJS build agrees; credential shape check', async () => {
  const alice = await createCredential('alice-pass');
  const bob = await createCredential('alice-pass');
  assert.notEqual(alice.publicKey, bob.publicKey, 'same password, different salt, different key');
  assert.equal(isCredential(alice), true);
  assert.equal(isCredential({ ...alice, iterations: 10 }), false);
  assert.equal(isCredential({ ...alice, publicKey: 'AQID' }), false);
  const challenge = createChallenge({ server: 'api', purpose: 'signin', subject: 'alice', kdf: alice });
  const proof = await signChallenge('alice-pass', challenge, { expectSubject: 'alice' });
  const input = { challenge, proof, server: 'api', purpose: 'signin', subject: 'alice' };
  assert.equal(await verifyProof({ ...input, credential: alice }), true);
  assert.equal(await cjs.verifyProof({ ...input, credential: alice }), true);
  assert.equal(await verifyProof({ ...input, credential: bob }), false);
});

test('decoy kdf is stable per subject and looks real', async () => {
  const secret = new Uint8Array(32).fill(7);
  const a = await decoyKdf(secret, 'ghost@example.com');
  assert.deepEqual(a, await decoyKdf(secret, 'ghost@example.com'));
  assert.notEqual(a.salt, (await decoyKdf(secret, 'other@example.com')).salt);
  assert.equal(decodeBase64Url(a.salt).length, 32);
});

test('base64url is strict', () => {
  assert.throws(() => decodeBase64Url('a+b'), TypeError);
  assert.throws(() => decodeBase64Url('AB'), TypeError);
  assert.equal(encodeBase64Url(decodeBase64Url('AQID')), 'AQID');
});
