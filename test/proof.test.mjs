import assert from 'node:assert/strict';
import { createHmac, hkdfSync, pbkdf2Sync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  createChallenge, createOwnerKey, decodeBase64Url, encodeBase64Url, parseProof, signChallenge, verifyProof,
} from '../dist/esm/index.js';
import * as cjs from '../dist/cjs/index.js';

const { v1: [vector] } = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));
const owner = { key: vector.root, salt: vector.salt, iterations: vector.iterations };
const base = { owner, server: 'hub', purpose: 'admin.signin', now: 0 };

test('vector: browser signing gives the pinned proof', async () => {
  assert.equal(await signChallenge(vector.password, vector.challenge, { now: 0 }), vector.proof);
});

test('vector: independent node:crypto computation agrees', () => {
  const root = pbkdf2Sync(vector.password, Buffer.from(vector.salt, 'base64url'), vector.iterations, 32, 'sha256');
  assert.equal(root.toString('base64url'), vector.root);
  const key = Buffer.from(hkdfSync('sha256', root, Buffer.from(vector.challenge.nonce, 'base64url'), 'auth-by-sign:proof:v1', 32));
  const c = vector.challenge;
  const mac = createHmac('sha256', key).update(JSON.stringify(['auth-by-sign', c.id, c.nonce, c.server, c.purpose])).digest('base64url');
  assert.equal(`v1.${c.id}.${mac}`, vector.proof);
});

test('vector: the server accepts it', async () => {
  assert.equal(await verifyProof({ ...base, challenge: vector.challenge, proof: vector.proof }), true);
});

test('rejects a wrong password', async () => {
  const proof = await signChallenge('wrong', vector.challenge, { now: 0 });
  assert.equal(await verifyProof({ ...base, challenge: vector.challenge, proof }), false);
});

test('rejects another server, purpose, expiry, a foreign id', async () => {
  const c = vector.challenge;
  assert.equal(await verifyProof({ ...base, server: 'api', challenge: c, proof: vector.proof }), false);
  assert.equal(await verifyProof({ ...base, purpose: 'action.delete', challenge: c, proof: vector.proof }), false);
  assert.equal(await verifyProof({ ...base, now: c.expiresAt, challenge: c, proof: vector.proof }), false);
  assert.equal(await verifyProof({ ...base, challenge: { ...c, id: 'B'.repeat(43) }, proof: vector.proof }), false);
  assert.equal(await verifyProof({ ...base, challenge: null, proof: vector.proof }), false);
});

test('rejects a tampered challenge field (signed input binds it)', async () => {
  const c = vector.challenge;
  assert.equal(await verifyProof({ ...base, server: 'api', challenge: { ...c, server: 'api' }, proof: vector.proof }), false);
});

test('rejects malformed proofs without throwing', async () => {
  for (const proof of [null, '', 'v1.x.y', `v2.${vector.proof.slice(3)}`, vector.proof + 'A', vector.proof.replace(/.$/, '+')]) {
    assert.equal(await verifyProof({ ...base, challenge: vector.challenge, proof }), false);
  }
  assert.equal(parseProof('nope'), null);
});

test('client refuses a downgraded or unexpected challenge', async () => {
  const c = vector.challenge;
  await assert.rejects(signChallenge('x', { ...c, kdf: { ...c.kdf, iterations: 1000 } }, { now: 0 }), RangeError);
  await assert.rejects(signChallenge('x', c, { now: 0, expectPurpose: 'action.delete' }), TypeError);
  await assert.rejects(signChallenge('x', c, { now: 0, expectServer: 'api' }), TypeError);
  await assert.rejects(signChallenge('x', c, { now: c.expiresAt }), RangeError);
});

test('round trip: setup key, fresh challenge, sign, verify; CJS build agrees', async () => {
  const fresh = await createOwnerKey('s3cret');
  const challenge = createChallenge({ server: 'api', purpose: 'admin.signin', owner: fresh });
  const proof = await signChallenge('s3cret', challenge, { expectServer: 'api', expectPurpose: 'admin.signin' });
  assert.equal(await verifyProof({ owner: fresh, challenge, proof, server: 'api', purpose: 'admin.signin' }), true);
  assert.equal(await cjs.verifyProof({ owner: fresh, challenge, proof, server: 'api', purpose: 'admin.signin' }), true);
});

test('base64url is strict', () => {
  assert.throws(() => decodeBase64Url('a+b'), TypeError);
  assert.throws(() => decodeBase64Url('AB'), TypeError);
  assert.equal(encodeBase64Url(decodeBase64Url('AQID')), 'AQID');
});
