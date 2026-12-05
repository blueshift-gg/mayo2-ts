import { test } from "vitest";
import assert from "node:assert/strict";
import {
  keygen,
  mayo2,
  sign,
  verify,
  PUBLIC_KEY_LEN,
  RANDOMNESS_LEN,
  SECRET_KEY_LEN,
  SEED_LEN,
  SIGNATURE_LEN,
} from "../src/index.js";
import { shake256 } from "@noble/hashes/sha3.js";

test("length constants match MAYO-2 (Round 3)", () => {
  assert.equal(PUBLIC_KEY_LEN, 2928);
  assert.equal(SECRET_KEY_LEN, 24);
  assert.equal(SIGNATURE_LEN, 239);
  assert.equal(SEED_LEN, 24);
  assert.equal(RANDOMNESS_LEN, 24);
  assert.deepEqual(mayo2.lengths, {
    publicKey: 2928,
    secretKey: 24,
    signature: 239,
    seed: 24,
    randomness: 24,
  });
});

test("sign / verify round-trips on random keys and messages", () => {
  for (let k = 0; k < 4; k++) {
    const { publicKey, secretKey } = keygen();
    assert.equal(publicKey.length, PUBLIC_KEY_LEN);
    assert.equal(secretKey.length, SECRET_KEY_LEN);
    for (let i = 0; i < 16; i++) {
      const msg = crypto.getRandomValues(new Uint8Array((k * 16 + i) * 7));
      const sig = sign(secretKey, msg);
      assert.equal(sig.length, SIGNATURE_LEN);
      assert.equal(verify(publicKey, msg, sig), true, `key ${k} msg ${i}`);
      if (msg.length > 0) {
        const bad = msg.slice();
        bad[i % bad.length]! ^= 0x80;
        assert.equal(verify(publicKey, bad, sig), false, `key ${k} msg ${i} tampered`);
      }
    }
  }
});

test("keygen and sign are deterministic in their seed / randomness", () => {
  const seed = shake256(new Uint8Array([1]), { dkLen: SEED_LEN });
  const a = keygen(seed);
  const b = keygen(seed);
  assert.deepEqual(a.publicKey, b.publicKey);
  assert.deepEqual(a.secretKey, seed);

  const msg = new TextEncoder().encode("vector");
  const R = new Uint8Array(RANDOMNESS_LEN).fill(7);
  assert.deepEqual(sign(a.secretKey, msg, R), sign(a.secretKey, msg, R));
  // fresh randomness → fresh salt → a different, still valid, signature
  const s1 = sign(a.secretKey, msg);
  const s2 = sign(a.secretKey, msg);
  assert.notDeepEqual(s1, s2);
  assert.ok(verify(a.publicKey, msg, s1) && verify(a.publicKey, msg, s2));
  // a signature does not verify under another key
  assert.equal(verify(keygen().publicKey, msg, s1), false);
});

test("bad input lengths throw", () => {
  assert.throws(() => keygen(new Uint8Array(23)));
  const { secretKey } = keygen();
  assert.throws(() => sign(secretKey.subarray(1), new Uint8Array(1)));
  assert.throws(() => sign(secretKey, new Uint8Array(1), new Uint8Array(23)));
});
