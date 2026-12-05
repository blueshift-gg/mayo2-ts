import { test } from "vitest";
import assert from "node:assert/strict";
import { DrbgCtx } from "../src/drbg.js";
import { KAT, toHex } from "./_kat.js";

test("NIST AES-256-CTR-DRBG reproduces the official KAT seed+msg stream", () => {
  // PQCgenKAT_sign: randombytes_init([0,1,…,47],NULL,256), then per vector
  // randombytes(seed,48) followed by randombytes(msg,mlen) — both checked.
  const entropy = Uint8Array.from({ length: 48 }, (_, i) => i);
  const drbg = new DrbgCtx(entropy);
  for (const v of KAT) {
    assert.equal(toHex(drbg.randomBytes(48)), v.seed.toLowerCase(), `seed @${v.count}`);
    assert.equal(toHex(drbg.randomBytes(v.mlen)), v.msg.toLowerCase(), `msg @${v.count}`);
  }
});
