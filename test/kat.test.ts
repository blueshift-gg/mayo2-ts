import { test } from "vitest";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { keygen, sign, verify, SEED_LEN, RANDOMNESS_LEN } from "../src/index.js";
import { DrbgCtx } from "../src/drbg.js";
import { KAT, type KatVector, hexToBytes, parseRsp, toHex } from "./_kat.js";

/**
 * MAYO-C's KAT harness: `randombytes_init(seed)`, then `crypto_sign_keypair`
 * draws `seed_sk` (24 B) and `crypto_sign` draws the salt randomness `R`
 * (24 B) from the same DRBG; `sm = sig ‖ msg`.
 */
function checkVector(v: KatVector): void {
  const drbg = new DrbgCtx(hexToBytes(v.seed));
  const { publicKey, secretKey } = keygen(drbg.randomBytes(SEED_LEN));
  assert.equal(toHex(publicKey), v.pk.toLowerCase(), `pk mismatch on KAT ${v.count}`);
  assert.equal(toHex(secretKey), v.sk.toLowerCase(), `sk mismatch on KAT ${v.count}`);

  const msg = hexToBytes(v.msg);
  assert.equal(msg.length, v.mlen);
  const sig = sign(secretKey, msg, drbg.randomBytes(RANDOMNESS_LEN));
  const sm = new Uint8Array(sig.length + msg.length);
  sm.set(sig);
  sm.set(msg, sig.length);
  assert.equal(sm.length, v.smlen, `smlen @${v.count}`);
  assert.equal(toHex(sm), v.sm.toLowerCase(), `sm mismatch on KAT ${v.count}`);
  assert.equal(verify(publicKey, msg, sig), true, `own signature rejected @${v.count}`);
}

test("keygen + sign match every MAYO-2 NIST KAT vector byte-for-byte (pk, sk, sm)", () => {
  assert.equal(KAT.length, 10);
  for (const v of KAT) checkVector(v);
});

// Optional: the full upstream file (MAYO-C `KAT/PQCsignKAT_24_MAYO_2.rsp`,
// 100 vectors) when MAYO2_KAT_RSP points at it.
const full = process.env["MAYO2_KAT_RSP"];
test.skipIf(!full)("full upstream PQCsignKAT_24_MAYO_2.rsp (MAYO2_KAT_RSP)", () => {
  const vs = parseRsp(readFileSync(full!, "utf8"));
  assert.equal(vs.length, 100);
  for (const v of vs) checkVector(v);
});
