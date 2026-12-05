import { test } from "vitest";
import assert from "node:assert/strict";
import { verify, PUBLIC_KEY_LEN, SIGNATURE_LEN } from "../src/index.js";
import { KAT, hexToBytes, loadSoak, msgOf, sigOf, xorshift } from "./_kat.js";

const flip = (b: Uint8Array, bit: number): Uint8Array => {
  const t = b.slice();
  t[bit >> 3]! ^= 1 << (bit & 7);
  return t;
};

test("verify accepts every official KAT signature and rejects tampering", () => {
  for (const v of KAT) {
    const pk = hexToBytes(v.pk);
    const msg = msgOf(v);
    const sig = sigOf(v);
    assert.equal(verify(pk, msg, sig), true, `genuine vector ${v.count} rejected`);
    assert.equal(verify(pk, msg, flip(sig, 8)), false, `tampered s @${v.count}`);
    assert.equal(
      verify(pk, msg, flip(sig, 8 * (SIGNATURE_LEN - 1))),
      false,
      `tampered salt @${v.count}`,
    );
    assert.equal(verify(pk, flip(msg, 0), sig), false, `tampered msg @${v.count}`);
    assert.equal(verify(flip(pk, 0), msg, sig), false, `tampered seed_pk @${v.count}`);
    assert.equal(verify(flip(pk, 8 * 16 + 3), msg, sig), false, `tampered P3 @${v.count}`);
  }
});

test("verify accepts the 128-signature MAYO-C soak corpus and rejects single-bit tampers", () => {
  const soak = loadSoak();
  assert.equal(soak.length, 128);
  const next = xorshift(0x2545f4914f6cdd1dn);
  for (const [i, r] of soak.entries()) {
    assert.equal(verify(r.pk, r.msg, r.sig), true, `record ${i} must verify`);

    const sigBit = next() % (8 * SIGNATURE_LEN);
    assert.equal(verify(r.pk, r.msg, flip(r.sig, sigBit)), false, `record ${i}: sig bit ${sigBit}`);

    if (r.msg.length > 0) {
      const msgBit = next() % (8 * r.msg.length);
      assert.equal(verify(r.pk, flip(r.msg, msgBit), r.sig), false, `record ${i}: msg bit ${msgBit}`);
    }

    const pkBit = next() % (8 * PUBLIC_KEY_LEN);
    assert.equal(verify(flip(r.pk, pkBit), r.msg, r.sig), false, `record ${i}: pk bit ${pkBit}`);
  }
});

test("verify rejects wrong lengths", () => {
  const v = KAT[0]!;
  const pk = hexToBytes(v.pk);
  const msg = msgOf(v);
  const sig = sigOf(v);
  assert.equal(verify(pk.subarray(1), msg, sig), false);
  assert.equal(verify(pk, msg, sig.subarray(1)), false);
  const long = new Uint8Array(SIGNATURE_LEN + 1);
  long.set(sig);
  assert.equal(verify(pk, msg, long), false);
});
