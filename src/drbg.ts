/**
 * NIST AES-256-CTR-DRBG — a faithful port of the KAT harness `rng.c`
 * shipped with the MAYO-C reference (`PQCgenKAT_sign`, `randombytes_ctrdrbg.c`). This is
 * the deterministic randomness the official NIST PQCsignKAT is generated
 * under; reproducing it lets keygen/sign be replayed bit-exactly from a
 * vector's 48-byte `seed`. AES via `@noble/ciphers`.
 * @module
 */
/*! @blueshift-gg/mayo2 - MIT (c) 2026 Blueshift Labs Limited. Ported from the
 *  MAYO-C reference KAT harness (PQCMayo/MAYO-C, Apache-2.0). */

import { ecb } from "@noble/ciphers/aes.js";

/** `AES256_ECB(key, ctr)` — one 16-byte AES-256 block (no padding). */
function aes256Ecb(key: Uint8Array, ctr: Uint8Array): Uint8Array {
  return ecb(key, { disablePadding: true }).encrypt(ctr);
}

/** Increment a big-endian counter over `buf[lo..]`. */
function incr(buf: Uint8Array, lo: number): void {
  for (let j = buf.length - 1; j >= lo; j--) {
    if (buf[j] === 0xff) {
      buf[j] = 0x00;
    } else {
      buf[j]! += 1;
      break;
    }
  }
}

/** The `DRBG_ctx` state (`Key`, `V`). */
export class DrbgCtx {
  private key = new Uint8Array(32);
  private v = new Uint8Array(16);

  /** `randombytes_init(entropy_input, NULL, 256)`. */
  constructor(entropyInput: Uint8Array) {
    this.update(entropyInput);
  }

  /** `AES256_CTR_DRBG_Update(provided_data, Key, V)`. */
  private update(provided: Uint8Array | null): void {
    const temp = new Uint8Array(48);
    for (let i = 0; i < 3; i++) {
      incr(this.v, 0);
      temp.set(aes256Ecb(this.key, this.v), 16 * i);
    }
    if (provided !== null) {
      for (let i = 0; i < 48; i++) temp[i]! ^= provided[i]!;
    }
    this.key.set(temp.subarray(0, 32));
    this.v.set(temp.subarray(32));
  }

  /** `randombytes(x, xlen)`. */
  randomBytes(xlen: number): Uint8Array {
    const out = new Uint8Array(xlen);
    let i = 0;
    let remaining = xlen;
    while (remaining > 0) {
      incr(this.v, 0);
      const block = aes256Ecb(this.key, this.v);
      if (remaining > 15) {
        out.set(block, i);
        i += 16;
        remaining -= 16;
      } else {
        out.set(block.subarray(0, remaining), i);
        remaining = 0;
      }
    }
    this.update(null);
    return out;
  }
}
