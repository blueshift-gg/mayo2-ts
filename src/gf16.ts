/**
 * GF(16) = GF(2)[x]/(x^4 + x + 1) and nibble-packed m-vectors.
 *
 * An m-vector (64 GF(16) elements for MAYO-2) is stored as eight 32-bit
 * words: element `i` is nibble `i & 7` of word `i >> 3`, which is the
 * little-endian reading of MAYO-C's four `uint64_t` limbs. The packed
 * multiply is MAYO-C's `m_vec_mul_add` on 32-bit lanes.
 * @module
 */
/*! @blueshift-gg/mayo2 - MIT (c) 2026 Blueshift Labs Limited. Ported from
 *  the MAYO-C reference (PQCMayo/MAYO-C, Apache-2.0). */

import { F_TAIL } from "./params.js";

/** 32-bit words per m-vector (m = 64 nibbles). */
export const MVEC_WORDS = 8;

/** GF(16) multiplication (`mul_f`): carryless product, reduce mod x^4+x+1. */
export function mulF(a: number, b: number): number {
  let p = (a & 1) * b;
  p ^= (a & 2) * b;
  p ^= (a & 4) * b;
  p ^= (a & 8) * b;
  const top = p & 0xf0;
  return (p ^ (top >> 4) ^ (top >> 3)) & 0x0f;
}

/** `MUL[16·a + b] = a·b`. */
export const MUL: Uint8Array = (() => {
  const t = new Uint8Array(256);
  for (let a = 0; a < 16; a++)
    for (let b = 0; b < 16; b++) t[16 * a + b] = mulF(a, b);
  return t;
})();

/** GF(16) inverse (`inverse_f`): `a^14`, so `inv(0) = 0`. */
export function invF(a: number): number {
  const a2 = mulF(a, a);
  const a4 = mulF(a2, a2);
  const a8 = mulF(a4, a4);
  const a6 = mulF(a2, a4);
  return mulF(a8, a6);
}

const LSB = 0x11111111;

/**
 * `dst[d..d+8) += a · src[s..s+8)` — MAYO-C `m_vec_mul_add`.
 *
 * Each of the four bit planes of `src` is broadcast with `(plane & 0x1…1)·c`,
 * where `c = a·x^j` is a *reduced* nibble. In MAYO-C the multipliers come from
 * `mul_table(a)`, whose bytes 1–3 carry unreduced garbage in their high
 * nibble that `& 0xf` discards; here they are exact table lookups, so every
 * product stays within 32 bits (`0x11111111 · 15 = 0xffffffff`).
 */
export function mvecMulAdd(
  dst: Uint32Array,
  d: number,
  src: Uint32Array,
  s: number,
  a: number,
): void {
  const row = a << 4;
  const t0 = a;
  const t1 = MUL[row | 2]!;
  const t2 = MUL[row | 4]!;
  const t3 = MUL[row | 8]!;
  for (let i = 0; i < MVEC_WORDS; i++) {
    const x = src[s + i]!;
    dst[d + i]! ^=
      Math.imul(x & LSB, t0) ^
      Math.imul((x >>> 1) & LSB, t1) ^
      Math.imul((x >>> 2) & LSB, t2) ^
      Math.imul((x >>> 3) & LSB, t3);
  }
}

/** `dst[d..d+8) += src[s..s+8)` — `m_vec_add`. */
export function mvecAdd(
  dst: Uint32Array,
  d: number,
  src: Uint32Array,
  s: number,
): void {
  for (let i = 0; i < MVEC_WORDS; i++) dst[d + i]! ^= src[s + i]!;
}

/** `FTAIL_TIMES[c]`: `c · (z^64 mod f)` packed in nibbles 0..3. */
const FTAIL_TIMES: Uint32Array = (() => {
  const t = new Uint32Array(16);
  for (let c = 0; c < 16; c++) {
    let w = 0;
    for (let j = 0; j < F_TAIL.length; j++) w |= mulF(c, F_TAIL[j]!) << (4 * j);
    t[c] = w;
  }
  return t;
})();

/**
 * `v ← z · v mod f(z)` in place: shift every element up one slot, then fold
 * the element pushed out of slot 63 back in through the tail of `f`
 * (MAYO-C `compute_rhs`'s "multiply by X" + `vec_mul_add_u64(ftail)`).
 */
export function mvecMulZ(v: Uint32Array, o: number): void {
  const top = v[o + 7]! >>> 28;
  for (let k = 7; k > 0; k--) v[o + k] = (v[o + k]! << 4) | (v[o + k - 1]! >>> 28);
  v[o] = (v[o]! << 4) ^ FTAIL_TIMES[top]!;
}

/** Element `i` of the m-vector at word offset `o`. */
export function mvecGet(v: Uint32Array, o: number, i: number): number {
  return (v[o + (i >> 3)]! >>> ((i & 7) << 2)) & 0xf;
}

/** Little-endian bytes → 32-bit words (`nWords` of them, from `off`). */
export function bytesToWords(
  b: Uint8Array,
  off: number,
  nWords: number,
): Uint32Array {
  const w = new Uint32Array(nWords);
  for (let i = 0, j = off; i < nWords; i++, j += 4)
    w[i] = (b[j]! | (b[j + 1]! << 8) | (b[j + 2]! << 16) | (b[j + 3]! << 24)) >>> 0;
  return w;
}

/** 32-bit words → little-endian bytes, into `out` at `off`. */
export function wordsToBytes(
  w: Uint32Array,
  wOff: number,
  nWords: number,
  out: Uint8Array,
  off: number,
): void {
  for (let i = 0, j = off; i < nWords; i++, j += 4) {
    const x = w[wOff + i]!;
    out[j] = x & 0xff;
    out[j + 1] = (x >>> 8) & 0xff;
    out[j + 2] = (x >>> 16) & 0xff;
    out[j + 3] = x >>> 24;
  }
}

/** MAYO-C `decode`: `len` nibbles, low nibble of each byte first. */
export function decodeNibbles(
  src: Uint8Array,
  off: number,
  len: number,
): Uint8Array {
  const out = new Uint8Array(len);
  let i = 0;
  for (; i < len >> 1; i++) {
    const b = src[off + i]!;
    out[2 * i] = b & 0xf;
    out[2 * i + 1] = b >> 4;
  }
  if (len & 1) out[2 * i] = src[off + i]! & 0xf;
  return out;
}

/** MAYO-C `encode`: the inverse of {@link decodeNibbles}. */
export function encodeNibbles(src: Uint8Array): Uint8Array {
  const len = src.length;
  const out = new Uint8Array((len + 1) >> 1);
  let i = 0;
  for (; i < len >> 1; i++) out[i] = src[2 * i]! | (src[2 * i + 1]! << 4);
  if (len & 1) out[i] = src[2 * i]!;
  return out;
}
