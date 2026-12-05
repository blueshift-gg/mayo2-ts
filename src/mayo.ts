/**
 * MAYO-2 core: a faithful port of MAYO-C Round 3 (`eb67d6a`, `src/mayo.c`
 * with the generic backend) — `mayo_keypair_compact`, `mayo_expand_sk`
 * (implicit `L`, as the fused `mayo_sign_signature` uses it),
 * `mayo_sign_signature` and `mayo_verify`.
 *
 * Matrices of m-vectors are `Uint32Array`s of 8-word m-vectors (see
 * `gf16.ts`); GF(16) matrices are one element per byte.
 * @module
 */
/*! @blueshift-gg/mayo2 - MIT (c) 2026 Blueshift Labs Limited. Ported from
 *  the MAYO-C reference (PQCMayo/MAYO-C, Apache-2.0). */

import { ctr, ecb } from "@noble/ciphers/aes.js";
import { shake256 } from "@noble/hashes/sha3.js";
import {
  MUL,
  MVEC_WORDS as W,
  bytesToWords,
  decodeNibbles,
  encodeNibbles,
  invF,
  mvecAdd,
  mvecGet,
  mvecMulAdd,
  mvecMulZ,
  wordsToBytes,
} from "./gf16.js";
import {
  A_COLS,
  CPK_BYTES,
  DIGEST_BYTES,
  K,
  LAMBDA_SEED_BYTES,
  M,
  M_BYTES,
  N,
  O,
  O_BYTES,
  P1_BYTES,
  P1_COUNT,
  P2_BYTES,
  P2_COUNT,
  P3_COUNT,
  PK_SEED_BYTES,
  R_BYTES,
  SALT_BYTES,
  SIG_BYTES,
  SK_SEED_BYTES,
  V,
  V_BYTES,
  WHIP_POS,
} from "./params.js";

const KO = K * O; // 65
const LABELS = (K * (K + 1)) / 2; // 15

/** `SHAKE256(in, outLen)`. */
function shake(input: Uint8Array, outLen: number): Uint8Array {
  return shake256(input, { dkLen: outLen });
}

/** The secret-side expansion of a compact key (`expand_sk_internal`). */
export interface ExpandedSecretKey {
  /** The 24-byte compact key, kept to derive the salt. */
  seedSk: Uint8Array;
  /** `v × o` oil matrix, row-major, one element per byte. */
  O: Uint8Array;
  /** Upper-triangular `P1`, `P1_COUNT` m-vectors. */
  P1: Uint32Array;
  /** `P2`, `v × o` m-vectors. */
  P2: Uint32Array;
}

/**
 * `expand_P1_P2`: `P1 ‖ P2 = AES-128-CTR(seed_pk, IV = 0)` — the 128-bit
 * big-endian counter of MAYO-C's `aes128_ctr` (zero IV, so the 32-bit and
 * 128-bit counter layouts agree).
 */
export function expandP1P2(seedPk: Uint8Array): { P1: Uint32Array; P2: Uint32Array } {
  const ks = ctr(seedPk, new Uint8Array(16)).encrypt(
    new Uint8Array(P1_BYTES + P2_BYTES),
  );
  return {
    P1: bytesToWords(ks, 0, P1_COUNT * W),
    P2: bytesToWords(ks, P1_BYTES, P2_COUNT * W),
  };
}

/** `S = SHAKE256(seed_sk)` → `(seed_pk, O)`. */
function deriveSeedPkAndO(seedSk: Uint8Array): { seedPk: Uint8Array; O: Uint8Array } {
  const S = shake(seedSk, PK_SEED_BYTES + O_BYTES);
  return {
    seedPk: S.slice(0, PK_SEED_BYTES),
    O: decodeNibbles(S, PK_SEED_BYTES, V * O),
  };
}

/** `mayo_expand_sk` without materialising `L` (the fused sign path). */
export function expandSecretKey(csk: Uint8Array): ExpandedSecretKey {
  const { seedPk, O: Omat } = deriveSeedPkAndO(csk);
  const { P1, P2 } = expandP1P2(seedPk);
  return { seedSk: csk.slice(), O: Omat, P1, P2 };
}

/**
 * `mayo_keypair_compact` from a given `seed_sk`:
 * `P3 = Upper(Oᵀ (P1 O + P2))`, `cpk = seed_pk ‖ P3`.
 */
export function keypairFromSeed(seedSk: Uint8Array): {
  cpk: Uint8Array;
  csk: Uint8Array;
} {
  const { seedPk, O: Om } = deriveSeedPkAndO(seedSk);
  const { P1, P2 } = expandP1P2(seedPk);

  // P2 += P1 · O  (P1_times_O, upper triangular incl. the diagonal)
  let used = 0;
  for (let r = 0; r < V; r++) {
    for (let c = r; c < V; c++, used++) {
      const src = used * W;
      for (let k = 0; k < O; k++)
        mvecMulAdd(P2, (r * O + k) * W, P1, src, Om[c * O + k]!);
    }
  }

  // P3 = Oᵀ · (P1 O + P2)  (mul_add_mat_trans_x_m_mat)
  const P3 = new Uint32Array(O * O * W);
  for (let r = 0; r < O; r++)
    for (let c = 0; c < V; c++) {
      const a = Om[c * O + r]!;
      for (let k = 0; k < O; k++)
        mvecMulAdd(P3, (r * O + k) * W, P2, (c * O + k) * W, a);
    }

  // cpk = seed_pk ‖ pack(Upper(P3))  (m_upper)
  const cpk = new Uint8Array(CPK_BYTES);
  cpk.set(seedPk, 0);
  const tmp = new Uint32Array(W);
  let stored = 0;
  for (let r = 0; r < O; r++) {
    for (let c = r; c < O; c++, stored++) {
      tmp.set(P3.subarray((r * O + c) * W, (r * O + c + 1) * W));
      if (r !== c) mvecAdd(tmp, 0, P3, (c * O + r) * W);
      wordsToBytes(tmp, 0, W, cpk, PK_SEED_BYTES + stored * M_BYTES);
    }
  }
  return { cpk, csk: seedSk.slice() };
}

/**
 * `derive_lambda`: `n` m-vectors of AES-128-ECB keystream, block `j` being
 * `AES(key, IV ⊕ be32(j) in bytes 12..15)` with `key ‖ IV` the 32-byte seed.
 * Note the counter is XORed into the IV, not added.
 */
export function deriveLambda(seed: Uint8Array): Uint32Array {
  const nbytes = (N * M) / 2; // 2752 = 172 blocks, m % 16 == 0: no unpack
  const nblocks = nbytes >> 4;
  const input = new Uint8Array(nblocks * 16);
  for (let b = 0; b < nblocks; b++) {
    input.set(seed.subarray(16, 32), 16 * b);
    input[16 * b + 12]! ^= b >>> 24;
    input[16 * b + 13]! ^= (b >>> 16) & 0xff;
    input[16 * b + 14]! ^= (b >>> 8) & 0xff;
    input[16 * b + 15]! ^= b & 0xff;
  }
  const ks = ecb(seed.subarray(0, 16), { disablePadding: true }).encrypt(input);
  return bytesToWords(ks, 0, N * W);
}

/**
 * `compute_rhs`: `y = t − Σ_l z^l · (vPv[r][c] + vPv[c][r])` over the
 * whipping labels (Horner from the highest label down), the sum reduced
 * mod `f(z)`. `t` is nibble-packed as SHAKE emits it.
 */
export function computeRhs(vPv: Uint32Array, t: Uint8Array): Uint8Array {
  const temp = new Uint32Array(W);
  for (let l = LABELS - 1; l >= 0; l--) {
    const row = WHIP_POS[2 * l]!;
    const col = WHIP_POS[2 * l + 1]!;
    mvecMulZ(temp, 0);
    mvecAdd(temp, 0, vPv, (row * K + col) * W);
    if (row !== col) mvecAdd(temp, 0, vPv, (col * K + row) * W);
  }
  const y = new Uint8Array(M);
  for (let i = 0; i < M; i += 2) {
    const b = t[i >> 1]!;
    y[i] = (b & 0xf) ^ mvecGet(temp, 0, i);
    y[i + 1] = (b >> 4) ^ mvecGet(temp, 0, i + 1);
  }
  return y;
}

/**
 * `compute_A`: the `m × (k·o + 1)` system matrix (last column left zero).
 * Block column `a`, column `c` is `Σ_l z^l · M_b[c] mod f` over the labels
 * `l = {a, b}` — label `(row, col)` puts `M_col` under block `row` and,
 * off the diagonal, `M_row` under block `col`. MAYO-C shifts whole limbs
 * and folds rows `m..` back through `f_tail`; the Horner form below is the
 * same polynomial arithmetic.
 */
export function computeA(Mtmp: Uint32Array): Uint8Array {
  const A = new Uint8Array(M * A_COLS);
  const acc = new Uint32Array(W);
  for (let a = 0; a < K; a++) {
    for (let c = 0; c < O; c++) {
      acc.fill(0);
      for (let l = LABELS - 1; l >= 0; l--) {
        const row = WHIP_POS[2 * l]!;
        const col = WHIP_POS[2 * l + 1]!;
        mvecMulZ(acc, 0);
        if (row === a) mvecAdd(acc, 0, Mtmp, (col * O + c) * W);
        if (col === a && row !== col) mvecAdd(acc, 0, Mtmp, (row * O + c) * W);
      }
      const j = a * O + c;
      for (let i = 0; i < M; i++) A[i * A_COLS + j] = mvecGet(acc, 0, i);
    }
  }
  return A;
}

/** `row[0..len) += c · src[0..len)` over GF(16) bytes. */
function rowMulAdd(
  dst: Uint8Array,
  d: number,
  src: Uint8Array,
  s: number,
  c: number,
  len: number,
): void {
  if (c === 0) return;
  const t = c << 4;
  for (let i = 0; i < len; i++) dst[d + i]! ^= MUL[t | src[s + i]!]!;
}

/**
 * `EF`: row echelon form with unit pivots, exactly as MAYO-C's
 * constant-time routine computes it — including its bounded pivot search
 * (rows `[max(0, col + nrows − ncols), min(nrows − 1, col) + 32]`) and its
 * habit of XOR-ing later rows into the pivot row while the pivot is zero.
 */
export function echelonForm(A: Uint8Array, nrows: number, ncols: number): void {
  const pr = new Uint8Array(ncols);
  const pr2 = new Uint8Array(ncols);
  let pivotRow = 0;
  for (let pivotCol = 0; pivotCol < ncols; pivotCol++) {
    const lower = Math.max(0, pivotCol + nrows - ncols);
    const upper = Math.min(nrows - 1, pivotCol);
    pr.fill(0);
    pr2.fill(0);

    let pivot = 0;
    let pivotIsZero = true;
    const searchEnd = Math.min(nrows - 1, upper + 32);
    for (let row = lower; row <= searchEnd; row++) {
      if (row === pivotRow || (row > pivotRow && pivotIsZero)) {
        const o = row * ncols;
        for (let j = 0; j < ncols; j++) pr[j]! ^= A[o + j]!;
      }
      pivot = pr[pivotCol]!;
      pivotIsZero = pivot === 0;
    }

    // pr2 = pr / pivot (zero when no pivot was found: inv(0) = 0)
    rowMulAdd(pr2, 0, pr, 0, invF(pivot), ncols);

    if (!pivotIsZero && pivotRow >= lower && pivotRow <= upper)
      A.set(pr2, pivotRow * ncols);

    for (let row = Math.max(lower, pivotRow + 1); row < nrows; row++) {
      const o = row * ncols;
      rowMulAdd(A, o, pr2, 0, A[o + pivotCol]!, ncols);
    }

    if (!pivotIsZero) pivotRow++;
  }
}

/**
 * `sample_solution`: solve `A x = y` with `x = r + (a solution of
 * A x' = y − A r)` via {@link echelonForm} and MAYO-C's bounded back
 * substitution. Returns `null` when `A` is rank deficient. `A` is consumed.
 */
export function sampleSolution(
  A: Uint8Array,
  y: Uint8Array,
  r: Uint8Array,
): Uint8Array | null {
  const x = new Uint8Array(KO + 1); // the reference's x is wider; see below
  x.set(r.subarray(0, KO));

  const last = A_COLS - 1;
  for (let i = 0; i < M; i++) {
    const o = i * A_COLS;
    A[o + last] = 0;
    let ar = 0;
    for (let j = 0; j < A_COLS; j++) ar ^= MUL[(A[o + j]! << 4) | (r[j] ?? 0)]!;
    A[o + last] = y[i]! ^ ar;
  }

  echelonForm(A, M, A_COLS);

  let fullRank = 0;
  for (let i = 0; i < A_COLS - 1; i++) fullRank |= A[(M - 1) * A_COLS + i]!;
  if (fullRank === 0) return null;

  for (let row = M - 1; row >= 0; row--) {
    let finished = false;
    const colUpper = Math.min(row + Math.trunc(32 / (M - row)), KO);
    for (let col = row; col <= colUpper; col++) {
      const correct = A[row * A_COLS + col]! !== 0 && !finished;
      if (!correct) continue;
      const u = A[row * A_COLS + last]!;
      x[col]! ^= u;
      for (let i = 0; i < row; i++)
        A[i * A_COLS + last]! ^= MUL[(u << 4) | A[i * A_COLS + col]!]!;
      finished = true;
    }
  }
  return x.subarray(0, KO);
}

/**
 * `m_calculate_M_and_VPV` with `L` implicit (`compute_M_and_VPV_implicit`
 * + `m_lambda_oil`): `M_j = v_j ((P1 + P1ᵀ) O + P2)` plus λ's block-0
 * correction, and `VPV[i][j] = v_iᵀ P1 v_j + [j = 0] Λ(v_i)`.
 */
export function computeMandVPV(
  esk: ExpandedSecretKey,
  Vdec: Uint8Array,
  lambda: Uint32Array,
): { Mtmp: Uint32Array; VPV: Uint32Array } {
  const { P1, P2, O: Om } = esk;
  const Pv = new Uint32Array(V * K * W); // P1 · Vᵀ
  const Pt = new Uint32Array(V * K * W); // P1ᵀ · Vᵀ

  let used = 0;
  for (let r = 0; r < V; r++) {
    for (let c = r; c < V; c++, used++) {
      const src = used * W;
      for (let j = 0; j < K; j++) {
        mvecMulAdd(Pv, (r * K + j) * W, P1, src, Vdec[j * V + c]!);
        mvecMulAdd(Pt, (c * K + j) * W, P1, src, Vdec[j * V + r]!);
      }
    }
  }

  // λ into column 0 of P1 · Vᵀ: reaches VPV[i][0] as Λ(v_i), and block 0 of
  // M as Oᵀ λ_vin through the (P1 + P1ᵀ) Vᵀ fold below.
  for (let r = 0; r < V; r++) mvecAdd(Pv, r * K * W, lambda, r * W);

  const VPV = new Uint32Array(K * K * W);
  for (let i = 0; i < K; i++)
    for (let c = 0; c < V; c++) {
      const a = Vdec[i * V + c]!;
      for (let j = 0; j < K; j++)
        mvecMulAdd(VPV, (i * K + j) * W, Pv, (c * K + j) * W, a);
    }

  for (let i = 0; i < Pv.length; i++) Pv[i]! ^= Pt[i]!;

  const Mtmp = new Uint32Array(K * O * W);
  // Wt_times_O: M[j][l] += Σ_r W[r][j] · O[r][l]
  for (let r = 0; r < V; r++)
    for (let j = 0; j < K; j++)
      for (let l = 0; l < O; l++)
        mvecMulAdd(Mtmp, (j * O + l) * W, Pv, (r * K + j) * W, Om[r * O + l]!);
  // M += V · P2
  for (let i = 0; i < K; i++)
    for (let c = 0; c < V; c++) {
      const a = Vdec[i * V + c]!;
      for (let l = 0; l < O; l++)
        mvecMulAdd(Mtmp, (i * O + l) * W, P2, (c * O + l) * W, a);
    }
  // m_lambda_oil: the oil half of λ straight into block 0
  for (let c = 0; c < O; c++) mvecAdd(Mtmp, c * W, lambda, (V + c) * W);

  return { Mtmp, VPV };
}

/**
 * `mayo_sign_signature` (fused expand + sign). `R` is the 24 bytes the
 * reference draws from `randombytes` for the salt.
 */
export function signSignature(
  csk: Uint8Array,
  msg: Uint8Array,
  R: Uint8Array,
): Uint8Array {
  const esk = expandSecretKey(csk);
  return signWithExpanded(esk, msg, R);
}

/** `sign_signature_internal` on an expanded key (implicit `L`). */
export function signWithExpanded(
  esk: ExpandedSecretKey,
  msg: Uint8Array,
  R: Uint8Array,
): Uint8Array {
  const { seedSk, O: Om } = esk;
  // tmp = digest ‖ R|salt ‖ seed_sk ‖ ctr
  const tmp = new Uint8Array(DIGEST_BYTES + SALT_BYTES + SK_SEED_BYTES + 1);
  tmp.set(shake(msg, DIGEST_BYTES), 0);
  tmp.set(R, DIGEST_BYTES);
  tmp.set(seedSk, DIGEST_BYTES + SALT_BYTES);
  const salt = shake(tmp.subarray(0, DIGEST_BYTES + SALT_BYTES + SK_SEED_BYTES), SALT_BYTES);

  tmp.set(salt, DIGEST_BYTES);
  const tenc = shake(tmp.subarray(0, DIGEST_BYTES + SALT_BYTES), M_BYTES + LAMBDA_SEED_BYTES);
  const lambda = deriveLambda(tenc.subarray(M_BYTES));

  const ctrPos = DIGEST_BYTES + SALT_BYTES + SK_SEED_BYTES;
  let x: Uint8Array | null = null;
  let Vdec = new Uint8Array(K * V);
  for (let ctrByte = 0; ctrByte <= 255; ctrByte++) {
    tmp[ctrPos] = ctrByte;
    const Vb = shake(tmp, K * V_BYTES + R_BYTES);
    Vdec = new Uint8Array(K * V);
    for (let i = 0; i < K; i++) Vdec.set(decodeNibbles(Vb, i * V_BYTES, V), i * V);

    const { Mtmp, VPV } = computeMandVPV(esk, Vdec, lambda);
    const y = computeRhs(VPV, tenc);
    const A = computeA(Mtmp);
    const r = decodeNibbles(Vb, K * V_BYTES, KO);

    x = sampleSolution(A, y, r);
    if (x !== null) break;
  }
  if (x === null) throw new Error("@blueshift-gg/mayo2: no solution in 256 attempts");

  // s_i = [v_i + O x_i | x_i]  (m_compute_s)
  const s = new Uint8Array(K * N);
  for (let i = 0; i < K; i++) {
    for (let rr = 0; rr < V; rr++) {
      let acc = Vdec[i * V + rr]!;
      for (let c = 0; c < O; c++) acc ^= MUL[(Om[rr * O + c]! << 4) | x[i * O + c]!]!;
      s[i * N + rr] = acc;
    }
    for (let c = 0; c < O; c++) s[i * N + V + c] = x[i * O + c]!;
  }

  const sig = new Uint8Array(SIG_BYTES);
  sig.set(encodeNibbles(s), 0);
  sig.set(salt, SIG_BYTES - SALT_BYTES);
  return sig;
}

/** `mayo_expand_pk` minus `P1 ‖ P2`: the 91 `Upper(P3)` m-vectors. */
function unpackP3(cpk: Uint8Array): Uint32Array {
  return bytesToWords(cpk, PK_SEED_BYTES, P3_COUNT * W);
}

/**
 * `mayo_verify`: accept iff `P*(s) + L(s) = t`, i.e. `compute_rhs` of
 * `S P Sᵀ` (with `Λ(s_i)` in column 0) leaves `y = 0`.
 */
export function verifySignature(
  cpk: Uint8Array,
  msg: Uint8Array,
  sig: Uint8Array,
): boolean {
  const { P1, P2 } = expandP1P2(cpk.subarray(0, PK_SEED_BYTES));
  const P3 = unpackP3(cpk);

  const tmp = new Uint8Array(DIGEST_BYTES + SALT_BYTES);
  tmp.set(shake(msg, DIGEST_BYTES), 0);
  tmp.set(sig.subarray(SIG_BYTES - SALT_BYTES, SIG_BYTES), DIGEST_BYTES);
  const tEnc = shake(tmp, M_BYTES + LAMBDA_SEED_BYTES);
  const lambda = deriveLambda(tEnc.subarray(M_BYTES));

  const s = decodeNibbles(sig, 0, K * N);

  // PS = P · Sᵀ with P = [P1 P2; 0 P3] upper triangular
  const PS = new Uint32Array(N * K * W);
  let used = 0;
  for (let r = 0; r < V; r++) {
    for (let j = r; j < V; j++, used++)
      for (let col = 0; col < K; col++)
        mvecMulAdd(PS, (r * K + col) * W, P1, used * W, s[col * N + j]!);
    for (let j = 0; j < O; j++)
      for (let col = 0; col < K; col++)
        mvecMulAdd(PS, (r * K + col) * W, P2, (r * O + j) * W, s[col * N + V + j]!);
  }
  used = 0;
  for (let r = V; r < N; r++)
    for (let j = r; j < N; j++, used++)
      for (let col = 0; col < K; col++)
        mvecMulAdd(PS, (r * K + col) * W, P3, used * W, s[col * N + j]!);

  // λ into column 0: S · PS turns it into Λ(s_i) at SPS[i][0]
  for (let r = 0; r < N; r++) mvecAdd(PS, r * K * W, lambda, r * W);

  const SPS = new Uint32Array(K * K * W);
  for (let row = 0; row < K; row++)
    for (let j = 0; j < N; j++) {
      const a = s[row * N + j]!;
      for (let col = 0; col < K; col++)
        mvecMulAdd(SPS, (row * K + col) * W, PS, (j * K + col) * W, a);
    }

  const y = computeRhs(SPS, tEnc);
  let diff = 0;
  for (let i = 0; i < M; i++) diff |= y[i]!;
  return diff === 0;
}
