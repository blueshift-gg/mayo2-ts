/**
 * MAYO-2 parameter set, NIST Round 3 (MAYO-C `eb67d6a`,
 * `include/mayo_constants.h`).
 * @module
 */
/*! @blueshift-gg/mayo2 - MIT (c) 2026 Blueshift Labs Limited. Ported from
 *  the MAYO-C reference (PQCMayo/MAYO-C, Apache-2.0). */

/** Number of variables. */
export const N = 86;
/** Number of equations (GF(16) elements per m-vector). */
export const M = 64;
/** Dimension of the oil space. */
export const O = 13;
/** Number of vinegar variables, `n - o`. */
export const V = N - O; // 73
/** Whipping parameter. */
export const K = 5;
/** Columns of the linear system solved during signing, `k·o + 1`. */
export const A_COLS = K * O + 1; // 66

/** GF(16) elements are nibbles: an m-vector packs into `m/2` bytes. */
export const M_BYTES = M / 2; // 32
/** `ceil(v·o / 2)` — the packed oil matrix. */
export const O_BYTES = (V * O + 1) >> 1; // 475
/** `ceil(v / 2)` — one packed vinegar vector. */
export const V_BYTES = (V + 1) >> 1; // 37
/** `ceil(k·o / 2)` — the packed randomiser `r` of the solver. */
export const R_BYTES = (K * O + 1) >> 1; // 33

export const SALT_BYTES = 24;
export const DIGEST_BYTES = 32;
export const PK_SEED_BYTES = 16;
export const SK_SEED_BYTES = 24;
/** Extra SHAKE output after `t`: AES-128 key ‖ IV of the λ keystream. */
export const LAMBDA_SEED_BYTES = 32;

/** Upper-triangular `v × v` block of m-vectors. */
export const P1_COUNT = (V * (V + 1)) / 2; // 2701
/** `v × o` block of m-vectors. */
export const P2_COUNT = V * O; // 949
/** Upper-triangular `o × o` block of m-vectors. */
export const P3_COUNT = (O * (O + 1)) / 2; // 91
export const P1_BYTES = P1_COUNT * M_BYTES; // 86 432
export const P2_BYTES = P2_COUNT * M_BYTES; // 30 368
export const P3_BYTES = P3_COUNT * M_BYTES; // 2 912

/** Compact secret key: the 24-byte `seed_sk`. */
export const CSK_BYTES = SK_SEED_BYTES; // 24
/** Compact public key: `seed_pk ‖ Upper(P3)`. */
export const CPK_BYTES = PK_SEED_BYTES + P3_BYTES; // 2 928
/** Signature: `encode(s) ‖ salt`. */
export const SIG_BYTES = ((N * K + 1) >> 1) + SALT_BYTES; // 239

/**
 * Tail of `f(z) = z^64 + x^3·z^3 + x·z^2 + x^3` (`F_TAIL_64`): coefficient
 * `i` of `z^64 mod f` (GF(16) elements as `x`-polynomials, `x = 2`).
 */
export const F_TAIL: readonly number[] = [8, 0, 2, 8];

/**
 * Whipping schedule for `k = 5` (`WHIP_POS_5`): `(row, col)` of label `l`
 * at `[2l, 2l+1]`. Label `l` weights `E_{row,col}` by `z^l`.
 *
 * ```
 *   11 13  3  4  6
 *   13  0 14 10  2
 *    3 14  8  1  5
 *    4 10  1 12  9
 *    6  2  5  9  7
 * ```
 */
export const WHIP_POS: readonly number[] = [
  1, 1, 3, 2, 4, 1, 2, 0, 3, 0, 4, 2, 4, 0, 4, 4, 2, 2, 4, 3, 3, 1, 0, 0, 3, 3,
  1, 0, 2, 1,
];
