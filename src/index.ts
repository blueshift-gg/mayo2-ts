/**
 * MAYO-2 post-quantum signature scheme — keygen, sign, verify.
 *
 * A faithful TypeScript port of the **official MAYO-C reference**, NIST
 * Round 3 ([`PQCMayo/MAYO-C`](https://github.com/PQCMayo/MAYO-C) at
 * `eb67d6a`). Keys and signatures are the reference's compact formats and
 * are byte-for-byte equal to it under the NIST KAT DRBG.
 * @module
 */
/*! @blueshift-gg/mayo2 - MIT License (c) 2026 Blueshift Labs Limited.
 *  Ported from the MAYO-C reference (PQCMayo/MAYO-C, Apache-2.0). */

import { randomBytes } from "@noble/hashes/utils.js";
import { keypairFromSeed, signSignature, verifySignature } from "./mayo.js";
import * as P from "./params.js";

/** Compact public key: `seed_pk (16) ‖ Upper(P3) (2 912)`. */
export const PUBLIC_KEY_LEN: number = P.CPK_BYTES; // 2928
/** Compact secret key: the 24-byte `seed_sk`. */
export const SECRET_KEY_LEN: number = P.CSK_BYTES; // 24
/** Signature: `encode(s) (215) ‖ salt (24)`. */
export const SIGNATURE_LEN: number = P.SIG_BYTES; // 239
/** `keygen` seed length (the secret key *is* the seed). */
export const SEED_LEN: number = P.SK_SEED_BYTES; // 24
/** `sign` randomness `R` (hashed with the digest and `seed_sk` into the salt). */
export const RANDOMNESS_LEN: number = P.SALT_BYTES; // 24

export type MayoKeys = { publicKey: Uint8Array; secretKey: Uint8Array };

function checkLen(name: string, b: Uint8Array, len: number): void {
  if (!(b instanceof Uint8Array) || b.length !== len)
    throw new Error(`@blueshift-gg/mayo2: ${name} must be ${len} bytes`);
}

/**
 * MAYO-2 key generation (`mayo_keypair_compact`). `seed` is the 24-byte
 * `seed_sk` (default: `crypto.getRandomValues`); the secret key returned is
 * that seed.
 */
export function keygen(seed?: Uint8Array): MayoKeys {
  const s = seed ?? randomBytes(SEED_LEN);
  checkLen("seed", s, SEED_LEN);
  const { cpk, csk } = keypairFromSeed(s);
  return { publicKey: cpk, secretKey: csk };
}

/**
 * MAYO-2 detached signature (`mayo_sign_signature`). `randomness` is the
 * reference's 24-byte `randombytes` draw `R` (default:
 * `crypto.getRandomValues`); the salt is `SHAKE256(H(msg) ‖ R ‖ seed_sk)`,
 * so a fixed `R` gives a deterministic signature.
 */
export function sign(
  secretKey: Uint8Array,
  message: Uint8Array,
  randomness?: Uint8Array,
): Uint8Array {
  checkLen("secret key", secretKey, SECRET_KEY_LEN);
  const R = randomness ?? randomBytes(RANDOMNESS_LEN);
  checkLen("randomness", R, RANDOMNESS_LEN);
  return signSignature(secretKey, message, R);
}

/** MAYO-2 verification (`mayo_verify`). Wrong lengths return `false`. */
export function verify(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  if (publicKey.length !== PUBLIC_KEY_LEN || signature.length !== SIGNATURE_LEN)
    return false;
  return verifySignature(publicKey, message, signature);
}

export interface Mayo {
  lengths: {
    publicKey: number;
    secretKey: number;
    signature: number;
    seed: number;
    randomness: number;
  };
  keygen: typeof keygen;
  sign: typeof sign;
  verify: typeof verify;
}

/** MAYO-2 instance (the only parameter set this package targets). */
export const mayo2: Mayo = Object.freeze({
  lengths: Object.freeze({
    publicKey: PUBLIC_KEY_LEN,
    secretKey: SECRET_KEY_LEN,
    signature: SIGNATURE_LEN,
    seed: SEED_LEN,
    randomness: RANDOMNESS_LEN,
  }),
  keygen,
  sign,
  verify,
});

export * as params from "./params.js";
export * as gf16 from "./gf16.js";
export * as mayo from "./mayo.js";
export * as drbg from "./drbg.js";
