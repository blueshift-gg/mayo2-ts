# @blueshift-gg/mayo2

[![CI](https://github.com/blueshift-gg/mayo2-ts/actions/workflows/ci.yml/badge.svg)](https://github.com/blueshift-gg/mayo2-ts/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@blueshift-gg/mayo2.svg)](https://www.npmjs.com/package/@blueshift-gg/mayo2)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

MAYO-2 post-quantum signatures — **key generation, signing, and
verification** — as a faithful, pure-TypeScript port of the **official
MAYO-C reference**, NIST Round 3
([`PQCMayo/MAYO-C`](https://github.com/PQCMayo/MAYO-C) at `eb67d6a`).

## Features

- **Full keypair lifecycle** — `keygen` / `sign` / `verify` on the
  reference's compact formats: a 24-byte secret key, a 2 928-byte public
  key, a 239-byte signature.
- **Bit-exact against the official NIST PQCsignKAT.** Every vector's
  `pk`, `sk` and `sm = sig ‖ msg` is reproduced byte-for-byte under the
  NIST AES-256-CTR-DRBG, and 128 MAYO-C signatures from a soak corpus
  verify.
- **Fast, no BigInt.** GF(16) m-vectors are nibble-packed into
  `Uint32Array` lanes; a scalar × m-vector product is four `Math.imul`s
  per word. In Node 26 on an Apple-silicon laptop: keygen ≈ 1.6 ms,
  sign ≈ 1.7 ms, verify ≈ 1.2 ms.
- **Reference primitives**: SHAKE256 via
  [`@noble/hashes`](https://www.npmjs.com/package/@noble/hashes);
  AES-128-CTR / ECB (key expansion, the λ keystream) and the KAT DRBG's
  AES-256 via [`@noble/ciphers`](https://www.npmjs.com/package/@noble/ciphers).
- **On-chain sibling**:
  [`solana-mayo2`](https://github.com/blueshift-gg/solana-mayo2) verifies
  these signatures on Solana, from the same compact public key, and shares
  the KAT and soak fixtures.

| n  | m  | o  | k | secret key | public key | signature |
|----|----|----|---|-----------:|-----------:|----------:|
| 86 | 64 | 13 | 5 |       24 B |    2 928 B |     239 B |

## Install

```sh
npm install @blueshift-gg/mayo2
```

## Usage

```ts
import { keygen, sign, verify } from "@blueshift-gg/mayo2";

const { publicKey, secretKey } = keygen();         // 2928 B / 24 B
const sig = sign(secretKey, msg);                  // 239 B
const ok = verify(publicKey, msg, sig);            // boolean
```

The same functions, with the lengths, are bundled as `mayo2`:

```ts
import { mayo2 } from "@blueshift-gg/mayo2";
mayo2.lengths; // { publicKey: 2928, secretKey: 24, signature: 239, seed: 24, randomness: 24 }
```

### Randomness

- `keygen(seed?)` — `seed` is the 24-byte `seed_sk`, and the secret key
  **is** that seed. Omitted: `crypto.getRandomValues`.
- `sign(secretKey, message, randomness?)` — `randomness` is the
  24-byte `R` that MAYO-C draws from `randombytes`; the salt is
  `SHAKE256(SHAKE256(msg) ‖ R ‖ seed_sk)`. Omitted:
  `crypto.getRandomValues`. A fixed `R` makes signing deterministic.

### Bit-exact KAT replay

MAYO-C's KAT harness seeds a NIST AES-256-CTR-DRBG from each vector's
48-byte `seed`, then `crypto_sign_keypair` draws `seed_sk` and
`crypto_sign` draws `R` from it:

```ts
import { keygen, sign, drbg } from "@blueshift-gg/mayo2";

const d = new drbg.DrbgCtx(katSeed48);
const { publicKey, secretKey } = keygen(d.randomBytes(24)); // == pk / sk
const sig = sign(secretKey, msg, d.randomBytes(24));       // sm == sig ‖ msg
```

## Compatibility

| Variant                                   | Supported |
| ----------------------------------------- | --------- |
| MAYO-2, NIST Round 3 (MAYO-C `eb67d6a`)   | ✅        |
| MAYO-1 / MAYO-3 / MAYO-5                  | ❌        |
| MAYO Round 1 / 2                          | ❌ (parameters and the signing equation changed) |
| Keygen / Sign / Verify                    | ✅        |

## Project layout

- `src/params.ts` — the MAYO-2 parameter set, `f(z)`'s tail and the
  `k = 5` whipping schedule.
- `src/gf16.ts` — GF(16), nibble-packed m-vectors (`m_vec_mul_add`,
  multiply-by-`z` mod `f`), nibble codecs.
- `src/mayo.ts` — the scheme: `P1 ‖ P2` expansion (AES-128-CTR), the λ
  keystream (AES-128-ECB), keygen (`P3 = Upper(Oᵀ(P1·O + P2))`), sign
  (`M` / `VPV` with λ folded in, `compute_A`, `compute_rhs`, MAYO-C's
  echelon form and bounded back substitution) and verify (`S·P·Sᵀ`).
- `src/drbg.ts` — NIST AES-256-CTR-DRBG, for KAT replay.
- `test/` — KAT, soak, DRBG and round-trip suites; `test/fixtures/` holds
  `mayo2_kat.rsp` (the first 10 vectors of MAYO-C's
  `KAT/PQCsignKAT_24_MAYO_2.rsp`) and `mayo2_soak.bin` (4 keys × 32
  MAYO-C signatures, from `solana-mayo2/host-tests/gen`).

## Testing

```sh
bun install
bun run lint
bun run test     # KAT (pk, sk, sm), soak + tampering, DRBG, round trips
bun run build    # → lib/
```

To replay all 100 upstream vectors, point `MAYO2_KAT_RSP` at MAYO-C's
`KAT/PQCsignKAT_24_MAYO_2.rsp`:

```sh
MAYO2_KAT_RSP=/path/to/MAYO-C/KAT/PQCsignKAT_24_MAYO_2.rsp bun run test
```

## Security

The package implements MAYO-2 as specified. **No constant-time
guarantees** are claimed: JavaScript engines give none, and the port
follows the reference's arithmetic rather than its side-channel
hardening (the echelon form and back substitution branch on secret
data). `verify` operates on public data only.

### Common footguns

1. **The secret key is the seed.** 24 bytes regenerate everything; guard
   it accordingly.
2. **Signatures are randomised (salted) and non-unique.** Never
   deduplicate by signature value.
3. **Wire-format validity ≠ a valid pubkey.** Any 2 928-byte buffer is
   accepted as a public key. Bind keys to identities with a registration
   challenge if that matters.
4. **No built-in domain separation.** The message is hashed as-is
   (`SHAKE256(message)`); add your own prefix if a keypair is reused
   across protocols.
5. **`drbg.DrbgCtx` is for KAT replay**, not for key material.
6. **Security level.** NIST PQC level 1. MAYO is a newer design than
   lattice signatures; rotate keys periodically.

## Status

**Not audited.** Validated bit-exactly against the official NIST
PQCsignKAT MAYO-2 vectors produced by MAYO-C `eb67d6a` (keygen, sign,
verify), against 128 MAYO-C soak signatures, and single-bit tampering of
the message, signature or public key is rejected.

## Disclaimer

Provided strictly "AS IS", without warranty of any kind — including
correctness, security, or fitness for a particular purpose. The authors
accept no liability for any loss or damage. Audit it and test it
against your own threat model before deploying.

## License

[MIT](LICENSE). Ported from the MAYO-C reference
([`PQCMayo/MAYO-C`](https://github.com/PQCMayo/MAYO-C), Apache-2.0): see [NOTICE](NOTICE) and [LICENSE-APACHE](LICENSE-APACHE).
