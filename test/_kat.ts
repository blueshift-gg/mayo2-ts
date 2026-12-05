// Shared KAT / soak fixture loaders and byte helpers for the test suite.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { SIGNATURE_LEN, PUBLIC_KEY_LEN } from "../src/index.js";

const fixture = (rel: string) => fileURLToPath(new URL(rel, import.meta.url));

export type KatVector = {
  count: number;
  seed: string;
  mlen: number;
  msg: string;
  pk: string;
  sk: string;
  smlen: number;
  sm: string;
};

/** Parse a NIST `PQCsignKAT_*.rsp` file (hex fields upper-case). */
export function parseRsp(text: string): KatVector[] {
  const out: KatVector[] = [];
  for (const block of text.split(/\r?\n\s*\r?\n/)) {
    if (!/^count = /m.test(block)) continue;
    const f = (k: string): string => {
      const m = block.match(new RegExp(`^${k} = ?(.*)$`, "m"));
      if (!m) throw new Error(`missing ${k}`);
      return m[1]!.trim();
    };
    out.push({
      count: Number(f("count")),
      seed: f("seed"),
      mlen: Number(f("mlen")),
      msg: f("msg"),
      pk: f("pk"),
      sk: f("sk"),
      smlen: Number(f("smlen")),
      sm: f("sm"),
    });
  }
  return out;
}

/** `mayo2_kat.rsp`: the first 10 vectors of MAYO-C's `PQCsignKAT_24_MAYO_2.rsp`. */
export const KAT: KatVector[] = parseRsp(
  readFileSync(fixture("./fixtures/mayo2_kat.rsp"), "utf8"),
);

export const hexToBytes = (h: string): Uint8Array =>
  Uint8Array.from(h.match(/../g)?.map((b) => parseInt(b, 16)) ?? []);

export const toHex = (b: Uint8Array): string =>
  Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

// MAYO-C `sm = sig || msg`.
export const sigOf = (v: { sm: string }): Uint8Array =>
  hexToBytes(v.sm).subarray(0, SIGNATURE_LEN);
export const msgOf = (v: { sm: string }): Uint8Array =>
  hexToBytes(v.sm).subarray(SIGNATURE_LEN);

export type SoakRecord = { pk: Uint8Array; msg: Uint8Array; sig: Uint8Array };

/**
 * `mayo2_soak.bin` (solana-mayo2 `host-tests/gen/gen_soak.c`): 4 MAYO-C key
 * blocks, each `cpk[2928] ‖ 32 × (mlen:u8 ‖ msg[mlen] ‖ sig[239])`.
 */
export function loadSoak(): SoakRecord[] {
  const b = new Uint8Array(readFileSync(fixture("./fixtures/mayo2_soak.bin")));
  const out: SoakRecord[] = [];
  let p = 0;
  for (let k = 0; k < 4; k++) {
    const pk = b.subarray(p, (p += PUBLIC_KEY_LEN));
    for (let i = 0; i < 32; i++) {
      const mlen = b[p++]!;
      const msg = b.subarray(p, (p += mlen));
      const sig = b.subarray(p, (p += SIGNATURE_LEN));
      out.push({ pk, msg, sig });
    }
  }
  if (p !== b.length) throw new Error(`soak: ${b.length - p} trailing bytes`);
  return out;
}

/** xorshift64 (as solana-mayo2's soak test), for reproducible tamper sites. */
export function xorshift(seed: bigint): () => number {
  let s = seed;
  const mask = (1n << 64n) - 1n;
  return () => {
    s ^= (s << 13n) & mask;
    s ^= s >> 7n;
    s ^= (s << 17n) & mask;
    return Number(s % 0x1_0000_0000n);
  };
}
