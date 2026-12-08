// Deterministic randomness from the season seed. Spec: spec/PROTOCOL.md
// section 7.2. Every value is a pure function of (seed, domain, integers), so
// any verifier in any language recomputes it exactly once the seed is
// revealed. No state, no floats.

import { createHash } from "node:crypto";

/** A draw in [0, 2^48): the first 6 bytes of the digest, big endian. */
export function draw(seed: Uint8Array, domain: string, ...ints: number[]): number {
  if (seed.length !== 32) throw new Error(`seed must be 32 bytes, got ${seed.length}`);
  if (!/^[a-z0-9_.]+$/.test(domain)) throw new Error(`domain must match [a-z0-9_.]+, got ${JSON.stringify(domain)}`);
  for (const n of ints) if (!Number.isSafeInteger(n)) throw new Error(`draw arguments must be safe integers, got ${n}`);
  const h = createHash("sha256").update(seed).update(domain);
  for (const n of ints) h.update("\x1f").update(String(n));
  return h.digest().readUIntBE(0, 6);
}

/** A draw in [0, n) for 1 <= n <= 2^32. Modulo bias is below 2^-16 and accepted for game use. */
export function drawBelow(seed: Uint8Array, n: number, domain: string, ...ints: number[]): number {
  if (!Number.isSafeInteger(n) || n < 1 || n > 2 ** 32) throw new Error(`n must be an integer from 1 to 2^32, got ${n}`);
  return draw(seed, domain, ...ints) % n;
}

/** The public commitment to a seed: hex sha256 of its 32 bytes. */
export function seedCommitment(seed: Uint8Array): string {
  if (seed.length !== 32) throw new Error(`seed must be 32 bytes, got ${seed.length}`);
  return createHash("sha256").update(seed).digest("hex");
}
