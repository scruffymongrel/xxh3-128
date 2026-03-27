import { describe, expect, test } from "bun:test";
import * as fc from "fast-check";
import { xxh } from "../src/xxh";
import vectors from "./vectors.json";

interface Vector {
  len: number;
  inputHex: string;
  hashHex: string;
  note?: string;
}

// ── Helpers ──────────────────────────────────────────────────────────────────

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function toHex(value: bigint): string {
  return value.toString(16).padStart(32, "0");
}

// Weighted length generator that biases toward branch boundaries.
// The algorithm switches at 0, 3/4, 8, 16, 128, 240 — we want to hit
// these edges often while still exploring the full range.
const boundaryBiasedLength = fc.oneof(
  // Boundary values and their neighbors (high weight)
  {
    weight: 3,
    arbitrary: fc.constantFrom(0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 127, 128, 129, 239, 240, 241),
  },
  // Tiny: 0-16
  { weight: 2, arbitrary: fc.integer({ min: 0, max: 16 }) },
  // Small: 17-128
  { weight: 2, arbitrary: fc.integer({ min: 17, max: 128 }) },
  // Medium: 129-240
  { weight: 2, arbitrary: fc.integer({ min: 129, max: 240 }) },
  // Large: 241-4096
  { weight: 1, arbitrary: fc.integer({ min: 241, max: 4096 }) },
);

// Generate a Uint8Array of a given length with random bytes
const arbitraryBytes = boundaryBiasedLength.chain((len) =>
  fc.uint8Array({ minLength: len, maxLength: len }),
);

// ── Reference vector tests ──────────────────────────────────────────────────
// These vectors were generated using Python xxhash (wrapping the C reference
// implementation). They cover every code path boundary.

describe("reference vectors", () => {
  for (const v of vectors as Vector[]) {
    const label = v.note ? `${v.note} (${v.len} bytes)` : `${v.len} bytes`;
    test(label, () => {
      const input = hexToBytes(v.inputHex);
      const result = toHex(xxh(input));
      expect(result).toBe(v.hashHex);
    });
  }
});

// ── Property: determinism ───────────────────────────────────────────────────
// The same input must always produce the same hash.

describe("properties", () => {
  test("deterministic: same input → same hash", () => {
    fc.assert(
      fc.property(arbitraryBytes, (data) => {
        const a = xxh(data);
        const b = xxh(data);
        expect(a).toBe(b);
      }),
      { numRuns: 1000 },
    );
  });

  // ── Property: output is 128 bits ────────────────────────────────────────
  // The hash must fit in 128 bits (0 ≤ h < 2^128).

  test("output fits in 128 bits", () => {
    const max128 = (1n << 128n) - 1n;
    fc.assert(
      fc.property(arbitraryBytes, (data) => {
        const h = xxh(data);
        expect(h).toBeGreaterThanOrEqual(0n);
        expect(h).toBeLessThanOrEqual(max128);
      }),
      { numRuns: 1000 },
    );
  });

  // ── Property: avalanche ─────────────────────────────────────────────────
  // Flipping one bit in the input should change roughly half the output bits.
  // We test statistically: over many trials the average should be near 64 of
  // 128 bits changed. We allow a wide tolerance since individual pairs can vary.

  test("avalanche: single bit flip changes ~50% of output bits", () => {
    let totalFlipped = 0;
    const trials = 500;

    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 1, maxLength: 512 }),
        fc.integer({ min: 0, max: 100 }), // used to pick which bit to flip
        (data, bitSelector) => {
          const byteIndex = bitSelector % data.length;
          const bitIndex = bitSelector % 8;
          const mutated = new Uint8Array(data);
          mutated[byteIndex] ^= 1 << bitIndex;

          const original = xxh(data);
          const flipped = xxh(mutated);
          const diff = original ^ flipped;

          // Count differing bits (popcount on 128-bit bigint)
          let bits = diff;
          let count = 0;
          while (bits > 0n) {
            count += Number(bits & 1n);
            bits >>= 1n;
          }
          totalFlipped += count;
        },
      ),
      { numRuns: trials },
    );

    const averageFlipped = totalFlipped / trials;
    // Expect roughly 64 ± 20 bits flipped on average
    expect(averageFlipped).toBeGreaterThan(44);
    expect(averageFlipped).toBeLessThan(84);
  });

  // ── Property: distribution ──────────────────────────────────────────────
  // Hash a sequence of incrementing integers and check that the output bits
  // are roughly uniformly distributed. We bucket by the top 4 bits (16 buckets)
  // and do a simple chi-squared test.

  test("distribution: top 4 bits are roughly uniform", () => {
    const buckets = new Array(16).fill(0);
    const count = 2000;

    for (let i = 0; i < count; i++) {
      const data = new TextEncoder().encode(`test-input-${i}`);
      const h = xxh(data);
      const top4 = Number((h >> 124n) & 0xfn);
      buckets[top4]++;
    }

    const expected = count / 16;
    let chiSquared = 0;
    for (const observed of buckets) {
      chiSquared += (observed - expected) ** 2 / expected;
    }

    // Chi-squared critical value for 15 df at p=0.01 is ~30.6
    // A good hash should be well below this
    expect(chiSquared).toBeLessThan(30.6);
  });

  // ── Property: seed changes output ─────────────────────────────────────
  // Different seeds on the same input must produce different hashes.

  test("different seeds produce different hashes", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 1, maxLength: 200 }),
        fc.bigInt({ min: 1n, max: (1n << 64n) - 1n }),
        (data, seed) => {
          const h0 = xxh(data, 0n);
          const hS = xxh(data, seed);
          expect(h0).not.toBe(hS);
        },
      ),
      { numRuns: 500 },
    );
  });

  // ── Property: copy independence ───────────────────────────────────────
  // Hashing a copy of the data must produce the same result, ensuring we
  // don't depend on buffer identity or memory layout.

  test("copy of input produces same hash", () => {
    fc.assert(
      fc.property(arbitraryBytes, (data) => {
        const copy = new Uint8Array(data);
        expect(xxh(copy)).toBe(xxh(data));
      }),
      { numRuns: 500 },
    );
  });
});
