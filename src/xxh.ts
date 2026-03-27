// XXH3-128 — pure TypeScript, zero dependencies
// Forked from xxh3-ts (BSD-2-Clause), Buffer replaced with Uint8Array/DataView
//
// Works in all environments that support ES2020 (BigInt):
//   Chrome 67+, Firefox 68+, Safari 14+, Edge 79+,
//   Node 10.3+, Deno, Bun, Cloudflare Workers.
//
// XXH3 is a non-cryptographic hash from the xxHash family, optimised for both
// short and long inputs. It uses a fixed 192-byte secret key and dispatches to
// different code paths based on input length:
//   tiny   (0-16 bytes)   → direct mixing with key material
//   small  (17-128 bytes) → up to 4 rounds of 32-byte mixing
//   medium (129-240 bytes)→ unrolled loop over 32-byte chunks
//   large  (241+ bytes)   → stripe-based accumulation with scrambling

// ── Constants ────────────────────────────────────────────────────────────────
// These primes are from the xxHash spec. They provide good bit-mixing
// properties when used as multipliers in the avalanche and accumulation steps.

const bi = (n: number | string) => BigInt(n);

const PRIME32_1 = bi("0x9E3779B1");
const PRIME32_2 = bi("0x85EBCA77");
const PRIME32_3 = bi("0xC2B2AE3D");
const PRIME64_1 = bi("0x9E3779B185EBCA87");
const PRIME64_2 = bi("0xC2B2AE3D27D4EB4F");
const PRIME64_3 = bi("0x165667B19E3779F9");
const PRIME64_4 = bi("0x85EBCA77C2B2AE63");
const PRIME64_5 = bi("0x27D4EB2F165667C5");
const PRIME_MX1 = bi("0x165667919E3779F9");
const PRIME_MX2 = bi("0x9FB21C651E98DF25");

// ── Secret key ───────────────────────────────────────────────────────────────
// The default 192-byte secret from the xxHash reference implementation.
// It's XORed with input data to create keyed mixing, ensuring that similar
// inputs produce uncorrelated hashes.

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

const secretKey = hexToBytes(
  "b8fe6c3923a44bbe7c01812cf721ad1cded46de9839097db7240a4a4b7b3671f" +
    "cb79e64eccc0e578825ad07dccff7221b8084674f743248ee03590e6813a264c" +
    "3c2852bb91c300cb88d0658b1b532ea371644897a20df94e3819ef46a9deacd8" +
    "a8fa763fe39c343ff9dcbbc7c70b4f1d8a51e04bcdb45931c89f7ec9d9787364" +
    "eac5ac8334d3ebc3c581a0fffa1363eb170ddd51b7f0da49d316552629d4689e" +
    "2b16be587d47a1fc8ff8b8d17ad031ce45cb3a8f95160428afd7fbcabb4b407e",
);

// ── Bit masks & layout constants ─────────────────────────────────────────────
// BigInt has unlimited width, so we mask to simulate 32/64/128-bit overflow.
// STRIPE_LENGTH (64 bytes) is the fundamental unit of the large-input accumulator.

const mask128 = (bi(1) << bi(128)) - bi(1);
const mask64 = (bi(1) << bi(64)) - bi(1);
const mask32 = (bi(1) << bi(32)) - bi(1);
const STRIPE_LENGTH = 64;
const ACCUMULATOR_COUNT = STRIPE_LENGTH / 8; // 8 accumulators, one per 64-bit lane
const U64 = 8;
const U32 = 4;

// ── Helpers ──────────────────────────────────────────────────────────────────
// dataView() and view() replace the original Buffer API. dataView() wraps a
// Uint8Array in a DataView for LE integer reads. view() creates a zero-copy
// subarray at an offset — equivalent to pointer arithmetic in the C reference.

function dataView(buffer: Uint8Array): DataView {
  return new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
}

function view(buffer: Uint8Array, offset: number): Uint8Array {
  return buffer.subarray(offset);
}

// Byte-swap a 64-bit value. Used in the 9-16 byte path where the spec
// requires endianness conversion to mix high/low halves.
const byteSwap64 = (value: bigint) => {
  const arrayBuffer = new ArrayBuffer(8);
  const swapView = new DataView(arrayBuffer);
  swapView.setBigUint64(0, value, true);
  return swapView.getBigUint64(0, false);
};

// Byte-swap a 32-bit value via bit manipulation. Used in the 1-3 byte path
// to rotate bytes of the combined input value.
const byteSwap32 = (value: bigint) => {
  value = ((value & bi(0x0000ffff)) << bi(16)) | ((value & bi(0xffff0000)) >> bi(16));
  value = ((value & bi(0x00ff00ff)) << bi(8)) | ((value & bi(0xff00ff00)) >> bi(8));
  return value;
};

// Multiply two 32-bit halves, returning a 64-bit result. This is the core
// mixing step in the accumulator — it widens 32×32 → 64 to spread entropy.
const multiply32to64 = (a: bigint, b: bigint) => ((a & mask32) * (b & mask32)) & mask64;

// 32-bit left rotate. Used in the 1-3 byte path to mix the combined input.
function rotateLeft32(value: bigint, bits: bigint) {
  return ((value << bits) | (value >> (bi(32) - bits))) & mask32;
}

// XOR a value with itself shifted right — a simple bit diffusion step.
function xorShift64(value: bigint, shift: bigint) {
  return value ^ (value >> shift);
}

// Two's complement negation in 64-bit. Used in the finalization of
// medium-length paths where the spec negates the avalanched high half.
function negate64(value: bigint) {
  return (~value + bi(1)) & mask64;
}

// ── Avalanche functions ──────────────────────────────────────────────────────
// Avalanche mixes ensure that every input bit affects every output bit.
// avalanche() uses PRIME_MX1 (used for small/medium/large paths).
// avalanche64() uses PRIME64_2/3 (used for the tiny path ≤3 bytes).

function avalanche(h64: bigint) {
  h64 ^= h64 >> bi(37);
  h64 *= PRIME_MX1;
  h64 &= mask64;
  h64 ^= h64 >> bi(32);
  return h64;
}

function avalanche64(h64: bigint) {
  h64 ^= h64 >> bi(33);
  h64 *= PRIME64_2;
  h64 &= mask64;
  h64 ^= h64 >> bi(29);
  h64 *= PRIME64_3;
  h64 &= mask64;
  h64 ^= h64 >> bi(32);
  return h64;
}

// ── 128-bit multiply with fold ───────────────────────────────────────────────
// Full 128-bit multiply, then XOR the high and low halves together.
// This is the key mixing primitive — it maps two 64-bit values into one
// with good avalanche properties, using the full 128-bit product.

function multiply128Fold64(a: bigint, b: bigint) {
  const product = (a * b) & mask128;
  return (product & mask64) ^ (product >> bi(64));
}

// ── Tiny-input paths (0-16 bytes) ───────────────────────────────────────────
// Each size range uses a different strategy to extract maximum entropy from
// limited input. The key material is XORed in to decorrelate similar inputs.

// 1-3 bytes: pack bytes into a 32-bit value (first, middle, last + length),
// XOR with key, then avalanche both halves independently.
function hashTiny1to3(data: Uint8Array, key: Uint8Array, seed: bigint) {
  const length = data.byteLength;
  const keyView = dataView(key);

  const combined =
    bi(data[length - 1]) | bi(length << 8) | bi(data[0] << 16) | bi(data[length >> 1] << 24);
  const lowBitflip = (bi(keyView.getUint32(0, true)) ^ bi(keyView.getUint32(4, true))) + seed;
  const low = (combined ^ lowBitflip) & mask64;
  const highBitflip = (bi(keyView.getUint32(8, true)) ^ bi(keyView.getUint32(12, true))) - seed;
  const high = (rotateLeft32(byteSwap32(combined), bi(13)) ^ highBitflip) & mask64;

  return ((avalanche64(high) & mask64) << bi(64)) | avalanche64(low);
}

// 4-8 bytes: read two overlapping 32-bit LE values (handles 4-7 byte inputs
// by overlapping at the tail), combine into 64 bits, key and multiply with
// a length-dependent prime, then apply a custom 128-bit diffusion.
function hashTiny4to8(data: Uint8Array, key: Uint8Array, seed: bigint) {
  const length = data.byteLength;
  const dataReader = dataView(data);
  const keyReader = dataView(key);
  const low32 = dataReader.getUint32(0, true);
  const high32 = dataReader.getUint32(length - 4, true);
  const combined64 = bi(low32) | (bi(high32) << bi(32));
  const bitflip =
    ((keyReader.getBigUint64(16, true) ^ keyReader.getBigUint64(24, true)) + seed) & mask64;
  const keyed = combined64 ^ bitflip;
  let mixed128 = (keyed * (PRIME64_1 + (bi(length) << bi(2)))) & mask128;
  mixed128 += (mixed128 & mask64) << bi(65);
  mixed128 &= mask128;
  mixed128 ^= mixed128 >> bi(67);

  return (
    xorShift64((xorShift64(mixed128 & mask64, bi(35)) * PRIME_MX2) & mask64, bi(28)) |
    (avalanche(mixed128 >> bi(64)) << bi(64))
  );
}

// 9-16 bytes: read two overlapping 64-bit LE values from each end, XOR with
// key material, multiply to 128 bits, then fold and avalanche both halves.
function hashTiny9to16(data: Uint8Array, key: Uint8Array, seed: bigint) {
  const length = data.byteLength;
  const dataReader = dataView(data);
  const keyReader = dataView(key);
  const bitflipLow =
    ((keyReader.getBigUint64(32, true) ^ keyReader.getBigUint64(40, true)) + seed) & mask64;
  const bitflipHigh =
    ((keyReader.getBigUint64(48, true) ^ keyReader.getBigUint64(56, true)) - seed) & mask64;
  const inputLow = dataReader.getBigUint64(0, true);
  let inputHigh = dataReader.getBigUint64(length - 8, true);

  let mixed128 = (inputLow ^ inputHigh ^ bitflipLow) * PRIME64_1;

  const mixed128Low = (mixed128 & mask64) + (bi(length - 1) << bi(54));
  mixed128 = (mixed128 & (mask128 ^ mask64)) | mixed128Low;
  inputHigh ^= bitflipHigh;

  mixed128 += (inputHigh + (inputHigh & mask32) * (PRIME32_2 - bi(1))) << bi(64);
  mixed128 &= mask128;
  mixed128 ^= byteSwap64(mixed128 >> bi(64));
  let hash128 = (mixed128 & mask64) * PRIME64_2;
  hash128 += ((mixed128 >> bi(64)) * PRIME64_2) << bi(64);
  hash128 &= mask128;

  return avalanche(hash128 & mask64) | (avalanche(hash128 >> bi(64)) << bi(64));
}

// Dispatcher for inputs ≤16 bytes. Empty input hashes the seed with key.
function hashTiny(data: Uint8Array, seed: bigint) {
  const length = data.byteLength;
  if (length > 8) return hashTiny9to16(data, secretKey, seed);
  if (length >= 4) return hashTiny4to8(data, secretKey, seed);
  if (length > 0) return hashTiny1to3(data, secretKey, seed);
  // 0 bytes: hash is purely derived from key + seed
  const keyReader = dataView(secretKey);
  return (
    avalanche64(seed ^ keyReader.getBigUint64(64, true) ^ keyReader.getBigUint64(72, true)) |
    (avalanche64(seed ^ keyReader.getBigUint64(80, true) ^ keyReader.getBigUint64(88, true)) <<
      bi(64))
  );
}

// ── Medium-input mixing (16B and 32B) ───────────────────────────────────────
// These combine 16 or 32 bytes of input with key material using 128-bit
// multiply-and-fold. The 32B variant maintains a 128-bit accumulator split
// into high and low halves, cross-mixing data from both ends of the input.

function mix16Bytes(data: Uint8Array, key: Uint8Array, seed: bigint) {
  const dataReader = dataView(data);
  const keyReader = dataView(key);
  return multiply128Fold64(
    (dataReader.getBigUint64(0, true) ^ (keyReader.getBigUint64(0, true) + seed)) & mask64,
    (dataReader.getBigUint64(8, true) ^ (keyReader.getBigUint64(8, true) - seed)) & mask64,
  );
}

function mix32Bytes(
  accumulator: bigint,
  data1: Uint8Array,
  data2: Uint8Array,
  key: Uint8Array,
  seed: bigint,
) {
  const data2Reader = dataView(data2);
  const data1Reader = dataView(data1);
  // Low half: mix data1 with key, XOR in raw data2 for cross-contamination
  let accumulatorLow = accumulator & mask64;
  let accumulatorHigh = (accumulator >> bi(64)) & mask64;
  accumulatorLow += mix16Bytes(data1, key, seed);
  accumulatorLow ^= data2Reader.getBigUint64(0, true) + data2Reader.getBigUint64(8, true);
  accumulatorLow &= mask64;
  // High half: mix data2 with key, XOR in raw data1 (symmetric cross-mix)
  accumulatorHigh += mix16Bytes(data2, view(key, 16), seed);
  accumulatorHigh ^= data1Reader.getBigUint64(0, true) + data1Reader.getBigUint64(8, true);
  accumulatorHigh &= mask64;
  return (accumulatorHigh << bi(64)) | accumulatorLow;
}

// ── Shared finalization for small and medium paths ───────────────────────────
// Both paths use the same formula: fold the 128-bit accumulator, avalanche
// both halves, and negate the high half (per spec) for better distribution.

function finalizeSmallMedium(accumulator: bigint, dataLength: number, seed: bigint) {
  let hashLow = (accumulator + (accumulator >> bi(64))) & mask64;
  hashLow = avalanche(hashLow);
  let hashHigh =
    (accumulator & mask64) * PRIME64_1 +
    (accumulator >> bi(64)) * PRIME64_4 +
    ((bi(dataLength) - seed) & mask64) * PRIME64_2;
  hashHigh &= mask64;

  hashHigh = negate64(avalanche(hashHigh));
  return hashLow | (hashHigh << bi(64));
}

// ── Small path (17-128 bytes) ────────────────────────────────────────────────
// Processes input in 32-byte rounds from both ends toward the middle.
// Each round mixes a chunk from the front and back with different key offsets.
// The number of rounds scales with input length (1-4 rounds for 17-128 bytes).

function hashSmall(data: Uint8Array, secret: Uint8Array, seed: bigint) {
  let accumulator = (bi(data.byteLength) * PRIME64_1) & mask64;
  let i = bi(data.byteLength - 1) / bi(32);
  while (i >= 0) {
    const ni = Number(i);
    accumulator = mix32Bytes(
      accumulator,
      view(data, 16 * ni),
      view(data, data.byteLength - 16 * (ni + 1)),
      view(secret, 32 * ni),
      seed,
    );
    i--;
  }

  return finalizeSmallMedium(accumulator, data.byteLength, seed);
}

// ── Medium path (129-240 bytes) ──────────────────────────────────────────────
// Similar to the small path but unrolled: first 5 fixed rounds (160 bytes),
// an intermediate avalanche, then variable rounds for the remainder.
// A final round with negated seed ensures tail bytes are well-mixed.

function hashMedium(data: Uint8Array, secret: Uint8Array, seed: bigint) {
  let accumulator = (bi(data.byteLength) * PRIME64_1) & mask64;
  // First 5 rounds: 32 bytes each, covering bytes 0-159
  for (let i = 32; i < 160; i += 32) {
    accumulator = mix32Bytes(
      accumulator,
      view(data, i - 32),
      view(data, i - 16),
      view(secret, i - 32),
      seed,
    );
  }
  // Mid-point avalanche prevents the second half from cancelling the first
  accumulator = avalanche(accumulator & mask64) | (avalanche(accumulator >> bi(64)) << bi(64));
  // Remaining rounds use offset key material (+3 per round)
  for (let i = 160; i <= data.byteLength; i += 32) {
    accumulator = mix32Bytes(
      accumulator,
      view(data, i - 32),
      view(data, i - 16),
      view(secret, 3 + i - 160),
      seed,
    );
  }
  // Final round: last 32 bytes with negated seed for extra diffusion
  accumulator = mix32Bytes(
    accumulator,
    view(data, data.byteLength - 16),
    view(data, data.byteLength - 32),
    view(secret, 136 - 17 - 16),
    negate64(seed),
  );

  return finalizeSmallMedium(accumulator, data.byteLength, seed);
}

// ── Large-input path (241+ bytes) ───────────────────────────────────────────
// Processes data in 64-byte "stripes" using an 8-lane accumulator (512 bits).
// Each stripe XORs data with key material and feeds a 32×32→64 multiply into
// the accumulator. After each full block of stripes, the accumulator is
// scrambled to prevent cancellation patterns from building up.

// Process one 64-byte stripe: XOR each 64-bit lane of data with the
// corresponding key lane, then widen-multiply the two 32-bit halves and
// accumulate. The XOR-swap (i^1) cross-mixes adjacent lanes.
function accumulateStripe(accumulator: BigUint64Array, data: Uint8Array, key: Uint8Array) {
  const dataReader = dataView(data);
  const keyReader = dataView(key);
  for (let i = 0; i < ACCUMULATOR_COUNT; i++) {
    const dataValue = dataReader.getBigUint64(i * 8, true);
    const dataKey = dataValue ^ keyReader.getBigUint64(i * 8, true);
    // XOR-swap lanes: add raw data to the *other* lane for cross-mixing
    accumulator[i ^ 1] += dataValue;
    // Widen multiply: split keyed value into 32-bit halves, multiply to 64
    accumulator[i] += multiply32to64(dataKey, dataKey >> bi(32));
  }
  return accumulator;
}

// Process multiple consecutive stripes, advancing the key offset by 8 bytes
// per stripe to ensure each stripe uses different key material.
function accumulateStripes(
  accumulator: BigUint64Array,
  data: Uint8Array,
  key: Uint8Array,
  stripeCount: number,
) {
  for (let n = 0; n < stripeCount; n++) {
    accumulateStripe(accumulator, view(data, n * STRIPE_LENGTH), view(key, n * 8));
  }
  return accumulator;
}

// Scramble the accumulator between blocks. XOR-shifts each lane by 47, then
// XORs with key and multiplies by PRIME32_1. This prevents the accumulator
// from settling into low-entropy states on patterned input.
function scrambleAccumulator(accumulator: BigUint64Array, key: Uint8Array) {
  const keyReader = dataView(key);
  for (let i = 0; i < ACCUMULATOR_COUNT; i++) {
    const keyValue = keyReader.getBigUint64(i * 8, true);
    let lane = accumulator[i];
    lane = xorShift64(lane, bi(47));
    lane ^= keyValue;
    lane *= PRIME32_1;
    accumulator[i] = lane & mask64;
  }
  return accumulator;
}

// Fold a pair of accumulator lanes with key material using 128-bit
// multiply-and-XOR. Used during finalization to merge all 8 lanes into
// a single 64-bit value.
function mixAccumulatorPair(accumulator: BigUint64Array, key: Uint8Array) {
  const keyReader = dataView(key);
  return multiply128Fold64(
    accumulator[0] ^ keyReader.getBigUint64(0, true),
    accumulator[1] ^ keyReader.getBigUint64(U64, true),
  );
}

// Merge all 8 accumulator lanes into a single 64-bit hash by pairing lanes
// and folding each pair. Start value includes the length to distinguish
// inputs of different sizes that might produce the same accumulator state.
function mergeAccumulators(accumulator: BigUint64Array, key: Uint8Array, start: bigint) {
  let result = start;
  result += mixAccumulatorPair(accumulator.slice(0), view(key, 0 * U32));
  result += mixAccumulatorPair(accumulator.slice(2), view(key, 4 * U32));
  result += mixAccumulatorPair(accumulator.slice(4), view(key, 8 * U32));
  result += mixAccumulatorPair(accumulator.slice(6), view(key, 12 * U32));
  return avalanche(result & mask64);
}

// Main loop for large inputs. Divides data into blocks of stripes, accumulates
// each block, then scrambles. The final partial block + last stripe are handled
// specially to ensure all trailing bytes are mixed in.
function hashLargeLoop(
  accumulator: BigUint64Array,
  data: Uint8Array,
  secret: Uint8Array,
  accumulateFn: (a: BigUint64Array, d: Uint8Array, k: Uint8Array) => BigUint64Array,
  scrambleFn: (a: BigUint64Array, k: Uint8Array) => BigUint64Array,
) {
  const stripesPerBlock = Math.floor((secret.byteLength - STRIPE_LENGTH) / 8);
  const blockLength = STRIPE_LENGTH * stripesPerBlock;
  const blockCount = Math.floor((data.byteLength - 1) / blockLength);

  for (let n = 0; n < blockCount; n++) {
    accumulator = accumulateStripes(
      accumulator,
      view(data, n * blockLength),
      secret,
      stripesPerBlock,
    );
    accumulator = scrambleFn(accumulator, view(secret, secret.byteLength - STRIPE_LENGTH));
  }

  {
    // Partial block: remaining stripes that don't fill a full block
    const remainingStripes = Math.floor(
      (data.byteLength - 1 - blockLength * blockCount) / STRIPE_LENGTH,
    );
    accumulator = accumulateStripes(
      accumulator,
      view(data, blockCount * blockLength),
      secret,
      remainingStripes,
    );
    // Last stripe: always the final 64 bytes, ensuring all tail data is mixed
    accumulator = accumulateFn(
      accumulator,
      view(data, data.byteLength - STRIPE_LENGTH),
      view(secret, secret.byteLength - STRIPE_LENGTH - 7),
    );
  }
  return accumulator;
}

// Entry point for the large-input 128-bit path. Initialises the 8-lane
// accumulator with primes, runs the stripe loop, then merges into two
// independent 64-bit halves using different key offsets.
function hashLarge(data: Uint8Array, secret: Uint8Array) {
  let accumulator: BigUint64Array = new BigUint64Array([
    PRIME32_3,
    PRIME64_1,
    PRIME64_2,
    PRIME64_3,
    PRIME64_4,
    PRIME32_2,
    PRIME64_5,
    PRIME32_1,
  ]);

  accumulator = hashLargeLoop(accumulator, data, secret, accumulateStripe, scrambleAccumulator);

  {
    // Low and high halves use different key offsets and length-derived seeds
    // so they're effectively independent hashes over the same accumulator.
    const low64 = mergeAccumulators(
      accumulator,
      view(secret, 11),
      (bi(data.byteLength) * PRIME64_1) & mask64,
    );
    const high64 = mergeAccumulators(
      accumulator,
      view(secret, secret.byteLength - STRIPE_LENGTH - 11),
      ~(bi(data.byteLength) * PRIME64_2) & mask64,
    );
    return (high64 << bi(64)) | low64;
  }
}

// ── Public API ───────────────────────────────────────────────────────────────

/**
 * Compute XXH3-128 hash of a Uint8Array.
 * Returns a 128-bit bigint (high64 << 64 | low64).
 */
export function xxh(data: Uint8Array, seed: bigint = 0n): bigint {
  const length = data.byteLength;
  if (length <= 16) return hashTiny(data, seed);
  if (length <= 128) return hashSmall(data, secretKey, seed);
  if (length <= 240) return hashMedium(data, secretKey, seed);
  return hashLarge(data, secretKey);
}
