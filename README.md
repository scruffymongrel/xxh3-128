# xxh3-128

Pure TypeScript XXH3-128 hash. Zero dependencies, Uint8Array native.

Works in all environments that support ES2020 (BigInt): Chrome 67+, Firefox 68+, Safari 14+, Edge 79+, Node 10.3+, Deno, Bun, Cloudflare Workers.

Forked from [xxh3-ts](https://github.com/i404788/xxh3-ts) (BSD-2-Clause). Removed 64-bit support to reduce size and replaced Buffer with Uint8Array/DataView for universal runtime compatibility.

## Install

```sh
bun add xxh3-128
```

## Usage

```ts
import { xxh } from "xxh3-128";

// Hash a Uint8Array — returns a 128-bit bigint
xxh(new Uint8Array([1, 2, 3]));

// Hash a string — returns a 128-bit bigint
xxh.str("hello");

// Hash a string — returns a 32-char lowercase hex string
xxh.hex("x01j7g2r5e8k0f3m9a4b6/y01j7g2r5e8k0f3m9a4b7");
// => "31b72c29b5787ef3828ebbc084735493"

// Optional seed (bigint)
xxh.str("hello", 42n);
```

## Collision probability

XXH3-128 produces 128-bit hashes. The birthday paradox gives:

**P(collision) ~ n^2 / 2^129**

| Items hashed      | Collision probability |
| ----------------- | --------------------- |
| 1 million         | ~10^-27               |
| 1 billion         | ~10^-21               |
| 1 trillion        | ~10^-15               |
| 2^64 (~1.8x10^19) | ~50%                  |

Safe to treat as unique identifiers unless approaching billions of billions of items.

XXH3 is **not** cryptographic. Do not use it where collision resistance against adversarial input is required.

## API

### `xxh(data: Uint8Array, seed?: bigint): bigint`

Hash raw bytes. Returns a 128-bit bigint (`high64 << 64 | low64`).

### `xxh.str(input: string, seed?: bigint): bigint`

Hash a UTF-8 string. Returns a 128-bit bigint.

### `xxh.hex(input: string, seed?: bigint): string`

Hash a UTF-8 string. Returns a 32-character lowercase hex string, zero-padded.

## Testing

```sh
bun test      # 33 reference vectors + 6 property-based tests (with coverage)
bun quality   # lint + typecheck + test
```

100% function and line coverage. Reference vectors are generated from the C xxHash implementation via Python `xxhash`, covering every branch boundary (0, 1-3, 4-8, 9-16, 17-128, 129-240, 241+ bytes). Property tests use [fast-check](https://github.com/dubzzz/fast-check) to verify determinism, output range, avalanche, bit distribution, seed independence, and copy independence.

## Status

Internal use only. Publishing to npm would require:

- A build step (e.g. `tsup` or `bun build`) to emit `.js` + `.d.ts`
- `exports` field in `package.json` with proper ESM/CJS entry points
- `files` field to control what gets published
- `keywords` for discoverability (`xxhash`, `xxh3`, `hash`, `128-bit`)
- A changelog

Currently works as-is when consumed via bun workspace or any bundler that resolves `.ts` imports directly.

## License

BSD-2-Clause. See [LICENSE](LICENSE).
