import { xxh as hash } from "./xxh";

const encoder = new TextEncoder();

interface Xxh {
  /** Hash a Uint8Array with XXH3-128. Returns a 128-bit bigint. */
  (data: Uint8Array, seed?: bigint): bigint;
  /** Hash a string with XXH3-128. Returns a 128-bit bigint. */
  str(input: string, seed?: bigint): bigint;
  /** Hash a string with XXH3-128. Returns a 32-char lowercase hex string. */
  hex(input: string, seed?: bigint): string;
}

export const xxh: Xxh = Object.assign(hash, {
  str(input: string, seed?: bigint): bigint {
    return hash(encoder.encode(input), seed);
  },
  hex(input: string, seed?: bigint): string {
    return hash(encoder.encode(input), seed).toString(16).padStart(32, "0");
  },
});
