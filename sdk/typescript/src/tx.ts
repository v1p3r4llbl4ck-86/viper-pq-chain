/**
 * Payload encoders for Viper PQ Chain transactions.
 *
 * The SDK does not sign: ML-DSA and SLH-DSA signing is done by `pqcd wallet`
 * (docs/wallet-quickstart.md), which also builds and submits the transaction.
 * This module holds the encoders that are useful on their own, for example to
 * check a payload read back from `GET /v1/txs/{hash}`.
 *
 * The payload of a `token_transfer` is the CBOR map
 * `{1: recipient (bstr, 32 bytes), 2: amount}`. The amount is a CBOR unsigned
 * integer up to `u64::MAX` and a 16-byte big-endian byte string above it,
 * matching `expect_u128` in `crates/pqc-state/src/apply/transfer.rs`.
 */

import { hexToBytes } from "./utils.js";

const U64_MAX = (1n << 64n) - 1n;
const U128_MAX = (1n << 128n) - 1n;

/**
 * Encode an unsigned integer head (major type + argument) per RFC 8949 §3.
 * Emits the shortest form for the given value.
 */
export function encodeUnsignedHead(majorType: number, value: bigint): Uint8Array {
  if (value < 0n) {
    throw new Error(`CBOR head argument must be non-negative, got ${value}`);
  }
  const mt = (majorType & 0x07) << 5;
  if (value < 24n) {
    return new Uint8Array([mt | Number(value)]);
  }
  if (value <= 0xffn) {
    return new Uint8Array([mt | 24, Number(value)]);
  }
  if (value <= 0xffffn) {
    const v = Number(value);
    return new Uint8Array([mt | 25, (v >>> 8) & 0xff, v & 0xff]);
  }
  if (value <= 0xffffffffn) {
    const v = Number(value);
    return new Uint8Array([
      mt | 26,
      (v >>> 24) & 0xff,
      (v >>> 16) & 0xff,
      (v >>> 8) & 0xff,
      v & 0xff,
    ]);
  }
  if (value <= U64_MAX) {
    const buf = new Uint8Array(9);
    buf[0] = mt | 27;
    let v = value;
    for (let i = 8; i >= 1; i--) {
      buf[i] = Number(v & 0xffn);
      v >>= 8n;
    }
    return buf;
  }
  throw new Error(`CBOR head argument exceeds u64: ${value}`);
}

/** Encode a CBOR byte string (major type 2). */
export function encodeBytes(data: Uint8Array): Uint8Array {
  const head = encodeUnsignedHead(2, BigInt(data.length));
  const out = new Uint8Array(head.length + data.length);
  out.set(head, 0);
  out.set(data, head.length);
  return out;
}

/** Encode a CBOR unsigned integer (major type 0). */
export function encodeUint(value: bigint): Uint8Array {
  if (value < 0n) {
    throw new Error(`CBOR uint must be non-negative, got ${value}`);
  }
  if (value <= U64_MAX) {
    return encodeUnsignedHead(0, value);
  }
  throw new Error(`CBOR uint exceeds u64 (${U64_MAX}): ${value}`);
}

/** Concatenate Uint8Array chunks. */
export function concatBytes(chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

/** Convert a u128 bigint to a 16-byte big-endian Uint8Array. */
function u128ToBeBytes(value: bigint): Uint8Array {
  if (value < 0n || value > U128_MAX) {
    throw new Error(`value out of u128 range: ${value}`);
  }
  const out = new Uint8Array(16);
  let v = value;
  for (let i = 15; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/**
 * Encode a `token_transfer` payload as CBOR bytes.
 *
 * The output matches the Rust encoder in `cmd_wallet_send`
 * (`crates/pqcd/src/main.rs`) and is round-trip compatible with the
 * decoder in `crates/pqc-state/src/apply/transfer.rs`.
 *
 * @param recipient - 32-byte recipient address, as a `Uint8Array` or a
 *                    64-char hex string.
 * @param amount    - Amount in venom as a `bigint`. Must fit in u128
 *                    (0..=2**128 - 1). Amounts up to `u64::MAX` are encoded
 *                    as a CBOR unsigned integer; larger amounts are encoded
 *                    as a 16-byte big-endian bytestring.
 */
export function encodeTokenTransferPayload(
  recipient: Uint8Array | string,
  amount: bigint
): Uint8Array {
  const recipientBytes =
    typeof recipient === "string" ? hexToBytes(recipient) : recipient;
  if (recipientBytes.length !== 32) {
    throw new Error(
      `recipient must be exactly 32 bytes, got ${recipientBytes.length}`
    );
  }
  if (typeof amount !== "bigint") {
    throw new TypeError(
      `amount must be a bigint; received ${typeof amount}. ` +
        `Use a BigInt literal (e.g. 1000n) to avoid JS Number precision loss.`
    );
  }
  if (amount < 0n) {
    throw new Error(`amount must be non-negative, got ${amount}`);
  }
  if (amount > U128_MAX) {
    throw new Error(`amount exceeds u128 range: ${amount}`);
  }

  // Map header: 2 entries → 0xA2.
  const mapHeader = new Uint8Array([0xa2]);

  // key 1 → recipient bytes
  const key1 = encodeUint(1n);
  const recipientCbor = encodeBytes(recipientBytes);

  // key 2 → amount (integer when ≤ u64::MAX, else 16-byte bstr)
  const key2 = encodeUint(2n);
  const amountCbor =
    amount <= U64_MAX ? encodeUint(amount) : encodeBytes(u128ToBeBytes(amount));

  return concatBytes([mapHeader, key1, recipientCbor, key2, amountCbor]);
}

/** Validate nonce is a non-negative integer. */
