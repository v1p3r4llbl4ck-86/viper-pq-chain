/**
 * Hex helpers and 32-byte identifier validation for Viper PQ Chain.
 */

/** Convert a Uint8Array to a lowercase hex string. */
export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/** Convert a hex string to a Uint8Array. Throws if input is not valid hex. */
export function hexToBytes(hex: string): Uint8Array {
  const normalized = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (normalized.length % 2 !== 0) {
    throw new Error(`Invalid hex string (odd length): ${hex}`);
  }
  if (!/^[0-9a-fA-F]*$/.test(normalized)) {
    throw new Error(`Invalid hex string (non-hex chars): ${hex}`);
  }
  const bytes = new Uint8Array(normalized.length / 2);
  for (let i = 0; i < normalized.length; i += 2) {
    bytes[i / 2] = parseInt(normalized.slice(i, i + 2), 16);
  }
  return bytes;
}

/**
 * Return `value` as 64 lowercase hex characters (32 bytes), without `0x`.
 * Throws if it is not a 32-byte hex string.
 */
export function normalizeHex32(value: string, label = "value"): string {
  if (typeof value !== "string") {
    throw new Error(`${label} must be a hex string`);
  }
  const clean = (value.startsWith("0x") || value.startsWith("0X") ? value.slice(2) : value).toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error(`${label} must be a 64-character hex string (32 bytes): "${value}"`);
  }
  return clean;
}

/** True if `address` is a 32-byte hex string (64 hex characters, no prefix). */
export function isValidAddress(address: string): boolean {
  return typeof address === "string" && /^[0-9a-fA-F]{64}$/.test(address);
}

/** Throws if `address` is not a 32-byte hex string. */
export function assertValidAddress(address: string, label = "address"): void {
  normalizeHex32(address, label);
}

/** Parse a decimal string of venom (as the node returns balances and fees). */
export function parseVenom(value: string | number): bigint {
  const text = String(value);
  if (!/^\d+$/.test(text)) {
    throw new Error(`Invalid venom amount: "${text}"`);
  }
  return BigInt(text);
}
