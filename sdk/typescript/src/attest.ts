/**
 * Attestation payloads and document fingerprints.
 *
 * **The default is the long-lived profile** (`attestation_create_lt`, message
 * type `0x0103`, ADR-074): a fingerprint of at least 384 bits (SHA3-384
 * unless asked otherwise), signed with ML-DSA on the envelope and co-signed
 * with SLH-DSA. ETSI TS 119 312 points to 384-bit or longer hashes for
 * evidence that must hold for more than twenty years.
 *
 * The ordinary operation (`attestation_create`, `0x0100`) records a 32-byte
 * hash. It stays valid on chain and every attestation made with it still
 * verifies, but nothing here builds one unless the caller says so in words:
 * `encodeShortAttestationPayload` throws without `accept256BitHash: true`.
 *
 * This module encodes; it does not sign. `longTermAttestationTx` in `sign.ts`
 * makes the co-signature over `attestationCosigPreimage` with the account's
 * SLH-DSA key, and `signTransaction` the envelope signature.
 */

import { concatBytes, encodeBytes, encodeUint, encodeUnsignedHead } from "./tx.js";
import { hexToBytes } from "./utils.js";

/** `attestation_create_lt`: the default. */
export const MSG_TYPE_ATTESTATION_CREATE_LT = 0x0103;
/** `attestation_create`: 32-byte hash, explicit opt-in only. */
export const MSG_TYPE_ATTESTATION_CREATE = 0x0100;

/** Fingerprint functions of the long-lived profile. */
export type FingerprintAlg = "sha3-384" | "sha-384" | "sha3-512" | "sha-512";

/** Name → id on chain and digest length in bytes. */
export const FINGERPRINT_ALGS: Readonly<Record<FingerprintAlg, { id: number; length: number }>> = {
  "sha3-384": { id: 1, length: 48 },
  "sha-384": { id: 2, length: 48 },
  "sha3-512": { id: 3, length: 64 },
  "sha-512": { id: 4, length: 64 },
};
export const DEFAULT_FINGERPRINT_ALG: FingerprintAlg = "sha3-384";

/** SLH-DSA-SHAKE-192s, the co-signing algorithm of the long-lived profile. */
export const COSIG_ALG_SLH_DSA_SHAKE_192S = 0x0021;

const COSIG_DOMAIN = "VIPER-ATTEST-LT-COSIG-V1";
const U64_MAX = (1n << 64n) - 1n;

function alg(name: string): { id: number; length: number } {
  const entry = (FINGERPRINT_ALGS as Record<string, { id: number; length: number }>)[name];
  if (entry === undefined || !Object.prototype.hasOwnProperty.call(FINGERPRINT_ALGS, name)) {
    throw new Error(
      `unknown fingerprint algorithm "${name}": the long-lived profile takes ` +
        `${Object.keys(FINGERPRINT_ALGS).join(", ")} (a 256-bit hash is not one of them)`
    );
  }
  return entry;
}

function fixed(value: Uint8Array | string, length: number, name: string): Uint8Array {
  const raw = typeof value === "string" ? hexToBytes(value) : value;
  if (!(raw instanceof Uint8Array) || raw.length !== length) {
    throw new Error(`${name} must be exactly ${length} bytes, got ${raw?.length}`);
  }
  return raw;
}

function uint(value: number | bigint, name: string, max: bigint): bigint {
  if (typeof value === "number" && !Number.isSafeInteger(value)) {
    throw new Error(`${name} must be an integer, got ${String(value)}`);
  }
  if (typeof value !== "number" && typeof value !== "bigint") {
    throw new Error(`${name} must be an integer`);
  }
  const n = BigInt(value);
  if (n < 0n || n > max) {
    throw new Error(`${name} must be in [0, ${max}], got ${n}`);
  }
  return n;
}

function be(value: bigint, bytes: number): Uint8Array {
  const out = new Uint8Array(bytes);
  let v = value;
  for (let i = bytes - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

// --- SHA-3 (FIPS 202) ----------------------------------------------------------
// The platform has SHA-384 and SHA-512 (Web Crypto) and no SHA-3; the default
// fingerprint is SHA3-384, so the SDK carries Keccak-f[1600]. 64-bit lanes as
// BigInt: plain, and fast enough for documents (not for gigabytes).

const MASK64 = (1n << 64n) - 1n;
const ROUND_CONSTANTS: bigint[] = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const ROTATIONS = [
  0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

function rotl(x: bigint, n: number): bigint {
  return n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK64;
}

function keccakF(a: bigint[]): void {
  const c = new Array<bigint>(5);
  const b = new Array<bigint>(25);
  for (let round = 0; round < 24; round++) {
    for (let x = 0; x < 5; x++) c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    for (let x = 0; x < 5; x++) {
      const d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
      for (let y = 0; y < 25; y += 5) a[x + y] ^= d;
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        b[y + ((2 * x + 3 * y) % 5) * 5] = rotl(a[x + 5 * y], ROTATIONS[x + 5 * y]);
      }
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 25; y += 5) {
        a[x + y] = b[x + y] ^ (~b[((x + 1) % 5) + y] & MASK64 & b[((x + 2) % 5) + y]);
      }
    }
    a[0] ^= ROUND_CONSTANTS[round];
  }
}

/** SHA3-384 (`bits` 384) or SHA3-512 (`bits` 512) of `data`. */
export function sha3(data: Uint8Array, bits: 384 | 512): Uint8Array {
  if (bits !== 384 && bits !== 512) {
    throw new Error("sha3: 384 or 512 bits");
  }
  const rate = 200 - bits / 4;
  const padded = new Uint8Array(Math.floor(data.length / rate + 1) * rate);
  padded.set(data);
  padded[data.length] ^= 0x06;
  padded[padded.length - 1] ^= 0x80;
  const state = new Array<bigint>(25).fill(0n);
  for (let offset = 0; offset < padded.length; offset += rate) {
    for (let i = 0; i < rate / 8; i++) {
      let lane = 0n;
      for (let j = 7; j >= 0; j--) lane = (lane << 8n) | BigInt(padded[offset + 8 * i + j]);
      state[i] ^= lane;
    }
    keccakF(state);
  }
  const out = new Uint8Array(bits / 8);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number((state[i >> 3] >> BigInt(8 * (i & 7))) & 0xffn);
  }
  return out;
}

/**
 * Fingerprint of `data` for a long-lived attestation: SHA3-384 unless `name`
 * says otherwise. There is no 256-bit option. SHA-384 and SHA-512 use the
 * platform's Web Crypto.
 */
export async function fingerprint(
  data: Uint8Array,
  name: FingerprintAlg = DEFAULT_FINGERPRINT_ALG
): Promise<Uint8Array> {
  alg(name);
  if (name === "sha3-384") return sha3(data, 384);
  if (name === "sha3-512") return sha3(data, 512);
  const subtle = (globalThis as { crypto?: { subtle?: { digest: Function } } }).crypto?.subtle;
  if (subtle === undefined) {
    throw new Error(`${name} needs Web Crypto (globalThis.crypto.subtle); use sha3-384`);
  }
  const digest = await subtle.digest(name === "sha-384" ? "SHA-384" : "SHA-512", data);
  return new Uint8Array(digest as ArrayBuffer);
}

/** Fields of a long-lived attestation, without the co-signature. */
export interface AttestationFields {
  /** 32 bytes (or 64 hex characters). */
  subject: Uint8Array | string;
  attestationType: number;
  /** 48 or 64 bytes, as `fingerprintAlg` says. A 32-byte hash is refused. */
  fingerprint: Uint8Array | string;
  /** Default `sha3-384`. */
  fingerprintAlg?: FingerprintAlg;
  schemaId: Uint8Array | string;
  metadataHash?: Uint8Array | string;
  expiresAtHeight?: number | bigint;
  /** Default SLH-DSA-SHAKE-192s. */
  cosigAlgId?: number;
  /** Version of the account's co-signing key. */
  cosigKeyVersion: number;
  /**
   * Rules version 9 (`specs/imprint.md`, part 2): id of the attestation this
   * one is the next version of. Only its author may publish the next version.
   */
  previous?: Uint8Array | string;
  /**
   * Rules version 9: up to 16 links to existing attestations. They are put in
   * the one order the chain accepts (ascending by relation, then target).
   */
  links?: readonly AttestationLink[];
}

/** One link of an object: a relation (1 to 65535) and an attestation id. */
export interface AttestationLink {
  relation: number;
  target: Uint8Array | string;
}

/** Most links one attestation may carry. */
export const MAX_LINKS = 16;

interface Checked {
  subject: Uint8Array;
  attestationType: bigint;
  algId: number;
  fingerprint: Uint8Array;
  schemaId: Uint8Array;
  metadataHash: Uint8Array | null;
  expiresAtHeight: bigint | null;
  cosigAlgId: bigint;
  cosigKeyVersion: bigint;
  previous: Uint8Array | null;
  links: [bigint, Uint8Array][];
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < a.length; i++) {
    const d = (a[i] as number) - (b[i] as number);
    if (d !== 0) return d;
  }
  return 0;
}

function checkLinks(links: readonly AttestationLink[] | undefined): [bigint, Uint8Array][] {
  const out: [bigint, Uint8Array][] = (links ?? []).map((link) => {
    const relation = uint(link.relation, "link relation", 0xffffn);
    if (relation === 0n) throw new Error("link relation must be from 1 to 65535");
    return [relation, fixed(link.target, 32, "link target")];
  });
  if (out.length > MAX_LINKS) throw new Error(`at most ${MAX_LINKS} links`);
  out.sort((a, b) => (a[0] !== b[0] ? (a[0] < b[0] ? -1 : 1) : compareBytes(a[1], b[1])));
  for (let i = 1; i < out.length; i++) {
    const [a, b] = [out[i - 1] as [bigint, Uint8Array], out[i] as [bigint, Uint8Array]];
    if (a[0] === b[0] && compareBytes(a[1], b[1]) === 0) throw new Error("duplicate link");
  }
  return out;
}

function check(f: AttestationFields): Checked {
  const name = f.fingerprintAlg ?? DEFAULT_FINGERPRINT_ALG;
  const { id, length } = alg(name);
  return {
    subject: fixed(f.subject, 32, "subject"),
    attestationType: uint(f.attestationType, "attestationType", 0xffffn),
    algId: id,
    fingerprint: fixed(f.fingerprint, length, `fingerprint (${name})`),
    schemaId: fixed(f.schemaId, 32, "schemaId"),
    metadataHash: f.metadataHash === undefined ? null : fixed(f.metadataHash, 32, "metadataHash"),
    expiresAtHeight:
      f.expiresAtHeight === undefined ? null : uint(f.expiresAtHeight, "expiresAtHeight", U64_MAX),
    cosigAlgId: uint(f.cosigAlgId ?? COSIG_ALG_SLH_DSA_SHAKE_192S, "cosigAlgId", 0xffffn),
    cosigKeyVersion: uint(f.cosigKeyVersion, "cosigKeyVersion", 0xffffffffn),
    previous: f.previous === undefined ? null : fixed(f.previous, 32, "previous"),
    links: checkLinks(f.links),
  };
}

/**
 * The bytes the SLH-DSA co-signature of a long-lived attestation signs
 * (`AttestationCreateLtPayload::cosig_preimage` in `pqc-types`): every field
 * except the co-signature, bound to the fork (`forkDigest` of
 * `GET /v1/status`), the sender and the nonce.
 */
export function attestationCosigPreimage(
  binding: { forkDigest: Uint8Array | string; sender: Uint8Array | string; nonce: number | bigint },
  fields: AttestationFields
): Uint8Array {
  const f = check(fields);
  return concatBytes([
    new Uint8Array(Array.from(COSIG_DOMAIN, (ch) => ch.charCodeAt(0))),
    fixed(binding.forkDigest, 4, "forkDigest"),
    fixed(binding.sender, 32, "sender"),
    be(uint(binding.nonce, "nonce", U64_MAX), 8),
    f.subject,
    be(f.attestationType, 2),
    new Uint8Array([f.algId, f.fingerprint.length]),
    f.fingerprint,
    f.schemaId,
    f.metadataHash === null ? new Uint8Array([0]) : concatBytes([new Uint8Array([1]), f.metadataHash]),
    f.expiresAtHeight === null
      ? new Uint8Array([0])
      : concatBytes([new Uint8Array([1]), be(f.expiresAtHeight, 8)]),
    be(f.cosigAlgId, 2),
    be(f.cosigKeyVersion, 4),
    f.previous === null ? new Uint8Array(0) : concatBytes([new Uint8Array([0x0b]), f.previous]),
    f.links.length === 0
      ? new Uint8Array(0)
      : concatBytes([
          new Uint8Array([0x0c]),
          be(BigInt(f.links.length), 2),
          ...f.links.map(([relation, target]) => concatBytes([be(relation, 2), target])),
        ]),
  ]);
}

function encodeMap(entries: [number, Uint8Array][]): Uint8Array {
  const chunks: Uint8Array[] = [encodeUnsignedHead(5, BigInt(entries.length))];
  for (const [key, value] of entries) {
    chunks.push(encodeUint(BigInt(key)), value);
  }
  return concatBytes(chunks);
}

/**
 * Payload of an attestation: the long-lived profile (`attestation_create_lt`,
 * `MSG_TYPE_ATTESTATION_CREATE_LT`). `cosignature` is the SLH-DSA signature
 * over `attestationCosigPreimage` with the account's co-signing key.
 *
 * Deterministic CBOR, integer keys ascending, absent options left out: byte
 * for byte `AttestationCreateLtPayload::encode`.
 */
export function encodeAttestationPayload(
  fields: AttestationFields,
  cosignature: Uint8Array
): Uint8Array {
  const f = check(fields);
  if (!(cosignature instanceof Uint8Array) || cosignature.length === 0) {
    throw new Error("cosignature must be a non-empty Uint8Array");
  }
  const entries: [number, Uint8Array][] = [
    [1, encodeBytes(f.subject)],
    [2, encodeUint(f.attestationType)],
    [3, encodeUint(BigInt(f.algId))],
    [4, encodeBytes(f.fingerprint)],
    [5, encodeBytes(f.schemaId)],
  ];
  if (f.metadataHash !== null) entries.push([6, encodeBytes(f.metadataHash)]);
  if (f.expiresAtHeight !== null) entries.push([7, encodeUint(f.expiresAtHeight)]);
  entries.push(
    [8, encodeUint(f.cosigAlgId)],
    [9, encodeUint(f.cosigKeyVersion)],
    [10, encodeBytes(cosignature)]
  );
  if (f.previous !== null) entries.push([11, encodeBytes(f.previous)]);
  if (f.links.length > 0) {
    entries.push([
      12,
      concatBytes([
        encodeUnsignedHead(4, BigInt(f.links.length)),
        ...f.links.map(([relation, target]) =>
          concatBytes([encodeUnsignedHead(4, 2n), encodeUint(relation), encodeBytes(target)])
        ),
      ]),
    ]);
  }
  return encodeMap(entries);
}

/** Fields of the ordinary, 32-byte `attestation_create`. */
export interface ShortAttestationFields {
  subject: Uint8Array | string;
  attestationType: number;
  /** 32 bytes. */
  contentHash: Uint8Array | string;
  schemaId: Uint8Array | string;
  metadataHash?: Uint8Array | string;
  expiresAtHeight?: number | bigint;
  /** Must be `true`: the caller knows this records a 256-bit hash. */
  accept256BitHash: true;
}

/**
 * Payload of the ordinary `attestation_create` (`MSG_TYPE_ATTESTATION_CREATE`):
 * a **32-byte** hash, one signature.
 *
 * Not the default, and not for evidence that must last: a 256-bit hash is
 * below what ETSI TS 119 312 asks beyond twenty years, the record names no
 * hash function, has no SLH-DSA co-signature and cannot be printed with
 * `pqcd print`. Use `encodeAttestationPayload` unless a system that only
 * knows `0x0100` has to be fed. Throws unless `accept256BitHash` is `true`.
 */
export function encodeShortAttestationPayload(fields: ShortAttestationFields): Uint8Array {
  if ((fields as { accept256BitHash?: unknown }).accept256BitHash !== true) {
    throw new Error(
      "attestation_create records a 32-byte hash and is not the default: use " +
        "encodeAttestationPayload (384 bits or more), or pass accept256BitHash: true " +
        "to build the short form on purpose"
    );
  }
  const entries: [number, Uint8Array][] = [
    [1, encodeBytes(fixed(fields.subject, 32, "subject"))],
    [2, encodeUint(uint(fields.attestationType, "attestationType", 0xffffn))],
    [3, encodeBytes(fixed(fields.contentHash, 32, "contentHash"))],
    [4, encodeBytes(fixed(fields.schemaId, 32, "schemaId"))],
  ];
  if (fields.metadataHash !== undefined) {
    entries.push([5, encodeBytes(fixed(fields.metadataHash, 32, "metadataHash"))]);
  }
  if (fields.expiresAtHeight !== undefined) {
    entries.push([6, encodeUint(uint(fields.expiresAtHeight, "expiresAtHeight", U64_MAX))]);
  }
  return encodeMap(entries);
}
