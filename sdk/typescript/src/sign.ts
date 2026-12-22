/**
 * Signing for Viper PQ Chain transactions (ADR-105).
 *
 * Builds, signs and encodes transactions byte for byte as `pqcd wallet` does:
 *
 * - the envelope is the canonical CBOR map of SPEC-TX-001 (`pqc_tx::codec`),
 *   integer keys 1..12 ascending, `fee_tip` (key 7) left out when zero;
 * - the key signs the 32-byte preimage
 *   `tagged_hash("PQC-TX-V1", fork_digest || map of keys 1..11)`, in which
 *   key 7 is always present (`pqc_tx::preimage`);
 * - the signature goes into key 12 inside the envelope
 *   `0x01 || alg_id (u16 LE) || length (u16 LE) || signature`;
 * - the transaction hash is SHAKE256 of the signed bytes, 32 bytes.
 *
 * Keys: ML-DSA-65 (FIPS 204, `alg_id` 2) from a 32-byte seed, the seed a
 * `pqcd` keystore holds; signing is hedged (fresh randomness), with an empty
 * context, as in `pqc_crypto::sign`: two signatures of the same transaction
 * differ and both verify. The co-signing key of a long-lived attestation is
 * SLH-DSA-SHAKE-192s (FIPS 205, `alg_id` 0x21) derived from the same seed
 * (ADR-074), so one mnemonic backs up both.
 *
 * Libraries: `@noble/post-quantum`, `@noble/hashes`, `@noble/ciphers` (MIT,
 * no native code). They are ES modules: from CommonJS this needs Node.js
 * 20.19 or later (`require` of an ES module).
 */

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_shake_192s } from "@noble/post-quantum/slh-dsa.js";
import { shake256 } from "@noble/hashes/sha3.js";
import { argon2id } from "@noble/hashes/argon2.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import {
  COSIG_ALG_SLH_DSA_SHAKE_192S,
  MSG_TYPE_ATTESTATION_CREATE,
  MSG_TYPE_ATTESTATION_CREATE_LT,
  attestationCosigPreimage,
  encodeAttestationPayload,
  encodeShortAttestationPayload,
} from "./attest.js";
import type { AttestationFields, ShortAttestationFields } from "./attest.js";
import {
  concatBytes,
  encodeBytes,
  encodeTokenTransferPayload,
  encodeUint,
  encodeUnsignedHead,
} from "./tx.js";
import { bytesToHex, hexToBytes } from "./utils.js";
import type { FeeCalculator } from "./fee.js";

/** `alg_id` of ML-DSA-65, the only key the SDK signs transactions with. */
export const ALG_ML_DSA_65 = 0x0002;

/**
 * `alg_id` values the node knows (`pqc_crypto::AlgId::from_u16`). A
 * transaction naming another one does not decode.
 */
export const KNOWN_ALG_IDS: readonly number[] = [
  0x0001, 0x0002, 0x0003, 0x0010, 0x0020, 0x0021, 0x0022, 0x0023, 0x0030, 0x0100,
];

/** `token_transfer`. */
export const MSG_TYPE_TOKEN_TRANSFER = 0x0003;
/** `key_add`. */
export const MSG_TYPE_KEY_ADD = 0x0200;

/** Gas limits `pqcd wallet` puts on each kind. */
export const GAS_LIMIT = {
  transfer: 200,
  attestationShort: 20,
  attestationLongTerm: 50,
  keyAdd: 50,
} as const;

/** Bytes of an ML-DSA-65 signature, to size a transaction before it is signed. */
export const ML_DSA_65_SIGNATURE_LEN = 3309;

/** Permission bit of a key allowed to co-sign attestations (`allowed_tx::ATTESTATION`). */
export const ALLOWED_TX_ATTESTATION = 1 << 1;

const TX_VERSION = 1n;
const SLH_SEED_DOMAIN = "VIPER-SLH-DSA-SHAKE-192S-KEYGEN-V1";
const TEXT = new TextEncoder();
const U64_MAX = (1n << 64n) - 1n;

/** Bytes, or hex (with or without `0x`); `length` checks the size. */
export function toBytes(value: Uint8Array | string, name: string, length?: number): Uint8Array {
  const b = typeof value === "string" ? hexToBytes(value) : value;
  if (!(b instanceof Uint8Array)) throw new Error(`${name} must be bytes or hex`);
  if (length !== undefined && b.length !== length) {
    throw new Error(`${name} must be ${length} bytes, got ${b.length}`);
  }
  return b;
}

function uint(value: number | bigint, name: string, max = U64_MAX): bigint {
  if (typeof value === "number" && !Number.isSafeInteger(value)) {
    throw new Error(`${name} must be a safe integer or a bigint`);
  }
  if (typeof value !== "number" && typeof value !== "bigint") {
    throw new TypeError(`${name} must be a number or a bigint`);
  }
  const v = BigInt(value);
  if (v < 0n || v > max) throw new Error(`${name} out of range: ${v}`);
  return v;
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** SHAKE256 with a 32-byte output. */
export function shake256_32(data: Uint8Array): Uint8Array {
  return shake256(data, { dkLen: 32 });
}

/**
 * `tagged_hash(tag, data)` of `pqc_crypto::hash`:
 * `SHAKE256(SHAKE256(tag) || SHAKE256(tag) || data)`, 32 bytes.
 */
export function taggedHash(tag: string, data: Uint8Array): Uint8Array {
  const t = shake256_32(TEXT.encode(tag));
  return shake256_32(concatBytes([t, t, data]));
}

/**
 * Address of a public key on a chain (`pqc_crypto::derive_address`):
 * `tagged_hash("VIPER-ADDR-V1", chain_id || alg_id (u16 BE) || public_key)`.
 */
export function deriveAddress(chainId: string, algId: number, publicKey: Uint8Array): Uint8Array {
  const alg = new Uint8Array([(algId >>> 8) & 0xff, algId & 0xff]);
  return taggedHash("VIPER-ADDR-V1", concatBytes([TEXT.encode(chainId), alg, publicKey]));
}

/** `true` when `signature` is a valid ML-DSA-65 signature of `message` (empty context). */
export function verifyMlDsa65(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  try {
    return ml_dsa65.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

// -- keys ---------------------------------------------------------------------------

/** A `pqcd` keystore file (`pqc-keystore`), version 1. */
export interface KeystoreFile {
  version: number;
  chain_id: string;
  address: string;
  alg_id: string;
  public_key: string;
  crypto: {
    kdf: string;
    kdf_params: { m_cost: number; t_cost: number; p_cost: number; salt: string };
    cipher: string;
    nonce: string;
    ciphertext: string;
  };
  [extra: string]: unknown;
}

/**
 * An ML-DSA-65 account key, with the SLH-DSA co-signing key derived from the
 * same seed on demand. Holds the secret key in memory: call `destroy()` when
 * done.
 */
export class Signer {
  readonly chainId: string;
  readonly algId = ALG_ML_DSA_65;
  readonly publicKey: Uint8Array;
  readonly address: Uint8Array;
  // ECMAScript private fields: not shown by `console.log` or `util.inspect`,
  // not reachable from outside the class.
  #secretKey: Uint8Array;
  #seed: Uint8Array;

  private constructor(chainId: string, seed: Uint8Array) {
    this.chainId = chainId;
    this.#seed = Uint8Array.from(seed);
    const { publicKey, secretKey } = ml_dsa65.keygen(this.#seed);
    this.publicKey = publicKey;
    this.#secretKey = secretKey;
    this.address = deriveAddress(chainId, ALG_ML_DSA_65, publicKey);
  }

  /** The key of a 32-byte seed (`pqcd wallet import-seed`, `export-seed`). */
  static fromSeed(seed: Uint8Array | string, chainId: string): Signer {
    if (!chainId) throw new Error("chainId is required: an address is bound to its chain");
    return new Signer(chainId, toBytes(seed, "seed", 32));
  }

  /**
   * Open a `pqcd` keystore (argon2id + XChaCha20-Poly1305). Refuses a keystore
   * whose key is not ML-DSA-65, or whose stored address or public key does not
   * match the decrypted seed. Takes about a second (argon2id, 64 MiB).
   */
  static fromKeystore(keystore: KeystoreFile | string, passphrase: string): Signer {
    const ks: KeystoreFile = typeof keystore === "string" ? JSON.parse(keystore) : keystore;
    if (ks.version !== 1) throw new Error(`unsupported keystore version ${ks.version}`);
    if (Number.parseInt(ks.alg_id, 16) !== ALG_ML_DSA_65) {
      throw new Error(`the SDK signs with ML-DSA-65 keystores only, this one is ${ks.alg_id}`);
    }
    const c = ks.crypto;
    if (c.kdf !== "argon2id" || c.cipher !== "xchacha20-poly1305") {
      throw new Error(`unsupported keystore crypto ${c.kdf} / ${c.cipher}`);
    }
    const key = argon2id(TEXT.encode(passphrase), hexToBytes(c.kdf_params.salt), {
      t: c.kdf_params.t_cost,
      m: c.kdf_params.m_cost,
      p: c.kdf_params.p_cost,
      dkLen: 32,
    });
    let seed: Uint8Array;
    try {
      seed = xchacha20poly1305(key, hexToBytes(c.nonce)).decrypt(hexToBytes(c.ciphertext));
    } catch {
      throw new Error("wrong passphrase, or the keystore is damaged");
    } finally {
      key.fill(0);
    }
    if (seed.length !== 32) {
      seed.fill(0);
      throw new Error("the keystore does not hold a 32-byte seed");
    }
    const chainId = new TextDecoder("utf-8", { fatal: true }).decode(hexToBytes(ks.chain_id));
    const signer = Signer.fromSeed(seed, chainId);
    seed.fill(0);
    if (
      bytesToHex(signer.publicKey) !== ks.public_key.toLowerCase() ||
      bytesToHex(signer.address) !== ks.address.toLowerCase()
    ) {
      signer.destroy();
      throw new Error("the keystore's public key or address does not match its seed");
    }
    return signer;
  }

  /** Address as lower-case hex. */
  get addressHex(): string {
    return bytesToHex(this.address);
  }

  /** Hedged ML-DSA-65 signature (empty context) over `message`. */
  sign(message: Uint8Array): Uint8Array {
    this.alive();
    return ml_dsa65.sign(message, this.#secretKey);
  }

  /** Public key of the SLH-DSA-SHAKE-192s co-signing key (ADR-074), 48 bytes. */
  coSigningPublicKey(): Uint8Array {
    const { publicKey, secretKey } = this.slhKeys();
    secretKey.fill(0);
    return publicKey;
  }

  /**
   * SLH-DSA-SHAKE-192s signature (empty context) over `message`, checked
   * before it is returned. Takes about a second.
   */
  coSign(message: Uint8Array): Uint8Array {
    const { publicKey, secretKey } = this.slhKeys();
    try {
      const signature = slh_dsa_shake_192s.sign(message, secretKey);
      if (!slh_dsa_shake_192s.verify(signature, message, publicKey)) {
        throw new Error("the co-signature does not verify: refusing to return it");
      }
      return signature;
    } finally {
      secretKey.fill(0);
    }
  }

  /** Overwrite the secret material held by this object. */
  destroy(): void {
    this.#secretKey.fill(0);
    this.#seed.fill(0);
    this.#secretKey = new Uint8Array(0);
    this.#seed = new Uint8Array(0);
  }

  private slhKeys() {
    this.alive();
    const okm = shake256(concatBytes([TEXT.encode(SLH_SEED_DOMAIN), this.#seed]), { dkLen: 72 });
    try {
      return slh_dsa_shake_192s.keygen(okm);
    } finally {
      okm.fill(0);
    }
  }

  private alive() {
    if (this.#seed.length === 0) throw new Error("this Signer was destroyed");
  }
}

// -- transactions -------------------------------------------------------------------

/** The fields of a transaction before it is signed (SPEC-TX-001). */
export interface UnsignedTx {
  chainId: string;
  msgType: number;
  sender: Uint8Array | string;
  nonce: number | bigint;
  fee: number | bigint;
  /** Default 0. */
  feeTip?: number | bigint;
  gasLimit: number | bigint;
  payload: Uint8Array;
  /** Default ML-DSA-65 (2). */
  sigAlgId?: number;
  /** Default 1. */
  sigKeyVersion?: number;
}

function entries(tx: UnsignedTx, tipAlways: boolean): [number, Uint8Array][] {
  const tip = uint(tx.feeTip ?? 0, "feeTip");
  const sigAlgId = uint(tx.sigAlgId ?? ALG_ML_DSA_65, "sigAlgId", 0xffffn);
  if (!KNOWN_ALG_IDS.includes(Number(sigAlgId))) {
    throw new Error(`unknown sigAlgId 0x${sigAlgId.toString(16).padStart(4, "0")}`);
  }
  if (!(tx.payload instanceof Uint8Array)) throw new TypeError("payload must be a Uint8Array");
  const out: [number, Uint8Array][] = [
    [1, encodeUint(TX_VERSION)],
    [2, encodeBytes(TEXT.encode(tx.chainId))],
    [3, encodeUint(uint(tx.msgType, "msgType", 0xffffn))],
    [4, encodeBytes(toBytes(tx.sender, "sender", 32))],
    [5, encodeUint(uint(tx.nonce, "nonce"))],
    [6, encodeUint(uint(tx.fee, "fee"))],
  ];
  if (tipAlways || tip !== 0n) out.push([7, encodeUint(tip)]);
  out.push(
    [8, encodeUint(uint(tx.gasLimit, "gasLimit"))],
    [9, encodeBytes(tx.payload)],
    [10, encodeUint(sigAlgId)],
    [11, encodeUint(uint(tx.sigKeyVersion ?? 1, "sigKeyVersion", 0xffffffffn))]
  );
  return out;
}

function cborMap(items: [number, Uint8Array][]): Uint8Array {
  return concatBytes([
    encodeUnsignedHead(5, BigInt(items.length)),
    ...items.flatMap(([k, v]) => [encodeUint(BigInt(k)), v]),
  ]);
}

/** `0x01 || alg_id (u16 LE) || length (u16 LE) || signature` (`pqc_crypto::envelope`). */
export function signatureEnvelope(algId: number, signature: Uint8Array): Uint8Array {
  if (signature.length > 0xffff) throw new Error("signature too long for its envelope");
  return concatBytes([
    new Uint8Array([0x01, algId & 0xff, (algId >>> 8) & 0xff, signature.length & 0xff, signature.length >>> 8]),
    signature,
  ]);
}

/**
 * Canonical CBOR of a transaction (`pqc_tx::codec::encode_tx`). Without a
 * signature it is the unsigned form `pqcd wallet prepare` writes.
 */
export function encodeTransaction(tx: UnsignedTx, signature: Uint8Array = new Uint8Array(0)): Uint8Array {
  return cborMap([
    ...entries(tx, false),
    [12, encodeBytes(signatureEnvelope(tx.sigAlgId ?? ALG_ML_DSA_65, signature))],
  ]);
}

/** The 32 bytes the key signs (`pqc_tx::preimage::build_preimage`). */
export function signingPreimage(forkDigest: Uint8Array | string, tx: UnsignedTx): Uint8Array {
  return taggedHash("PQC-TX-V1", concatBytes([toBytes(forkDigest, "forkDigest", 4), cborMap(entries(tx, true))]));
}

/** SHAKE256 of the signed bytes: the hash `POST /v1/txs` answers with. */
export function transactionHash(signedTx: Uint8Array): string {
  return bytesToHex(shake256_32(signedTx));
}

/** A transaction ready for `POST /v1/txs` (`ViperClient.submitTx(txBytes)`). */
export interface SignedTx {
  txBytes: Uint8Array;
  txHash: string;
}

/**
 * Sign `tx` with `signer` under `forkDigest` (`GET /v1/status`). Refuses a
 * transaction of another sender, another chain or another key algorithm, and
 * checks its own signature before returning it.
 */
export function signTransaction(signer: Signer, forkDigest: Uint8Array | string, tx: UnsignedTx): SignedTx {
  if (!equalBytes(toBytes(tx.sender, "sender", 32), signer.address)) {
    throw new Error("the transaction's sender is not this signer's address");
  }
  if (tx.chainId !== signer.chainId) {
    throw new Error(`the transaction is for ${tx.chainId}, the key for ${signer.chainId}`);
  }
  if ((tx.sigAlgId ?? ALG_ML_DSA_65) !== ALG_ML_DSA_65) {
    throw new Error("the SDK signs with ML-DSA-65 (sigAlgId 2) only");
  }
  const preimage = signingPreimage(forkDigest, tx);
  const signature = signer.sign(preimage);
  if (!verifyMlDsa65(signer.publicKey, preimage, signature)) {
    throw new Error("the signature does not verify: refusing to return it");
  }
  const txBytes = encodeTransaction(tx, signature);
  return { txBytes, txHash: transactionHash(txBytes) };
}

// -- decoding -----------------------------------------------------------------------

/** A transaction read back from its canonical CBOR. */
export interface DecodedTx extends UnsignedTx {
  feeTip: bigint;
  sigAlgId: number;
  sigKeyVersion: number;
  /** The signature inside the envelope of key 12 (empty when unsigned). */
  signature: Uint8Array;
}

/**
 * Decode a transaction in the canonical CBOR of SPEC-TX-001 (the only form a
 * node admits). Anything else — another key order, an explicit zero tip, an
 * unknown key, trailing bytes — is refused.
 */
export function decodeTransaction(bytes: Uint8Array): DecodedTx {
  let at = 0;
  const fail = (why: string): never => {
    throw new Error(`not a canonical transaction: ${why}`);
  };
  const head = (): [number, bigint] => {
    if (at >= bytes.length) fail("truncated");
    const first = bytes[at++];
    const major = first >> 5;
    const info = first & 0x1f;
    if (info < 24) return [major, BigInt(info)];
    const n = info === 24 ? 1 : info === 25 ? 2 : info === 26 ? 4 : info === 27 ? 8 : fail("bad length");
    if (at + n > bytes.length) fail("truncated");
    let v = 0n;
    for (let i = 0; i < n; i++) v = (v << 8n) | BigInt(bytes[at++]);
    return [major, v];
  };
  const value = (): bigint | Uint8Array => {
    const [major, arg] = head();
    if (major === 0) return arg;
    if (major !== 2) fail("a value is neither an integer nor a byte string");
    if (arg > BigInt(bytes.length - at)) fail("truncated");
    const out = bytes.slice(at, at + Number(arg));
    at += Number(arg);
    return out;
  };
  const [major, count] = head();
  if (major !== 5) fail("not a map");
  const fields = new Map<number, bigint | Uint8Array>();
  for (let i = 0n; i < count; i++) {
    const [km, key] = head();
    if (km !== 0 || key > 12n) fail("unknown key");
    fields.set(Number(key), value());
  }
  if (at !== bytes.length) fail("trailing bytes");
  const int = (k: number): bigint => {
    const v = fields.get(k);
    return typeof v === "bigint" ? v : fail(`key ${k} missing or not an integer`);
  };
  const bstr = (k: number): Uint8Array => {
    const v = fields.get(k);
    return v instanceof Uint8Array ? v : fail(`key ${k} missing or not a byte string`);
  };
  if (int(1) !== TX_VERSION) fail(`tx_version ${int(1)}`);
  const envelope = bstr(12);
  if (envelope.length < 5 || envelope[0] !== 0x01) fail("bad signature envelope");
  const envAlg = envelope[1] | (envelope[2] << 8);
  const sigLen = envelope[3] | (envelope[4] << 8);
  if (envelope.length !== 5 + sigLen) fail("bad signature envelope length");
  const tx: DecodedTx = {
    chainId: new TextDecoder("utf-8", { fatal: true }).decode(bstr(2)),
    msgType: Number(int(3)),
    sender: bstr(4),
    nonce: int(5),
    fee: int(6),
    feeTip: fields.has(7) ? int(7) : 0n,
    gasLimit: int(8),
    payload: bstr(9),
    sigAlgId: Number(int(10)),
    sigKeyVersion: Number(int(11)),
    signature: envelope.slice(5),
  };
  if (envAlg !== tx.sigAlgId) fail("the envelope names another algorithm than sig_alg_id");
  if (!equalBytes(encodeTransaction(tx, tx.signature), bytes)) fail("not in canonical form");
  return tx;
}

/**
 * Check the signature of a signed transaction against `publicKey` (ML-DSA-65)
 * under `forkDigest`: the check a node makes at admission, offline.
 */
export function verifyTransaction(
  signedTx: Uint8Array,
  forkDigest: Uint8Array | string,
  publicKey: Uint8Array
): boolean {
  const tx = decodeTransaction(signedTx);
  if (tx.sigAlgId !== ALG_ML_DSA_65 || tx.signature.length === 0) return false;
  return verifyMlDsa65(publicKey, signingPreimage(forkDigest, tx), tx.signature);
}

// -- what the wallet builds -----------------------------------------------------------

/** The node's state a transaction is built on: `GET /v1/status` and `GET /v1/accounts/{address}`. */
export interface TxContext {
  chainId: string;
  nonce: number | bigint;
  /** In venom. Estimate it with `FeeCalculator` on the signed size (`signedSize`). */
  fee: number | bigint;
  feeTip?: number | bigint;
}

/** Size of `tx` once signed with ML-DSA-65: the size the fee is computed on. */
export function signedSize(tx: UnsignedTx): number {
  return encodeTransaction(tx, new Uint8Array(ML_DSA_65_SIGNATURE_LEN)).length;
}

/** The margin `pqcd wallet` adds to the minimum fee, in percent. */
export const FEE_MARGIN_PERCENT = 15n;

/**
 * The fee `pqcd wallet` would offer for `tx`: the minimum for its signed size
 * (counted with the largest fee field, so the result fits), its gas limit and
 * signature class, plus 15 %. `cosigned` for `attestation_create_lt`.
 */
export function suggestedFee(calculator: FeeCalculator, tx: UnsignedTx, options: { cosigned?: boolean } = {}): bigint {
  const size = signedSize({ ...tx, fee: U64_MAX });
  const gasLimit = uint(tx.gasLimit, "gasLimit");
  if (gasLimit > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("gasLimit too large to estimate");
  const required = calculator.estimate(size, { gasLimit: Number(gasLimit), cosigned: options.cosigned ?? false }).total;
  return required + (required * FEE_MARGIN_PERCENT) / 100n;
}

/**
 * A `token_transfer`. A transfer to the sender itself or of zero is refused,
 * as `pqcd wallet send` refuses it.
 */
export function transferTx(
  args: TxContext & { sender: Uint8Array | string; recipient: Uint8Array | string; amount: number | bigint }
): UnsignedTx {
  const sender = toBytes(args.sender, "sender", 32);
  const recipient = toBytes(args.recipient, "recipient", 32);
  if (equalBytes(sender, recipient)) throw new Error("a transfer to the sender itself is refused");
  const amount = typeof args.amount === "bigint" ? args.amount : uint(args.amount, "amount");
  if (amount === 0n) throw new Error("a transfer of zero is refused");
  return {
    chainId: args.chainId,
    msgType: MSG_TYPE_TOKEN_TRANSFER,
    sender,
    nonce: args.nonce,
    fee: args.fee,
    feeTip: args.feeTip,
    gasLimit: GAS_LIMIT.transfer,
    payload: encodeTokenTransferPayload(recipient, amount),
  };
}

/** The short `attestation_create` (`0x0100`, one 32-byte hash), as `pqcd wallet attest --short-hash`. */
export function shortAttestationTx(
  args: TxContext & { sender: Uint8Array | string; fields: ShortAttestationFields }
): UnsignedTx {
  return {
    chainId: args.chainId,
    msgType: MSG_TYPE_ATTESTATION_CREATE,
    sender: toBytes(args.sender, "sender", 32),
    nonce: args.nonce,
    fee: args.fee,
    feeTip: args.feeTip,
    gasLimit: GAS_LIMIT.attestationShort,
    payload: encodeShortAttestationPayload(args.fields),
  };
}

/**
 * A long-lived `attestation_create_lt` (`0x0103`, ADR-074): co-signs the
 * payload with the signer's SLH-DSA key, whose version on the account is
 * `fields.cosigKeyVersion` (registered once with `coSigningKeyAddTx`). The
 * returned transaction is then signed with `signTransaction` under the same
 * `forkDigest`; its fee must include the co-signature class
 * (`FeeCalculator.estimate(size, { cosigned: true, gasLimit })`).
 */
export function longTermAttestationTx(
  signer: Signer,
  args: TxContext & { forkDigest: Uint8Array | string; fields: AttestationFields }
): UnsignedTx {
  const cosigAlg = args.fields.cosigAlgId ?? COSIG_ALG_SLH_DSA_SHAKE_192S;
  if (cosigAlg !== COSIG_ALG_SLH_DSA_SHAKE_192S) {
    throw new Error("the SDK co-signs with SLH-DSA-SHAKE-192s (0x0021) only");
  }
  const preimage = attestationCosigPreimage(
    { forkDigest: args.forkDigest, sender: signer.address, nonce: args.nonce },
    args.fields
  );
  return {
    chainId: args.chainId,
    msgType: MSG_TYPE_ATTESTATION_CREATE_LT,
    sender: signer.address,
    nonce: args.nonce,
    fee: args.fee,
    feeTip: args.feeTip,
    gasLimit: GAS_LIMIT.attestationLongTerm,
    payload: encodeAttestationPayload(args.fields, signer.coSign(preimage)),
  };
}

/**
 * Payload of `key_add` (`0x0200`): `{1: alg_id, 2: public_key, 3: key_version,
 * 4: valid_from_height, 5: allowed_tx}`, as `pqcd wallet lt-key-add` writes it.
 */
export function encodeKeyAddPayload(args: {
  algId: number;
  publicKey: Uint8Array;
  keyVersion: number;
  validFromHeight: number | bigint;
  allowedTx: number;
}): Uint8Array {
  return cborMap([
    [1, encodeUint(uint(args.algId, "algId", 0xffffn))],
    [2, encodeBytes(args.publicKey)],
    [3, encodeUint(uint(args.keyVersion, "keyVersion", 0xffffffffn))],
    [4, encodeUint(uint(args.validFromHeight, "validFromHeight"))],
    [5, encodeUint(uint(args.allowedTx, "allowedTx", 0xffffffffn))],
  ]);
}

/**
 * The `key_add` that registers the signer's SLH-DSA co-signing key on its
 * account, allowed to co-sign attestations only (`pqcd wallet lt-key-add`).
 * `validFromHeight` must not be below the chain's height when the
 * transaction executes: take the current height plus a margin of a few
 * blocks. `keyVersion` must be above every version the account holds.
 */
export function coSigningKeyAddTx(
  signer: Signer,
  args: TxContext & { keyVersion: number; validFromHeight: number | bigint }
): UnsignedTx {
  return {
    chainId: args.chainId,
    msgType: MSG_TYPE_KEY_ADD,
    sender: signer.address,
    nonce: args.nonce,
    fee: args.fee,
    feeTip: args.feeTip,
    gasLimit: GAS_LIMIT.keyAdd,
    payload: encodeKeyAddPayload({
      algId: COSIG_ALG_SLH_DSA_SHAKE_192S,
      publicKey: signer.coSigningPublicKey(),
      keyVersion: args.keyVersion,
      validFromHeight: args.validFromHeight,
      allowedTx: ALLOWED_TX_ATTESTATION,
    }),
  };
}

/** @internal shared with `offline.ts`. */
export const _internal = { uint, equalBytes };
