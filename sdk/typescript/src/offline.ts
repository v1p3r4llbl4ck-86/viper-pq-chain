/**
 * Offline signing files (ADR-104, `specs/offline-signing.md`).
 *
 * `viper-unsigned-tx/1` is what `pqcd wallet prepare` writes on a machine
 * that reaches the network; `viper-signed-tx/1` is what
 * `pqcd wallet sign-offline` writes on the machine that holds the key. This
 * module reads, checks, writes and signs both, with the checks of section 4
 * of the spec: the transaction is rebuilt from the decoded fields and the
 * file is refused when the rebuilt bytes, their SHA3-256 or the signing
 * preimage differ from the ones in the file — an edited summary cannot make
 * the key sign other bytes. The JSON written is byte for byte the one `pqcd`
 * writes (`serde_json` pretty form, a final newline).
 */

import { sha3_256 } from "@noble/hashes/sha3.js";
import { MSG_TYPE_ATTESTATION_CREATE, encodeShortAttestationPayload } from "./attest.js";
import { bytesToBase64 } from "./client.js";
import {
  ALG_ML_DSA_65,
  KNOWN_ALG_IDS,
  MSG_TYPE_TOKEN_TRANSFER,
  Signer,
  UnsignedTx,
  _internal,
  decodeTransaction,
  encodeTransaction,
  signTransaction,
  signingPreimage,
  transactionHash,
} from "./sign.js";
import { encodeTokenTransferPayload } from "./tx.js";
import { bytesToHex } from "./utils.js";

const { equalBytes } = _internal;

/** Format tag of an unsigned transaction file. */
export const UNSIGNED_TX_FORMAT = "viper-unsigned-tx/1";
/** Format tag of a signed transaction file. */
export const SIGNED_TX_FORMAT = "viper-signed-tx/1";
const SUBMIT_ENCODING = "cbor-base64";
const U128_MAX = (1n << 128n) - 1n;
const U64_MAX = (1n << 64n) - 1n;

/** What the transaction does: a transfer (`0x0003`). Byte strings in hex, the amount a decimal string. */
export interface TransferBody {
  kind: "transfer";
  recipient: string;
  amount: string;
}

/** What the transaction does: the short `attestation_create` (`0x0100`). */
export interface AttestBody {
  kind: "attest";
  subject: string;
  attestation_type: number;
  content_hash: string;
  schema_id: string;
  metadata_hash?: string;
  expires_at_height?: number | bigint;
}

/** The envelope fields of an unsigned transaction, decoded. */
export interface TxFields {
  sender: string;
  nonce: number | bigint;
  fee: number | bigint;
  fee_tip: number | bigint;
  gas_limit: number | bigint;
  sig_alg_id: number;
  sig_key_version: number;
  body: TransferBody | AttestBody;
}

/** `viper-unsigned-tx/1`. */
export interface UnsignedTxFile {
  format: string;
  chain_id: string;
  fork_digest: string;
  fields: TxFields;
  unsigned_tx_cbor: string;
  signing_preimage: string;
  sha3_256: string;
}

/** `viper-signed-tx/1`. `encoding` and `tx_bytes` are the body of `POST /v1/txs`. */
export interface SignedTxFile {
  format: string;
  chain_id: string;
  tx_hash: string;
  encoding: string;
  tx_bytes: string;
}

/** An unsigned file that passed every check of `checkUnsignedTxFile`. */
export interface CheckedUnsigned {
  /** The transaction, rebuilt from the fields. */
  tx: UnsignedTx;
  /** Its canonical CBOR, unsigned. */
  cbor: Uint8Array;
  forkDigest: Uint8Array;
  /** The 32 bytes the key signs. */
  preimage: Uint8Array;
}

// -- strict reading (serde's `deny_unknown_fields`) ------------------------------------

function fail(why: string): never {
  throw new Error(why);
}

function object(value: unknown, what: string, required: string[], optional: string[] = []): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) fail(`${what} must be a JSON object`);
  const o = value as Record<string, unknown>;
  for (const key of Object.keys(o)) {
    if (!required.includes(key) && !optional.includes(key)) fail(`${what}: unknown field \`${key}\``);
  }
  for (const key of required) {
    if (!(key in o)) fail(`${what}: missing field \`${key}\``);
  }
  return o;
}

function str(o: Record<string, unknown>, key: string): string {
  const v = o[key];
  return typeof v === "string" ? v : fail(`${key} must be a string`);
}

function int(o: Record<string, unknown>, key: string, max: bigint): number | bigint {
  const v = o[key];
  if (typeof v === "bigint") {
    if (v < 0n || v > max) fail(`${key} out of range`);
    return v;
  }
  if (typeof v !== "number" || !Number.isInteger(v) || v < 0) fail(`${key} must be a non-negative integer`);
  if (!Number.isSafeInteger(v)) fail(`${key} is above 2^53 and cannot be read exactly from JSON`);
  if (BigInt(v) > max) fail(`${key} out of range`);
  return v;
}

/** `hex::decode`: even length, hex digits, no `0x`. */
function strictHex(value: string, what: string): Uint8Array {
  if (value.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(value)) fail(`${what} is not hex`);
  const out = new Uint8Array(value.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(value.slice(2 * i, 2 * i + 2), 16);
  return out;
}

function hex32(value: string, what: string): Uint8Array {
  const b = strictHex(value, what);
  if (b.length !== 32) fail(`${what} must be 32 bytes, it has ${b.length}`);
  return b;
}

function forkDigestOf(value: string): Uint8Array {
  const v = value.trim();
  const b = (() => {
    try {
      return strictHex(v.startsWith("0x") ? v.slice(2) : v, "fork_digest");
    } catch {
      return null;
    }
  })();
  if (b === null || b.length !== 4) fail("fork_digest must be 4 bytes in hex");
  return b;
}

function readFields(value: unknown): TxFields {
  const o = object(value, "fields", [
    "sender",
    "nonce",
    "fee",
    "fee_tip",
    "gas_limit",
    "sig_alg_id",
    "sig_key_version",
    "body",
  ]);
  const b = o.body as Record<string, unknown>;
  if (typeof b !== "object" || b === null) fail("body must be a JSON object");
  let body: TransferBody | AttestBody;
  if (b.kind === "transfer") {
    const t = object(b, "body", ["kind", "recipient", "amount"]);
    body = { kind: "transfer", recipient: str(t, "recipient"), amount: str(t, "amount") };
  } else if (b.kind === "attest") {
    const a = object(
      b,
      "body",
      ["kind", "subject", "attestation_type", "content_hash", "schema_id"],
      ["metadata_hash", "expires_at_height"]
    );
    body = {
      kind: "attest",
      subject: str(a, "subject"),
      attestation_type: Number(int(a, "attestation_type", 0xffffn)),
      content_hash: str(a, "content_hash"),
      schema_id: str(a, "schema_id"),
    };
    if (a.metadata_hash !== undefined && a.metadata_hash !== null) body.metadata_hash = str(a, "metadata_hash");
    if (a.expires_at_height !== undefined && a.expires_at_height !== null) {
      body.expires_at_height = int(a, "expires_at_height", U64_MAX);
    }
  } else {
    fail("body.kind must be `transfer` or `attest`");
  }
  return {
    sender: str(o, "sender"),
    nonce: int(o, "nonce", U64_MAX),
    fee: int(o, "fee", U64_MAX),
    fee_tip: int(o, "fee_tip", U64_MAX),
    gas_limit: int(o, "gas_limit", U64_MAX),
    sig_alg_id: Number(int(o, "sig_alg_id", 0xffffn)),
    sig_key_version: Number(int(o, "sig_key_version", 0xffffffffn)),
    body,
  };
}

/** Read a `viper-unsigned-tx/1` file (its JSON text or the parsed object); unknown keys are refused. */
export function parseUnsignedTxFile(json: string | object): UnsignedTxFile {
  const o = object(typeof json === "string" ? JSON.parse(json) : json, "unsigned transaction file", [
    "format",
    "chain_id",
    "fork_digest",
    "fields",
    "unsigned_tx_cbor",
    "signing_preimage",
    "sha3_256",
  ]);
  return {
    format: str(o, "format"),
    chain_id: str(o, "chain_id"),
    fork_digest: str(o, "fork_digest"),
    fields: readFields(o.fields),
    unsigned_tx_cbor: str(o, "unsigned_tx_cbor"),
    signing_preimage: str(o, "signing_preimage"),
    sha3_256: str(o, "sha3_256"),
  };
}

/** Read a `viper-signed-tx/1` file; unknown keys are refused. */
export function parseSignedTxFile(json: string | object): SignedTxFile {
  const o = object(typeof json === "string" ? JSON.parse(json) : json, "signed transaction file", [
    "format",
    "chain_id",
    "tx_hash",
    "encoding",
    "tx_bytes",
  ]);
  return {
    format: str(o, "format"),
    chain_id: str(o, "chain_id"),
    tx_hash: str(o, "tx_hash"),
    encoding: str(o, "encoding"),
    tx_bytes: str(o, "tx_bytes"),
  };
}

// -- building and checking -----------------------------------------------------------

/** The transaction `fields` describe on `chainId`, unsigned (`offline_tx::build_transaction`). */
export function buildOfflineTransaction(chainId: string, fields: TxFields): UnsignedTx {
  const sender = hex32(fields.sender, "sender");
  if (!KNOWN_ALG_IDS.includes(fields.sig_alg_id)) {
    fail(`unknown sig_alg_id 0x${fields.sig_alg_id.toString(16).padStart(4, "0")}`);
  }
  let msgType: number;
  let payload: Uint8Array;
  const body = fields.body;
  if (body.kind === "transfer") {
    const recipient = hex32(body.recipient, "recipient");
    // Rust's `u128::from_str`: decimal digits, an optional leading `+`.
    if (!/^\+?[0-9]+$/.test(body.amount)) fail("amount must be a decimal integer (venom)");
    const amount = BigInt(body.amount.replace(/^\+/, ""));
    if (amount > U128_MAX) fail("amount must be a decimal integer (venom)");
    if (equalBytes(recipient, sender)) fail("the recipient is the sender: the chain refuses a transfer to oneself");
    if (amount === 0n) fail("the amount must be greater than zero");
    msgType = MSG_TYPE_TOKEN_TRANSFER;
    payload = encodeTokenTransferPayload(recipient, amount);
  } else if (body.kind === "attest") {
    const metadataHash = body.metadata_hash === undefined ? undefined : hex32(body.metadata_hash, "metadata_hash");
    msgType = MSG_TYPE_ATTESTATION_CREATE;
    payload = encodeShortAttestationPayload({
      subject: hex32(body.subject, "subject"),
      attestationType: body.attestation_type,
      contentHash: hex32(body.content_hash, "content_hash"),
      schemaId: hex32(body.schema_id, "schema_id"),
      metadataHash,
      expiresAtHeight: body.expires_at_height,
      accept256BitHash: true,
    });
  } else {
    fail("body.kind must be `transfer` or `attest`");
  }
  return {
    chainId,
    msgType,
    sender,
    nonce: fields.nonce,
    fee: fields.fee,
    feeTip: fields.fee_tip,
    gasLimit: fields.gas_limit,
    payload,
    sigAlgId: fields.sig_alg_id,
    sigKeyVersion: fields.sig_key_version,
  };
}

/**
 * The unsigned file for `fields` on `chainId` under `forkDigest`
 * (`offline_tx::prepare`): what `pqcd wallet prepare` writes, for a key held
 * by `pqcd wallet sign-offline` or any signer that reads this format.
 */
export function prepareUnsignedTxFile(chainId: string, forkDigest: Uint8Array | string, fields: TxFields): UnsignedTxFile {
  const digest = typeof forkDigest === "string" ? forkDigestOf(forkDigest) : forkDigest;
  if (digest.length !== 4) fail("fork_digest must be 4 bytes");
  const tx = buildOfflineTransaction(chainId, fields);
  const cbor = encodeTransaction(tx);
  return {
    format: UNSIGNED_TX_FORMAT,
    chain_id: chainId,
    fork_digest: bytesToHex(digest),
    fields,
    unsigned_tx_cbor: bytesToHex(cbor),
    signing_preimage: bytesToHex(signingPreimage(digest, tx)),
    sha3_256: bytesToHex(sha3_256(cbor)),
  };
}

function hexEquals(given: string, expected: Uint8Array): boolean {
  try {
    return equalBytes(strictHex(given, "value"), expected);
  } catch {
    return false;
  }
}

/**
 * Check an unsigned file before anything is shown or signed
 * (`offline_tx::check_unsigned`, spec section 4, steps 1 and 2). With
 * `expectedChainId` a file for another chain is refused as well: the summary
 * shows the chain id, this lets a program compare it with what it expects.
 */
export function checkUnsignedTxFile(file: UnsignedTxFile, options: { expectedChainId?: string } = {}): CheckedUnsigned {
  if (file.format !== UNSIGNED_TX_FORMAT) {
    fail(`not an unsigned transaction file: format is ${JSON.stringify(file.format)}, expected "${UNSIGNED_TX_FORMAT}"`);
  }
  if (options.expectedChainId !== undefined && file.chain_id !== options.expectedChainId) {
    fail(`refused: the file is for chain ${file.chain_id}, expected ${options.expectedChainId}`);
  }
  const forkDigest = forkDigestOf(file.fork_digest);
  const tx = buildOfflineTransaction(file.chain_id, file.fields);
  const cbor = encodeTransaction(tx);
  let given: Uint8Array;
  try {
    given = strictHex(file.unsigned_tx_cbor, "unsigned_tx_cbor");
  } catch {
    fail("unsigned_tx_cbor is not hex");
  }
  if (!equalBytes(given, cbor)) {
    fail(
      "refused: the transaction bytes in the file do not match its fields. " +
        "The file was changed after `prepare`; prepare it again"
    );
  }
  if (!hexEquals(file.sha3_256, sha3_256(cbor))) {
    fail("refused: the SHA3-256 digest in the file does not match the transaction bytes");
  }
  const preimage = signingPreimage(forkDigest, tx);
  if (!hexEquals(file.signing_preimage, preimage)) {
    fail("refused: the signing preimage in the file does not match the transaction");
  }
  return { tx, cbor, forkDigest, preimage };
}

/**
 * Sign a `viper-unsigned-tx/1` file (`offline_tx::sign`): checks it, refuses
 * a signer that is not the sender or a file naming another key than
 * ML-DSA-65, signs, checks that the signed transaction covers exactly the
 * preimage of the file, and returns the `viper-signed-tx/1` file. Show the
 * user `unsignedTxSummary(file)` and ask before calling this.
 */
export function signUnsignedTxFile(
  file: UnsignedTxFile,
  signer: Signer,
  options: { expectedChainId?: string } = {}
): SignedTxFile {
  const checked = checkUnsignedTxFile(file, options);
  if (!equalBytes(signer.address, _bytes(checked.tx.sender))) {
    fail(`refused: this keystore is ${signer.addressHex}, the transaction is from ${file.fields.sender}`);
  }
  if (file.fields.sig_alg_id !== ALG_ML_DSA_65) {
    fail(
      `refused: this keystore signs with key 0x${ALG_ML_DSA_65.toString(16).padStart(4, "0")} version ` +
        `${file.fields.sig_key_version}, the file names 0x${file.fields.sig_alg_id.toString(16).padStart(4, "0")} ` +
        `version ${file.fields.sig_key_version}; prepare the transaction again with the right key`
    );
  }
  const signed = signTransaction(signer, checked.forkDigest, checked.tx);
  const back = decodeTransaction(signed.txBytes);
  if (!equalBytes(signingPreimage(checked.forkDigest, back), checked.preimage)) {
    fail("refused: the signed transaction does not cover the preimage of the file");
  }
  return {
    format: SIGNED_TX_FORMAT,
    chain_id: file.chain_id,
    tx_hash: signed.txHash,
    encoding: SUBMIT_ENCODING,
    tx_bytes: bytesToBase64(signed.txBytes),
  };
}

function _bytes(value: Uint8Array | string): Uint8Array {
  return typeof value === "string" ? hex32(value, "sender") : value;
}

function base64ToBytes(value: string): Uint8Array {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(value) || value.length % 4 !== 0) fail("tx_bytes is not base64");
  const bin = atob(value);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * The signed transaction of a `viper-signed-tx/1` file
 * (`offline_tx::signed_bytes`), after checking that it is one, that the
 * bytes are a signed transaction for the file's chain and that the hash is
 * the one recorded. Pass it to `ViperClient.submitTx`.
 */
export function signedTxFileBytes(file: SignedTxFile): Uint8Array {
  if (file.format !== SIGNED_TX_FORMAT) {
    fail(`not a signed transaction file: format is ${JSON.stringify(file.format)}, expected "${SIGNED_TX_FORMAT}"`);
  }
  if (file.encoding !== SUBMIT_ENCODING) fail(`unsupported encoding ${JSON.stringify(file.encoding)}`);
  const bytes = base64ToBytes(file.tx_bytes);
  let tx;
  try {
    tx = decodeTransaction(bytes);
  } catch (e) {
    fail(`tx_bytes is not a transaction: ${(e as Error).message}`);
  }
  if (tx.signature.length === 0) fail("the transaction in the file is not signed");
  if (tx.chainId !== file.chain_id) fail("the transaction is for another chain than the file says");
  if (transactionHash(bytes) !== file.tx_hash) fail("tx_hash does not match the transaction bytes");
  return bytes;
}

// -- writing -------------------------------------------------------------------------

function pretty(value: unknown, indent: string): string {
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number" || typeof value === "bigint") return value.toString();
  const o = value as Record<string, unknown>;
  const inner = indent + "  ";
  const keys = Object.keys(o).filter((k) => o[k] !== undefined);
  if (keys.length === 0) return "{}";
  return (
    "{\n" +
    keys.map((k) => `${inner}${JSON.stringify(k)}: ${pretty(o[k], inner)}`).join(",\n") +
    `\n${indent}}`
  );
}

function ordered(file: UnsignedTxFile): unknown {
  const f = file.fields;
  const b = f.body;
  const body =
    b.kind === "transfer"
      ? { kind: b.kind, recipient: b.recipient, amount: b.amount }
      : {
          kind: b.kind,
          subject: b.subject,
          attestation_type: b.attestation_type,
          content_hash: b.content_hash,
          schema_id: b.schema_id,
          metadata_hash: b.metadata_hash,
          expires_at_height: b.expires_at_height,
        };
  return {
    format: file.format,
    chain_id: file.chain_id,
    fork_digest: file.fork_digest,
    fields: {
      sender: f.sender,
      nonce: f.nonce,
      fee: f.fee,
      fee_tip: f.fee_tip,
      gas_limit: f.gas_limit,
      sig_alg_id: f.sig_alg_id,
      sig_key_version: f.sig_key_version,
      body,
    },
    unsigned_tx_cbor: file.unsigned_tx_cbor,
    signing_preimage: file.signing_preimage,
    sha3_256: file.sha3_256,
  };
}

/** The text of an unsigned file, as `pqcd wallet prepare` writes it. */
export function unsignedTxFileJson(file: UnsignedTxFile): string {
  return pretty(ordered(file), "") + "\n";
}

/** The text of a signed file, as `pqcd wallet sign-offline` writes it. */
export function signedTxFileJson(file: SignedTxFile): string {
  return (
    pretty(
      {
        format: file.format,
        chain_id: file.chain_id,
        tx_hash: file.tx_hash,
        encoding: file.encoding,
        tx_bytes: file.tx_bytes,
      },
      ""
    ) + "\n"
  );
}

/**
 * What the signer is shown before it is asked to confirm: the chain id and
 * fork digest, sender, kind, recipient and amount or content hash, fee,
 * nonce, signing key and digest. Call it on a file that passed
 * `checkUnsignedTxFile`, so that what is shown is what is signed.
 */
export function unsignedTxSummary(file: UnsignedTxFile): string {
  const lines: [string, string][] = [
    ["chain id:", file.chain_id],
    ["fork digest:", file.fork_digest],
    ["sender:", file.fields.sender],
  ];
  const b = file.fields.body;
  if (b.kind === "transfer") {
    lines.push(["kind:", "transfer (token_transfer, 0x0003)"], ["recipient:", b.recipient], ["amount:", `${b.amount} venom`]);
  } else {
    lines.push(
      ["kind:", "attest, short profile (attestation_create, 0x0100)"],
      ["subject:", b.subject],
      ["type:", `0x${b.attestation_type.toString(16).padStart(4, "0")}`],
      ["content hash:", `${b.content_hash} (SHA3-256)`],
      ["schema id:", b.schema_id]
    );
    if (b.metadata_hash !== undefined) lines.push(["metadata hash:", b.metadata_hash]);
    if (b.expires_at_height !== undefined) lines.push(["expires at:", `height ${b.expires_at_height}`]);
  }
  lines.push(["fee:", `${file.fields.fee} venom`]);
  if (BigInt(file.fields.fee_tip) !== 0n) lines.push(["fee tip:", `${file.fields.fee_tip} venom`]);
  lines.push(
    ["nonce:", String(file.fields.nonce)],
    [
      "signing key:",
      `0x${file.fields.sig_alg_id.toString(16).padStart(4, "0")}, key version ${file.fields.sig_key_version}`,
    ],
    ["sha3-256:", file.sha3_256]
  );
  return lines.map(([k, v]) => `  ${k.padEnd(17)} ${v}\n`).join("");
}
