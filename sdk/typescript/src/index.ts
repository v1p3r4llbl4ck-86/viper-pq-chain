/**
 * @v1p3r4llbl4ck/sdk — TypeScript SDK for Viper PQ Chain.
 *
 * Read client for the node's REST API, a minimum-fee estimate, the payload
 * encoders (transfer, attestations — long-lived profile by default — and
 * `key_add`), and signing (ADR-105): ML-DSA-65 keys from a seed or a `pqcd`
 * keystore, transactions signed byte for byte as `pqcd wallet` signs them,
 * and the offline files of ADR-104 (`viper-unsigned-tx/1`,
 * `viper-signed-tx/1`). Runtime dependencies: `@noble/post-quantum`,
 * `@noble/hashes`, `@noble/ciphers` (MIT, no native code; Node.js 20.19+).
 *
 * ```ts
 * import { ViperClient, TESTNET_API_URL } from "@v1p3r4llbl4ck/sdk";
 *
 * const client = new ViperClient({ baseUrl: TESTNET_API_URL });
 * const status = await client.getStatus();
 * console.log(status.chainId, status.height);
 * ```
 *
 * Sign and send a transfer:
 *
 * ```ts
 * import { Signer, transferTx, signTransaction } from "@v1p3r4llbl4ck/sdk";
 *
 * const signer = Signer.fromKeystore(keystoreJson, passphrase);
 * const tx = transferTx({ chainId: status.chainId, sender: signer.address,
 *   recipient, amount: 1000n, nonce: account.nonce, fee });
 * const { txBytes, txHash } = signTransaction(signer, status.forkDigest, tx);
 * await client.submitTx(txBytes);
 * signer.destroy();
 * ```
 */

export { ViperClient, SDK_VERSION, bytesToBase64 } from "./client.js";
export {
  COSIG_ALG_SLH_DSA_SHAKE_192S,
  MAX_LINKS,
  DEFAULT_FINGERPRINT_ALG,
  FINGERPRINT_ALGS,
  MSG_TYPE_ATTESTATION_CREATE,
  MSG_TYPE_ATTESTATION_CREATE_LT,
  attestationCosigPreimage,
  encodeAttestationPayload,
  encodeShortAttestationPayload,
  fingerprint,
  sha3,
} from "./attest.js";
export type { AttestationFields, AttestationLink, FingerprintAlg, ShortAttestationFields } from "./attest.js";
export {
  BLOB_SCHEMA_ID,
  Blob,
  BlobReader,
  CHUNK_SIZE,
  OBJECT_PROOF_FORMAT,
  TREE_SCHEMA_ID,
  Tree,
  blobImprint,
  followProof,
  objectSchemaId,
} from "./imprint.js";
export type { Entry, ObjectKind, ObjectProof, ObjectProofStep, Proved } from "./imprint.js";
export type { ViperClientOptions } from "./client.js";
export { FeeCalculator } from "./fee.js";
export type { FeeEstimateOptions } from "./fee.js";
export { encodeTokenTransferPayload } from "./tx.js";
export {
  ALG_ML_DSA_65,
  ALLOWED_TX_ATTESTATION,
  FEE_MARGIN_PERCENT,
  GAS_LIMIT,
  KNOWN_ALG_IDS,
  ML_DSA_65_SIGNATURE_LEN,
  MSG_TYPE_KEY_ADD,
  MSG_TYPE_TOKEN_TRANSFER,
  Signer,
  coSigningKeyAddTx,
  decodeTransaction,
  deriveAddress,
  encodeKeyAddPayload,
  encodeTransaction,
  longTermAttestationTx,
  shake256_32,
  shortAttestationTx,
  signTransaction,
  signatureEnvelope,
  signedSize,
  signingPreimage,
  suggestedFee,
  taggedHash,
  transactionHash,
  transferTx,
  verifyMlDsa65,
  verifyTransaction,
} from "./sign.js";
export type { DecodedTx, KeystoreFile, SignedTx, TxContext, UnsignedTx } from "./sign.js";
export {
  SIGNED_TX_FORMAT,
  UNSIGNED_TX_FORMAT,
  buildOfflineTransaction,
  checkUnsignedTxFile,
  parseSignedTxFile,
  parseUnsignedTxFile,
  prepareUnsignedTxFile,
  signUnsignedTxFile,
  signedTxFileBytes,
  signedTxFileJson,
  unsignedTxFileJson,
  unsignedTxSummary,
} from "./offline.js";
export type {
  AttestBody,
  CheckedUnsigned,
  SignedTxFile,
  TransferBody,
  TxFields,
  UnsignedTxFile,
} from "./offline.js";
export {
  DEFAULT_CHAIN_ID,
  DEFAULT_CHAIN_ID_HEX,
  TESTNET_API_URL,
  ViperError,
} from "./types.js";
export type {
  Account,
  Address,
  AlgorithmEntry,
  ArchivalRecord,
  ArchivalRecordSummary,
  Attestation,
  AttestationFilter,
  AttestationSummary,
  Block,
  ChainStatus,
  FeeBreakdown,
  FeeEstimate,
  FeeMarket,
  FeeMarketDimension,
  FeeParams,
  GovernanceParameters,
  Hash,
  KeyEntry,
  LongTermProfile,
  Page,
  PageOptions,
  ProofAnchor,
  ProposalSummary,
  ProposalVotes,
  SigClass,
  SubmitTxResponse,
  TimestampAnchor,
  Transaction,
  TransactionFilter,
  TransactionSummary,
  Validator,
  ValidatorDetail,
  VoteRecord,
  VoteSummary,
} from "./types.js";
export {
  assertValidAddress,
  bytesToHex,
  hexToBytes,
  isValidAddress,
  normalizeHex32,
  parseVenom,
} from "./utils.js";
