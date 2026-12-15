/**
 * @v1p3r4llbl4ck/sdk — TypeScript SDK for Viper PQ Chain.
 *
 * Read client for the node's REST API, a minimum-fee estimate, the
 * `token_transfer` payload encoder and the attestation payload encoders
 * (long-lived profile by default). No runtime dependencies.
 *
 * ```ts
 * import { ViperClient, TESTNET_API_URL } from "@v1p3r4llbl4ck/sdk";
 *
 * const client = new ViperClient({ baseUrl: TESTNET_API_URL });
 * const status = await client.getStatus();
 * console.log(status.chainId, status.height);
 * ```
 *
 * The SDK does not sign. Transactions are built, signed (ML-DSA, SLH-DSA) and
 * sent by `pqcd wallet`; `ViperClient.submitTx` forwards bytes that are
 * already signed.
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
