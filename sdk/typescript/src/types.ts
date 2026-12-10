/**
 * Types for the Viper PQ Chain SDK.
 *
 * Every interface mirrors one response of the node's public REST API as
 * served by `pqcd` v0.4.0 (docs/openapi.yaml). Hashes, addresses and keys are
 * lowercase hex strings. Balances and fees are `bigint` (venom); heights and
 * counters are `number`.
 */

/** Chain id of the public test network. */
export const DEFAULT_CHAIN_ID = "viper-testnet-7";

/** Hex encoding of the UTF-8 bytes of {@link DEFAULT_CHAIN_ID}. */
export const DEFAULT_CHAIN_ID_HEX = "76697065722d746573746e65742d36";

/** Public API of the test network. */
export const TESTNET_API_URL = "https://pqchain.agwswebconsulting.it";

/** Hex-encoded 32-byte account address. */
export type Address = string;
/** Hex-encoded 32-byte hash. */
export type Hash = string;

// --- chain -----------------------------------------------------------------

/** `GET /v1/status`. */
export interface ChainStatus {
  nodeId: string;
  chainId: string;
  /** Signing-domain prefix of the chain, 4 bytes hex (`pqcd fork-digest`). */
  forkDigest: string;
  height: number;
  tipHash: Hash;
  stateRoot: Hash;
  syncing: boolean;
  baseFee: number;
  epochNumber: number;
  epochLengthBlocks: number;
}

/** `GET /v1/blocks/{height}`. */
export interface Block {
  height: number;
  blockHash: Hash;
  prevHash: Hash;
  stateRoot: Hash;
  txRoot: Hash;
  proposer: Address;
  /** Unix time in seconds. */
  timestamp: number;
  txCount: number;
  txHashes: Hash[];
  bytesUsed: number;
}

/** `GET /v1/txs/{hash}`. */
export interface Transaction {
  txHash: Hash;
  blockHeight: number;
  sender: Address;
  /** Operation name, e.g. `"TokenTransfer"` or `"AttestationCreateLt"`. */
  opType: string;
  nonce: number;
  /** Fee paid, in venom. */
  fee: bigint;
  feeTip: number;
  /** Signature algorithm name, e.g. `"MlDsa65"`. */
  algId: string;
  signature: string;
  opPayload: string;
  status: string;
}

/** `POST /v1/txs`. */
export interface SubmitTxResponse {
  txHash: Hash;
  status: string;
  minFeeUsed: bigint;
}

// --- accounts ----------------------------------------------------------------

/** One key of an account (`key_list` of `GET /v1/accounts/{address}`). */
export interface KeyEntry {
  algId: number;
  keyVersion: number;
  validFromHeight: number;
  status: "pending" | "active" | "revoked" | string;
  /** Bit mask of the transaction types the key may sign. */
  allowedTxTypes: number;
}

/** `GET /v1/accounts/{address}`. */
export interface Account {
  address: Address;
  nonce: number;
  /** Balance in venom (test coins, no value). */
  balance: bigint;
  /** Number of keys on the account. */
  keys: number;
  /** The keys themselves. Empty against nodes older than v0.4.0. */
  keyList: KeyEntry[];
}

// --- attestations ------------------------------------------------------------

/** Long-lived profile of an attestation (`attestation_create_lt`, ADR-074). */
export interface LongTermProfile {
  /** Fingerprint of the attested document, 384 or 512 bits, hex. */
  fingerprint: string;
  fingerprintAlg: "sha3-384" | "sha-384" | "sha3-512" | "sha-512" | string;
  /** Algorithm and key version of the lattice signature (ML-DSA). */
  sigAlgId: number;
  sigKeyVersion: number;
  /** Algorithm and key version of the hash-based co-signature (SLH-DSA). */
  cosigAlgId: number;
  cosigKeyVersion: number;
}

/** `GET /v1/attestations/{id}`. */
export interface Attestation {
  attestationId: Hash;
  issuer: Address;
  subject: Address;
  schemaId: Hash;
  payloadHash: Hash;
  issuedAtHeight: number;
  attestationType: number;
  revokedAtHeight: number | null;
  /** Present only on long-lived attestations. */
  longTerm: LongTermProfile | null;
}

/** Item of `GET /v1/accounts/{address}/attestations`. */
export interface AttestationSummary {
  attestationId: Hash;
  attestationType: number;
  attester: Address;
  subject: Address;
  schemaId: Hash;
  contentHash: Hash;
  metadataHash: Hash | null;
  /** Height of the block that holds the attestation. */
  anchorHeight: number;
  status: "active" | "revoked" | string;
}

// --- lists (ADR-085) -----------------------------------------------------------

/** Item of `GET /v1/txs`: names a transaction; the rest is `getTransaction`. */
export interface TransactionSummary {
  txHash: Hash;
  blockHeight: number;
  /** Position of the transaction in its block. */
  txIndex: number;
  sender: Address;
  /** Message type number, e.g. `0x0103`. */
  msgType: number;
  /** Operation name, e.g. `"AttestationCreateLt"`; `null` for a type the node does not know. */
  opType: string | null;
  status: string;
}

/**
 * One page of a list (`GET /v1/txs`, `GET /v1/attestations`).
 *
 * A page of a filtered list can hold fewer items than asked, or none, and
 * still have a next page: the list ends where `nextCursor` is `null`.
 */
export interface Page<T> {
  items: T[];
  /** Pass it as `cursor` to get the next page; `null` at the end. */
  nextCursor: string | null;
  /** Page size the node applied (at most 100). */
  limit: number;
  /** First height the node's list index covers. */
  firstHeight: number;
  /** Height the list was drawn at. */
  indexHeight: number;
}

/** Paging of a list request. */
export interface PageOptions {
  /** Items in a page: 1 to 100, default 50. */
  limit?: number;
  /** `nextCursor` of the previous page. */
  cursor?: string;
}

/** Filters of `GET /v1/txs`. */
export interface TransactionFilter {
  sender?: Address;
  /** Only the transactions of this block. */
  height?: number;
  msgType?: number;
}

/** Filters of `GET /v1/attestations`. */
export interface AttestationFilter {
  attester?: Address;
  subject?: Hash;
  attestationType?: number;
  /** As of the tip. */
  status?: "active" | "revoked";
}

/** `GET /v1/anchors/{anchor_id}`. */
export interface ProofAnchor {
  anchorId: Hash;
  claimer: Address;
  claimType: number;
  claimTypeName: string | null;
  assetIdHash: Hash;
  proofHash: Hash;
  schemaId: Hash | null;
  anchorHeight: number;
}

/** `GET /v1/governance/parameters`: what governance can change, at the tip. */
export interface GovernanceParameters {
  height: number;
  rulesVersion: number;
  /** `null` on a node that hides token state. */
  blockGasLimit: bigint | null;
  burnRateBps: number | null;
  algorithms: AlgorithmEntry[];
  /** Hash registry entries, as the node gives them. */
  hashes: Record<string, unknown>[];
  slashingVerifiers: Record<string, unknown>[];
  pendingUpgrades: Record<string, unknown>[];
  /** `"algorithm:<alg_id>"` → id of the proposal that last changed it. */
  lastChangedBy: Record<string, string>;
}

// --- validators and algorithms -----------------------------------------------

/** Item of `GET /v1/validators`. */
export interface Validator {
  address: Address;
  nodeId: string;
  consensusAlgId: number;
  status: string;
  selfBond: bigint;
  registeredHeight: number;
  peerIdHex: string | null;
}

/** `GET /v1/validators/{address}`. */
export interface ValidatorDetail extends Validator {
  consensusPkHex: string;
  tombstoned: boolean;
}

/** Entry of the algorithm registry (`GET /v1/algorithms`). */
export interface AlgorithmEntry {
  algId: number;
  specRef: string;
  pkSize: number;
  sigSize: number;
  lifecycle: string;
  /** `null` for KEMs. */
  sigClass: SigClass | null;
}

export type SigClass = "reduced" | "standard" | "premium";

// --- fees --------------------------------------------------------------------

export interface FeeMarketDimension {
  baseFee: number;
  limit: number;
  target: number;
  excess: number;
  reserveFloor: number;
  updateFraction: number;
}

/** Parameters of the minimum-fee formula (`fee_params` of `/v1/fee-market`). */
export interface FeeParams {
  baseFee: number;
  baseFeeDynamic: number;
  byteFee: number;
  execFeePerGas: number;
  /** Signature verification fee per class: reduced, standard, premium. */
  sigverifyFeeVA: number;
  sigverifyFeeVB: number;
  sigverifyFeeVC: number;
}

/** `GET /v1/fee-market`. */
export interface FeeMarket {
  baseFee: number;
  blockGasLimit: number;
  burnRateBps: number;
  compute: FeeMarketDimension;
  storage: FeeMarketDimension;
  witness: FeeMarketDimension;
  contention: FeeMarketDimension;
  feeParams: FeeParams;
}

export interface FeeBreakdown {
  base: bigint;
  bytes: bigint;
  sigverify: bigint;
  exec: bigint;
}

export interface FeeEstimate {
  /** Minimum fee in venom. */
  total: bigint;
  breakdown: FeeBreakdown;
}

// --- governance --------------------------------------------------------------

export interface VoteSummary {
  yes: number;
  no: number;
  total: number;
}

/** Item of `GET /v1/governance/proposals`; body of `.../proposals/{id}`. */
export interface ProposalSummary {
  proposalId: Hash;
  proposalType: string;
  proposer: Address;
  votingDeadline: number;
  executeAfter: number;
  status: string;
  rationaleHash: Hash;
  voteSummary: VoteSummary;
}

export interface VoteRecord {
  voter: Address;
  vote: "yes" | "no" | string;
}

/** `GET /v1/governance/proposals/{id}/votes`. */
export interface ProposalVotes {
  proposalId: Hash;
  votingDeadline: number;
  status: string;
  votes: VoteRecord[];
}

// --- archival overlay ----------------------------------------------------------

/** Item of `GET /v1/archival/records`. */
export interface ArchivalRecordSummary {
  epochNumber: number;
  epochRoot: Hash;
  signerAddresses: Address[];
  slhSignaturesCount: number;
  timestampAnchorsCount: number;
  evidenceRecordVersion: number;
}

export interface TimestampAnchor {
  kind: number;
  externalHash: string;
  postedAtHeight: number;
}

/** `GET /v1/archival/records/{epoch}`. */
export interface ArchivalRecord {
  epochNumber: number;
  epochRoot: Hash;
  signerAddresses: Address[];
  slhSignatures: string[];
  timestampAnchors: TimestampAnchor[];
  evidenceRecordVersion: number;
}

// --- error -------------------------------------------------------------------

/** Thrown when the node API returns an error or is unreachable. */
export class ViperError extends Error {
  constructor(
    message: string,
    public readonly statusCode?: number,
    public readonly code?: string
  ) {
    super(message);
    this.name = "ViperError";
    Object.setPrototypeOf(this, ViperError.prototype);
  }
}
