/**
 * HTTP client for the Viper PQ Chain node REST API (`pqcd` v0.4.0).
 *
 * Requires Node.js 18+ (native fetch) or a fetch-compatible environment.
 */

import { FeeCalculator } from "./fee.js";
import {
  ViperError,
  type Account,
  type AlgorithmEntry,
  type ArchivalRecord,
  type ArchivalRecordSummary,
  type Attestation,
  type AttestationFilter,
  type AttestationSummary,
  type Block,
  type ChainStatus,
  type FeeMarket,
  type FeeMarketDimension,
  type GovernanceParameters,
  type Page,
  type PageOptions,
  type ProofAnchor,
  type ProposalSummary,
  type ProposalVotes,
  type SigClass,
  type SubmitTxResponse,
  type Transaction,
  type TransactionFilter,
  type TransactionSummary,
  type Validator,
  type ValidatorDetail,
} from "./types.js";
import { normalizeHex32, parseVenom } from "./utils.js";

export const SDK_VERSION = "0.4.0";

/* eslint-disable @typescript-eslint/no-explicit-any */
type Json = any;

export interface ViperClientOptions {
  /**
   * Base URL of the node, e.g. "https://pqchain.agwswebconsulting.it" (the
   * public test network) or "http://localhost:8080".
   */
  baseUrl: string;
  /** Request timeout in milliseconds. Default: 10_000. */
  timeoutMs?: number;
  /** Custom fetch implementation. Defaults to globalThis.fetch. */
  fetch?: typeof fetch;
}

// --- response parsers --------------------------------------------------------

/** Unwrap the `{ data: ... }` envelope some endpoints use. */
function data(d: Json): Json {
  return d !== null && typeof d === "object" && !Array.isArray(d) && "data" in d ? d.data : d;
}

function parseStatus(d: Json): ChainStatus {
  return {
    nodeId: d.node_id ?? "",
    chainId: d.chain_id,
    forkDigest: d.fork_digest ?? "",
    height: d.height,
    tipHash: d.tip_hash,
    stateRoot: d.state_root,
    syncing: Boolean(d.syncing),
    baseFee: d.base_fee ?? 0,
    epochNumber: d.epoch_number ?? 0,
    epochLengthBlocks: d.epoch_length_blocks ?? 0,
  };
}

function parseBlock(d: Json): Block {
  return {
    height: d.height,
    blockHash: d.block_hash,
    prevHash: d.prev_hash,
    stateRoot: d.state_root,
    txRoot: d.tx_root,
    proposer: d.proposer,
    timestamp: d.timestamp,
    txCount: d.tx_count,
    txHashes: d.tx_hashes ?? [],
    bytesUsed: d.bytes_used ?? 0,
  };
}

function parseTransaction(d: Json): Transaction {
  return {
    txHash: d.tx_hash,
    blockHeight: d.block_height,
    sender: d.sender,
    opType: d.op_type,
    nonce: d.nonce,
    fee: parseVenom(d.fee_venom),
    feeTip: d.fee_tip ?? 0,
    algId: d.alg_id,
    signature: d.signature ?? "",
    opPayload: d.op_payload ?? "",
    status: d.status ?? "",
  };
}

function parseAccount(d: Json): Account {
  return {
    address: d.address,
    nonce: d.nonce,
    balance: parseVenom(d.balance),
    keys: d.keys ?? 0,
    keyList: (d.key_list ?? []).map((k: Json) => ({
      algId: k.alg_id,
      keyVersion: k.key_version,
      validFromHeight: k.valid_from_height,
      status: k.status,
      allowedTxTypes: k.allowed_tx_types,
    })),
  };
}

function parseAttestation(d: Json): Attestation {
  const lt = d.long_term;
  return {
    attestationId: d.attestation_id,
    issuer: d.issuer,
    subject: d.subject,
    schemaId: d.schema_id,
    payloadHash: d.payload_hash,
    issuedAtHeight: d.issued_at_height,
    attestationType: d.attestation_type,
    revokedAtHeight: d.revoked_at_height ?? null,
    longTerm: lt
      ? {
          fingerprint: lt.fingerprint,
          fingerprintAlg: lt.fingerprint_alg,
          sigAlgId: lt.sig_alg_id,
          sigKeyVersion: lt.sig_key_version,
          cosigAlgId: lt.cosig_alg_id,
          cosigKeyVersion: lt.cosig_key_version,
        }
      : null,
  };
}

function parseAttestationSummary(d: Json): AttestationSummary {
  return {
    attestationId: d.attestation_id,
    attestationType: d.attestation_type,
    attester: d.attester,
    subject: d.subject,
    schemaId: d.schema_id,
    contentHash: d.content_hash,
    metadataHash: d.metadata_hash ?? null,
    anchorHeight: d.anchor_height,
    status: d.status,
  };
}

function parseValidator(d: Json): Validator {
  return {
    address: d.address,
    nodeId: d.node_id ?? "",
    consensusAlgId: d.consensus_alg_id,
    status: d.status,
    selfBond: parseVenom(d.self_bond ?? "0"),
    registeredHeight: d.registered_height ?? 0,
    peerIdHex: d.peer_id_hex ?? null,
  };
}

function parseValidatorDetail(d: Json): ValidatorDetail {
  return {
    ...parseValidator(d),
    consensusPkHex: d.consensus_pk_hex ?? "",
    tombstoned: Boolean(d.tombstoned),
  };
}

function parseAlgorithm(d: Json): AlgorithmEntry {
  return {
    algId: d.alg_id,
    specRef: d.spec_ref,
    pkSize: d.pk_size,
    sigSize: d.sig_size,
    lifecycle: d.lifecycle,
    sigClass: (d.sig_class ?? null) as SigClass | null,
  };
}

function parseDimension(d: Json): FeeMarketDimension {
  return {
    baseFee: d.base_fee,
    limit: d.limit,
    target: d.target,
    excess: d.excess,
    reserveFloor: d.reserve_floor,
    updateFraction: d.update_fraction,
  };
}

function parseFeeMarket(d: Json): FeeMarket {
  const p = d.fee_params;
  return {
    baseFee: d.base_fee,
    blockGasLimit: d.block_gas_limit,
    burnRateBps: d.burn_rate_bps,
    compute: parseDimension(d.compute),
    storage: parseDimension(d.storage),
    witness: parseDimension(d.witness),
    contention: parseDimension(d.contention),
    feeParams: {
      baseFee: p.base_fee,
      baseFeeDynamic: p.base_fee_dynamic,
      byteFee: p.byte_fee,
      execFeePerGas: p.exec_fee_per_gas,
      sigverifyFeeVA: p.sigverify_fee_v_a,
      sigverifyFeeVB: p.sigverify_fee_v_b,
      sigverifyFeeVC: p.sigverify_fee_v_c,
    },
  };
}

function parseProposal(d: Json): ProposalSummary {
  const v = d.vote_summary ?? {};
  return {
    proposalId: d.proposal_id,
    proposalType: d.proposal_type,
    proposer: d.proposer,
    votingDeadline: d.voting_deadline,
    executeAfter: d.execute_after,
    status: d.status,
    rationaleHash: d.rationale_hash,
    voteSummary: { yes: v.yes ?? 0, no: v.no ?? 0, total: v.total ?? 0 },
  };
}

function parseArchivalSummary(d: Json): ArchivalRecordSummary {
  return {
    epochNumber: d.epoch_number,
    epochRoot: d.epoch_root,
    signerAddresses: d.signer_addresses ?? [],
    slhSignaturesCount: d.slh_signatures_count ?? 0,
    timestampAnchorsCount: d.timestamp_anchors_count ?? 0,
    evidenceRecordVersion: d.evidence_record_version ?? 0,
  };
}

function parseArchivalRecord(d: Json): ArchivalRecord {
  return {
    epochNumber: d.epoch_number,
    epochRoot: d.epoch_root,
    signerAddresses: d.signer_addresses ?? [],
    slhSignatures: d.slh_signatures ?? [],
    timestampAnchors: (d.timestamp_anchors ?? []).map((a: Json) => ({
      kind: a.kind,
      externalHash: a.external_hash,
      postedAtHeight: a.posted_at_height,
    })),
    evidenceRecordVersion: d.evidence_record_version ?? 0,
  };
}

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** Standard base64 with padding; no dependency on Buffer or btoa. */
export function bytesToBase64(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += B64[b0 >> 2] + B64[((b0 & 3) << 4) | (b1 >> 4)];
    out += i + 1 < bytes.length ? B64[((b1 & 15) << 2) | (b2 >> 6)] : "=";
    out += i + 2 < bytes.length ? B64[b2 & 63] : "=";
  }
  return out;
}

function parseTransactionSummary(d: Json): TransactionSummary {
  return {
    txHash: d.tx_hash,
    blockHeight: d.block_height,
    txIndex: d.tx_index,
    sender: d.sender,
    msgType: d.msg_type,
    opType: d.op_type ?? null,
    status: d.status ?? "",
  };
}

function parsePage<T>(d: Json, parse: (item: Json) => T): Page<T> {
  const pagination = d.meta?.pagination ?? {};
  const index = d.meta?.index ?? {};
  return {
    items: (d.data as Json[]).map(parse),
    nextCursor: pagination.next_cursor ?? null,
    limit: pagination.limit ?? 0,
    firstHeight: index.first_height ?? 0,
    indexHeight: index.height ?? 0,
  };
}

function parseProofAnchor(d: Json): ProofAnchor {
  return {
    anchorId: d.anchor_id,
    claimer: d.claimer,
    claimType: d.claim_type,
    claimTypeName: d.claim_type_name ?? null,
    assetIdHash: d.asset_id_hash,
    proofHash: d.proof_hash,
    schemaId: d.schema_id ?? null,
    anchorHeight: d.anchor_height,
  };
}

function parseGovernanceParameters(d: Json): GovernanceParameters {
  return {
    height: d.height,
    rulesVersion: d.rules_version,
    blockGasLimit: d.block_gas_limit == null ? null : parseVenom(d.block_gas_limit),
    burnRateBps: d.burn_rate_bps ?? null,
    algorithms: ((d.algorithms ?? []) as Json[]).map(parseAlgorithm),
    hashes: d.hashes ?? [],
    slashingVerifiers: d.slashing_verifiers ?? [],
    pendingUpgrades: d.pending_upgrades ?? [],
    lastChangedBy: d.last_changed_by ?? {},
  };
}

/** Query string of a list request; `undefined` values are left out. */
function listQuery(page: PageOptions, filters: Record<string, string | number | undefined>): string {
  const parts: string[] = [];
  for (const [key, value] of Object.entries(filters)) {
    if (value !== undefined) parts.push(`${key}=${encodeURIComponent(String(value))}`);
  }
  if (page.limit !== undefined) {
    if (!Number.isInteger(page.limit) || page.limit < 1) {
      throw new Error(`limit must be a positive integer, got ${String(page.limit)}`);
    }
    parts.push(`limit=${page.limit}`);
  }
  if (page.cursor !== undefined) parts.push(`cursor=${encodeURIComponent(page.cursor)}`);
  return parts.length > 0 ? `?${parts.join("&")}` : "";
}

function assertUint(value: number, label: string, max = Number.MAX_SAFE_INTEGER): void {
  if (!Number.isInteger(value) || value < 0 || value > max) {
    throw new Error(`${label} must be an integer in [0, ${max}], got ${String(value)}`);
  }
}

// --- client --------------------------------------------------------------------

export class ViperClient {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly fetchFn: typeof fetch;

  constructor(options: ViperClientOptions) {
    // Not a regular expression: /\/+$/ takes quadratic time on a long run
    // of slashes that does not end the string.
    let end = options.baseUrl.length;
    while (end > 0 && options.baseUrl[end - 1] === "/") end -= 1;
    this.baseUrl = options.baseUrl.slice(0, end);
    this.timeoutMs = options.timeoutMs ?? 10_000;
    const f = options.fetch ?? globalThis.fetch;
    if (!f) {
      throw new Error("fetch is not available. Use Node.js 18+ or pass a fetch implementation.");
    }
    this.fetchFn = options.fetch ?? f.bind(globalThis);
    if (!/^https?:\/\//.test(this.baseUrl)) {
      throw new ViperError(`Refusing non-HTTP(S) base URL: ${this.baseUrl}`, undefined, "INVALID_URL_SCHEME");
    }
  }

  // -- chain ------------------------------------------------------------------

  /** Tip height, chain id, fork digest and sync state. */
  async getStatus(): Promise<ChainStatus> {
    return parseStatus(await this.get("/v1/status"));
  }

  /** The block at `height`. */
  async getBlock(height: number): Promise<Block> {
    assertUint(height, "height");
    return parseBlock(await this.get(`/v1/blocks/${height}`));
  }

  /** The block at the tip of the chain. */
  async getLatestBlock(): Promise<Block> {
    return this.getBlock((await this.getStatus()).height);
  }

  /** A transaction that is in a block, by its 32-byte hash. */
  async getTransaction(txHash: string): Promise<Transaction> {
    return parseTransaction(await this.get(`/v1/txs/${normalizeHex32(txHash, "txHash")}`));
  }

  /**
   * Submit a signed transaction: its canonical CBOR bytes, as produced by
   * `pqcd wallet` (the SDK does not sign, see the README).
   */
  async submitTx(txBytes: Uint8Array): Promise<SubmitTxResponse> {
    if (!(txBytes instanceof Uint8Array) || txBytes.length === 0) {
      throw new Error("txBytes must be a non-empty Uint8Array");
    }
    const d = data(
      await this.post("/v1/txs", { encoding: "cbor-base64", tx_bytes: bytesToBase64(txBytes) })
    );
    return {
      txHash: d.tx_hash,
      status: d.status ?? "",
      minFeeUsed: parseVenom(d.min_fee_used ?? "0"),
    };
  }

  // -- accounts and attestations ------------------------------------------------

  /**
   * Nonce, balance and keys of an account. An address the chain has never
   * seen answers 404 (`ViperError` with `statusCode === 404`).
   */
  async getAccount(address: string): Promise<Account> {
    return parseAccount(await this.get(`/v1/accounts/${normalizeHex32(address, "address")}`));
  }

  /** Attestations issued by an account (summaries; full record: `getAttestation`). */
  async getAccountAttestations(address: string): Promise<AttestationSummary[]> {
    const d = await this.get(`/v1/accounts/${normalizeHex32(address, "address")}/attestations`);
    return (data(d) as Json[]).map(parseAttestationSummary);
  }

  /**
   * One page of finalized transactions, latest first (`GET /v1/txs`).
   * `limit` is at most 100 (default 50); pass the `nextCursor` of a page as
   * `cursor` for the next one. A node whose list index is not built answers
   * 503 (`code === "LIST_INDEX_UNAVAILABLE"`).
   */
  async listTransactions(
    filter: TransactionFilter = {},
    page: PageOptions = {}
  ): Promise<Page<TransactionSummary>> {
    if (filter.height !== undefined) assertUint(filter.height, "height");
    if (filter.msgType !== undefined) assertUint(filter.msgType, "msgType", 0xffff);
    const query = listQuery(page, {
      sender: filter.sender === undefined ? undefined : normalizeHex32(filter.sender, "sender"),
      height: filter.height,
      msg_type: filter.msgType,
    });
    return parsePage(await this.get(`/v1/txs${query}`), parseTransactionSummary);
  }

  /** Every transaction `listTransactions` would page through, following the cursor. */
  async *iterTransactions(
    filter: TransactionFilter = {},
    limit?: number
  ): AsyncGenerator<TransactionSummary> {
    let cursor: string | undefined;
    do {
      const page = await this.listTransactions(filter, { limit, cursor });
      yield* page.items;
      cursor = page.nextCursor ?? undefined;
    } while (cursor !== undefined);
  }

  /**
   * One page of attestations, latest first (`GET /v1/attestations`). The
   * status filter is the status at the tip. Paging as in `listTransactions`.
   */
  async listAttestations(
    filter: AttestationFilter = {},
    page: PageOptions = {}
  ): Promise<Page<AttestationSummary>> {
    if (filter.attestationType !== undefined) {
      assertUint(filter.attestationType, "attestationType", 0xffff);
    }
    if (filter.status !== undefined && filter.status !== "active" && filter.status !== "revoked") {
      throw new Error(`status must be "active" or "revoked"`);
    }
    const query = listQuery(page, {
      attester:
        filter.attester === undefined ? undefined : normalizeHex32(filter.attester, "attester"),
      subject: filter.subject === undefined ? undefined : normalizeHex32(filter.subject, "subject"),
      attestation_type: filter.attestationType,
      status: filter.status,
    });
    return parsePage(await this.get(`/v1/attestations${query}`), parseAttestationSummary);
  }

  /** Every attestation `listAttestations` would page through. */
  async *iterAttestations(
    filter: AttestationFilter = {},
    limit?: number
  ): AsyncGenerator<AttestationSummary> {
    let cursor: string | undefined;
    do {
      const page = await this.listAttestations(filter, { limit, cursor });
      yield* page.items;
      cursor = page.nextCursor ?? undefined;
    } while (cursor !== undefined);
  }

  /** A proof anchor by id, the hash of its `proof_anchor` transaction (`GET /v1/anchors/{anchor_id}`). */
  async getProofAnchor(anchorId: string): Promise<ProofAnchor> {
    const id = normalizeHex32(anchorId, "anchorId");
    return parseProofAnchor(data(await this.get(`/v1/anchors/${id}`)));
  }

  /** What governance can change, as it is at the tip (`GET /v1/governance/parameters`). */
  async getGovernanceParameters(): Promise<GovernanceParameters> {
    return parseGovernanceParameters(data(await this.get("/v1/governance/parameters")));
  }

  /** An attestation by id. Long-lived ones carry `longTerm`. */
  async getAttestation(attestationId: string): Promise<Attestation> {
    const id = normalizeHex32(attestationId, "attestationId");
    return parseAttestation(data(await this.get(`/v1/attestations/${id}`)));
  }

  // -- validators and algorithms --------------------------------------------------

  async getValidators(): Promise<Validator[]> {
    return (data(await this.get("/v1/validators")) as Json[]).map(parseValidator);
  }

  async getValidator(address: string): Promise<ValidatorDetail> {
    const a = normalizeHex32(address, "address");
    return parseValidatorDetail(data(await this.get(`/v1/validators/${a}`)));
  }

  /** The algorithm registry. */
  async getAlgorithms(): Promise<AlgorithmEntry[]> {
    return (data(await this.get("/v1/algorithms")) as Json[]).map(parseAlgorithm);
  }

  async getAlgorithm(algId: number): Promise<AlgorithmEntry> {
    assertUint(algId, "algId", 0xffff);
    return parseAlgorithm(data(await this.get(`/v1/algorithms/${algId}`)));
  }

  // -- fees -----------------------------------------------------------------------

  async getFeeMarket(): Promise<FeeMarket> {
    return parseFeeMarket(await this.get("/v1/fee-market"));
  }

  /** A FeeCalculator on the node's current fee parameters (a snapshot). */
  async getFeeCalculator(): Promise<FeeCalculator> {
    return new FeeCalculator((await this.getFeeMarket()).feeParams);
  }

  // -- governance -----------------------------------------------------------------

  /** Pending governance proposals. */
  async getProposals(): Promise<ProposalSummary[]> {
    return (data(await this.get("/v1/governance/proposals")) as Json[]).map(parseProposal);
  }

  async getProposal(proposalId: string): Promise<ProposalSummary> {
    const id = normalizeHex32(proposalId, "proposalId");
    return parseProposal(data(await this.get(`/v1/governance/proposals/${id}`)));
  }

  async getProposalVotes(proposalId: string): Promise<ProposalVotes> {
    const id = normalizeHex32(proposalId, "proposalId");
    const d = data(await this.get(`/v1/governance/proposals/${id}/votes`));
    return {
      proposalId: d.proposal_id,
      votingDeadline: d.voting_deadline,
      status: d.status,
      votes: (d.votes ?? []).map((v: Json) => ({ voter: v.voter, vote: v.vote })),
    };
  }

  // -- archival overlay -------------------------------------------------------------

  /** Epoch records signed with SLH-DSA (empty until a signer registers). */
  async getArchivalRecords(): Promise<ArchivalRecordSummary[]> {
    const d = await this.get("/v1/archival/records");
    return ((d.records ?? []) as Json[]).map(parseArchivalSummary);
  }

  async getArchivalRecord(epoch: number): Promise<ArchivalRecord> {
    assertUint(epoch, "epoch");
    return parseArchivalRecord(await this.get(`/v1/archival/records/${epoch}`));
  }

  // -- HTTP -------------------------------------------------------------------------

  private get(path: string): Promise<Json> {
    return this.request(path, { method: "GET", headers: { Accept: "application/json" } });
  }

  private post(path: string, body: unknown): Promise<Json> {
    return this.request(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(body),
    });
  }

  private async request(path: string, init: RequestInit): Promise<Json> {
    const url = `${this.baseUrl}${path}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    let response: Response;
    let text: string;
    try {
      response = await this.fetchFn(url, { ...init, signal: controller.signal });
      text = await response.text();
    } catch (err) {
      throw new ViperError(`Network error reaching ${url}: ${String(err)}`, undefined, "NETWORK_ERROR");
    } finally {
      clearTimeout(timer);
    }

    if (!response.ok) {
      // The node answers errors as {"error": "text"} or
      // {"error": {"code": "...", "message": "..."}}.
      let code: string | undefined;
      let message = text.trim();
      try {
        const err = (JSON.parse(text) as { error?: unknown }).error;
        if (typeof err === "string") {
          message = err;
        } else if (err !== null && typeof err === "object") {
          const e = err as { code?: string; message?: string };
          code = e.code;
          message = e.message ?? message;
        }
      } catch {
        // non-JSON error body
      }
      throw new ViperError(`HTTP ${response.status} from ${url}: ${message}`, response.status, code);
    }
    try {
      return JSON.parse(text);
    } catch {
      throw new ViperError(`Non-JSON response from ${url}`, response.status, "PARSE_ERROR");
    }
  }
}
