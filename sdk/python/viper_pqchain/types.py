"""
Type definitions for the Viper PQ Chain SDK.

Every dataclass mirrors one response of the node's public REST API as served
by ``pqcd`` v0.4.0 (``docs/openapi.yaml``). Hashes, addresses and keys are
lowercase hex strings. Balances and fees the node returns as decimal strings
are parsed to ``int``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

#: Chain id of the public test network.
DEFAULT_CHAIN_ID: str = "viper-testnet-7"

#: Hex encoding of the UTF-8 bytes of :data:`DEFAULT_CHAIN_ID`.
DEFAULT_CHAIN_ID_HEX: str = "76697065722d746573746e65742d36"

#: Public API of the test network.
TESTNET_API_URL: str = "https://pqchain.agwswebconsulting.it"

# Hex-encoded 32-byte account address.
Address = str
# Hex-encoded 32-byte hash.
Hash = str


# ---------------------------------------------------------------------------
# Chain
# ---------------------------------------------------------------------------


@dataclass
class ChainStatus:
    """``GET /v1/status``."""

    node_id: str
    chain_id: str
    #: Signing-domain prefix of the chain, 4 bytes hex (``pqcd fork-digest``).
    fork_digest: str
    height: int
    tip_hash: Hash
    state_root: Hash
    syncing: bool
    base_fee: int
    epoch_number: int
    epoch_length_blocks: int


@dataclass
class Block:
    """``GET /v1/blocks/{height}``."""

    height: int
    block_hash: Hash
    prev_hash: Hash
    state_root: Hash
    tx_root: Hash
    proposer: Address
    #: Unix time in seconds.
    timestamp: int
    tx_count: int
    tx_hashes: list[Hash]
    bytes_used: int


@dataclass
class Transaction:
    """``GET /v1/txs/{hash}``."""

    tx_hash: Hash
    block_height: int
    sender: Address
    #: Operation name, e.g. ``"TokenTransfer"`` or ``"AttestationCreateLt"``.
    op_type: str
    nonce: int
    #: Fee paid, in venom.
    fee: int
    fee_tip: int
    #: Signature algorithm name, e.g. ``"MlDsa65"``.
    alg_id: str
    signature: str
    op_payload: str
    status: str


@dataclass
class SubmitTxResponse:
    """``POST /v1/txs``."""

    tx_hash: Hash
    status: str
    min_fee_used: int


# ---------------------------------------------------------------------------
# Accounts
# ---------------------------------------------------------------------------


@dataclass
class KeyEntry:
    """One key of an account (``key_list`` of ``GET /v1/accounts/{address}``)."""

    alg_id: int
    key_version: int
    valid_from_height: int
    #: ``"pending"``, ``"active"`` or ``"revoked"``.
    status: str
    #: Bit mask of the transaction types the key may sign.
    allowed_tx_types: int


@dataclass
class Account:
    """``GET /v1/accounts/{address}``."""

    address: Address
    nonce: int
    #: Balance in venom (test coins, no value).
    balance: int
    #: Number of keys on the account.
    keys: int
    #: The keys themselves. Empty against nodes older than v0.4.0.
    key_list: list[KeyEntry] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Attestations
# ---------------------------------------------------------------------------


@dataclass
class LongTermProfile:
    """Long-lived profile of an attestation (``attestation_create_lt``, ADR-074)."""

    #: Fingerprint of the attested document, 384 or 512 bits, hex.
    fingerprint: str
    #: ``"sha3-384"``, ``"sha-384"``, ``"sha3-512"`` or ``"sha-512"``.
    fingerprint_alg: str
    #: Algorithm and key version of the lattice signature (ML-DSA).
    sig_alg_id: int
    sig_key_version: int
    #: Algorithm and key version of the hash-based co-signature (SLH-DSA).
    cosig_alg_id: int
    cosig_key_version: int


@dataclass
class Attestation:
    """``GET /v1/attestations/{id}``."""

    attestation_id: Hash
    issuer: Address
    subject: Address
    schema_id: Hash
    payload_hash: Hash
    issued_at_height: int
    attestation_type: int
    revoked_at_height: Optional[int] = None
    #: Present only on long-lived attestations.
    long_term: Optional[LongTermProfile] = None


@dataclass
class AttestationSummary:
    """Item of ``GET /v1/accounts/{address}/attestations``."""

    attestation_id: Hash
    attestation_type: int
    attester: Address
    subject: Address
    schema_id: Hash
    content_hash: Hash
    #: Height of the block that holds the attestation.
    anchor_height: int
    #: ``"active"`` or ``"revoked"``.
    status: str
    metadata_hash: Optional[Hash] = None


# ---------------------------------------------------------------------------
# Validators and algorithms
# ---------------------------------------------------------------------------


@dataclass
class Validator:
    """Item of ``GET /v1/validators``."""

    address: Address
    node_id: str
    consensus_alg_id: int
    status: str
    self_bond: int
    registered_height: int
    peer_id_hex: Optional[str] = None


@dataclass
class ValidatorDetail(Validator):
    """``GET /v1/validators/{address}``."""

    consensus_pk_hex: str = ""
    tombstoned: bool = False


@dataclass
class AlgorithmEntry:
    """Entry of the algorithm registry (``GET /v1/algorithms``)."""

    alg_id: int
    spec_ref: str
    pk_size: int
    sig_size: int
    lifecycle: str
    #: ``"reduced"``, ``"standard"`` or ``"premium"``; ``None`` for KEMs.
    sig_class: Optional[str] = None


# ---------------------------------------------------------------------------
# Fees
# ---------------------------------------------------------------------------


@dataclass
class FeeMarketDimension:
    base_fee: int
    limit: int
    target: int
    excess: int
    reserve_floor: int
    update_fraction: int


@dataclass
class FeeParams:
    """Parameters of the minimum-fee formula (``fee_params`` of ``/v1/fee-market``)."""

    base_fee: int
    base_fee_dynamic: int
    byte_fee: int
    exec_fee_per_gas: int
    #: Signature verification fee per class: reduced, standard, premium.
    sigverify_fee_v_a: int
    sigverify_fee_v_b: int
    sigverify_fee_v_c: int


@dataclass
class FeeMarket:
    """``GET /v1/fee-market``."""

    base_fee: int
    block_gas_limit: int
    burn_rate_bps: int
    compute: FeeMarketDimension
    storage: FeeMarketDimension
    witness: FeeMarketDimension
    contention: FeeMarketDimension
    fee_params: FeeParams


@dataclass
class FeeBreakdown:
    base: int
    bytes: int
    sigverify: int
    exec: int


@dataclass
class FeeEstimate:
    #: Minimum fee in venom.
    total: int
    breakdown: FeeBreakdown


# ---------------------------------------------------------------------------
# Governance
# ---------------------------------------------------------------------------


@dataclass
class VoteSummary:
    yes: int
    no: int
    total: int


@dataclass
class ProposalSummary:
    """Item of ``GET /v1/governance/proposals`` and body of
    ``GET /v1/governance/proposals/{id}``."""

    proposal_id: Hash
    proposal_type: str
    proposer: Address
    voting_deadline: int
    execute_after: int
    status: str
    rationale_hash: Hash
    vote_summary: VoteSummary


@dataclass
class VoteRecord:
    voter: Address
    vote: str


@dataclass
class ProposalVotes:
    """``GET /v1/governance/proposals/{id}/votes``."""

    proposal_id: Hash
    voting_deadline: int
    status: str
    votes: list[VoteRecord]


# ---------------------------------------------------------------------------
# Archival overlay
# ---------------------------------------------------------------------------


@dataclass
class ArchivalRecordSummary:
    """Item of ``GET /v1/archival/records``."""

    epoch_number: int
    epoch_root: Hash
    signer_addresses: list[Address]
    slh_signatures_count: int
    timestamp_anchors_count: int
    evidence_record_version: int


@dataclass
class TimestampAnchor:
    kind: int
    external_hash: str
    posted_at_height: int


@dataclass
class ArchivalRecord:
    """``GET /v1/archival/records/{epoch}``."""

    epoch_number: int
    epoch_root: Hash
    signer_addresses: list[Address]
    slh_signatures: list[str]
    timestamp_anchors: list[TimestampAnchor]
    evidence_record_version: int


# ---------------------------------------------------------------------------
# Error
# ---------------------------------------------------------------------------


class ViperError(Exception):
    """Raised when the node API returns an error or is unreachable."""

    def __init__(
        self,
        message: str,
        status_code: Optional[int] = None,
        code: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
