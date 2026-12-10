"""
Type definitions for the Viper PQ Chain SDK.

Every dataclass mirrors one response of the node's public REST API as served
by ``pqcd`` v0.4.0 (``docs/openapi.yaml``). Hashes, addresses and keys are
lowercase hex strings. Balances and fees the node returns as decimal strings
are parsed to ``int``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Generic, Optional, TypeVar

T = TypeVar("T")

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
class TransactionSummary:
    """Item of ``GET /v1/txs``: names a transaction; the rest is
    :meth:`ViperClient.get_transaction`."""

    tx_hash: Hash
    block_height: int
    #: Position of the transaction in its block.
    tx_index: int
    sender: Address
    #: Message type number, e.g. ``0x0103``.
    msg_type: int
    #: Operation name, e.g. ``"AttestationCreateLt"``; ``None`` for a type
    #: this node does not know.
    op_type: Optional[str]
    status: str


@dataclass
class Page(Generic[T]):
    """One page of a list (``GET /v1/txs``, ``GET /v1/attestations``).

    A page of a filtered list can hold fewer items than asked, or none, and
    still have a next page: the list ends where ``next_cursor`` is ``None``.
    """

    items: list[T]
    #: Pass it as ``cursor`` to get the next page; ``None`` at the end.
    next_cursor: Optional[str]
    #: Page size the node applied (at most 100).
    limit: int
    #: First height the node's list index covers (above 1 on a node that
    #: does not hold the first blocks).
    first_height: int
    #: Height the list was drawn at.
    index_height: int


@dataclass
class ProofAnchor:
    """``GET /v1/anchors/{anchor_id}``."""

    anchor_id: Hash
    claimer: Address
    claim_type: int
    claim_type_name: Optional[str]
    asset_id_hash: Hash
    proof_hash: Hash
    schema_id: Optional[Hash]
    anchor_height: int


@dataclass
class GovernanceParameters:
    """``GET /v1/governance/parameters``: what governance can change, at the
    tip."""

    height: int
    rules_version: int
    algorithms: list[AlgorithmEntry]
    #: Hash registry entries, as the node gives them.
    hashes: list[dict[str, Any]]
    slashing_verifiers: list[dict[str, Any]]
    pending_upgrades: list[dict[str, Any]]
    #: ``"algorithm:<alg_id>"`` → id of the proposal that last changed it.
    last_changed_by: dict[str, str]
    #: ``None`` on a node that hides token state.
    block_gas_limit: Optional[int] = None
    burn_rate_bps: Optional[int] = None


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
