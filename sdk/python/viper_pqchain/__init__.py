"""
viper-pqchain — Python SDK for Viper PQ Chain.

Read client for the node's REST API, a minimum-fee estimate and the
``token_transfer`` payload encoder. No dependencies outside the standard
library.

Quick start::

    from viper_pqchain import ViperClient, TESTNET_API_URL

    client = ViperClient(TESTNET_API_URL)
    status = client.get_status()
    print(status.chain_id, status.height)

    block = client.get_latest_block()
    for tx_hash in block.tx_hashes:
        tx = client.get_transaction(tx_hash)
        print(tx.op_type, tx.fee)

The SDK does not sign. Transactions are built, signed (ML-DSA, SLH-DSA) and
sent by ``pqcd wallet``; ``ViperClient.submit_tx`` forwards bytes that are
already signed.
"""

from .client import SDK_VERSION, ViperClient
from .fee import FeeCalculator
from .tx import encode_token_transfer_payload
from .types import (
    DEFAULT_CHAIN_ID,
    DEFAULT_CHAIN_ID_HEX,
    TESTNET_API_URL,
    Account,
    AlgorithmEntry,
    ArchivalRecord,
    ArchivalRecordSummary,
    Attestation,
    AttestationSummary,
    Block,
    ChainStatus,
    FeeBreakdown,
    FeeEstimate,
    FeeMarket,
    FeeMarketDimension,
    FeeParams,
    KeyEntry,
    LongTermProfile,
    ProposalSummary,
    ProposalVotes,
    SubmitTxResponse,
    TimestampAnchor,
    Transaction,
    Validator,
    ValidatorDetail,
    ViperError,
    VoteRecord,
    VoteSummary,
)
from .utils import assert_valid_address, assert_valid_hash, normalize_hex32

__version__ = SDK_VERSION

__all__ = [
    "ViperClient",
    "FeeCalculator",
    "encode_token_transfer_payload",
    "DEFAULT_CHAIN_ID",
    "DEFAULT_CHAIN_ID_HEX",
    "TESTNET_API_URL",
    "SDK_VERSION",
    "Account",
    "AlgorithmEntry",
    "ArchivalRecord",
    "ArchivalRecordSummary",
    "Attestation",
    "AttestationSummary",
    "Block",
    "ChainStatus",
    "FeeBreakdown",
    "FeeEstimate",
    "FeeMarket",
    "FeeMarketDimension",
    "FeeParams",
    "KeyEntry",
    "LongTermProfile",
    "ProposalSummary",
    "ProposalVotes",
    "SubmitTxResponse",
    "TimestampAnchor",
    "Transaction",
    "Validator",
    "ValidatorDetail",
    "ViperError",
    "VoteRecord",
    "VoteSummary",
    "assert_valid_address",
    "assert_valid_hash",
    "normalize_hex32",
]
