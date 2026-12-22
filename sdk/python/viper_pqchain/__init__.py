"""
viper-pqchain — Python SDK for Viper PQ Chain.

Read client for the node's REST API, a minimum-fee estimate, the payload
encoders (transfer, attestations, ``key_add``) and signing (ADR-105):
ML-DSA-65 keys from a seed or a ``pqcd`` keystore, transactions signed byte
for byte as ``pqcd wallet`` signs them, and the offline files of ADR-104
(``viper-unsigned-tx/1``, ``viper-signed-tx/1``). No dependencies outside the
standard library; keys and signatures need the optional extra,
``pip install "viper-pqchain[sign]"``.

Quick start::

    from viper_pqchain import ViperClient, TESTNET_API_URL

    client = ViperClient(TESTNET_API_URL)
    status = client.get_status()
    print(status.chain_id, status.height)

    block = client.get_latest_block()
    for tx_hash in block.tx_hashes:
        tx = client.get_transaction(tx_hash)
        print(tx.op_type, tx.fee)

Sign and send a transfer (needs the ``[sign]`` extra)::

    from viper_pqchain import Signer, sign_transaction, transfer_tx

    signer = Signer.from_keystore(open("wallet.json").read(), passphrase)
    tx = transfer_tx(chain_id=status.chain_id, sender=signer.address,
                     recipient=recipient, amount=1000, nonce=account.nonce, fee=fee)
    signed = sign_transaction(signer, status.fork_digest, tx)
    client.submit_tx(signed.tx_bytes)
    signer.destroy()
"""

from .attest import (
    COSIG_ALG_SLH_DSA_SHAKE_192S,
    MAX_LINKS,
    DEFAULT_FINGERPRINT_ALG,
    FINGERPRINT_ALGS,
    MSG_TYPE_ATTESTATION_CREATE,
    MSG_TYPE_ATTESTATION_CREATE_LT,
    attestation_cosig_preimage,
    encode_attestation_payload,
    encode_short_attestation_payload,
    fingerprint,
    fingerprint_file,
)
from .client import SDK_VERSION, ViperClient
from . import imprint
from .fee import FeeCalculator
from .tx import encode_token_transfer_payload
from .sign import (
    ALG_ML_DSA_65,
    ALLOWED_TX_ATTESTATION,
    FEE_MARGIN_PERCENT,
    GAS_LIMIT,
    KNOWN_ALG_IDS,
    ML_DSA_65_SIGNATURE_LEN,
    MSG_TYPE_KEY_ADD,
    MSG_TYPE_TOKEN_TRANSFER,
    DecodedTx,
    SignedTx,
    Signer,
    UnsignedTx,
    co_signing_key_add_tx,
    decode_transaction,
    derive_address,
    encode_key_add_payload,
    encode_transaction,
    long_term_attestation_tx,
    shake256_32,
    short_attestation_tx,
    sign_transaction,
    signature_envelope,
    signed_size,
    signing_preimage,
    suggested_fee,
    tagged_hash,
    transaction_hash,
    transfer_tx,
    verify_ml_dsa_65,
    verify_transaction,
)
from .offline import (
    SIGNED_TX_FORMAT,
    UNSIGNED_TX_FORMAT,
    CheckedUnsigned,
    build_offline_transaction,
    check_unsigned_tx_file,
    parse_signed_tx_file,
    parse_unsigned_tx_file,
    prepare_unsigned_tx_file,
    sign_unsigned_tx_file,
    signed_tx_file_bytes,
    signed_tx_file_json,
    unsigned_tx_file_json,
    unsigned_tx_summary,
)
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
    GovernanceParameters,
    KeyEntry,
    LongTermProfile,
    Page,
    ProofAnchor,
    ProposalSummary,
    ProposalVotes,
    SubmitTxResponse,
    TimestampAnchor,
    Transaction,
    TransactionSummary,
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
    "imprint",
    "FeeCalculator",
    "encode_token_transfer_payload",
    "ALG_ML_DSA_65",
    "ALLOWED_TX_ATTESTATION",
    "GAS_LIMIT",
    "KNOWN_ALG_IDS",
    "ML_DSA_65_SIGNATURE_LEN",
    "MSG_TYPE_KEY_ADD",
    "MSG_TYPE_TOKEN_TRANSFER",
    "DecodedTx",
    "SignedTx",
    "Signer",
    "UnsignedTx",
    "co_signing_key_add_tx",
    "decode_transaction",
    "derive_address",
    "encode_key_add_payload",
    "encode_transaction",
    "long_term_attestation_tx",
    "shake256_32",
    "short_attestation_tx",
    "sign_transaction",
    "signature_envelope",
    "signed_size",
    "signing_preimage",
    "suggested_fee",
    "FEE_MARGIN_PERCENT",
    "tagged_hash",
    "transaction_hash",
    "transfer_tx",
    "verify_ml_dsa_65",
    "verify_transaction",
    "SIGNED_TX_FORMAT",
    "UNSIGNED_TX_FORMAT",
    "CheckedUnsigned",
    "build_offline_transaction",
    "check_unsigned_tx_file",
    "parse_signed_tx_file",
    "parse_unsigned_tx_file",
    "prepare_unsigned_tx_file",
    "sign_unsigned_tx_file",
    "signed_tx_file_bytes",
    "signed_tx_file_json",
    "unsigned_tx_file_json",
    "unsigned_tx_summary",
    "encode_attestation_payload",
    "encode_short_attestation_payload",
    "attestation_cosig_preimage",
    "fingerprint",
    "fingerprint_file",
    "FINGERPRINT_ALGS",
    "DEFAULT_FINGERPRINT_ALG",
    "COSIG_ALG_SLH_DSA_SHAKE_192S",
    "MAX_LINKS",
    "MSG_TYPE_ATTESTATION_CREATE",
    "MSG_TYPE_ATTESTATION_CREATE_LT",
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
    "GovernanceParameters",
    "KeyEntry",
    "LongTermProfile",
    "Page",
    "ProofAnchor",
    "ProposalSummary",
    "ProposalVotes",
    "SubmitTxResponse",
    "TimestampAnchor",
    "Transaction",
    "TransactionSummary",
    "Validator",
    "ValidatorDetail",
    "ViperError",
    "VoteRecord",
    "VoteSummary",
    "assert_valid_address",
    "assert_valid_hash",
    "normalize_hex32",
]
