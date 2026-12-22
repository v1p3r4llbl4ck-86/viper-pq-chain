"""Offline signing files (ADR-104, ``specs/offline-signing.md``).

``viper-unsigned-tx/1`` is what ``pqcd wallet prepare`` writes on a machine
that reaches the network; ``viper-signed-tx/1`` is what
``pqcd wallet sign-offline`` writes on the machine that holds the key. This
module reads, checks, writes and signs both, with the checks of section 4 of
the spec: the transaction is rebuilt from the decoded fields and the file is
refused when the rebuilt bytes, their SHA3-256 or the signing preimage
differ from the ones in the file, so an edited summary cannot make the key
sign other bytes. The JSON written is byte for byte the one ``pqcd`` writes
(``serde_json`` pretty form, a final newline).

Files are handled as plain ``dict`` objects, as ``json.loads`` gives them.
"""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Union

from .attest import MSG_TYPE_ATTESTATION_CREATE, encode_short_attestation_payload
from .sign import (
    ALG_ML_DSA_65,
    KNOWN_ALG_IDS,
    MSG_TYPE_TOKEN_TRANSFER,
    Signer,
    UnsignedTx,
    decode_transaction,
    encode_transaction,
    sign_transaction,
    signing_preimage,
    transaction_hash,
)
from .tx import encode_token_transfer_payload

#: Format tag of an unsigned transaction file.
UNSIGNED_TX_FORMAT = "viper-unsigned-tx/1"
#: Format tag of a signed transaction file.
SIGNED_TX_FORMAT = "viper-signed-tx/1"
_SUBMIT_ENCODING = "cbor-base64"
_U64_MAX = (1 << 64) - 1
_U128_MAX = (1 << 128) - 1

_UNSIGNED_KEYS = ("format", "chain_id", "fork_digest", "fields", "unsigned_tx_cbor", "signing_preimage", "sha3_256")
_FIELD_KEYS = ("sender", "nonce", "fee", "fee_tip", "gas_limit", "sig_alg_id", "sig_key_version", "body")
_TRANSFER_KEYS = ("kind", "recipient", "amount")
_ATTEST_KEYS = ("kind", "subject", "attestation_type", "content_hash", "schema_id")
_ATTEST_OPTIONAL = ("metadata_hash", "expires_at_height")
_SIGNED_KEYS = ("format", "chain_id", "tx_hash", "encoding", "tx_bytes")

FileLike = Union[str, bytes, Mapping[str, Any]]


def _object(value: Any, what: str, required, optional=()) -> Dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{what} must be a JSON object")
    for key in value:
        if key not in required and key not in optional:
            raise ValueError(f"{what}: unknown field `{key}`")
    for key in required:
        if key not in value:
            raise ValueError(f"{what}: missing field `{key}`")
    return dict(value)


def _str(o: Mapping[str, Any], key: str) -> str:
    v = o[key]
    if not isinstance(v, str):
        raise ValueError(f"{key} must be a string")
    return v


def _int(o: Mapping[str, Any], key: str, maximum: int) -> int:
    v = o[key]
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= maximum:
        raise ValueError(f"{key} must be an integer from 0 to {maximum}")
    return v


def _hex(value: str, what: str) -> bytes:
    """``hex::decode``: even length, hex digits, no ``0x``."""
    if len(value) % 2 or any(c not in "0123456789abcdefABCDEF" for c in value):
        raise ValueError(f"{what} is not hex")
    return bytes.fromhex(value)


def _hex32(value: str, what: str) -> bytes:
    b = _hex(value, what)
    if len(b) != 32:
        raise ValueError(f"{what} must be 32 bytes, it has {len(b)}")
    return b


def _fork_digest(value: str) -> bytes:
    v = value.strip()
    v = v[2:] if v.startswith("0x") else v
    try:
        b = _hex(v, "fork_digest")
    except ValueError:
        b = b""
    if len(b) != 4:
        raise ValueError("fork_digest must be 4 bytes in hex")
    return b


def _load(file: FileLike) -> Any:
    if isinstance(file, (str, bytes)):
        return json.loads(file)
    return file


def _read_fields(value: Any) -> Dict[str, Any]:
    o = _object(value, "fields", _FIELD_KEYS)
    body = o["body"]
    if not isinstance(body, Mapping):
        raise ValueError("body must be a JSON object")
    if body.get("kind") == "transfer":
        b = _object(body, "body", _TRANSFER_KEYS)
        out_body: Dict[str, Any] = {"kind": "transfer", "recipient": _str(b, "recipient"), "amount": _str(b, "amount")}
    elif body.get("kind") == "attest":
        b = _object(body, "body", _ATTEST_KEYS, _ATTEST_OPTIONAL)
        out_body = {
            "kind": "attest",
            "subject": _str(b, "subject"),
            "attestation_type": _int(b, "attestation_type", 0xFFFF),
            "content_hash": _str(b, "content_hash"),
            "schema_id": _str(b, "schema_id"),
        }
        if b.get("metadata_hash") is not None:
            out_body["metadata_hash"] = _str(b, "metadata_hash")
        if b.get("expires_at_height") is not None:
            out_body["expires_at_height"] = _int(b, "expires_at_height", _U64_MAX)
    else:
        raise ValueError("body.kind must be `transfer` or `attest`")
    return {
        "sender": _str(o, "sender"),
        "nonce": _int(o, "nonce", _U64_MAX),
        "fee": _int(o, "fee", _U64_MAX),
        "fee_tip": _int(o, "fee_tip", _U64_MAX),
        "gas_limit": _int(o, "gas_limit", _U64_MAX),
        "sig_alg_id": _int(o, "sig_alg_id", 0xFFFF),
        "sig_key_version": _int(o, "sig_key_version", 0xFFFFFFFF),
        "body": out_body,
    }


def parse_unsigned_tx_file(file: FileLike) -> Dict[str, Any]:
    """Read a ``viper-unsigned-tx/1`` file (its JSON text or the parsed object); unknown keys are refused."""
    o = _object(_load(file), "unsigned transaction file", _UNSIGNED_KEYS)
    out = {key: _str(o, key) for key in _UNSIGNED_KEYS if key != "fields"}
    out["fields"] = _read_fields(o["fields"])
    return {key: out[key] for key in _UNSIGNED_KEYS}


def parse_signed_tx_file(file: FileLike) -> Dict[str, Any]:
    """Read a ``viper-signed-tx/1`` file; unknown keys are refused."""
    o = _object(_load(file), "signed transaction file", _SIGNED_KEYS)
    return {key: _str(o, key) for key in _SIGNED_KEYS}


def build_offline_transaction(chain_id: str, fields: Mapping[str, Any]) -> UnsignedTx:
    """The transaction ``fields`` describe on ``chain_id``, unsigned (``offline_tx::build_transaction``)."""
    sender = _hex32(fields["sender"], "sender")
    if fields["sig_alg_id"] not in KNOWN_ALG_IDS:
        raise ValueError(f"unknown sig_alg_id 0x{fields['sig_alg_id']:04x}")
    body = fields["body"]
    if body["kind"] == "transfer":
        recipient = _hex32(body["recipient"], "recipient")
        # Rust's `u128::from_str`: decimal digits, an optional leading `+`.
        if not re.fullmatch(r"\+?[0-9]+", body["amount"]) or int(body["amount"]) > _U128_MAX:
            raise ValueError("amount must be a decimal integer (venom)")
        amount = int(body["amount"])
        if recipient == sender:
            raise ValueError("the recipient is the sender: the chain refuses a transfer to oneself")
        if amount == 0:
            raise ValueError("the amount must be greater than zero")
        msg_type, payload = MSG_TYPE_TOKEN_TRANSFER, encode_token_transfer_payload(recipient, amount)
    elif body["kind"] == "attest":
        metadata = body.get("metadata_hash")
        msg_type = MSG_TYPE_ATTESTATION_CREATE
        payload = encode_short_attestation_payload(
            subject=_hex32(body["subject"], "subject"),
            attestation_type=body["attestation_type"],
            content_hash=_hex32(body["content_hash"], "content_hash"),
            schema_id=_hex32(body["schema_id"], "schema_id"),
            metadata_hash=None if metadata is None else _hex32(metadata, "metadata_hash"),
            expires_at_height=body.get("expires_at_height"),
            accept_256_bit_hash=True,
        )
    else:
        raise ValueError("body.kind must be `transfer` or `attest`")
    return UnsignedTx(
        chain_id=chain_id,
        msg_type=msg_type,
        sender=sender,
        nonce=fields["nonce"],
        fee=fields["fee"],
        fee_tip=fields["fee_tip"],
        gas_limit=fields["gas_limit"],
        payload=payload,
        sig_alg_id=fields["sig_alg_id"],
        sig_key_version=fields["sig_key_version"],
    )


def prepare_unsigned_tx_file(chain_id: str, fork_digest: Union[bytes, str], fields: Mapping[str, Any]) -> Dict[str, Any]:
    """The unsigned file for ``fields`` on ``chain_id`` under ``fork_digest`` (``offline_tx::prepare``).

    What ``pqcd wallet prepare`` writes, for a key held by
    ``pqcd wallet sign-offline`` or any signer that reads this format.
    """
    digest = _fork_digest(fork_digest) if isinstance(fork_digest, str) else bytes(fork_digest)
    if len(digest) != 4:
        raise ValueError("fork_digest must be 4 bytes")
    fields = _read_fields(copy.deepcopy(dict(fields)))
    tx = build_offline_transaction(chain_id, fields)
    cbor = encode_transaction(tx)
    return {
        "format": UNSIGNED_TX_FORMAT,
        "chain_id": chain_id,
        "fork_digest": digest.hex(),
        "fields": fields,
        "unsigned_tx_cbor": cbor.hex(),
        "signing_preimage": signing_preimage(digest, tx).hex(),
        "sha3_256": hashlib.sha3_256(cbor).hexdigest(),
    }


@dataclass
class CheckedUnsigned:
    """An unsigned file that passed every check of :func:`check_unsigned_tx_file`."""

    tx: UnsignedTx
    cbor: bytes
    fork_digest: bytes
    preimage: bytes


def _hex_equals(given: str, expected: bytes) -> bool:
    try:
        return hmac.compare_digest(_hex(given, "value"), expected)
    except ValueError:
        return False


def check_unsigned_tx_file(file: FileLike, *, expected_chain_id: Optional[str] = None) -> CheckedUnsigned:
    """Check an unsigned file before anything is shown or signed (spec section 4, steps 1 and 2).

    With ``expected_chain_id`` a file for another chain is refused as well.
    """
    f = parse_unsigned_tx_file(file)
    if f["format"] != UNSIGNED_TX_FORMAT:
        raise ValueError(
            f"not an unsigned transaction file: format is {json.dumps(f['format'])}, expected \"{UNSIGNED_TX_FORMAT}\""
        )
    if expected_chain_id is not None and f["chain_id"] != expected_chain_id:
        raise ValueError(f"refused: the file is for chain {f['chain_id']}, expected {expected_chain_id}")
    digest = _fork_digest(f["fork_digest"])
    tx = build_offline_transaction(f["chain_id"], f["fields"])
    cbor = encode_transaction(tx)
    try:
        given = _hex(f["unsigned_tx_cbor"], "unsigned_tx_cbor")
    except ValueError:
        raise ValueError("unsigned_tx_cbor is not hex") from None
    if given != cbor:
        raise ValueError(
            "refused: the transaction bytes in the file do not match its fields. "
            "The file was changed after `prepare`; prepare it again"
        )
    if not _hex_equals(f["sha3_256"], hashlib.sha3_256(cbor).digest()):
        raise ValueError("refused: the SHA3-256 digest in the file does not match the transaction bytes")
    preimage = signing_preimage(digest, tx)
    if not _hex_equals(f["signing_preimage"], preimage):
        raise ValueError("refused: the signing preimage in the file does not match the transaction")
    return CheckedUnsigned(tx=tx, cbor=cbor, fork_digest=digest, preimage=preimage)


def sign_unsigned_tx_file(file: FileLike, signer: Signer, *, expected_chain_id: Optional[str] = None) -> Dict[str, Any]:
    """Sign a ``viper-unsigned-tx/1`` file (``offline_tx::sign``) and return the ``viper-signed-tx/1`` file.

    Checks the file, refuses a signer that is not the sender or a file
    naming another key than ML-DSA-65, signs, and checks that the signed
    transaction covers exactly the preimage of the file. Show the user
    :func:`unsigned_tx_summary` and ask before calling this.
    """
    f = parse_unsigned_tx_file(file)
    checked = check_unsigned_tx_file(f, expected_chain_id=expected_chain_id)
    if not hmac.compare_digest(signer.address, checked.tx.sender):
        raise ValueError(
            f"refused: this keystore is {signer.address_hex}, the transaction is from {f['fields']['sender']}"
        )
    fields = f["fields"]
    if fields["sig_alg_id"] != ALG_ML_DSA_65:
        raise ValueError(
            f"refused: this keystore signs with key 0x{ALG_ML_DSA_65:04x} version {fields['sig_key_version']}, "
            f"the file names 0x{fields['sig_alg_id']:04x} version {fields['sig_key_version']}; "
            "prepare the transaction again with the right key"
        )
    signed = sign_transaction(signer, checked.fork_digest, checked.tx)
    back = decode_transaction(signed.tx_bytes)
    if signing_preimage(checked.fork_digest, back) != checked.preimage:
        raise ValueError("refused: the signed transaction does not cover the preimage of the file")
    return {
        "format": SIGNED_TX_FORMAT,
        "chain_id": f["chain_id"],
        "tx_hash": signed.tx_hash,
        "encoding": _SUBMIT_ENCODING,
        "tx_bytes": base64.b64encode(signed.tx_bytes).decode(),
    }


def signed_tx_file_bytes(file: FileLike) -> bytes:
    """The signed transaction of a ``viper-signed-tx/1`` file (``offline_tx::signed_bytes``).

    Checks that it is one, that the bytes are a signed transaction for the
    file's chain and that the hash is the one recorded. Pass the result to
    ``ViperClient.submit_tx``.
    """
    f = parse_signed_tx_file(file)
    if f["format"] != SIGNED_TX_FORMAT:
        raise ValueError(
            f"not a signed transaction file: format is {json.dumps(f['format'])}, expected \"{SIGNED_TX_FORMAT}\""
        )
    if f["encoding"] != _SUBMIT_ENCODING:
        raise ValueError(f"unsupported encoding {json.dumps(f['encoding'])}")
    try:
        data = base64.b64decode(f["tx_bytes"], validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("tx_bytes is not base64") from None
    try:
        tx = decode_transaction(data)
    except ValueError as e:
        raise ValueError(f"tx_bytes is not a transaction: {e}") from None
    if not tx.signature:
        raise ValueError("the transaction in the file is not signed")
    if tx.chain_id != f["chain_id"]:
        raise ValueError("the transaction is for another chain than the file says")
    if transaction_hash(data) != f["tx_hash"]:
        raise ValueError("tx_hash does not match the transaction bytes")
    return data


def _ordered(file: Mapping[str, Any]) -> Dict[str, Any]:
    f = parse_unsigned_tx_file(file)
    body = f["fields"]["body"]
    keys = _TRANSFER_KEYS if body["kind"] == "transfer" else _ATTEST_KEYS + _ATTEST_OPTIONAL
    f["fields"]["body"] = {k: body[k] for k in keys if k in body}
    f["fields"] = {k: f["fields"][k] for k in _FIELD_KEYS}
    return f


def unsigned_tx_file_json(file: Mapping[str, Any]) -> str:
    """The text of an unsigned file, as ``pqcd wallet prepare`` writes it."""
    return json.dumps(_ordered(file), indent=2, ensure_ascii=False) + "\n"


def signed_tx_file_json(file: Mapping[str, Any]) -> str:
    """The text of a signed file, as ``pqcd wallet sign-offline`` writes it."""
    f = parse_signed_tx_file(file)
    return json.dumps(f, indent=2, ensure_ascii=False) + "\n"


def unsigned_tx_summary(file: FileLike) -> str:
    """What the signer is shown before it is asked to confirm.

    Call it on a file that passed :func:`check_unsigned_tx_file`, so that
    what is shown is what is signed.
    """
    f = parse_unsigned_tx_file(file)
    fields, b = f["fields"], f["fields"]["body"]
    lines = [("chain id:", f["chain_id"]), ("fork digest:", f["fork_digest"]), ("sender:", fields["sender"])]
    if b["kind"] == "transfer":
        lines += [
            ("kind:", "transfer (token_transfer, 0x0003)"),
            ("recipient:", b["recipient"]),
            ("amount:", f"{b['amount']} venom"),
        ]
    else:
        lines += [
            ("kind:", "attest, short profile (attestation_create, 0x0100)"),
            ("subject:", b["subject"]),
            ("type:", f"0x{b['attestation_type']:04x}"),
            ("content hash:", f"{b['content_hash']} (SHA3-256)"),
            ("schema id:", b["schema_id"]),
        ]
        if "metadata_hash" in b:
            lines.append(("metadata hash:", b["metadata_hash"]))
        if "expires_at_height" in b:
            lines.append(("expires at:", f"height {b['expires_at_height']}"))
    lines.append(("fee:", f"{fields['fee']} venom"))
    if fields["fee_tip"]:
        lines.append(("fee tip:", f"{fields['fee_tip']} venom"))
    lines += [
        ("nonce:", str(fields["nonce"])),
        ("signing key:", f"0x{fields['sig_alg_id']:04x}, key version {fields['sig_key_version']}"),
        ("sha3-256:", f["sha3_256"]),
    ]
    return "".join(f"  {k:<17} {v}\n" for k, v in lines)
