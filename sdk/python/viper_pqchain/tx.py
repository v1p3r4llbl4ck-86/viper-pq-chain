"""
Payload encoders for Viper PQ Chain transactions.

The SDK does not sign: ML-DSA and SLH-DSA signing is done by ``pqcd wallet``
(see ``docs/wallet-quickstart.md``), which also builds and submits the
transaction. This module holds the encoders that are useful on their own,
for example to check a payload read back from ``GET /v1/txs/{hash}``.

The payload of a ``token_transfer`` is the CBOR map
``{1: recipient (bstr, 32 bytes), 2: amount}``. The amount is a CBOR unsigned
integer up to ``u64::MAX`` and a 16-byte big-endian byte string above it,
matching ``expect_u128`` in ``crates/pqc-state/src/apply/transfer.rs``.
"""

from __future__ import annotations

from typing import Union

_U64_MAX = (1 << 64) - 1
_U128_MAX = (1 << 128) - 1


def _encode_unsigned_head(major_type: int, value: int) -> bytes:
    """Emit a CBOR (major_type, argument) head per RFC 8949 §3, shortest form."""
    if value < 0:
        raise ValueError(f"CBOR head argument must be non-negative, got {value}")
    mt = (major_type & 0x07) << 5
    if value < 24:
        return bytes([mt | value])
    if value <= 0xFF:
        return bytes([mt | 24, value])
    if value <= 0xFFFF:
        return bytes([mt | 25]) + value.to_bytes(2, "big")
    if value <= 0xFFFFFFFF:
        return bytes([mt | 26]) + value.to_bytes(4, "big")
    if value <= _U64_MAX:
        return bytes([mt | 27]) + value.to_bytes(8, "big")
    raise ValueError(f"CBOR head argument exceeds u64: {value}")


def _encode_bytes(data: bytes) -> bytes:
    """Encode a CBOR byte string (major type 2)."""
    return _encode_unsigned_head(2, len(data)) + data


def _encode_uint(value: int) -> bytes:
    """Encode a CBOR unsigned integer (major type 0)."""
    if value < 0:
        raise ValueError(f"CBOR uint must be non-negative, got {value}")
    if value > _U64_MAX:
        raise ValueError(f"CBOR uint exceeds u64 ({_U64_MAX}): {value}")
    return _encode_unsigned_head(0, value)


def encode_token_transfer_payload(
    recipient: Union[bytes, bytearray, memoryview, str],
    amount: int,
) -> bytes:
    """Encode a ``token_transfer`` payload as CBOR bytes.

    The output matches the Rust encoder in ``cmd_wallet_send``
    (``crates/pqcd/src/main.rs``) and is round-trip compatible with the
    decoder in ``crates/pqc-state/src/apply/transfer.rs``.

    :param recipient: 32-byte recipient address. Accepted as ``bytes``,
        ``bytearray``, ``memoryview``, or a 64-char hex string.
    :param amount: Amount in venom as a Python ``int``. Must fit in u128
        (``0..=2**128 - 1``). Amounts up to ``u64::MAX`` are encoded as a
        CBOR unsigned integer; larger amounts are encoded as a 16-byte
        big-endian bytestring.
    :raises TypeError: if *amount* is not an ``int`` (e.g. a ``bool`` or
        ``float``). ``bool`` is rejected explicitly because it is an ``int``
        subclass but semantically unsafe here.
    :raises ValueError: if *recipient* is not exactly 32 bytes or *amount*
        is outside ``[0, 2**128 - 1]``.
    """
    if isinstance(recipient, str):
        clean = recipient.removeprefix("0x").lower()
        recipient_bytes = bytes.fromhex(clean)
    else:
        recipient_bytes = bytes(recipient)

    if len(recipient_bytes) != 32:
        raise ValueError(
            f"recipient must be exactly 32 bytes, got {len(recipient_bytes)}"
        )

    # bool is an int subclass in Python; reject it to catch accidental True/False.
    if isinstance(amount, bool) or not isinstance(amount, int):
        raise TypeError(
            f"amount must be an int; received {type(amount).__name__}"
        )
    if amount < 0:
        raise ValueError(f"amount must be non-negative, got {amount}")
    if amount > _U128_MAX:
        raise ValueError(f"amount exceeds u128 range: {amount}")

    # Map header: 2 entries → 0xA2.
    map_header = bytes([0xA2])

    # key 1 → recipient bstr(32)
    key1 = _encode_uint(1)
    recipient_cbor = _encode_bytes(recipient_bytes)

    # key 2 → amount (integer when ≤ u64::MAX, else 16-byte bstr)
    key2 = _encode_uint(2)
    if amount <= _U64_MAX:
        amount_cbor = _encode_uint(amount)
    else:
        amount_cbor = _encode_bytes(amount.to_bytes(16, "big"))

    return map_header + key1 + recipient_cbor + key2 + amount_cbor
