"""Utility helpers for the Viper PQ Chain SDK."""

from __future__ import annotations


def normalize_hex32(value: str, field_name: str = "value") -> str:
    """
    Return *value* as 64 lowercase hex characters (32 bytes), without ``0x``.

    :raises ValueError: if it is not a 32-byte hex string.
    """
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a hex string, got {type(value).__name__}")
    clean = value.lower().removeprefix("0x")
    if len(clean) != 64:
        raise ValueError(
            f"{field_name} must be a 64-character hex string (32 bytes), "
            f"got {len(clean)} characters: {value!r}"
        )
    if any(c not in "0123456789abcdef" for c in clean):
        raise ValueError(f"{field_name} contains non-hex characters: {value!r}")
    return clean


def assert_valid_address(address: str, field_name: str = "address") -> None:
    """Validate that *address* is a 32-byte hex string.

    :raises ValueError: if the address is malformed.
    """
    normalize_hex32(address, field_name)


def assert_valid_hash(value: str, field_name: str = "hash") -> None:
    """Validate that *value* is a 32-byte hex string (transaction hash,
    attestation id, proposal id).

    :raises ValueError: if it is malformed.
    """
    normalize_hex32(value, field_name)
