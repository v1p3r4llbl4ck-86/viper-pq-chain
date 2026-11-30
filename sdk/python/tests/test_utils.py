"""Tests for viper_pqchain.utils."""

import pytest

from viper_pqchain.utils import assert_valid_address, assert_valid_hash, normalize_hex32


def test_valid_address_passes():
    assert_valid_address("ab" * 32)


def test_uppercase_and_prefix_are_normalized():
    assert normalize_hex32("0x" + "AB" * 32) == "ab" * 32


def test_short_address_rejected():
    with pytest.raises(ValueError, match="64-character"):
        assert_valid_address("abcd")


def test_non_hex_address_rejected():
    with pytest.raises(ValueError, match="non-hex"):
        assert_valid_address("zz" * 32)


def test_non_string_rejected():
    with pytest.raises(ValueError):
        normalize_hex32(1234)  # type: ignore[arg-type]


def test_hash_validation():
    assert_valid_hash("00" * 32, "tx_hash")
    with pytest.raises(ValueError, match="tx_hash"):
        assert_valid_hash("eddd1c97", "tx_hash")
