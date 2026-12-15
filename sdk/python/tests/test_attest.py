"""Attestation payloads: the long-lived profile is the default, the 32-byte
form an explicit opt-in. The vectors are asserted byte for byte by the Rust
encoder too (``crates/pqc-types/src/attestation_lt.rs``,
``sdk_vectors_match_the_rust_encoder``)."""

import hashlib
import io

import pytest

from viper_pqchain import (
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

ABC_SHA3_384 = (
    "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2"
    "98d88cea927ac7f539f1edf228376d25"
)
PAYLOAD = (
    "a90158201111111111111111111111111111111111111111111111111111111111111111"
    "02010301045830" + ABC_SHA3_384 + "055820"
    "2222222222222222222222222222222222222222222222222222222222222222"
    "071a000f424008182109020a45ababababab"
)
PREIMAGE = (
    "56495045522d4154544553542d4c542d434f5349472d563101020304"
    "3333333333333333333333333333333333333333333333333333333333333333"
    "0000000000000007"
    "1111111111111111111111111111111111111111111111111111111111111111"
    "00010130" + ABC_SHA3_384 + "2222222222222222222222222222222222222222222222222222222222222222"
    "000100000000000f4240002100000002"
)
SHORT = (
    "a40158201111111111111111111111111111111111111111111111111111111111111111"
    "02010358204444444444444444444444444444444444444444444444444444444444444444"
    "0458202222222222222222222222222222222222222222222222222222222222222222"
)


def _fields(**extra):
    base = dict(
        subject=b"\x11" * 32,
        attestation_type=1,
        fingerprint=bytes.fromhex(ABC_SHA3_384),
        schema_id="22" * 32,
        cosig_key_version=2,
        expires_at_height=1_000_000,
    )
    base.update(extra)
    return base


def test_the_default_fingerprint_is_sha3_384():
    assert DEFAULT_FINGERPRINT_ALG == "sha3-384"
    assert fingerprint(b"abc").hex() == ABC_SHA3_384
    assert len(fingerprint(b"abc")) == 48
    assert all(length >= 48 for _, length, _ in FINGERPRINT_ALGS.values())
    assert fingerprint(b"abc", "sha-512") == hashlib.sha512(b"abc").digest()
    assert fingerprint_file(io.BytesIO(b"abc")).hex() == ABC_SHA3_384


def test_fingerprint_of_a_file_by_path(tmp_path):
    path = tmp_path / "doc.bin"
    path.write_bytes(b"x" * (3 << 20))
    assert fingerprint_file(str(path), "sha3-512") == hashlib.sha3_512(b"x" * (3 << 20)).digest()


def test_no_256_bit_fingerprint():
    for name in ("sha-256", "sha3-256", "sha256", "shake256"):
        with pytest.raises(ValueError, match="256-bit hash is not one of them"):
            fingerprint(b"abc", name)


def test_default_payload_is_the_long_lived_profile():
    assert MSG_TYPE_ATTESTATION_CREATE_LT == 0x0103
    assert encode_attestation_payload(cosignature=b"\xab" * 5, **_fields()).hex() == PAYLOAD


def test_cosig_preimage_vector():
    got = attestation_cosig_preimage(
        fork_digest="01020304", sender=b"\x33" * 32, nonce=7, **_fields()
    )
    assert got.hex() == PREIMAGE


def test_optional_fields_and_512_bits():
    fields = _fields(
        fingerprint_alg="sha-512",
        fingerprint=fingerprint(b"abc", "sha-512"),
        metadata_hash=b"\x55" * 32,
        expires_at_height=None,
    )
    payload = encode_attestation_payload(cosignature=b"\xab" * 300, **fields)
    assert len(payload) == 486
    assert (
        hashlib.sha256(payload).hexdigest()
        == "c1b3dd19ce264cf5c191619d3ec59ebe36fc9f1e82bd46228bc2a0bdba964726"
    )
    preimage = attestation_cosig_preimage(
        fork_digest="01020304", sender=b"\x33" * 32, nonce=7, **fields
    )
    assert (
        hashlib.sha256(preimage).hexdigest()
        == "f88a92126ac56660f177f3a4aa89f5d1ba94398a4bfdd6e8484db5b214824ed7"
    )


def test_versions_and_links():
    """Rules version 9: the same vector as ``sdk_vectors_match_the_rust_encoder``."""
    fields = _fields(previous=b"\x66" * 32, links=[(2, b"\x44" * 32), (1, "77" * 32)])
    payload = encode_attestation_payload(cosignature=b"\xab" * 5, **fields)
    assert len(payload) == 253
    assert (
        hashlib.sha256(payload).hexdigest()
        == "15caeca40d034b21b35ebf0385e3d619ee16ad70406c937953ba2c02ac465296"
    )
    preimage = attestation_cosig_preimage(
        fork_digest="01020304", sender=b"\x33" * 32, nonce=7, **fields
    )
    assert len(preimage) == 304
    assert (
        hashlib.sha256(preimage).hexdigest()
        == "f48494d56b5fd83f36d54d9d9e554408cf9a50c509ee19bb410c1dc0eebc07dd"
    )
    # Without them nothing changes: the bytes of every earlier attestation.
    assert encode_attestation_payload(cosignature=b"\xab" * 5, **_fields()).hex() == PAYLOAD
    with pytest.raises(ValueError):
        encode_attestation_payload(cosignature=b"\xab", **_fields(links=[(0, b"\x44" * 32)]))
    with pytest.raises(ValueError):
        encode_attestation_payload(
            cosignature=b"\xab", **_fields(links=[(1, b"\x44" * 32), (1, b"\x44" * 32)])
        )
    with pytest.raises(ValueError):
        encode_attestation_payload(
            cosignature=b"\xab", **_fields(links=[(1, bytes([i]) * 32) for i in range(17)])
        )
    with pytest.raises(ValueError):
        encode_attestation_payload(cosignature=b"\xab", **_fields(previous=b"\x66" * 31))


def test_a_32_byte_hash_is_refused_by_the_default_encoder():
    with pytest.raises(ValueError, match="exactly 48 bytes"):
        encode_attestation_payload(
            cosignature=b"\x01", **_fields(fingerprint=hashlib.sha256(b"abc").digest())
        )
    # A digest of the wrong length for the named function.
    with pytest.raises(ValueError, match="exactly 64 bytes"):
        encode_attestation_payload(cosignature=b"\x01", **_fields(fingerprint_alg="sha3-512"))
    with pytest.raises(ValueError):
        encode_attestation_payload(cosignature=b"", **_fields())


def test_the_short_form_needs_an_explicit_opt_in():
    fields = dict(
        subject=b"\x11" * 32, attestation_type=1, content_hash=b"\x44" * 32, schema_id=b"\x22" * 32
    )
    with pytest.raises(ValueError, match="accept_256_bit_hash=True"):
        encode_short_attestation_payload(**fields)
    with pytest.raises(ValueError):
        encode_short_attestation_payload(accept_256_bit_hash=1, **fields)
    assert MSG_TYPE_ATTESTATION_CREATE == 0x0100
    assert encode_short_attestation_payload(accept_256_bit_hash=True, **fields).hex() == SHORT
    with_options = encode_short_attestation_payload(
        accept_256_bit_hash=True, metadata_hash=b"\x55" * 32, expires_at_height=9, **fields
    )
    assert with_options[0] == 0xA6 and with_options.endswith(b"\x06\x09")
    with pytest.raises(ValueError, match="exactly 32 bytes"):
        encode_short_attestation_payload(
            accept_256_bit_hash=True, **{**fields, "content_hash": b"\x44" * 48}
        )


def test_bad_fields():
    with pytest.raises(ValueError):
        encode_attestation_payload(cosignature=b"\x01", **_fields(subject=b"\x11" * 31))
    with pytest.raises(TypeError):
        encode_attestation_payload(cosignature=b"\x01", **_fields(attestation_type=True))
    with pytest.raises(ValueError):
        encode_attestation_payload(cosignature=b"\x01", **_fields(attestation_type=70000))
    with pytest.raises(ValueError):
        attestation_cosig_preimage(fork_digest="0102", sender=b"\x33" * 32, nonce=7, **_fields())
