"""
Attestation payloads and document fingerprints.

**The default is the long-lived profile** (``attestation_create_lt``, message
type ``0x0103``, ADR-074): a fingerprint of at least 384 bits (SHA3-384 unless
asked otherwise), signed with ML-DSA on the envelope and co-signed with
SLH-DSA. ETSI TS 119 312 points to 384-bit or longer hashes for evidence that
must hold for more than twenty years.

The ordinary operation (``attestation_create``, ``0x0100``) records a 32-byte
hash. It stays valid on chain and every attestation made with it still
verifies, but nothing in this module builds one unless the caller says so in
words: :func:`encode_short_attestation_payload` refuses to run without
``accept_256_bit_hash=True``.

This module encodes; it does not sign. ``long_term_attestation_tx`` in
:mod:`viper_pqchain.sign` makes the co-signature over
:func:`attestation_cosig_preimage` with the account's SLH-DSA key, and
``sign_transaction`` the envelope signature.
"""

from __future__ import annotations

import hashlib
from typing import BinaryIO, List, Optional, Sequence, Tuple, Union

from .tx import _encode_bytes, _encode_uint, _encode_unsigned_head

BytesLike = Union[bytes, bytearray, memoryview, str]

#: ``attestation_create_lt``: the default.
MSG_TYPE_ATTESTATION_CREATE_LT = 0x0103
#: ``attestation_create``: 32-byte hash, explicit opt-in only.
MSG_TYPE_ATTESTATION_CREATE = 0x0100

#: Fingerprint functions of the long-lived profile: name → (id on chain,
#: digest length, hashlib name).
FINGERPRINT_ALGS = {
    "sha3-384": (1, 48, "sha3_384"),
    "sha-384": (2, 48, "sha384"),
    "sha3-512": (3, 64, "sha3_512"),
    "sha-512": (4, 64, "sha512"),
}
DEFAULT_FINGERPRINT_ALG = "sha3-384"

#: SLH-DSA-SHAKE-192s, the co-signing algorithm of the long-lived profile.
COSIG_ALG_SLH_DSA_SHAKE_192S = 0x0021

_COSIG_DOMAIN = b"VIPER-ATTEST-LT-COSIG-V1"
_U64_MAX = (1 << 64) - 1


def _alg(name: str) -> tuple[int, int, str]:
    try:
        return FINGERPRINT_ALGS[name]
    except KeyError:
        raise ValueError(
            f"unknown fingerprint algorithm {name!r}: the long-lived profile takes "
            f"{', '.join(FINGERPRINT_ALGS)} (a 256-bit hash is not one of them)"
        ) from None


def _fixed(value: BytesLike, length: int, name: str) -> bytes:
    raw = bytes.fromhex(value.removeprefix("0x")) if isinstance(value, str) else bytes(value)
    if len(raw) != length:
        raise ValueError(f"{name} must be exactly {length} bytes, got {len(raw)}")
    return raw


def _uint(value: int, name: str, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int; received {type(value).__name__}")
    if not 0 <= value <= maximum:
        raise ValueError(f"{name} must be in [0, {maximum}], got {value}")
    return value


def fingerprint(data: Union[bytes, bytearray, memoryview], alg: str = DEFAULT_FINGERPRINT_ALG) -> bytes:
    """Fingerprint of ``data`` for a long-lived attestation: SHA3-384 unless
    ``alg`` names another of :data:`FINGERPRINT_ALGS`. There is no 256-bit
    option here."""
    return hashlib.new(_alg(alg)[2], bytes(data)).digest()


def fingerprint_file(file: Union[str, BinaryIO], alg: str = DEFAULT_FINGERPRINT_ALG) -> bytes:
    """Fingerprint of a file (a path, or an object open for binary reading),
    read in chunks. Same result as ``pqcd wallet attest --file``."""
    hasher = hashlib.new(_alg(alg)[2])
    if isinstance(file, str):
        with open(file, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                hasher.update(chunk)
    else:
        for chunk in iter(lambda: file.read(1 << 20), b""):
            hasher.update(chunk)
    return hasher.digest()


def _lt_fields(
    subject: BytesLike,
    attestation_type: int,
    fingerprint: BytesLike,
    fingerprint_alg: str,
    schema_id: BytesLike,
    metadata_hash: Optional[BytesLike],
    expires_at_height: Optional[int],
    cosig_alg_id: int,
    cosig_key_version: int,
) -> tuple[bytes, int, int, bytes, bytes, Optional[bytes], Optional[int], int, int]:
    alg_id, digest_len, _ = _alg(fingerprint_alg)
    return (
        _fixed(subject, 32, "subject"),
        _uint(attestation_type, "attestation_type", 0xFFFF),
        alg_id,
        _fixed(fingerprint, digest_len, f"fingerprint ({fingerprint_alg})"),
        _fixed(schema_id, 32, "schema_id"),
        None if metadata_hash is None else _fixed(metadata_hash, 32, "metadata_hash"),
        None if expires_at_height is None else _uint(expires_at_height, "expires_at_height", _U64_MAX),
        _uint(cosig_alg_id, "cosig_alg_id", 0xFFFF),
        _uint(cosig_key_version, "cosig_key_version", 0xFFFFFFFF),
    )


MAX_LINKS = 16


def _relations(
    previous: Optional[BytesLike],
    links: Optional[Sequence[Tuple[int, BytesLike]]],
) -> Tuple[Optional[bytes], List[Tuple[int, bytes]]]:
    """``previous`` and ``links`` of rules version 9 (``specs/imprint.md``,
    part 2), checked and put in the one order the chain accepts: links
    strictly ascending by ``(relation, target)``, no duplicates, at most 16.
    """
    prev_b = None if previous is None else _fixed(previous, 32, "previous")
    out: List[Tuple[int, bytes]] = []
    for relation, target in links or ():
        if not isinstance(relation, int) or isinstance(relation, bool) or not 1 <= relation <= 0xFFFF:
            raise ValueError("link relation must be an integer from 1 to 65535")
        out.append((relation, _fixed(target, 32, "link target")))
    out.sort()
    if len(out) > MAX_LINKS:
        raise ValueError(f"at most {MAX_LINKS} links")
    for a, b in zip(out, out[1:]):
        if a == b:
            raise ValueError("duplicate link")
    return prev_b, out


def attestation_cosig_preimage(
    *,
    fork_digest: BytesLike,
    sender: BytesLike,
    nonce: int,
    subject: BytesLike,
    attestation_type: int,
    fingerprint: BytesLike,
    schema_id: BytesLike,
    cosig_key_version: int,
    fingerprint_alg: str = DEFAULT_FINGERPRINT_ALG,
    metadata_hash: Optional[BytesLike] = None,
    expires_at_height: Optional[int] = None,
    cosig_alg_id: int = COSIG_ALG_SLH_DSA_SHAKE_192S,
    previous: Optional[BytesLike] = None,
    links: Optional[Sequence[Tuple[int, BytesLike]]] = None,
) -> bytes:
    """The bytes the SLH-DSA co-signature of a long-lived attestation signs
    (``AttestationCreateLtPayload::cosig_preimage`` in ``pqc-types``): every
    field except the co-signature, bound to the fork (``fork_digest`` of
    ``GET /v1/status``), the sender and the nonce."""
    subject_b, type_n, alg_id, fp, schema, meta, expires, cosig_alg, cosig_ver = _lt_fields(
        subject,
        attestation_type,
        fingerprint,
        fingerprint_alg,
        schema_id,
        metadata_hash,
        expires_at_height,
        cosig_alg_id,
        cosig_key_version,
    )
    out = bytearray(_COSIG_DOMAIN)
    out += _fixed(fork_digest, 4, "fork_digest")
    out += _fixed(sender, 32, "sender")
    out += _uint(nonce, "nonce", _U64_MAX).to_bytes(8, "big")
    out += subject_b
    out += type_n.to_bytes(2, "big")
    out += bytes([alg_id, len(fp)])
    out += fp
    out += schema
    out += b"\x00" if meta is None else b"\x01" + meta
    out += b"\x00" if expires is None else b"\x01" + expires.to_bytes(8, "big")
    out += cosig_alg.to_bytes(2, "big")
    out += cosig_ver.to_bytes(4, "big")
    prev_b, links_l = _relations(previous, links)
    if prev_b is not None:
        out += b"\x0b" + prev_b
    if links_l:
        out += b"\x0c" + len(links_l).to_bytes(2, "big")
        for relation, target in links_l:
            out += relation.to_bytes(2, "big") + target
    return bytes(out)


def encode_attestation_payload(
    *,
    subject: BytesLike,
    attestation_type: int,
    fingerprint: BytesLike,
    schema_id: BytesLike,
    cosig_key_version: int,
    cosignature: Union[bytes, bytearray, memoryview],
    fingerprint_alg: str = DEFAULT_FINGERPRINT_ALG,
    metadata_hash: Optional[BytesLike] = None,
    expires_at_height: Optional[int] = None,
    cosig_alg_id: int = COSIG_ALG_SLH_DSA_SHAKE_192S,
    previous: Optional[BytesLike] = None,
    links: Optional[Sequence[Tuple[int, BytesLike]]] = None,
) -> bytes:
    """Payload of an attestation: the long-lived profile
    (``attestation_create_lt``, :data:`MSG_TYPE_ATTESTATION_CREATE_LT`).

    ``fingerprint`` is 48 bytes (``sha3-384``, ``sha-384``) or 64
    (``sha3-512``, ``sha-512``); a 32-byte hash is refused. ``cosignature``
    is the SLH-DSA signature over :func:`attestation_cosig_preimage` with the
    account's co-signing key ``cosig_key_version``.

    Deterministic CBOR, integer keys ascending, absent options left out:
    byte for byte ``AttestationCreateLtPayload::encode``.
    """
    subject_b, type_n, alg_id, fp, schema, meta, expires, cosig_alg, cosig_ver = _lt_fields(
        subject,
        attestation_type,
        fingerprint,
        fingerprint_alg,
        schema_id,
        metadata_hash,
        expires_at_height,
        cosig_alg_id,
        cosig_key_version,
    )
    cosig = bytes(cosignature)
    if not cosig:
        raise ValueError("cosignature must not be empty")
    entries = [
        (1, _encode_bytes(subject_b)),
        (2, _encode_uint(type_n)),
        (3, _encode_uint(alg_id)),
        (4, _encode_bytes(fp)),
        (5, _encode_bytes(schema)),
    ]
    if meta is not None:
        entries.append((6, _encode_bytes(meta)))
    if expires is not None:
        entries.append((7, _encode_uint(expires)))
    entries += [
        (8, _encode_uint(cosig_alg)),
        (9, _encode_uint(cosig_ver)),
        (10, _encode_bytes(cosig)),
    ]
    prev_b, links_l = _relations(previous, links)
    if prev_b is not None:
        entries.append((11, _encode_bytes(prev_b)))
    if links_l:
        entries.append(
            (
                12,
                _encode_unsigned_head(4, len(links_l))
                + b"".join(
                    _encode_unsigned_head(4, 2) + _encode_uint(relation) + _encode_bytes(target)
                    for relation, target in links_l
                ),
            )
        )
    return _encode_unsigned_head(5, len(entries)) + b"".join(
        _encode_uint(key) + value for key, value in entries
    )


def encode_short_attestation_payload(
    *,
    subject: BytesLike,
    attestation_type: int,
    content_hash: BytesLike,
    schema_id: BytesLike,
    accept_256_bit_hash: bool = False,
    metadata_hash: Optional[BytesLike] = None,
    expires_at_height: Optional[int] = None,
) -> bytes:
    """Payload of the ordinary ``attestation_create``
    (:data:`MSG_TYPE_ATTESTATION_CREATE`): a **32-byte** hash, one signature.

    Not the default, and not for evidence that must last: a 256-bit hash is
    below what ETSI TS 119 312 asks beyond twenty years, the record names no
    hash function, has no SLH-DSA co-signature and cannot be printed with
    ``pqcd print``. Use :func:`encode_attestation_payload` unless a system
    that only knows ``0x0100`` has to be fed. The call fails unless
    ``accept_256_bit_hash=True`` says the caller knows.
    """
    if accept_256_bit_hash is not True:
        raise ValueError(
            "attestation_create records a 32-byte hash and is not the default: use "
            "encode_attestation_payload (384 bits or more), or pass "
            "accept_256_bit_hash=True to build the short form on purpose"
        )
    entries = [
        (1, _encode_bytes(_fixed(subject, 32, "subject"))),
        (2, _encode_uint(_uint(attestation_type, "attestation_type", 0xFFFF))),
        (3, _encode_bytes(_fixed(content_hash, 32, "content_hash"))),
        (4, _encode_bytes(_fixed(schema_id, 32, "schema_id"))),
    ]
    if metadata_hash is not None:
        entries.append((5, _encode_bytes(_fixed(metadata_hash, 32, "metadata_hash"))))
    if expires_at_height is not None:
        entries.append((6, _encode_uint(_uint(expires_at_height, "expires_at_height", _U64_MAX))))
    return _encode_unsigned_head(5, len(entries)) + b"".join(
        _encode_uint(key) + value for key, value in entries
    )
