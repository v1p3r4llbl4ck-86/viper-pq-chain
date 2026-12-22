"""Signing for Viper PQ Chain transactions (ADR-105).

Builds, signs and encodes transactions byte for byte as ``pqcd wallet`` does:

- the envelope is the canonical CBOR map of SPEC-TX-001 (``pqc_tx::codec``),
  integer keys 1..12 ascending, ``fee_tip`` (key 7) left out when zero;
- the key signs the 32-byte preimage
  ``tagged_hash("PQC-TX-V1", fork_digest || map of keys 1..11)``, in which
  key 7 is always present (``pqc_tx::preimage``);
- the signature goes into key 12 inside the envelope
  ``0x01 || alg_id (u16 LE) || length (u16 LE) || signature``;
- the transaction hash is SHAKE256 of the signed bytes, 32 bytes.

Keys: ML-DSA-65 (FIPS 204, ``alg_id`` 2) from the 32-byte seed a ``pqcd``
keystore holds; signing is hedged (fresh randomness), with an empty context:
two signatures of the same transaction differ and both verify. The
co-signing key of a long-lived attestation is SLH-DSA-SHAKE-192s (FIPS 205,
``alg_id`` 0x21) derived from the same seed (ADR-074).

The hashing, encoding and checking in this module need nothing outside the
standard library. Keys and signatures need the optional dependencies,
``pip install "viper-pqchain[sign]"``: ``dilithium-py`` (ML-DSA, MIT),
``argon2-cffi`` (MIT) and ``PyNaCl`` (Apache-2.0) to open a keystore,
``slh-dsa`` (LGPL-3.0-or-later, pure Python: seconds per key, about 15 s
per co-signature) for long-lived attestations. They are imported when first
used; without them the call raises an ``ImportError`` that says what to
install.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any, List, Mapping, Optional, Tuple, Union

from .attest import (
    COSIG_ALG_SLH_DSA_SHAKE_192S,
    MSG_TYPE_ATTESTATION_CREATE,
    MSG_TYPE_ATTESTATION_CREATE_LT,
    attestation_cosig_preimage,
    encode_attestation_payload,
    encode_short_attestation_payload,
)
from .tx import _encode_bytes, _encode_uint, _encode_unsigned_head, encode_token_transfer_payload

BytesLike = Union[bytes, bytearray, memoryview, str]

#: ``alg_id`` of ML-DSA-65, the only key the SDK signs transactions with.
ALG_ML_DSA_65 = 0x0002
#: ``alg_id`` values the node knows (``pqc_crypto::AlgId::from_u16``).
KNOWN_ALG_IDS = (0x0001, 0x0002, 0x0003, 0x0010, 0x0020, 0x0021, 0x0022, 0x0023, 0x0030, 0x0100)

#: ``token_transfer``.
MSG_TYPE_TOKEN_TRANSFER = 0x0003
#: ``key_add``.
MSG_TYPE_KEY_ADD = 0x0200

#: Gas limits ``pqcd wallet`` puts on each kind.
GAS_LIMIT = {"transfer": 200, "attestation_short": 20, "attestation_long_term": 50, "key_add": 50}
#: Bytes of an ML-DSA-65 signature.
ML_DSA_65_SIGNATURE_LEN = 3309
#: Permission bit of a key allowed to co-sign attestations (``allowed_tx::ATTESTATION``).
ALLOWED_TX_ATTESTATION = 1 << 1

_TX_VERSION = 1
_SLH_SEED_DOMAIN = b"VIPER-SLH-DSA-SHAKE-192S-KEYGEN-V1"
_U64_MAX = (1 << 64) - 1


def _missing(name: str) -> ImportError:
    return ImportError(f'{name} is needed to sign: pip install "viper-pqchain[sign]"')


def _ml_dsa():
    try:
        from dilithium_py.ml_dsa import ML_DSA_65
    except ImportError as e:  # pragma: no cover - depends on the extra
        raise _missing("dilithium-py") from e
    return ML_DSA_65


def _b(value: BytesLike, name: str, length: Optional[int] = None) -> bytes:
    if isinstance(value, str):
        v = value[2:] if value.startswith("0x") else value
        if len(v) % 2 or any(c not in "0123456789abcdefABCDEF" for c in v):
            raise ValueError(f"{name} is not valid hex")
        out = bytes.fromhex(v)
    elif isinstance(value, (bytes, bytearray, memoryview)):
        out = bytes(value)
    else:
        raise TypeError(f"{name} must be bytes or hex")
    if length is not None and len(out) != length:
        raise ValueError(f"{name} must be {length} bytes, got {len(out)}")
    return out


def _u(value: int, name: str, maximum: int = _U64_MAX) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
        raise ValueError(f"{name} out of range: {value!r}")
    return value


def shake256_32(data: bytes) -> bytes:
    """SHAKE256 with a 32-byte output."""
    return hashlib.shake_256(bytes(data)).digest(32)


def tagged_hash(tag: str, data: bytes) -> bytes:
    """``tagged_hash`` of ``pqc_crypto::hash``: SHAKE256(SHAKE256(tag) || SHAKE256(tag) || data)."""
    t = shake256_32(tag.encode())
    return shake256_32(t + t + bytes(data))


def derive_address(chain_id: str, alg_id: int, public_key: bytes) -> bytes:
    """``tagged_hash("VIPER-ADDR-V1", chain_id || alg_id (u16 BE) || public_key)``."""
    return tagged_hash("VIPER-ADDR-V1", chain_id.encode() + alg_id.to_bytes(2, "big") + bytes(public_key))


def verify_ml_dsa_65(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """``True`` when ``signature`` is a valid ML-DSA-65 signature of ``message`` (empty context)."""
    try:
        return bool(_ml_dsa().verify(bytes(public_key), bytes(message), bytes(signature)))
    except ImportError:
        raise
    except Exception:
        return False


# -- keys ---------------------------------------------------------------------------


class Signer:
    """An ML-DSA-65 account key, with its SLH-DSA co-signing key on demand.

    Holds the secret key in memory; ``destroy()`` drops it (Python cannot
    promise the bytes are overwritten).
    """

    alg_id = ALG_ML_DSA_65

    def __init__(self, seed: bytes, chain_id: str) -> None:
        if not chain_id:
            raise ValueError("chain_id is required: an address is bound to its chain")
        self.chain_id = chain_id
        self._seed: Optional[bytes] = _b(seed, "seed", 32)
        self.public_key, self._secret_key = _ml_dsa().key_derive(self._seed)
        self.address = derive_address(chain_id, ALG_ML_DSA_65, self.public_key)

    @classmethod
    def from_seed(cls, seed: BytesLike, chain_id: str) -> "Signer":
        """The key of a 32-byte seed (``pqcd wallet import-seed``, ``export-seed``)."""
        return cls(_b(seed, "seed", 32), chain_id)

    @classmethod
    def from_keystore(cls, keystore: Union[str, Mapping[str, Any]], passphrase: str) -> "Signer":
        """Open a ``pqcd`` keystore (argon2id + XChaCha20-Poly1305).

        Refuses a keystore whose key is not ML-DSA-65, or whose stored address
        or public key does not match the decrypted seed. ``keystore`` is the
        JSON text or the parsed object.
        """
        ks = json.loads(keystore) if isinstance(keystore, str) else dict(keystore)
        if ks.get("version") != 1:
            raise ValueError(f"unsupported keystore version {ks.get('version')!r}")
        if int(str(ks.get("alg_id")), 16) != ALG_ML_DSA_65:
            raise ValueError(f"the SDK signs with ML-DSA-65 keystores only, this one is {ks.get('alg_id')}")
        c = ks["crypto"]
        if c.get("kdf") != "argon2id" or c.get("cipher") != "xchacha20-poly1305":
            raise ValueError(f"unsupported keystore crypto {c.get('kdf')} / {c.get('cipher')}")
        try:
            from argon2.low_level import Type, hash_secret_raw
            from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt
            from nacl.exceptions import CryptoError
        except ImportError as e:  # pragma: no cover - depends on the extra
            raise _missing("argon2-cffi and PyNaCl") from e
        p = c["kdf_params"]
        key = hash_secret_raw(
            passphrase.encode(),
            bytes.fromhex(p["salt"]),
            time_cost=p["t_cost"],
            memory_cost=p["m_cost"],
            parallelism=p["p_cost"],
            hash_len=32,
            type=Type.ID,
            version=19,
        )
        try:
            seed = crypto_aead_xchacha20poly1305_ietf_decrypt(
                bytes.fromhex(c["ciphertext"]), None, bytes.fromhex(c["nonce"]), key
            )
        except CryptoError as e:
            raise ValueError("wrong passphrase, or the keystore is damaged") from e
        if len(seed) != 32:
            raise ValueError("the keystore does not hold a 32-byte seed")
        signer = cls(seed, bytes.fromhex(ks["chain_id"]).decode("utf-8"))
        if signer.public_key.hex() != ks["public_key"].lower() or signer.address.hex() != ks["address"].lower():
            signer.destroy()
            raise ValueError("the keystore's public key or address does not match its seed")
        return signer

    @property
    def address_hex(self) -> str:
        return self.address.hex()

    def __repr__(self) -> str:
        return f"Signer(chain_id={self.chain_id!r}, address={self.address.hex()})"

    def sign(self, message: bytes) -> bytes:
        """Hedged ML-DSA-65 signature, empty context."""
        return _ml_dsa().sign(self._sk(), bytes(message))

    def _slh_keys(self):
        try:
            from slhdsa import PublicKey, SecretKey, shake_192s
            from slhdsa.lowlevel.slhdsa import XMSS, Address
        except ImportError as e:  # pragma: no cover - depends on the extra
            raise _missing("slh-dsa") from e
        okm = hashlib.shake_256(_SLH_SEED_DOMAIN + self._live()).digest(72)
        sk_seed, sk_prf, pk_seed = okm[:24], okm[24:48], okm[48:]
        par = shake_192s
        root = XMSS(par).node(sk_seed, 0, par.h_m, pk_seed, Address(par.d - 1, 0))
        return SecretKey((sk_seed, sk_prf, pk_seed, root), par), PublicKey((pk_seed, root), par)

    def co_signing_public_key(self) -> bytes:
        """Public key of the SLH-DSA-SHAKE-192s co-signing key (ADR-074), 48 bytes."""
        return self._slh_keys()[1].digest()

    def co_sign(self, message: bytes) -> bytes:
        """SLH-DSA-SHAKE-192s signature, empty context, checked before it is returned (slow in pure Python)."""
        sk, pk = self._slh_keys()
        sig = sk.sign_pure(bytes(message))
        if not pk.verify_pure(bytes(message), sig):
            raise RuntimeError("the co-signature does not verify: refusing to return it")
        return sig

    def destroy(self) -> None:
        """Drop the secret material held by this object."""
        self._seed = None
        self._secret_key = b""

    def _live(self) -> bytes:
        if self._seed is None:
            raise RuntimeError("this Signer was destroyed")
        return self._seed

    def _sk(self) -> bytes:
        self._live()
        return self._secret_key


# -- transactions -------------------------------------------------------------------


@dataclass
class UnsignedTx:
    """The fields of a transaction before it is signed (SPEC-TX-001)."""

    chain_id: str
    msg_type: int
    sender: bytes
    nonce: int
    fee: int
    gas_limit: int
    payload: bytes
    fee_tip: int = 0
    sig_alg_id: int = ALG_ML_DSA_65
    sig_key_version: int = 1


def _entries(tx: UnsignedTx, tip_always: bool) -> List[Tuple[int, bytes]]:
    if _u(tx.sig_alg_id, "sig_alg_id", 0xFFFF) not in KNOWN_ALG_IDS:
        raise ValueError(f"unknown sig_alg_id 0x{tx.sig_alg_id:04x}")
    out = [
        (1, _encode_uint(_TX_VERSION)),
        (2, _encode_bytes(tx.chain_id.encode())),
        (3, _encode_uint(_u(tx.msg_type, "msg_type", 0xFFFF))),
        (4, _encode_bytes(_b(tx.sender, "sender", 32))),
        (5, _encode_uint(_u(tx.nonce, "nonce"))),
        (6, _encode_uint(_u(tx.fee, "fee"))),
    ]
    if tip_always or _u(tx.fee_tip, "fee_tip"):
        out.append((7, _encode_uint(_u(tx.fee_tip, "fee_tip"))))
    out += [
        (8, _encode_uint(_u(tx.gas_limit, "gas_limit"))),
        (9, _encode_bytes(bytes(tx.payload))),
        (10, _encode_uint(tx.sig_alg_id)),
        (11, _encode_uint(_u(tx.sig_key_version, "sig_key_version", 0xFFFFFFFF))),
    ]
    return out


def _map(items: List[Tuple[int, bytes]]) -> bytes:
    return _encode_unsigned_head(5, len(items)) + b"".join(_encode_uint(k) + v for k, v in items)


def signature_envelope(alg_id: int, signature: bytes) -> bytes:
    """``0x01 || alg_id (u16 LE) || length (u16 LE) || signature`` (``pqc_crypto::envelope``)."""
    if len(signature) > 0xFFFF:
        raise ValueError("signature too long for its envelope")
    return b"\x01" + alg_id.to_bytes(2, "little") + len(signature).to_bytes(2, "little") + bytes(signature)


def encode_transaction(tx: UnsignedTx, signature: bytes = b"") -> bytes:
    """Canonical CBOR of a transaction (``pqc_tx::codec::encode_tx``); without a signature, its unsigned form."""
    return _map(_entries(tx, False) + [(12, _encode_bytes(signature_envelope(tx.sig_alg_id, signature)))])


def signing_preimage(fork_digest: BytesLike, tx: UnsignedTx) -> bytes:
    """The 32 bytes the key signs (``pqc_tx::preimage::build_preimage``)."""
    return tagged_hash("PQC-TX-V1", _b(fork_digest, "fork_digest", 4) + _map(_entries(tx, True)))


def transaction_hash(signed_tx: bytes) -> str:
    """SHAKE256 of the signed bytes: the hash ``POST /v1/txs`` answers with."""
    return shake256_32(bytes(signed_tx)).hex()


@dataclass
class SignedTx:
    """A transaction ready for ``POST /v1/txs`` (``ViperClient.submit_tx(tx_bytes)``)."""

    tx_bytes: bytes
    tx_hash: str


def sign_transaction(signer: Signer, fork_digest: BytesLike, tx: UnsignedTx) -> SignedTx:
    """Sign ``tx`` under ``fork_digest`` (``GET /v1/status``).

    Refuses a transaction of another sender, another chain or another key
    algorithm, and checks its own signature before returning it.
    """
    if not hmac.compare_digest(_b(tx.sender, "sender", 32), signer.address):
        raise ValueError("the transaction's sender is not this signer's address")
    if tx.chain_id != signer.chain_id:
        raise ValueError(f"the transaction is for {tx.chain_id}, the key for {signer.chain_id}")
    if tx.sig_alg_id != ALG_ML_DSA_65:
        raise ValueError("the SDK signs with ML-DSA-65 (sig_alg_id 2) only")
    preimage = signing_preimage(fork_digest, tx)
    signature = signer.sign(preimage)
    if not verify_ml_dsa_65(signer.public_key, preimage, signature):
        raise RuntimeError("the signature does not verify: refusing to return it")
    tx_bytes = encode_transaction(tx, signature)
    return SignedTx(tx_bytes=tx_bytes, tx_hash=transaction_hash(tx_bytes))


# -- decoding -----------------------------------------------------------------------


@dataclass
class DecodedTx(UnsignedTx):
    """A transaction read back from its canonical CBOR."""

    signature: bytes = b""


def decode_transaction(data: bytes) -> DecodedTx:
    """Decode a transaction in the canonical CBOR of SPEC-TX-001 (the only form a node admits).

    Anything else — another key order, an explicit zero tip, an unknown
    key, trailing bytes — raises ``ValueError``.
    """
    data = bytes(data)
    pos = 0

    def fail(why: str):
        raise ValueError(f"not a canonical transaction: {why}")

    def head() -> Tuple[int, int]:
        nonlocal pos
        if pos >= len(data):
            fail("truncated")
        first = data[pos]
        pos += 1
        major, info = first >> 5, first & 0x1F
        if info < 24:
            return major, info
        n = {24: 1, 25: 2, 26: 4, 27: 8}.get(info)
        if n is None:
            fail("bad length")
        if pos + n > len(data):
            fail("truncated")
        value = int.from_bytes(data[pos : pos + n], "big")
        pos += n
        return major, value

    def value():
        nonlocal pos
        major, arg = head()
        if major == 0:
            return arg
        if major != 2:
            fail("a value is neither an integer nor a byte string")
        if arg > len(data) - pos:
            fail("truncated")
        out = data[pos : pos + arg]
        pos += arg
        return out

    major, count = head()
    if major != 5:
        fail("not a map")
    fields = {}
    for _ in range(count):
        km, key = head()
        if km != 0 or key > 12:
            fail("unknown key")
        fields[key] = value()
    if pos != len(data):
        fail("trailing bytes")

    def i(k: int) -> int:
        v = fields.get(k)
        if not isinstance(v, int):
            fail(f"key {k} missing or not an integer")
        return v

    def b(k: int) -> bytes:
        v = fields.get(k)
        if not isinstance(v, bytes):
            fail(f"key {k} missing or not a byte string")
        return v

    if i(1) != _TX_VERSION:
        fail(f"tx_version {i(1)}")
    envelope = b(12)
    if len(envelope) < 5 or envelope[0] != 0x01:
        fail("bad signature envelope")
    if len(envelope) != 5 + int.from_bytes(envelope[3:5], "little"):
        fail("bad signature envelope length")
    try:
        chain_id = b(2).decode("utf-8")
    except UnicodeDecodeError:
        fail("chain_id is not UTF-8")
    tx = DecodedTx(
        chain_id=chain_id,
        msg_type=i(3),
        sender=b(4),
        nonce=i(5),
        fee=i(6),
        fee_tip=i(7) if 7 in fields else 0,
        gas_limit=i(8),
        payload=b(9),
        sig_alg_id=i(10),
        sig_key_version=i(11),
        signature=envelope[5:],
    )
    if int.from_bytes(envelope[1:3], "little") != tx.sig_alg_id:
        fail("the envelope names another algorithm than sig_alg_id")
    if encode_transaction(tx, tx.signature) != data:
        fail("not in canonical form")
    return tx


def verify_transaction(signed_tx: bytes, fork_digest: BytesLike, public_key: bytes) -> bool:
    """Check the ML-DSA-65 signature of a signed transaction against ``public_key``, offline."""
    tx = decode_transaction(signed_tx)
    if tx.sig_alg_id != ALG_ML_DSA_65 or not tx.signature:
        return False
    return verify_ml_dsa_65(public_key, signing_preimage(fork_digest, tx), tx.signature)


# -- what the wallet builds -----------------------------------------------------------


def signed_size(tx: UnsignedTx) -> int:
    """Size of ``tx`` once signed with ML-DSA-65: the size the fee is computed on."""
    return len(encode_transaction(tx, bytes(ML_DSA_65_SIGNATURE_LEN)))


#: The margin ``pqcd wallet`` adds to the minimum fee, in percent.
FEE_MARGIN_PERCENT = 15


def suggested_fee(calculator: Any, tx: UnsignedTx, *, cosigned: bool = False) -> int:
    """The fee ``pqcd wallet`` would offer for ``tx``.

    The minimum for its signed size (counted with the largest fee field, so
    the result fits), its gas limit and signature class, plus 15 %.
    ``calculator`` is a :class:`~viper_pqchain.fee.FeeCalculator`
    (``client.get_fee_calculator()``); ``cosigned`` for ``attestation_create_lt``.
    """
    import dataclasses

    size = signed_size(dataclasses.replace(tx, fee=_U64_MAX))
    required = calculator.estimate(tx_bytes=size, gas_limit=tx.gas_limit, cosigned=cosigned).total
    return required + required * FEE_MARGIN_PERCENT // 100


def transfer_tx(
    *,
    chain_id: str,
    sender: BytesLike,
    recipient: BytesLike,
    amount: int,
    nonce: int,
    fee: int,
    fee_tip: int = 0,
) -> UnsignedTx:
    """A ``token_transfer``. A transfer to the sender itself or of zero is refused, as ``pqcd wallet send`` refuses it."""
    s, r = _b(sender, "sender", 32), _b(recipient, "recipient", 32)
    if s == r:
        raise ValueError("a transfer to the sender itself is refused")
    if amount == 0:
        raise ValueError("a transfer of zero is refused")
    return UnsignedTx(
        chain_id=chain_id,
        msg_type=MSG_TYPE_TOKEN_TRANSFER,
        sender=s,
        nonce=nonce,
        fee=fee,
        fee_tip=fee_tip,
        gas_limit=GAS_LIMIT["transfer"],
        payload=encode_token_transfer_payload(r, amount),
    )


def short_attestation_tx(
    *, chain_id: str, sender: BytesLike, nonce: int, fee: int, fee_tip: int = 0, **fields: Any
) -> UnsignedTx:
    """The short ``attestation_create`` (``0x0100``, one 32-byte hash).

    ``fields`` are those of :func:`encode_short_attestation_payload`
    (``accept_256_bit_hash=True`` included).
    """
    return UnsignedTx(
        chain_id=chain_id,
        msg_type=MSG_TYPE_ATTESTATION_CREATE,
        sender=_b(sender, "sender", 32),
        nonce=nonce,
        fee=fee,
        fee_tip=fee_tip,
        gas_limit=GAS_LIMIT["attestation_short"],
        payload=encode_short_attestation_payload(**fields),
    )


def long_term_attestation_tx(
    signer: Signer,
    *,
    chain_id: str,
    fork_digest: BytesLike,
    nonce: int,
    fee: int,
    fee_tip: int = 0,
    **fields: Any,
) -> UnsignedTx:
    """A long-lived ``attestation_create_lt`` (``0x0103``, ADR-074).

    Co-signs the payload with the signer's SLH-DSA key, whose version on the
    account is ``cosig_key_version`` (registered once with
    :func:`co_signing_key_add_tx`). ``fields`` are those of
    :func:`encode_attestation_payload` without ``cosignature``. Sign the
    result with :func:`sign_transaction` under the same ``fork_digest``; its
    fee must include the co-signature class
    (``FeeCalculator.estimate(size, cosigned=True, gas_limit=...)``).
    """
    if fields.get("cosig_alg_id", COSIG_ALG_SLH_DSA_SHAKE_192S) != COSIG_ALG_SLH_DSA_SHAKE_192S:
        raise ValueError("the SDK co-signs with SLH-DSA-SHAKE-192s (0x0021) only")
    preimage = attestation_cosig_preimage(fork_digest=fork_digest, sender=signer.address, nonce=nonce, **fields)
    return UnsignedTx(
        chain_id=chain_id,
        msg_type=MSG_TYPE_ATTESTATION_CREATE_LT,
        sender=signer.address,
        nonce=nonce,
        fee=fee,
        fee_tip=fee_tip,
        gas_limit=GAS_LIMIT["attestation_long_term"],
        payload=encode_attestation_payload(cosignature=signer.co_sign(preimage), **fields),
    )


def encode_key_add_payload(
    *, alg_id: int, public_key: bytes, key_version: int, valid_from_height: int, allowed_tx: int
) -> bytes:
    """``key_add`` payload ``{1: alg_id, 2: public_key, 3: key_version, 4: valid_from_height, 5: allowed_tx}``."""
    return _map(
        [
            (1, _encode_uint(_u(alg_id, "alg_id", 0xFFFF))),
            (2, _encode_bytes(bytes(public_key))),
            (3, _encode_uint(_u(key_version, "key_version", 0xFFFFFFFF))),
            (4, _encode_uint(_u(valid_from_height, "valid_from_height"))),
            (5, _encode_uint(_u(allowed_tx, "allowed_tx", 0xFFFFFFFF))),
        ]
    )


def co_signing_key_add_tx(
    signer: Signer,
    *,
    chain_id: str,
    nonce: int,
    fee: int,
    key_version: int,
    valid_from_height: int,
    fee_tip: int = 0,
) -> UnsignedTx:
    """The ``key_add`` that registers the signer's SLH-DSA co-signing key, allowed to co-sign attestations only.

    ``valid_from_height`` must not be below the chain's height when the
    transaction executes (current height plus a few blocks);
    ``key_version`` must be above every version the account holds.
    """
    return UnsignedTx(
        chain_id=chain_id,
        msg_type=MSG_TYPE_KEY_ADD,
        sender=signer.address,
        nonce=nonce,
        fee=fee,
        fee_tip=fee_tip,
        gas_limit=GAS_LIMIT["key_add"],
        payload=encode_key_add_payload(
            alg_id=COSIG_ALG_SLH_DSA_SHAKE_192S,
            public_key=signer.co_signing_public_key(),
            key_version=key_version,
            valid_from_height=valid_from_height,
            allowed_tx=ALLOWED_TX_ATTESTATION,
        ),
    )
