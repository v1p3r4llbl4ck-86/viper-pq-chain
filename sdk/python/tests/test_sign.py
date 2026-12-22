"""Signing against the shared vectors ``sdk/test-vectors/signing.json``,
written and checked by the Rust node code
(``crates/pqcd/src/offline_tx/sdk_vectors.rs``) and read by the TypeScript
suite too. Offline: no network.

Encoding, hashing, decoding and the file checks need only the standard
library; the tests that make keys or signatures are skipped without the
``[sign]`` extra.
"""

import dataclasses
import json
import os

import pytest

from viper_pqchain import (
    SIGNED_TX_FORMAT,
    UnsignedTx,
    check_unsigned_tx_file,
    decode_transaction,
    derive_address,
    encode_transaction,
    parse_signed_tx_file,
    parse_unsigned_tx_file,
    prepare_unsigned_tx_file,
    short_attestation_tx,
    signature_envelope,
    signed_tx_file_bytes,
    signed_tx_file_json,
    signing_preimage,
    tagged_hash,
    transaction_hash,
    transfer_tx,
    unsigned_tx_file_json,
    unsigned_tx_summary,
)

with open(os.path.join(os.path.dirname(__file__), "..", "..", "test-vectors", "signing.json")) as fh:
    V = json.load(fh)
CHAIN = V["chain_id"]
DIGEST = V["fork_digest"]
NAMES = [t["name"] for t in V["transactions"]]
UNSIGNED_TEXT = V["offline"]["unsigned_file_text"]


def case(name):
    return next(t for t in V["transactions"] if t["name"] == name)


def unsigned_of(t):
    return UnsignedTx(
        chain_id=t["chain_id"],
        msg_type=t["msg_type"],
        sender=bytes.fromhex(t["sender"]),
        nonce=t["nonce"],
        fee=t["fee"],
        fee_tip=t["fee_tip"],
        gas_limit=t["gas_limit"],
        payload=bytes.fromhex(t["payload"]),
        sig_alg_id=t["sig_alg_id"],
        sig_key_version=t["sig_key_version"],
    )


def signing_deps():
    pytest.importorskip("dilithium_py")
    pytest.importorskip("argon2")
    pytest.importorskip("nacl")


@pytest.fixture(scope="module")
def signer():
    signing_deps()
    from viper_pqchain import Signer

    return Signer.from_seed(V["key"]["seed"], CHAIN)


# -- standard library only -------------------------------------------------------------


def test_tagged_hash_and_address_match_the_node():
    for th in V["tagged_hash"]:
        assert tagged_hash(th["tag"], bytes.fromhex(th["data"])).hex() == th["hash"]
    pk = bytes.fromhex(V["key"]["public_key"])
    assert derive_address(CHAIN, 2, pk).hex() == V["key"]["address"]
    assert derive_address("viper-other", 2, pk).hex() != V["key"]["address"]


@pytest.mark.parametrize("name", NAMES)
def test_bytes_preimage_envelope_and_hash(name):
    v = case(name)
    tx = unsigned_of(v["tx"])
    assert encode_transaction(tx).hex() == v["unsigned_cbor"]
    assert signing_preimage(DIGEST, tx).hex() == v["signing_preimage"]
    sig = bytes.fromhex(v["signature"])
    assert signature_envelope(2, sig).hex() == v["signature_envelope"]
    signed = encode_transaction(tx, sig)
    assert signed.hex() == v["signed_cbor"]
    assert transaction_hash(signed) == v["tx_hash"]
    back = decode_transaction(signed)
    assert back.signature == sig
    assert encode_transaction(back).hex() == v["unsigned_cbor"]


def test_the_builders_give_the_payloads_of_pqcd_wallet():
    sender = V["key"]["address"]
    t = transfer_tx(chain_id=CHAIN, sender=sender, recipient="42" * 32, amount=1000, nonce=7, fee=12345)
    assert encode_transaction(t).hex() == case("transfer")["unsigned_cbor"]
    a = short_attestation_tx(
        chain_id=CHAIN,
        sender=sender,
        nonce=7,
        fee=12345,
        subject=sender,
        attestation_type=1,
        content_hash="ab" * 32,
        schema_id="00" * 32,
        metadata_hash="cd" * 32,
        expires_at_height=99999,
        accept_256_bit_hash=True,
    )
    assert encode_transaction(a).hex() == case("attestation_short")["unsigned_cbor"]
    with pytest.raises(ValueError, match="itself"):
        transfer_tx(chain_id=CHAIN, sender=sender, recipient=sender, amount=1, nonce=0, fee=1)
    with pytest.raises(ValueError, match="zero"):
        transfer_tx(chain_id=CHAIN, sender=sender, recipient="42" * 32, amount=0, nonce=0, fee=1)
    with pytest.raises(ValueError, match="unknown sig_alg_id"):
        encode_transaction(unsigned_of(dict(case("transfer")["tx"], sig_alg_id=0x7777)))


def test_only_the_canonical_encoding_decodes():
    h = case("transfer")["signed_cbor"]
    assert h.startswith("ab")
    with_tip = bytes.fromhex("ac" + h[2:].replace("061930390818c8", "0619303907000818c8", 1))
    assert len(with_tip) == len(h) // 2 + 2
    with pytest.raises(ValueError, match="canonical form"):
        decode_transaction(with_tip)
    with pytest.raises(ValueError, match="trailing"):
        decode_transaction(bytes.fromhex(h) + b"\x00")
    with pytest.raises(ValueError, match="canonical"):
        decode_transaction(bytes.fromhex(h)[:100])


def test_offline_files_read_and_written_byte_for_byte():
    for text in (UNSIGNED_TEXT, V["offline"]["attest_unsigned_file_text"]):
        f = parse_unsigned_tx_file(text)
        assert unsigned_tx_file_json(f) == text
        assert unsigned_tx_file_json(prepare_unsigned_tx_file(f["chain_id"], f["fork_digest"], f["fields"])) == text
        check_unsigned_tx_file(text, expected_chain_id=CHAIN)
        assert f["sha3_256"] in unsigned_tx_summary(f)
    signed_text = V["offline"]["signed_file_text"]
    assert signed_tx_file_json(parse_signed_tx_file(signed_text)) == signed_text


def test_the_file_pqcd_signed_is_accepted():
    data = signed_tx_file_bytes(V["offline"]["signed_file_text"])
    checked = check_unsigned_tx_file(UNSIGNED_TEXT)
    assert signing_preimage(DIGEST, decode_transaction(data)) == checked.preimage
    bad = parse_signed_tx_file(V["offline"]["signed_file_text"])
    with pytest.raises(ValueError, match="tx_hash"):
        signed_tx_file_bytes(dict(bad, tx_hash="00" * 32))
    with pytest.raises(ValueError, match="another chain"):
        signed_tx_file_bytes(dict(bad, chain_id="viper-other"))
    with pytest.raises(ValueError, match="base64"):
        signed_tx_file_bytes(dict(bad, tx_bytes="!!"))


def test_an_edited_file_is_refused():
    def fresh():
        return json.loads(UNSIGNED_TEXT)

    edits = [
        (lambda f: f["fields"]["body"].update(amount="1"), "do not match its fields"),
        (lambda f: f["fields"].update(fee=1), "do not match"),
        (lambda f: f.update(fork_digest="00000000"), "preimage"),
        (lambda f: f.update(sha3_256="00" * 32), "SHA3-256"),
        (lambda f: f.update(signing_preimage="00" * 32), "preimage"),
        (lambda f: f.update(format="viper-unsigned-tx/2"), "format"),
        (lambda f: f["fields"].update(memo="x"), "unknown field `memo`"),
        (lambda f: f["fields"]["body"].update(recipient=f["fields"]["sender"]), "oneself"),
    ]
    for edit, message in edits:
        f = fresh()
        edit(f)
        with pytest.raises(ValueError, match=message):
            check_unsigned_tx_file(f)
    with pytest.raises(ValueError, match="chain"):
        check_unsigned_tx_file(fresh(), expected_chain_id="viper-other")


# -- with the [sign] extra -------------------------------------------------------------


def test_seed_gives_the_public_key_and_address(signer):
    assert signer.public_key.hex() == V["key"]["public_key"]
    assert signer.address_hex == V["key"]["address"]
    assert V["key"]["seed"] not in repr(signer)


def test_keystore_opens_with_its_passphrase_and_only_with_it():
    signing_deps()
    from viper_pqchain import Signer

    ks = V["keystore"]["file"]
    k = Signer.from_keystore(json.dumps(ks), V["keystore"]["passphrase"])
    assert k.address_hex == V["key"]["address"] and k.chain_id == CHAIN
    k.destroy()
    with pytest.raises(RuntimeError, match="destroyed"):
        k.sign(b"x")
    with pytest.raises(ValueError, match="wrong passphrase"):
        Signer.from_keystore(ks, "not the passphrase")
    with pytest.raises(ValueError, match="does not match"):
        Signer.from_keystore(dict(ks, address="00" * 32), V["keystore"]["passphrase"])
    # The same keystore under light argon2id parameters, read from the file.
    light = V["keystore"]["light_file"]
    assert Signer.from_keystore(light, V["keystore"]["passphrase"]).address_hex == V["key"]["address"]
    with pytest.raises(ValueError, match="wrong passphrase"):
        Signer.from_keystore(light, "not the passphrase")
    with pytest.raises(ValueError, match="ML-DSA-65"):
        Signer.from_keystore(dict(light, alg_id="0x0003"), V["keystore"]["passphrase"])


@pytest.mark.parametrize("name", NAMES)
def test_node_signatures_verify_and_fresh_ones_too(signer, name):
    from viper_pqchain import sign_transaction, verify_transaction

    v = case(name)
    signed = bytes.fromhex(v["signed_cbor"])
    assert verify_transaction(signed, DIGEST, signer.public_key)
    assert not verify_transaction(signed, "00000000", signer.public_key)
    tx = unsigned_of(v["tx"])
    mine = sign_transaction(signer, DIGEST, tx)
    assert verify_transaction(mine.tx_bytes, DIGEST, signer.public_key)
    assert encode_transaction(decode_transaction(mine.tx_bytes)).hex() == v["unsigned_cbor"]
    assert mine.tx_hash == transaction_hash(mine.tx_bytes)


def test_signing_refusals(signer):
    from viper_pqchain import Signer, sign_transaction

    tx = unsigned_of(case("transfer")["tx"])
    with pytest.raises(ValueError, match="sender"):
        sign_transaction(Signer.from_seed("11" * 32, CHAIN), DIGEST, tx)
    elsewhere = Signer.from_seed(V["key"]["seed"], "viper-other")
    with pytest.raises(ValueError, match="is for"):
        sign_transaction(elsewhere, DIGEST, dataclasses.replace(tx, sender=elsewhere.address))
    with pytest.raises(ValueError, match="ML-DSA-65"):
        sign_transaction(signer, DIGEST, dataclasses.replace(tx, sig_alg_id=3))


def test_offline_round_trip(signer):
    from viper_pqchain import Signer, sign_unsigned_tx_file, verify_transaction

    signed = sign_unsigned_tx_file(UNSIGNED_TEXT, signer, expected_chain_id=CHAIN)
    assert signed["format"] == SIGNED_TX_FORMAT
    data = signed_tx_file_bytes(signed_tx_file_json(signed))
    assert verify_transaction(data, DIGEST, signer.public_key)
    attest = sign_unsigned_tx_file(V["offline"]["attest_unsigned_file_text"], signer)
    assert decode_transaction(signed_tx_file_bytes(attest)).msg_type == 0x0100
    with pytest.raises(ValueError, match="this keystore is"):
        sign_unsigned_tx_file(UNSIGNED_TEXT, Signer.from_seed("11" * 32, CHAIN))
    f = parse_unsigned_tx_file(UNSIGNED_TEXT)
    other = prepare_unsigned_tx_file(CHAIN, DIGEST, dict(f["fields"], sig_alg_id=3))
    with pytest.raises(ValueError, match="signs with key"):
        sign_unsigned_tx_file(other, signer)


def test_co_signing_key_and_key_add_payload(signer):
    pytest.importorskip("slhdsa")
    from viper_pqchain import co_signing_key_add_tx

    assert signer.co_signing_public_key().hex() == V["key"]["co_signing_public_key"]
    tx = co_signing_key_add_tx(signer, chain_id=CHAIN, nonce=7, fee=12345, key_version=2, valid_from_height=35700)
    assert encode_transaction(tx).hex() == case("key_add_co_signing_key")["unsigned_cbor"]
