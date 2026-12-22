// SPDX-License-Identifier: BUSL-1.1
//! Offline transaction signing (ADR-104, `specs/offline-signing.md`).
//!
//! A transaction is made in three steps so that the key can stay on a machine
//! that never touches the network:
//!
//! 1. `pqcd wallet prepare` (online, no key) reads the nonce and the fee from
//!    a node and writes an [`UnsignedTxFile`];
//! 2. `pqcd wallet sign-offline` (offline) checks that file, shows what it
//!    asks for, signs it and writes a [`SignedTxFile`];
//! 3. `pqcd wallet broadcast` (online, no key) posts the signed file to a
//!    node.
//!
//! Everything here is pure: no network, no terminal. The command-line
//! wrappers live in the binary (`cli/wallet/offline.rs`).
//!
//! The file carries the decoded fields for people and the encoded bytes for
//! machines. The signer never trusts the bytes alone nor the fields alone: it
//! rebuilds the transaction from the fields with the same encoder the online
//! commands use ([`pqc_tx::codec::encode_tx`], [`pqc_tx::preimage::build_preimage`])
//! and refuses the file when the result differs from the bytes, so a summary
//! that was edited cannot make the signer sign something else.

use anyhow::{bail, Context, Result};
use pqc_crypto::alg::AlgId;
use pqc_types::account::Address;
use pqc_types::transaction::{MsgType, Transaction};
use pqc_types::ForkDigest;
use serde::{Deserialize, Serialize};

/// Format tag of an unsigned transaction file.
pub const UNSIGNED_FORMAT: &str = "viper-unsigned-tx/1";
/// Format tag of a signed transaction file.
pub const SIGNED_FORMAT: &str = "viper-signed-tx/1";
/// The only envelope version a wallet builds (SPEC-TX-001 §3).
const TX_VERSION: u8 = 1;
/// The encoding `POST /v1/txs` is given.
const SUBMIT_ENCODING: &str = "cbor-base64";

/// The `token_transfer` payload (CBOR map `{1: recipient, 2: amount}`).
///
/// The amount is a CBOR unsigned integer when it fits in 64 bits, else a
/// 16-byte big-endian byte string. This matches the decoder in
/// `pqc-state::apply::transfer` and is the payload `pqcd wallet send` builds.
pub fn encode_transfer_payload(recipient: &[u8; 32], amount: u128) -> Result<Vec<u8>> {
    use ciborium::value::Value;
    let amount_value = match u64::try_from(amount) {
        Ok(small) => Value::Integer(small.into()),
        Err(_) => Value::Bytes(amount.to_be_bytes().to_vec()),
    };
    let map = Value::Map(vec![
        (
            Value::Integer(1u64.into()),
            Value::Bytes(recipient.to_vec()),
        ),
        (Value::Integer(2u64.into()), amount_value),
    ]);
    let mut buf = Vec::new();
    ciborium::into_writer(&map, &mut buf).context("failed to encode transfer payload")?;
    Ok(buf)
}

/// What the transaction does, in the words the signer reads.
///
/// Byte strings are lower-case hex; the amount is a decimal string because a
/// JSON number cannot hold every `u128`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TxBody {
    /// `token_transfer` (`0x0003`).
    Transfer {
        /// Recipient address, 32 bytes in hex.
        recipient: String,
        /// Amount in venom, decimal.
        amount: String,
    },
    /// The short `attestation_create` (`0x0100`): one SHA3-256 hash.
    Attest {
        /// The account the attestation is about, 32 bytes in hex.
        subject: String,
        /// Attestation type code.
        attestation_type: u16,
        /// SHA3-256 of the attested content, 32 bytes in hex.
        content_hash: String,
        /// Schema identifier, 32 bytes in hex.
        schema_id: String,
        /// Optional metadata hash, 32 bytes in hex.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        metadata_hash: Option<String>,
        /// Optional height after which the attestation lapses.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at_height: Option<u64>,
    },
}

/// The envelope fields of an unsigned transaction, decoded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TxFields {
    /// Sender address, 32 bytes in hex.
    pub sender: String,
    /// Account nonce the transaction uses.
    pub nonce: u64,
    /// Fee in venom.
    pub fee: u64,
    /// Priority tip in venom.
    pub fee_tip: u64,
    /// Gas limit.
    pub gas_limit: u64,
    /// Algorithm of the signing key (`alg_id`).
    pub sig_alg_id: u16,
    /// Version of the signing key (`key_version`).
    pub sig_key_version: u32,
    /// What the transaction does.
    pub body: TxBody,
}

/// `viper-unsigned-tx/1`: what `prepare` writes and `sign-offline` reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsignedTxFile {
    /// Always [`UNSIGNED_FORMAT`].
    pub format: String,
    /// Chain identifier, as `/v1/status` gives it.
    pub chain_id: String,
    /// Signing-domain prefix of the chain (ADR-053 §T1.2), 4 bytes in hex.
    pub fork_digest: String,
    /// The decoded fields, for the signer to read.
    pub fields: TxFields,
    /// The unsigned transaction, canonical CBOR (SPEC-TX-001), in hex.
    pub unsigned_tx_cbor: String,
    /// The 32-byte message the key signs (SPEC-TX-001 §9), in hex.
    pub signing_preimage: String,
    /// SHA3-256 of the unsigned transaction CBOR, in hex.
    pub sha3_256: String,
}

/// `viper-signed-tx/1`: what `sign-offline` writes and `broadcast` posts.
///
/// `encoding` and `tx_bytes` are the body of `POST /v1/txs` as they are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTxFile {
    /// Always [`SIGNED_FORMAT`].
    pub format: String,
    /// Chain identifier the transaction is for.
    pub chain_id: String,
    /// SHAKE-256 hash of the signed transaction, the id a node reports.
    pub tx_hash: String,
    /// Always `cbor-base64`.
    pub encoding: String,
    /// The signed transaction CBOR, standard base64.
    pub tx_bytes: String,
}

/// An unsigned transaction that passed every check of [`check_unsigned`].
#[derive(Debug, Clone)]
pub struct CheckedUnsigned {
    /// The transaction, rebuilt from the fields.
    pub tx: Transaction,
    /// Its canonical CBOR.
    pub cbor: Vec<u8>,
    /// The chain's signing-domain prefix.
    pub fork_digest: ForkDigest,
    /// The message the key signs.
    pub preimage: Vec<u8>,
}

fn hex32(value: &str, what: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(value).with_context(|| format!("{what} is not hex"))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| anyhow::anyhow!("{what} must be 32 bytes, it has {}", bytes.len()))
}

fn sha3_256(bytes: &[u8]) -> [u8; 32] {
    use sha3::Digest as _;
    sha3::Sha3_256::digest(bytes).into()
}

/// The transaction the fields describe, unsigned.
pub fn build_transaction(chain_id: &str, fields: &TxFields) -> Result<Transaction> {
    let sender = hex32(&fields.sender, "sender")?;
    let sig_alg_id = AlgId::from_u16(fields.sig_alg_id)
        .with_context(|| format!("unknown sig_alg_id 0x{:04x}", fields.sig_alg_id))?;
    let (msg_type, payload) = match &fields.body {
        TxBody::Transfer { recipient, amount } => {
            let recipient = hex32(recipient, "recipient")?;
            let amount: u128 = amount
                .parse()
                .context("amount must be a decimal integer (venom)")?;
            if recipient == sender {
                bail!("the recipient is the sender: the chain refuses a transfer to oneself");
            }
            if amount == 0 {
                bail!("the amount must be greater than zero");
            }
            (
                MsgType::TokenTransfer,
                encode_transfer_payload(&recipient, amount)?,
            )
        }
        TxBody::Attest {
            subject,
            attestation_type,
            content_hash,
            schema_id,
            metadata_hash,
            expires_at_height,
        } => {
            let metadata = metadata_hash
                .as_deref()
                .map(|m| hex32(m, "metadata_hash"))
                .transpose()?;
            (
                MsgType::AttestationCreate,
                pqc_types::attestation_lt::encode_short_attestation_payload(
                    &hex32(subject, "subject")?,
                    *attestation_type,
                    &hex32(content_hash, "content_hash")?,
                    &hex32(schema_id, "schema_id")?,
                    metadata.as_ref(),
                    *expires_at_height,
                ),
            )
        }
    };
    Ok(Transaction {
        tx_version: TX_VERSION,
        chain_id: chain_id.as_bytes().to_vec(),
        msg_type,
        sender: Address(sender),
        nonce: fields.nonce,
        fee: fields.fee,
        fee_tip: fields.fee_tip,
        gas_limit: fields.gas_limit,
        payload,
        sig_alg_id,
        sig_key_version: fields.sig_key_version,
        signature: vec![],
    })
}

/// The canonical CBOR of an unsigned transaction.
pub fn encode_unsigned(tx: &Transaction) -> Result<Vec<u8>> {
    pqc_tx::codec::encode_tx(tx).map_err(|e| anyhow::anyhow!("failed to encode tx: {e}"))
}

/// Write the unsigned file for `fields` on the chain `chain_id`.
pub fn prepare(
    chain_id: &str,
    fork_digest: &ForkDigest,
    fields: TxFields,
) -> Result<UnsignedTxFile> {
    let tx = build_transaction(chain_id, &fields)?;
    let cbor = encode_unsigned(&tx)?;
    let preimage = pqc_tx::preimage::build_preimage(fork_digest, &tx)
        .map_err(|e| anyhow::anyhow!("failed to build the signing preimage: {e}"))?;
    Ok(UnsignedTxFile {
        format: UNSIGNED_FORMAT.to_owned(),
        chain_id: chain_id.to_owned(),
        fork_digest: fork_digest.to_hex(),
        fields,
        unsigned_tx_cbor: hex::encode(&cbor),
        signing_preimage: hex::encode(preimage),
        sha3_256: hex::encode(sha3_256(&cbor)),
    })
}

/// Check an unsigned file before anything is shown or signed.
///
/// The transaction is rebuilt from the decoded fields; the file is refused
/// when its CBOR, its digest or its preimage differ from the rebuilt ones.
pub fn check_unsigned(file: &UnsignedTxFile) -> Result<CheckedUnsigned> {
    if file.format != UNSIGNED_FORMAT {
        bail!(
            "not an unsigned transaction file: format is {:?}, expected {UNSIGNED_FORMAT:?}",
            file.format
        );
    }
    let fork_digest =
        ForkDigest::from_hex(&file.fork_digest).context("fork_digest must be 4 bytes in hex")?;
    let tx = build_transaction(&file.chain_id, &file.fields)?;
    let cbor = encode_unsigned(&tx)?;
    let given = hex::decode(&file.unsigned_tx_cbor).context("unsigned_tx_cbor is not hex")?;
    if given != cbor {
        bail!(
            "refused: the transaction bytes in the file do not match its fields. \
             The file was changed after `prepare`; prepare it again"
        );
    }
    if hex::decode(&file.sha3_256).ok().as_deref() != Some(sha3_256(&cbor).as_slice()) {
        bail!("refused: the SHA3-256 digest in the file does not match the transaction bytes");
    }
    let preimage = pqc_tx::preimage::build_preimage(&fork_digest, &tx)
        .map_err(|e| anyhow::anyhow!("failed to build the signing preimage: {e}"))?;
    if hex::decode(&file.signing_preimage).ok().as_deref() != Some(preimage.as_slice()) {
        bail!("refused: the signing preimage in the file does not match the transaction");
    }
    Ok(CheckedUnsigned {
        tx,
        cbor,
        fork_digest,
        preimage,
    })
}

fn alg_name(alg: AlgId) -> &'static str {
    match alg {
        AlgId::MlDsa44 => "ML-DSA-44",
        AlgId::MlDsa65 => "ML-DSA-65",
        AlgId::MlDsa87 => "ML-DSA-87",
        AlgId::MlDsa65EcdsaP384 => "ML-DSA-65 + ECDSA P-384 (composite)",
        _ => "other",
    }
}

fn display_address(hex_addr: &str) -> String {
    match hex32(hex_addr, "address") {
        Ok(raw) => match pqc_crypto::address_to_bech32m(&raw, "vpt") {
            Ok(b32) => format!("{b32} ({hex_addr})"),
            Err(_) => hex_addr.to_owned(),
        },
        Err(_) => hex_addr.to_owned(),
    }
}

/// What the signer is shown before it is asked to confirm. Call it on a
/// file that passed [`check_unsigned`], so that what is shown is what is
/// signed.
pub fn summary(file: &UnsignedTxFile) -> String {
    let mut out = String::new();
    let mut line = |k: &str, v: String| {
        out.push_str(&format!("  {k:<17} {v}\n"));
    };
    line("chain id:", file.chain_id.clone());
    line("fork digest:", file.fork_digest.clone());
    line("sender:", display_address(&file.fields.sender));
    match &file.fields.body {
        TxBody::Transfer { recipient, amount } => {
            line("kind:", "transfer (token_transfer, 0x0003)".to_owned());
            line("recipient:", display_address(recipient));
            line("amount:", format!("{amount} venom"));
        }
        TxBody::Attest {
            subject,
            attestation_type,
            content_hash,
            schema_id,
            metadata_hash,
            expires_at_height,
        } => {
            line(
                "kind:",
                "attest, short profile (attestation_create, 0x0100)".to_owned(),
            );
            line("subject:", display_address(subject));
            line(
                "type:",
                format!(
                    "0x{attestation_type:04x} ({})",
                    pqc_types::attestation_type_name(*attestation_type).unwrap_or("unnamed")
                ),
            );
            line("content hash:", format!("{content_hash} (SHA3-256)"));
            line("schema id:", schema_id.clone());
            if let Some(m) = metadata_hash {
                line("metadata hash:", m.clone());
            }
            if let Some(h) = expires_at_height {
                line("expires at:", format!("height {h}"));
            }
        }
    }
    line("fee:", format!("{} venom", file.fields.fee));
    if file.fields.fee_tip != 0 {
        line("fee tip:", format!("{} venom", file.fields.fee_tip));
    }
    line("nonce:", file.fields.nonce.to_string());
    let key = AlgId::from_u16(file.fields.sig_alg_id).map_or("unknown", alg_name);
    line(
        "signing key:",
        format!(
            "0x{:04x} {key}, key version {}",
            file.fields.sig_alg_id, file.fields.sig_key_version
        ),
    );
    line("sha3-256:", file.sha3_256.clone());
    out
}

/// Sign a checked unsigned file with `keystore`.
///
/// Refused when the keystore is not the sender's, or when it would sign with
/// another key than the one the file names (the signature would cover other
/// bytes than the ones shown).
pub fn sign(
    file: &UnsignedTxFile,
    keystore: &pqc_keystore::Keystore,
    passphrase: &str,
) -> Result<SignedTxFile> {
    let checked = check_unsigned(file)?;
    let own = keystore.address()?;
    if own != checked.tx.sender.0 {
        bail!(
            "refused: this keystore is {}, the transaction is from {}",
            hex::encode(own),
            file.fields.sender
        );
    }
    let signed = keystore.sign_transaction(passphrase, &checked.fork_digest, &checked.cbor)?;
    let mut back = pqc_tx::codec::decode_tx(&signed)
        .map_err(|e| anyhow::anyhow!("failed to decode the signed transaction: {e}"))?;
    back.signature = vec![];
    let covered = pqc_tx::preimage::build_preimage(&checked.fork_digest, &back)
        .map_err(|e| anyhow::anyhow!("failed to build the signing preimage: {e}"))?;
    if covered != checked.preimage {
        bail!(
            "refused: this keystore signs with key 0x{:04x} version {}, the file names 0x{:04x} \
             version {}; prepare the transaction again with the right key",
            back.sig_alg_id.as_u16(),
            back.sig_key_version,
            file.fields.sig_alg_id,
            file.fields.sig_key_version
        );
    }
    Ok(SignedTxFile {
        format: SIGNED_FORMAT.to_owned(),
        chain_id: file.chain_id.clone(),
        tx_hash: hex::encode(pqc_crypto::shake256_32(&signed)),
        encoding: SUBMIT_ENCODING.to_owned(),
        tx_bytes: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &signed),
    })
}

/// The signed transaction bytes of a signed file, after checking that the
/// file is one, that the bytes decode as a signed transaction for its chain
/// and that its hash is the one recorded.
pub fn signed_bytes(file: &SignedTxFile) -> Result<Vec<u8>> {
    if file.format != SIGNED_FORMAT {
        bail!(
            "not a signed transaction file: format is {:?}, expected {SIGNED_FORMAT:?}",
            file.format
        );
    }
    if file.encoding != SUBMIT_ENCODING {
        bail!("unsupported encoding {:?}", file.encoding);
    }
    let bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &file.tx_bytes)
        .context("tx_bytes is not base64")?;
    let tx = pqc_tx::codec::decode_tx(&bytes)
        .map_err(|e| anyhow::anyhow!("tx_bytes is not a transaction: {e}"))?;
    if tx.signature.is_empty() {
        bail!("the transaction in the file is not signed");
    }
    if tx.chain_id != file.chain_id.as_bytes() {
        bail!("the transaction is for another chain than the file says");
    }
    if hex::encode(pqc_crypto::shake256_32(&bytes)) != file.tx_hash {
        bail!("tx_hash does not match the transaction bytes");
    }
    Ok(bytes)
}

#[cfg(test)]
mod sdk_vectors;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use pqc_crypto::{PublicKey, Signature, SignatureVerifier as _};

    const CHAIN: &str = "viper-offline-test";
    const PASS: &str = "offline-test";

    fn wallet(seed: u8) -> pqc_keystore::Keystore {
        pqc_keystore::Keystore::create_from_seed(
            CHAIN.as_bytes(),
            AlgId::MlDsa65,
            &[seed; 32],
            PASS,
        )
        .unwrap()
    }

    fn transfer_fields(sender: [u8; 32]) -> TxFields {
        TxFields {
            sender: hex::encode(sender),
            nonce: 7,
            fee: 12_345,
            fee_tip: 0,
            gas_limit: 200,
            sig_alg_id: AlgId::MlDsa65.as_u16(),
            sig_key_version: 1,
            body: TxBody::Transfer {
                recipient: hex::encode([0x42u8; 32]),
                amount: "1000".to_owned(),
            },
        }
    }

    fn digest() -> ForkDigest {
        ForkDigest::viper_research_1()
    }

    #[test]
    fn a_prepared_transfer_signs_and_the_signature_verifies() {
        let ks = wallet(0x11);
        let file = prepare(CHAIN, &digest(), transfer_fields(ks.address().unwrap())).unwrap();
        // The file survives a trip through JSON.
        let json = serde_json::to_string_pretty(&file).unwrap();
        let file: UnsignedTxFile = serde_json::from_str(&json).unwrap();
        let signed = sign(&file, &ks, PASS).unwrap();
        let signed: SignedTxFile =
            serde_json::from_str(&serde_json::to_string(&signed).unwrap()).unwrap();

        let bytes = signed_bytes(&signed).unwrap();
        let tx = pqc_tx::codec::decode_tx(&bytes).unwrap();
        assert_eq!(tx.nonce, 7);
        assert_eq!(tx.fee, 12_345);
        let mut unsigned = tx.clone();
        unsigned.signature = vec![];
        let preimage = pqc_tx::preimage::build_preimage(&digest(), &unsigned).unwrap();
        assert_eq!(hex::encode(&preimage), file.signing_preimage);
        pqc_crypto::MlDsaVerifier
            .verify(
                &PublicKey {
                    alg_id: AlgId::MlDsa65,
                    bytes: ks.public_key_bytes().unwrap(),
                },
                &preimage,
                &Signature {
                    alg_id: tx.sig_alg_id,
                    bytes: tx.signature.clone(),
                },
            )
            .unwrap();
    }

    #[test]
    fn the_transfer_payload_is_the_one_the_online_wallet_builds() {
        let ks = wallet(0x12);
        let file = prepare(CHAIN, &digest(), transfer_fields(ks.address().unwrap())).unwrap();
        let tx = check_unsigned(&file).unwrap().tx;
        assert_eq!(tx.msg_type, MsgType::TokenTransfer);
        assert_eq!(
            tx.payload,
            encode_transfer_payload(&[0x42; 32], 1000).unwrap()
        );
    }

    #[test]
    fn a_prepared_attestation_signs() {
        let ks = wallet(0x13);
        let sender = ks.address().unwrap();
        let mut fields = transfer_fields(sender);
        fields.body = TxBody::Attest {
            subject: hex::encode(sender),
            attestation_type: 1,
            content_hash: hex::encode([0xabu8; 32]),
            schema_id: hex::encode([0u8; 32]),
            metadata_hash: None,
            expires_at_height: Some(99),
        };
        let file = prepare(CHAIN, &digest(), fields).unwrap();
        assert!(summary(&file).contains("attestation_create"));
        let bytes = signed_bytes(&sign(&file, &ks, PASS).unwrap()).unwrap();
        let tx = pqc_tx::codec::decode_tx(&bytes).unwrap();
        assert_eq!(tx.msg_type, MsgType::AttestationCreate);
    }

    #[test]
    fn a_changed_display_field_is_refused() {
        let ks = wallet(0x14);
        let mut file = prepare(CHAIN, &digest(), transfer_fields(ks.address().unwrap())).unwrap();
        // The attacker shows a small amount, the bytes still say 1000.
        file.fields.body = TxBody::Transfer {
            recipient: hex::encode([0x42u8; 32]),
            amount: "1".to_owned(),
        };
        let err = sign(&file, &ks, PASS).unwrap_err().to_string();
        assert!(err.contains("do not match its fields"), "{err}");

        let mut file = prepare(CHAIN, &digest(), transfer_fields(ks.address().unwrap())).unwrap();
        file.fields.fee = 1;
        assert!(check_unsigned(&file).is_err());

        let mut file = prepare(CHAIN, &digest(), transfer_fields(ks.address().unwrap())).unwrap();
        file.fork_digest = "00000000".to_owned();
        assert!(check_unsigned(&file).is_err());
    }

    #[test]
    fn changed_bytes_or_digest_are_refused() {
        let ks = wallet(0x15);
        let good = prepare(CHAIN, &digest(), transfer_fields(ks.address().unwrap())).unwrap();

        // Bytes of another transaction, digest left as it was.
        let mut other = transfer_fields(ks.address().unwrap());
        other.nonce = 8;
        let other = prepare(CHAIN, &digest(), other).unwrap();
        let mut file = good.clone();
        file.unsigned_tx_cbor = other.unsigned_tx_cbor.clone();
        assert!(sign(&file, &ks, PASS).is_err());

        let mut file = good.clone();
        file.sha3_256 = hex::encode([0u8; 32]);
        let err = check_unsigned(&file).unwrap_err().to_string();
        assert!(err.contains("SHA3-256"), "{err}");

        let mut file = good.clone();
        file.signing_preimage = hex::encode([0u8; 32]);
        assert!(check_unsigned(&file).is_err());

        let mut file = good;
        file.format = "viper-unsigned-tx/2".to_owned();
        assert!(check_unsigned(&file).is_err());
    }

    #[test]
    fn another_keystore_is_refused() {
        let sender = wallet(0x16);
        let stranger = wallet(0x17);
        let file = prepare(CHAIN, &digest(), transfer_fields(sender.address().unwrap())).unwrap();
        let err = sign(&file, &stranger, PASS).unwrap_err().to_string();
        assert!(err.contains("this keystore is"), "{err}");
    }

    #[test]
    fn a_file_naming_another_key_is_refused() {
        let ks = wallet(0x18);
        let mut fields = transfer_fields(ks.address().unwrap());
        fields.sig_alg_id = AlgId::MlDsa87.as_u16();
        let file = prepare(CHAIN, &digest(), fields).unwrap();
        let err = sign(&file, &ks, PASS).unwrap_err().to_string();
        assert!(err.contains("signs with key"), "{err}");
    }

    #[test]
    fn a_signed_file_with_a_wrong_hash_is_refused() {
        let ks = wallet(0x19);
        let file = prepare(CHAIN, &digest(), transfer_fields(ks.address().unwrap())).unwrap();
        let mut signed = sign(&file, &ks, PASS).unwrap();
        assert!(signed_bytes(&signed).is_ok());
        signed.tx_hash = hex::encode([0u8; 32]);
        assert!(signed_bytes(&signed).is_err());
    }
}
