/**
 * Signing against the shared vectors `sdk/test-vectors/signing.json`, written
 * and checked by the Rust node code (`crates/pqcd/src/offline_tx/sdk_vectors.rs`)
 * and read by the Python suite too. Offline: no network.
 */

import * as fs from "fs";
import * as path from "path";
import { inspect } from "util";
import {
  SIGNED_TX_FORMAT,
  Signer,
  UnsignedTx,
  bytesToHex,
  checkUnsignedTxFile,
  coSigningKeyAddTx,
  decodeTransaction,
  deriveAddress,
  encodeTransaction,
  hexToBytes,
  parseSignedTxFile,
  parseUnsignedTxFile,
  prepareUnsignedTxFile,
  shortAttestationTx,
  signTransaction,
  signUnsignedTxFile,
  signatureEnvelope,
  signedSize,
  signedTxFileBytes,
  signedTxFileJson,
  signingPreimage,
  taggedHash,
  transactionHash,
  transferTx,
  unsignedTxFileJson,
  unsignedTxSummary,
  verifyTransaction,
} from "../index";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const V: any = JSON.parse(
  fs.readFileSync(path.join(__dirname, "../../../test-vectors/signing.json"), "utf8")
);
const CHAIN: string = V.chain_id;
const DIGEST: string = V.fork_digest;
const signer = Signer.fromSeed(V.key.seed, CHAIN);
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const txCase = (name: string): any => V.transactions.find((t: { name: string }) => t.name === name);

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function unsignedOf(t: any): UnsignedTx {
  return {
    chainId: t.chain_id,
    msgType: t.msg_type,
    sender: t.sender,
    nonce: BigInt(t.nonce),
    fee: BigInt(t.fee),
    feeTip: BigInt(t.fee_tip),
    gasLimit: BigInt(t.gas_limit),
    payload: hexToBytes(t.payload),
    sigAlgId: t.sig_alg_id,
    sigKeyVersion: t.sig_key_version,
  };
}

describe("keys", () => {
  test("tagged_hash matches the node", () => {
    for (const th of V.tagged_hash) {
      expect(bytesToHex(taggedHash(th.tag, hexToBytes(th.data)))).toBe(th.hash);
    }
  });

  test("seed → public key → address", () => {
    expect(bytesToHex(signer.publicKey)).toBe(V.key.public_key);
    expect(signer.addressHex).toBe(V.key.address);
    expect(bytesToHex(deriveAddress(CHAIN, 2, signer.publicKey))).toBe(V.key.address);
    // The same key on another chain is another address.
    expect(bytesToHex(deriveAddress("viper-other", 2, signer.publicKey))).not.toBe(V.key.address);
    // The seed is not printed with the object.
    const shown = inspect(signer, { depth: 5, showHidden: true });
    expect(shown).not.toContain(V.key.seed.slice(0, 16));
    expect(JSON.stringify(signer)).not.toContain(V.key.seed.slice(0, 16));
  });

  test("the SLH-DSA co-signing key derives as in the node", () => {
    expect(bytesToHex(signer.coSigningPublicKey())).toBe(V.key.co_signing_public_key);
  });

  // argon2id with the 64 MiB of a real keystore takes about a minute under
  // Jest (globals of a vm context are slow in its hot loop; a second in plain
  // Node.js): it runs once, the other cases use the same keystore under light
  // parameters, which the reader takes from the file like any other.
  test("a pqcd keystore (64 MiB argon2id) opens with its passphrase", () => {
    const k = Signer.fromKeystore(JSON.stringify(V.keystore.file), V.keystore.passphrase);
    expect(k.addressHex).toBe(V.key.address);
    expect(k.chainId).toBe(CHAIN);
    k.destroy();
    expect(() => k.sign(new Uint8Array(32))).toThrow(/destroyed/);
  }, 300000);

  test("a wrong passphrase or a keystore that does not match its seed is refused", () => {
    const light = V.keystore.light_file;
    expect(Signer.fromKeystore(light, V.keystore.passphrase).addressHex).toBe(V.key.address);
    expect(() => Signer.fromKeystore(light, "not the passphrase")).toThrow(/wrong passphrase/);
    const tampered = { ...light, address: "00".repeat(32) };
    expect(() => Signer.fromKeystore(tampered, V.keystore.passphrase)).toThrow(/does not match/);
    expect(() => Signer.fromKeystore({ ...light, alg_id: "0x0003" }, V.keystore.passphrase)).toThrow(/ML-DSA-65/);
  });
});

describe("transactions", () => {
  const names: string[] = V.transactions.map((t: { name: string }) => t.name);
  test.each(names)("%s: bytes, preimage, hash", (name: string) => {
    const v = txCase(name);
    const tx = unsignedOf(v.tx);
    expect(bytesToHex(encodeTransaction(tx))).toBe(v.unsigned_cbor);
    expect(bytesToHex(signingPreimage(DIGEST, tx))).toBe(v.signing_preimage);
    const sig = hexToBytes(v.signature);
    expect(bytesToHex(signatureEnvelope(2, sig))).toBe(v.signature_envelope);
    const signed = encodeTransaction(tx, sig);
    expect(bytesToHex(signed)).toBe(v.signed_cbor);
    expect(transactionHash(signed)).toBe(v.tx_hash);
    // The node's signature verifies here; it does not under another digest.
    expect(verifyTransaction(signed, DIGEST, signer.publicKey)).toBe(true);
    expect(verifyTransaction(signed, "00000000", signer.publicKey)).toBe(false);
    const back = decodeTransaction(signed);
    expect(bytesToHex(back.signature)).toBe(v.signature);
    expect(bytesToHex(encodeTransaction(back))).toBe(v.unsigned_cbor);

    // A fresh signature (hedged: other bytes) verifies too.
    const mine = signTransaction(signer, DIGEST, tx);
    expect(verifyTransaction(mine.txBytes, DIGEST, signer.publicKey)).toBe(true);
    expect(bytesToHex(encodeTransaction(decodeTransaction(mine.txBytes)))).toBe(v.unsigned_cbor);
    expect(mine.txHash).toBe(transactionHash(mine.txBytes));
    expect(signedSize(tx)).toBe(mine.txBytes.length);
  });

  test("the builders give the payloads of pqcd wallet", () => {
    const t = txCase("transfer").tx;
    const transfer = transferTx({
      chainId: CHAIN,
      sender: signer.address,
      recipient: "42".repeat(32),
      amount: 1000n,
      nonce: 7,
      fee: 12345,
    });
    expect(bytesToHex(encodeTransaction(transfer))).toBe(txCase("transfer").unsigned_cbor);
    expect(bytesToHex(transfer.payload)).toBe(t.payload);

    const short = shortAttestationTx({
      chainId: CHAIN,
      sender: signer.address,
      nonce: 7,
      fee: 12345,
      fields: {
        subject: signer.address,
        attestationType: 1,
        contentHash: "ab".repeat(32),
        schemaId: "00".repeat(32),
        metadataHash: "cd".repeat(32),
        expiresAtHeight: 99999,
        accept256BitHash: true,
      },
    });
    expect(bytesToHex(encodeTransaction(short))).toBe(txCase("attestation_short").unsigned_cbor);

    const keyAdd = coSigningKeyAddTx(signer, {
      chainId: CHAIN,
      nonce: 7,
      fee: 12345,
      keyVersion: 2,
      validFromHeight: 35700,
    });
    expect(bytesToHex(encodeTransaction(keyAdd))).toBe(txCase("key_add_co_signing_key").unsigned_cbor);
  });

  test("refusals", () => {
    const tx = unsignedOf(txCase("transfer").tx);
    const stranger = Signer.fromSeed("11".repeat(32), CHAIN);
    expect(() => signTransaction(stranger, DIGEST, tx)).toThrow(/sender/);
    const elsewhere = Signer.fromSeed(V.key.seed, "viper-other");
    expect(() => signTransaction(elsewhere, DIGEST, { ...tx, sender: elsewhere.address })).toThrow(/is for/);
    expect(() => signTransaction(signer, DIGEST, { ...tx, sigAlgId: 3 })).toThrow(/ML-DSA-65/);
    expect(() => encodeTransaction({ ...tx, sigAlgId: 0x7777 })).toThrow(/unknown sigAlgId/);
    expect(() =>
      transferTx({ chainId: CHAIN, sender: signer.address, recipient: signer.address, amount: 1n, nonce: 0, fee: 1 })
    ).toThrow(/itself/);
    expect(() =>
      transferTx({ chainId: CHAIN, sender: signer.address, recipient: "42".repeat(32), amount: 0n, nonce: 0, fee: 1 })
    ).toThrow(/zero/);
  });

  test("only the canonical encoding decodes", () => {
    const v = txCase("transfer");
    const signed = hexToBytes(v.signed_cbor);
    // Same transaction with an explicit zero tip (key 7): not canonical.
    const hex: string = v.signed_cbor;
    expect(hex.startsWith("ab")).toBe(true);
    const withTip = hexToBytes("ac" + hex.slice(2).replace("061930390818c8", "0619303907000818c8"));
    expect(withTip.length).toBe(signed.length + 2);
    expect(() => decodeTransaction(withTip)).toThrow(/canonical form/);
    expect(() => decodeTransaction(new Uint8Array([...signed, 0]))).toThrow(/trailing/);
    expect(() => decodeTransaction(signed.slice(0, 100))).toThrow(/canonical/);
  });
});

describe("offline files (viper-unsigned-tx/1, viper-signed-tx/1)", () => {
  const text: string = V.offline.unsigned_file_text;

  test("read and written back byte for byte as pqcd writes them", () => {
    for (const t of [V.offline.unsigned_file_text, V.offline.attest_unsigned_file_text]) {
      const file = parseUnsignedTxFile(t);
      expect(unsignedTxFileJson(file)).toBe(t);
      expect(unsignedTxFileJson(prepareUnsignedTxFile(file.chain_id, file.fork_digest, file.fields))).toBe(t);
      checkUnsignedTxFile(file, { expectedChainId: CHAIN });
      expect(unsignedTxSummary(file)).toContain(file.sha3_256);
    }
    expect(signedTxFileJson(parseSignedTxFile(V.offline.signed_file_text))).toBe(V.offline.signed_file_text);
  });

  test("the file pqcd signed is accepted and verifies", () => {
    const bytes = signedTxFileBytes(parseSignedTxFile(V.offline.signed_file_text));
    expect(verifyTransaction(bytes, DIGEST, signer.publicKey)).toBe(true);
    const checked = checkUnsignedTxFile(parseUnsignedTxFile(text));
    expect(bytesToHex(signingPreimage(DIGEST, decodeTransaction(bytes)))).toBe(bytesToHex(checked.preimage));
  });

  test("round trip: sign here, the result is a file broadcast accepts", () => {
    const signed = signUnsignedTxFile(parseUnsignedTxFile(text), signer, { expectedChainId: CHAIN });
    expect(signed.format).toBe(SIGNED_TX_FORMAT);
    const reread = parseSignedTxFile(signedTxFileJson(signed));
    const bytes = signedTxFileBytes(reread);
    expect(verifyTransaction(bytes, DIGEST, signer.publicKey)).toBe(true);
    expect(signed.tx_hash).toBe(transactionHash(bytes));
    const attest = signUnsignedTxFile(parseUnsignedTxFile(V.offline.attest_unsigned_file_text), signer);
    expect(decodeTransaction(signedTxFileBytes(attest)).msgType).toBe(0x0100);
  });

  test("an edited file is refused", () => {
    const fresh = () => parseUnsignedTxFile(text);
    let f = fresh();
    (f.fields.body as { amount: string }).amount = "1";
    expect(() => checkUnsignedTxFile(f)).toThrow(/do not match its fields/);
    f = fresh();
    f.fields.fee = 1;
    expect(() => checkUnsignedTxFile(f)).toThrow(/do not match/);
    f = fresh();
    f.fork_digest = "00000000";
    expect(() => checkUnsignedTxFile(f)).toThrow(/preimage/);
    f = fresh();
    f.sha3_256 = "00".repeat(32);
    expect(() => checkUnsignedTxFile(f)).toThrow(/SHA3-256/);
    f = fresh();
    f.signing_preimage = "00".repeat(32);
    expect(() => checkUnsignedTxFile(f)).toThrow(/preimage/);
    f = fresh();
    f.format = "viper-unsigned-tx/2";
    expect(() => checkUnsignedTxFile(f)).toThrow(/format/);
    f = fresh();
    expect(() => checkUnsignedTxFile(f, { expectedChainId: "viper-other" })).toThrow(/chain/);
    const extra = JSON.parse(text);
    extra.fields.memo = "x";
    expect(() => parseUnsignedTxFile(extra)).toThrow(/unknown field `memo`/);
    const toSelf = JSON.parse(text);
    toSelf.fields.body.recipient = toSelf.fields.sender;
    expect(() => checkUnsignedTxFile(parseUnsignedTxFile(toSelf))).toThrow(/oneself/);
  });

  test("another key, another algorithm, a bad signed file are refused", () => {
    const stranger = Signer.fromSeed("11".repeat(32), CHAIN);
    expect(() => signUnsignedTxFile(parseUnsignedTxFile(text), stranger)).toThrow(/this keystore is/);
    const sender = parseUnsignedTxFile(text).fields.sender;
    const other = prepareUnsignedTxFile(CHAIN, DIGEST, {
      ...parseUnsignedTxFile(text).fields,
      sender,
      sig_alg_id: 3,
    });
    expect(() => signUnsignedTxFile(other, signer)).toThrow(/signs with key/);
    const bad = parseSignedTxFile(V.offline.signed_file_text);
    expect(() => signedTxFileBytes({ ...bad, tx_hash: "00".repeat(32) })).toThrow(/tx_hash/);
    expect(() => signedTxFileBytes({ ...bad, chain_id: "viper-other" })).toThrow(/another chain/);
    expect(() => signedTxFileBytes({ ...bad, tx_bytes: "!!" })).toThrow(/base64/);
  });
});
