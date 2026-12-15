/**
 * Attestation payloads: the long-lived profile is the default, the 32-byte
 * form an explicit opt-in. The vectors are asserted byte for byte by the Rust
 * encoder too (`crates/pqc-types/src/attestation_lt.rs`,
 * `sdk_vectors_match_the_rust_encoder`) and by the Python SDK.
 */

import { createHash } from "crypto";

import {
  DEFAULT_FINGERPRINT_ALG,
  FINGERPRINT_ALGS,
  MSG_TYPE_ATTESTATION_CREATE,
  MSG_TYPE_ATTESTATION_CREATE_LT,
  attestationCosigPreimage,
  bytesToHex,
  encodeAttestationPayload,
  encodeShortAttestationPayload,
  fingerprint,
  hexToBytes,
  sha3,
  type AttestationFields,
} from "../index";

const ABC = new Uint8Array([0x61, 0x62, 0x63]);
const ABC_SHA3_384 =
  "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2" +
  "98d88cea927ac7f539f1edf228376d25";
const PAYLOAD =
  "a90158201111111111111111111111111111111111111111111111111111111111111111" +
  "02010301045830" +
  ABC_SHA3_384 +
  "055820" +
  "2222222222222222222222222222222222222222222222222222222222222222" +
  "071a000f424008182109020a45ababababab";
const PREIMAGE =
  "56495045522d4154544553542d4c542d434f5349472d563101020304" +
  "3333333333333333333333333333333333333333333333333333333333333333" +
  "0000000000000007" +
  "1111111111111111111111111111111111111111111111111111111111111111" +
  "00010130" +
  ABC_SHA3_384 +
  "2222222222222222222222222222222222222222222222222222222222222222" +
  "000100000000000f4240002100000002";
const SHORT =
  "a40158201111111111111111111111111111111111111111111111111111111111111111" +
  "02010358204444444444444444444444444444444444444444444444444444444444444444" +
  "0458202222222222222222222222222222222222222222222222222222222222222222";

const fill = (byte: number, length: number) => new Uint8Array(length).fill(byte);

const FIELDS: AttestationFields = {
  subject: fill(0x11, 32),
  attestationType: 1,
  fingerprint: hexToBytes(ABC_SHA3_384),
  schemaId: "22".repeat(32),
  cosigKeyVersion: 2,
  expiresAtHeight: 1_000_000,
};
const BINDING = { forkDigest: "01020304", sender: fill(0x33, 32), nonce: 7 };

describe("fingerprints", () => {
  test("SHA-3 matches the platform on every block boundary", () => {
    for (const bits of [384, 512] as const) {
      const rate = 200 - bits / 4;
      for (const length of [0, 1, 3, rate - 1, rate, rate + 1, 2 * rate, 1000]) {
        const data = new Uint8Array(length).map((_, i) => (i * 31 + 7) & 0xff);
        const expected = createHash(`sha3-${bits}`).update(data).digest("hex");
        expect(bytesToHex(sha3(data, bits))).toBe(expected);
      }
    }
    expect(() => sha3(ABC, 256 as never)).toThrow();
  });

  test("the default is SHA3-384, and nothing is shorter than 384 bits", async () => {
    expect(DEFAULT_FINGERPRINT_ALG).toBe("sha3-384");
    expect(bytesToHex(await fingerprint(ABC))).toBe(ABC_SHA3_384);
    expect(Object.values(FINGERPRINT_ALGS).every((a) => a.length >= 48)).toBe(true);
    for (const name of ["sha-384", "sha-512", "sha3-512"] as const) {
      const node = name.startsWith("sha3") ? name : name.replace("-", "");
      expect(bytesToHex(await fingerprint(ABC, name))).toBe(
        createHash(node).update(ABC).digest("hex")
      );
    }
  });

  test("no 256-bit fingerprint", async () => {
    for (const name of ["sha-256", "sha3-256", "sha256", "toString"]) {
      await expect(fingerprint(ABC, name as never)).rejects.toThrow(
        "256-bit hash is not one of them"
      );
    }
  });
});

describe("attestation payloads", () => {
  test("the default payload is the long-lived profile", () => {
    expect(MSG_TYPE_ATTESTATION_CREATE_LT).toBe(0x0103);
    expect(bytesToHex(encodeAttestationPayload(FIELDS, fill(0xab, 5)))).toBe(PAYLOAD);
  });

  test("co-signature preimage", () => {
    expect(bytesToHex(attestationCosigPreimage(BINDING, FIELDS))).toBe(PREIMAGE);
  });

  test("optional fields and 512 bits", async () => {
    const fields: AttestationFields = {
      ...FIELDS,
      fingerprintAlg: "sha-512",
      fingerprint: await fingerprint(ABC, "sha-512"),
      metadataHash: fill(0x55, 32),
      expiresAtHeight: undefined,
    };
    const payload = encodeAttestationPayload(fields, fill(0xab, 300));
    expect(payload.length).toBe(486);
    expect(createHash("sha256").update(payload).digest("hex")).toBe(
      "c1b3dd19ce264cf5c191619d3ec59ebe36fc9f1e82bd46228bc2a0bdba964726"
    );
    expect(
      createHash("sha256").update(attestationCosigPreimage(BINDING, fields)).digest("hex")
    ).toBe("f88a92126ac56660f177f3a4aa89f5d1ba94398a4bfdd6e8484db5b214824ed7");
  });

  test("versions and links (rules version 9)", () => {
    const fields: AttestationFields = {
      ...FIELDS,
      previous: fill(0x66, 32),
      links: [
        { relation: 2, target: fill(0x44, 32) },
        { relation: 1, target: "77".repeat(32) },
      ],
    };
    const payload = encodeAttestationPayload(fields, fill(0xab, 5));
    expect(payload.length).toBe(253);
    expect(createHash("sha256").update(payload).digest("hex")).toBe(
      "15caeca40d034b21b35ebf0385e3d619ee16ad70406c937953ba2c02ac465296"
    );
    const preimage = attestationCosigPreimage(BINDING, fields);
    expect(preimage.length).toBe(304);
    expect(createHash("sha256").update(preimage).digest("hex")).toBe(
      "f48494d56b5fd83f36d54d9d9e554408cf9a50c509ee19bb410c1dc0eebc07dd"
    );
    const link = { relation: 1, target: fill(0x44, 32) };
    expect(() => encodeAttestationPayload({ ...FIELDS, links: [link, link] }, fill(0xab, 1))).toThrow(
      "duplicate"
    );
    expect(() =>
      encodeAttestationPayload({ ...FIELDS, links: [{ ...link, relation: 0 }] }, fill(0xab, 1))
    ).toThrow();
    expect(() =>
      encodeAttestationPayload(
        { ...FIELDS, links: Array.from({ length: 17 }, (_, i) => ({ relation: 1, target: fill(i, 32) })) },
        fill(0xab, 1)
      )
    ).toThrow("at most 16");
    expect(() => encodeAttestationPayload({ ...FIELDS, previous: fill(0x66, 31) }, fill(0xab, 1))).toThrow();
  });

  test("a 32-byte hash is refused by the default encoder", () => {
    const short = { ...FIELDS, fingerprint: fill(0x44, 32) };
    expect(() => encodeAttestationPayload(short, fill(1, 1))).toThrow("exactly 48 bytes");
    expect(() =>
      encodeAttestationPayload({ ...FIELDS, fingerprintAlg: "sha3-512" }, fill(1, 1))
    ).toThrow("exactly 64 bytes");
    expect(() => encodeAttestationPayload(FIELDS, new Uint8Array(0))).toThrow();
  });

  test("the short form needs an explicit opt-in", () => {
    const fields = {
      subject: fill(0x11, 32),
      attestationType: 1,
      contentHash: fill(0x44, 32),
      schemaId: fill(0x22, 32),
    };
    expect(() => encodeShortAttestationPayload(fields as never)).toThrow("accept256BitHash: true");
    expect(() =>
      encodeShortAttestationPayload({ ...fields, accept256BitHash: 1 } as never)
    ).toThrow();
    expect(MSG_TYPE_ATTESTATION_CREATE).toBe(0x0100);
    expect(bytesToHex(encodeShortAttestationPayload({ ...fields, accept256BitHash: true }))).toBe(
      SHORT
    );
    const withOptions = encodeShortAttestationPayload({
      ...fields,
      accept256BitHash: true,
      metadataHash: fill(0x55, 32),
      expiresAtHeight: 9,
    });
    expect(withOptions[0]).toBe(0xa6);
    expect(Array.from(withOptions.slice(-2))).toEqual([6, 9]);
    expect(() =>
      encodeShortAttestationPayload({
        ...fields,
        contentHash: fill(0x44, 48),
        accept256BitHash: true,
      })
    ).toThrow("exactly 32 bytes");
  });

  test("bad fields", () => {
    expect(() => encodeAttestationPayload({ ...FIELDS, subject: fill(1, 31) }, fill(1, 1))).toThrow();
    expect(() =>
      encodeAttestationPayload({ ...FIELDS, attestationType: 70000 }, fill(1, 1))
    ).toThrow();
    expect(() =>
      encodeAttestationPayload({ ...FIELDS, attestationType: 1.5 }, fill(1, 1))
    ).toThrow();
    expect(() => attestationCosigPreimage({ ...BINDING, forkDigest: "0102" }, FIELDS)).toThrow();
  });
});
