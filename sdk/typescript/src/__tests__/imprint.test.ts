import {
  BLOB_SCHEMA_ID,
  Blob,
  BlobReader,
  CHUNK_SIZE,
  OBJECT_PROOF_FORMAT,
  Tree,
  blobImprint,
  chunkLeaf,
  followProof,
  merkleProof,
  merkleRoot,
  merkleRootFromProof,
  objectSchemaId,
} from "../imprint";
import type { ObjectProof } from "../imprint";
import { bytesToHex } from "../utils";

const text = (s: string): Uint8Array => new TextEncoder().encode(s);

describe("imprint", () => {
  // Vectors of specs/imprint.md, computed by an independent implementation.
  it("matches the vectors", () => {
    expect(bytesToHex(blobImprint(new Uint8Array()))).toBe(
      "4184f79fc4972b563078b1cc415a7432b947d796322167fb2a211143f89acacd709d752d2934c0ea2670c368728ea4cf"
    );
    expect(bytesToHex(blobImprint(text("abc")))).toBe(
      "bf54550b3f604d18ebffcc610bb5d224d3706fa39cb378e5d65a051f761e7bc1e71974554cd411819462ce2224953d34"
    );
    expect(bytesToHex(new Tree([]).imprint)).toBe(
      "609b8dc0d565960fa81dd9e246ed2f994594cdaf54dbf7e6e016220dd62e856bc6c70eed4d4ac41b9865a2d3c3b2e643"
    );
    const tree = new Tree([
      { name: "b", kind: "blob", imprint: blobImprint(text("abc")) },
      { name: "a", kind: "tree", imprint: new Tree([]).imprint },
      { name: "c", kind: "blob", imprint: blobImprint(new Uint8Array()) },
    ]);
    expect(bytesToHex(tree.imprint)).toBe(
      "5981042743c2097f8f637621ac93ff6af1f89c1d201f7963a2bf8578858add86efaf0b956b5b90221ccf30f1bb925186"
    );
    expect(objectSchemaId("blob")).toBe(BLOB_SCHEMA_ID);
  });

  it("matches the three-chunk vector, whole and in pieces", () => {
    const three = new Uint8Array(2 * CHUNK_SIZE + 1).map((_, i) => i % 256);
    const expected =
      "35f37b45da1d2f2172b3ee6ffc7b9a10e998ad7b6d12074b40ab814d6bc2b0a2e905a412c0c7b46d282b3af5dfb63457";
    const whole = Blob.of(three);
    expect(bytesToHex(whole.imprint)).toBe(expected);
    const reader = new BlobReader();
    for (let i = 0; i < three.length; i += 300_000) reader.update(three.subarray(i, i + 300_000));
    expect(bytesToHex(reader.finish().imprint)).toBe(expected);

    // The last chunk, one byte, proved inside a folder two levels down.
    const inner = new Tree([{ name: "weights.bin", kind: "blob", imprint: whole.imprint }]);
    const outer = new Tree([
      { name: "model", kind: "tree", imprint: inner.imprint },
      { name: "card.md", kind: "blob", imprint: blobImprint(text("a model")) },
    ]);
    const proof: ObjectProof = {
      format: OBJECT_PROOF_FORMAT,
      root: { kind: "tree", imprint: bytesToHex(outer.imprint) },
      steps: [outer.entryStep("model"), inner.entryStep("weights.bin"), whole.chunkStep(2)],
    };
    expect(followProof(proof, three.subarray(2 * CHUNK_SIZE))).toEqual({ chunk: 2 });
    expect(() => followProof(proof)).toThrow("no chunk was given");
    expect(() => followProof(proof, new Uint8Array([9]))).toThrow("does not lead");
    expect(() => followProof(proof, new Uint8Array(2))).toThrow("is 1 bytes");
    const file: ObjectProof = { ...proof, steps: proof.steps.slice(0, 2) };
    expect(followProof(file)).toEqual({ kind: "blob", imprint: bytesToHex(whole.imprint) });
    const renamed: ObjectProof = JSON.parse(JSON.stringify(file));
    (renamed.steps[0] as { tree: { name: string } }).tree.name = "modem";
    expect(() => followProof(renamed)).toThrow("does not lead");
    expect(() => followProof({ ...file, root: { kind: "blob", imprint: file.root.imprint } })).toThrow(
      "is about a tree"
    );
  }, 300_000);

  it("proves every leaf only at its place", () => {
    for (let n = 1; n <= 9; n++) {
      const leaves = Array.from({ length: n }, (_, i) => chunkLeaf(new Uint8Array([i])));
      const root = bytesToHex(merkleRoot(leaves));
      for (let i = 0; i < n; i++) {
        const proof = merkleProof(leaves, i);
        expect(bytesToHex(merkleRootFromProof(leaves[i], i, n, proof))).toBe(root);
        for (let j = 0; j < n; j++) {
          if (j === i) continue;
          let moved: string | undefined;
          try {
            moved = bytesToHex(merkleRootFromProof(leaves[i], j, n, proof));
          } catch {
            moved = undefined;
          }
          expect(moved).not.toBe(root);
        }
      }
    }
  });

  it("refuses bad names", () => {
    const entry = (name: string) => ({ name, kind: "blob" as const, imprint: new Uint8Array(48) });
    for (const bad of ["", ".", "..", "a/b", "a\0b", "n".repeat(256)]) {
      expect(() => new Tree([entry(bad)])).toThrow();
    }
    expect(() => new Tree([entry("a"), entry("a")])).toThrow("two entries");
    expect(new Tree([entry("n".repeat(255))]).entries.length).toBe(1);
  });
});
