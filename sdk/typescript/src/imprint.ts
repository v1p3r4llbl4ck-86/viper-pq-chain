/**
 * The imprint: one fingerprint for any digital object (`specs/imprint.md`).
 *
 * An object is a **blob** (bytes, cut into chunks of 1 MiB) or a **tree**
 * (named entries, each a blob or a tree). Either reduces to 48 bytes of
 * SHA3-384, and one part of it (an entry however deep, or one chunk of a
 * large file) is proved with a list of siblings.
 *
 * To anchor an object, put its imprint in an ordinary long-lived attestation
 * (`encodeAttestationPayload`) with `fingerprintAlg` `sha3-384` and
 * `schemaId` `BLOB_SCHEMA_ID` or `TREE_SCHEMA_ID`.
 *
 * This module has no file system: it runs in a browser. SHA3 here is plain
 * TypeScript, a few megabytes per second; for large files use `pqcd imprint`.
 */

import { sha3 } from "./attest.js";
import { concatBytes } from "./tx.js";
import { bytesToHex, hexToBytes } from "./utils.js";

export const CHUNK_SIZE = 1 << 20;
export const MAX_NAME_BYTES = 255;
export const MAX_PROOF_STEPS = 64;
export const MAX_STEP_SIBLINGS = 64;
export const OBJECT_PROOF_FORMAT = "viper-object-proof-v1";

export type ObjectKind = "blob" | "tree";

/** `schema_id` of an attestation whose fingerprint is a blob imprint. */
export const BLOB_SCHEMA_ID = "8266bf66a5d5dd4b99bb9c817a4c21711273f848cc3e19c6cfd90d79e7632ee4";
/** `schema_id` of an attestation whose fingerprint is a tree imprint. */
export const TREE_SCHEMA_ID = "67225c710c66da06f5e85ec4d67d0e93f00067e485295511eff695ae2fc50357";

/** The `schema_id` (hex) that declares an imprint of `kind`. */
export function objectSchemaId(kind: ObjectKind): string {
  return kindByte(kind) === 1 ? BLOB_SCHEMA_ID : TREE_SCHEMA_ID;
}

const ascii = (text: string): Uint8Array => new TextEncoder().encode(text);
const h = (...parts: Uint8Array[]): Uint8Array => sha3(concatBytes(parts), 384);

function kindByte(kind: string): number {
  if (kind === "blob") return 1;
  if (kind === "tree") return 2;
  throw new Error(`unknown kind ${JSON.stringify(kind)}: blob or tree`);
}

function u64be(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0) throw new Error("not a size");
  const out = new Uint8Array(8);
  let rest = BigInt(value);
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(rest & 0xffn);
    rest >>= 8n;
  }
  return out;
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

const node = (left: Uint8Array, right: Uint8Array): Uint8Array =>
  h(ascii("VIPER-OBJ-NODE-V1"), left, right);

function nextLevel(level: Uint8Array[]): Uint8Array[] {
  const next: Uint8Array[] = [];
  for (let i = 0; i < level.length; i += 2) {
    next.push(i + 1 < level.length ? node(level[i], level[i + 1]) : level[i]);
  }
  return next;
}

/** Root over `leaves`; a level with an odd count carries its last node up. */
export function merkleRoot(leaves: Uint8Array[]): Uint8Array {
  if (leaves.length === 0) throw new Error("a Merkle tree needs at least one leaf");
  let level = leaves;
  while (level.length > 1) level = nextLevel(level);
  return level[0];
}

/** Siblings of the leaf at `index`, from the leaf up. */
export function merkleProof(leaves: Uint8Array[], index: number): Uint8Array[] {
  if (!Number.isInteger(index) || index < 0 || index >= leaves.length) {
    throw new Error(`index ${index} is outside a tree of ${leaves.length} leaves`);
  }
  const siblings: Uint8Array[] = [];
  let level = leaves;
  let position = index;
  while (level.length > 1) {
    const sibling = position % 2 === 1 ? position - 1 : position + 1;
    if (sibling < level.length) siblings.push(level[sibling]);
    level = nextLevel(level);
    position = Math.floor(position / 2);
  }
  return siblings;
}

/**
 * The root `siblings` lead to from the leaf at `index` of `count`. The number
 * of siblings must be exactly the one that position needs.
 */
export function merkleRootFromProof(
  leaf: Uint8Array,
  index: number,
  count: number,
  siblings: Uint8Array[]
): Uint8Array {
  if (!Number.isSafeInteger(index) || !Number.isSafeInteger(count) || index < 0 || index >= count) {
    throw new Error(`index ${index} is outside a tree of ${count} leaves`);
  }
  let running = leaf;
  let position = index;
  let width = count;
  let used = 0;
  while (width > 1) {
    if (!(position === width - 1 && width % 2 === 1)) {
      if (used >= siblings.length) throw new Error("the proof has too few siblings for that position");
      const sibling = siblings[used++];
      running = position % 2 === 1 ? node(sibling, running) : node(running, sibling);
    }
    position = Math.floor(position / 2);
    width = Math.ceil(width / 2);
  }
  if (used !== siblings.length) throw new Error("the proof has too many siblings for that position");
  return running;
}

// ── blob ────────────────────────────────────────────────────────────────────

export const chunkLeaf = (chunk: Uint8Array): Uint8Array => h(ascii("VIPER-OBJ-CHUNK-V1"), chunk);

/** Chunks of a blob of `size` bytes. An empty blob has one, empty. */
export const chunkCount = (size: number): number => (size === 0 ? 1 : Math.ceil(size / CHUNK_SIZE));

export const blobImprintFromRoot = (size: number, root: Uint8Array): Uint8Array =>
  h(ascii("VIPER-OBJ-BLOB-V1"), u64be(size), root);

export interface ChunkStep {
  chunk: { size: number; index: number; siblings: string[] };
}
export interface TreeStep {
  tree: {
    count: number;
    index: number;
    name: string;
    kind: ObjectKind;
    imprint: string;
    siblings: string[];
  };
}
export type ObjectProofStep = TreeStep | ChunkStep;

export interface ObjectProof {
  format: string;
  root: { kind: ObjectKind; imprint: string };
  anchor?: { chain_id: string; attestation_id: string };
  steps: ObjectProofStep[];
}

/** A blob read to the end: its size and the leaf of each chunk. */
export class Blob {
  private constructor(
    readonly size: number,
    readonly leaves: Uint8Array[]
  ) {}

  /** The blob made of `data`. */
  static of(data: Uint8Array): Blob {
    const reader = new BlobReader();
    reader.update(data);
    return reader.finish();
  }

  /** @internal */
  static fromLeaves(size: number, leaves: Uint8Array[]): Blob {
    return new Blob(size, leaves);
  }

  get imprint(): Uint8Array {
    return blobImprintFromRoot(this.size, merkleRoot(this.leaves));
  }

  /** The last step of a proof that ends at chunk `index`. */
  chunkStep(index: number): ChunkStep {
    return {
      chunk: {
        size: this.size,
        index,
        siblings: merkleProof(this.leaves, index).map(bytesToHex),
      },
    };
  }
}

/** Reads a blob piece by piece, so a file never has to be in memory whole. */
export class BlobReader {
  private size = 0;
  private pending: Uint8Array[] = [];
  private pendingLength = 0;
  private leaves: Uint8Array[] = [];

  update(data: Uint8Array): void {
    this.size += data.length;
    let offset = 0;
    while (offset < data.length) {
      const take = Math.min(CHUNK_SIZE - this.pendingLength, data.length - offset);
      this.pending.push(data.subarray(offset, offset + take));
      this.pendingLength += take;
      offset += take;
      if (this.pendingLength === CHUNK_SIZE) this.flush();
    }
  }

  private flush(): void {
    this.leaves.push(chunkLeaf(concatBytes(this.pending)));
    this.pending = [];
    this.pendingLength = 0;
  }

  finish(): Blob {
    if (this.pendingLength > 0 || this.leaves.length === 0) this.flush();
    return Blob.fromLeaves(this.size, this.leaves);
  }
}

/** Imprint of `data` read as a blob. */
export const blobImprint = (data: Uint8Array): Uint8Array => Blob.of(data).imprint;

// ── tree ────────────────────────────────────────────────────────────────────

export interface Entry {
  name: string;
  kind: ObjectKind;
  imprint: Uint8Array;
}

function checkName(name: string): Uint8Array {
  const raw = ascii(name);
  if (raw.length < 1 || raw.length > MAX_NAME_BYTES) {
    throw new Error(`a name is 1 to ${MAX_NAME_BYTES} bytes, got ${raw.length}`);
  }
  if (name === "." || name === ".." || name.includes("/") || name.includes("\0")) {
    throw new Error(`name ${JSON.stringify(name)} is not allowed: no '/', no NUL, not '.' or '..'`);
  }
  return raw;
}

export function entryLeaf(name: string, kind: ObjectKind, imprint: Uint8Array): Uint8Array {
  const raw = checkName(name);
  if (imprint.length !== 48) throw new Error("an imprint is 48 bytes");
  return h(
    ascii("VIPER-OBJ-ENTRY-V1"),
    new Uint8Array([kindByte(kind)]),
    new Uint8Array([raw.length >> 8, raw.length & 0xff]),
    raw,
    imprint
  );
}

export const treeImprintFromRoot = (count: number, root: Uint8Array): Uint8Array =>
  h(ascii("VIPER-OBJ-TREE-V1"), u64be(count), root);

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

/** A tree: its entries, ordered by the bytes of the name. */
export class Tree {
  readonly entries: Entry[];
  private readonly leaves: Uint8Array[];

  constructor(entries: Entry[]) {
    const keyed = entries.map((entry) => ({ entry, key: ascii(entry.name) }));
    keyed.sort((a, b) => compareBytes(a.key, b.key));
    this.entries = keyed.map((k) => k.entry);
    for (let i = 1; i < this.entries.length; i++) {
      if (this.entries[i - 1].name === this.entries[i].name) {
        throw new Error(`two entries are named ${JSON.stringify(this.entries[i].name)}`);
      }
    }
    this.leaves = this.entries.map((e) => entryLeaf(e.name, e.kind, e.imprint));
  }

  get imprint(): Uint8Array {
    const root = this.leaves.length > 0 ? merkleRoot(this.leaves) : h(ascii("VIPER-OBJ-EMPTY-V1"));
    return treeImprintFromRoot(this.entries.length, root);
  }

  /** The step that proves the entry called `name` is in this tree. */
  entryStep(name: string): TreeStep {
    const index = this.entries.findIndex((e) => e.name === name);
    if (index < 0) throw new Error(`no entry ${JSON.stringify(name)}`);
    const entry = this.entries[index];
    return {
      tree: {
        count: this.entries.length,
        index,
        name,
        kind: entry.kind,
        imprint: bytesToHex(entry.imprint),
        siblings: merkleProof(this.leaves, index).map(bytesToHex),
      },
    };
  }
}

// ── proof ───────────────────────────────────────────────────────────────────

function imprintFromHex(text: unknown, what: string): Uint8Array {
  let raw: Uint8Array | undefined;
  try {
    raw = typeof text === "string" ? hexToBytes(text) : undefined;
  } catch {
    raw = undefined;
  }
  if (raw === undefined || raw.length !== 48) throw new Error(`${what} must be 48 bytes of hex`);
  return raw;
}

export type Proved = { kind: ObjectKind; imprint: string } | { chunk: number };

/**
 * Walk a `viper-object-proof-v1` from its root down. Returns the kind and
 * imprint of the part the proof ends at, or `{ chunk: index }` when the proof
 * ends at a chunk and `chunk` are its bytes. Throws when the proof does not
 * hold.
 *
 * This ties the part to the root, not the root to a chain: for that, check
 * the evidence file of the attestation that anchors the root.
 */
export function followProof(proof: ObjectProof, chunk?: Uint8Array): Proved {
  if (proof.format !== OBJECT_PROOF_FORMAT) throw new Error(`not a ${OBJECT_PROOF_FORMAT} file`);
  if (proof.steps.length > MAX_PROOF_STEPS) {
    throw new Error(`a proof has at most ${MAX_PROOF_STEPS} steps`);
  }
  let kind: ObjectKind = proof.root.kind;
  kindByte(kind);
  let current = imprintFromHex(proof.root.imprint, "the imprint of the root");
  for (let position = 0; position < proof.steps.length; position++) {
    const step = proof.steps[position];
    const body = "tree" in step ? step.tree : step.chunk;
    if (body.siblings.length > MAX_STEP_SIBLINGS) {
      throw new Error(`a step has at most ${MAX_STEP_SIBLINGS} siblings`);
    }
    const siblings = body.siblings.map((s) => imprintFromHex(s, "a sibling"));
    const mismatch = `step ${position} does not lead to the imprint of the object above it`;
    if ("tree" in step) {
      if (kind !== "tree") {
        throw new Error(`step ${position} is about a tree but the object reached is a blob`);
      }
      const t = step.tree;
      const imprint = imprintFromHex(t.imprint, "the imprint of an entry");
      const root = merkleRootFromProof(entryLeaf(t.name, t.kind, imprint), t.index, t.count, siblings);
      if (!sameBytes(treeImprintFromRoot(t.count, root), current)) throw new Error(mismatch);
      kind = t.kind;
      current = imprint;
    } else {
      if (kind !== "blob") {
        throw new Error(`step ${position} is about a chunk but the object reached is a tree`);
      }
      if (position + 1 !== proof.steps.length) {
        throw new Error(`step ${position} is a chunk step and is not the last`);
      }
      if (chunk === undefined) {
        throw new Error("the proof ends with a chunk step and no chunk was given");
      }
      const { size, index } = step.chunk;
      const count = chunkCount(size);
      if (!Number.isSafeInteger(index) || index < 0 || index >= count) {
        throw new Error(`index ${index} is outside a blob of ${count} chunks`);
      }
      const expected = index + 1 < count ? CHUNK_SIZE : size - index * CHUNK_SIZE;
      if (chunk.length !== expected) {
        throw new Error(`chunk ${index} is ${expected} bytes, got ${chunk.length}`);
      }
      const root = merkleRootFromProof(chunkLeaf(chunk), index, count, siblings);
      if (!sameBytes(blobImprintFromRoot(size, root), current)) throw new Error(mismatch);
      return { chunk: index };
    }
  }
  return { kind, imprint: bytesToHex(current) };
}
