"""
The imprint: one fingerprint for any digital object (``specs/imprint.md``).

An object is a **blob** (bytes, cut into chunks of 1 MiB) or a **tree** (named
entries, each a blob or a tree). Either reduces to 48 bytes of SHA3-384, and
one part of it (an entry however deep, or one chunk of a large file) is proved
with a list of siblings. A folder is a tree: files are blobs, sub-folders are
trees; nothing but names and content enters the imprint.

To anchor an object, put its imprint in an ordinary long-lived attestation
(:func:`viper_pqchain.encode_attestation_payload`) with ``fingerprint_alg``
``sha3-384`` and ``schema_id`` :data:`BLOB_SCHEMA_ID` or :data:`TREE_SCHEMA_ID`.
"""

from __future__ import annotations

import hashlib
import os
from typing import BinaryIO, Iterable, Optional, Union

CHUNK_SIZE = 1 << 20
MAX_NAME_BYTES = 255
MAX_PROOF_STEPS = 64
MAX_STEP_SIBLINGS = 64
PROOF_FORMAT = "viper-object-proof-v1"

BLOB = "blob"
TREE = "tree"
_KIND_BYTE = {BLOB: b"\x01", TREE: b"\x02"}

#: ``schema_id`` of an attestation whose fingerprint is a blob imprint.
BLOB_SCHEMA_ID = hashlib.shake_256(b"VIPER-OBJECT-BLOB-SHA3-384-V1").digest(32)
#: ``schema_id`` of an attestation whose fingerprint is a tree imprint.
TREE_SCHEMA_ID = hashlib.shake_256(b"VIPER-OBJECT-TREE-SHA3-384-V1").digest(32)


def schema_id(kind: str) -> bytes:
    """The ``schema_id`` that declares an imprint of ``kind``."""
    _check_kind(kind)
    return BLOB_SCHEMA_ID if kind == BLOB else TREE_SCHEMA_ID


def _h(*parts: bytes) -> bytes:
    digest = hashlib.sha3_384()
    for part in parts:
        digest.update(part)
    return digest.digest()


def _check_kind(kind: str) -> None:
    if kind not in _KIND_BYTE:
        raise ValueError(f"unknown kind {kind!r}: blob or tree")


def _node(left: bytes, right: bytes) -> bytes:
    return _h(b"VIPER-OBJ-NODE-V1", left, right)


def _next_level(level: list[bytes]) -> list[bytes]:
    return [
        _node(level[i], level[i + 1]) if i + 1 < len(level) else level[i]
        for i in range(0, len(level), 2)
    ]


def merkle_root(leaves: list[bytes]) -> bytes:
    """Root over ``leaves``; a level with an odd count carries its last node up."""
    if not leaves:
        raise ValueError("a Merkle tree needs at least one leaf")
    level = list(leaves)
    while len(level) > 1:
        level = _next_level(level)
    return level[0]


def merkle_proof(leaves: list[bytes], index: int) -> list[bytes]:
    """Siblings of the leaf at ``index``, from the leaf up."""
    if not 0 <= index < len(leaves):
        raise ValueError(f"index {index} is outside a tree of {len(leaves)} leaves")
    siblings = []
    level = list(leaves)
    while len(level) > 1:
        if (index ^ 1) < len(level):
            siblings.append(level[index ^ 1])
        level = _next_level(level)
        index //= 2
    return siblings


def merkle_root_from_proof(leaf: bytes, index: int, count: int, siblings: list[bytes]) -> bytes:
    """The root ``siblings`` lead to from the leaf at ``index`` of ``count``.

    The number of siblings must be exactly the one that position needs.
    """
    if not 0 <= index < count:
        raise ValueError(f"index {index} is outside a tree of {count} leaves")
    running, position, width, used = leaf, index, count, 0
    while width > 1:
        if not (position == width - 1 and width % 2 == 1):
            if used >= len(siblings):
                raise ValueError("the proof has too few siblings for that position")
            sibling = siblings[used]
            used += 1
            running = _node(sibling, running) if position % 2 else _node(running, sibling)
        position //= 2
        width = (width + 1) // 2
    if used != len(siblings):
        raise ValueError("the proof has too many siblings for that position")
    return running


# ── blob ─────────────────────────────────────────────────────────────────────


def chunk_leaf(chunk: bytes) -> bytes:
    return _h(b"VIPER-OBJ-CHUNK-V1", chunk)


def chunk_count(size: int) -> int:
    """Chunks of a blob of ``size`` bytes. An empty blob has one, empty."""
    return 1 if size == 0 else -(-size // CHUNK_SIZE)


def blob_imprint_from_root(size: int, root: bytes) -> bytes:
    return _h(b"VIPER-OBJ-BLOB-V1", size.to_bytes(8, "big"), root)


class Blob:
    """A blob read to the end: its size and the leaf of each chunk."""

    def __init__(self, size: int, leaves: list[bytes]):
        self.size = size
        self.leaves = leaves

    @classmethod
    def of(cls, data: Union[bytes, bytearray, memoryview, BinaryIO]) -> "Blob":
        """The blob made of ``data``: bytes, or a binary stream read to its end."""
        if isinstance(data, (bytes, bytearray, memoryview)):
            view = bytes(data)
            leaves = [
                chunk_leaf(view[i : i + CHUNK_SIZE]) for i in range(0, len(view), CHUNK_SIZE)
            ] or [chunk_leaf(b"")]
            return cls(len(view), leaves)
        size, leaves, pending = 0, [], b""
        while True:
            piece = data.read(CHUNK_SIZE - len(pending))
            if not piece:
                break
            size += len(piece)
            pending += piece
            if len(pending) == CHUNK_SIZE:
                leaves.append(chunk_leaf(pending))
                pending = b""
        if pending or not leaves:
            leaves.append(chunk_leaf(pending))
        return cls(size, leaves)

    @property
    def imprint(self) -> bytes:
        return blob_imprint_from_root(self.size, merkle_root(self.leaves))

    def chunk_step(self, index: int) -> dict:
        """The last step of a proof that ends at chunk ``index``."""
        return {
            "chunk": {
                "size": self.size,
                "index": index,
                "siblings": [s.hex() for s in merkle_proof(self.leaves, index)],
            }
        }


def blob_imprint(data: Union[bytes, bytearray, memoryview, BinaryIO]) -> bytes:
    """Imprint of bytes or of a binary stream."""
    return Blob.of(data).imprint


# ── tree ─────────────────────────────────────────────────────────────────────


def check_name(name: str) -> bytes:
    raw = name.encode("utf-8")
    if not 1 <= len(raw) <= MAX_NAME_BYTES:
        raise ValueError(f"a name is 1 to {MAX_NAME_BYTES} bytes, got {len(raw)}")
    if name in (".", "..") or "/" in name or "\0" in name:
        raise ValueError(f"name {name!r} is not allowed: no '/', no NUL, not '.' or '..'")
    return raw


def entry_leaf(name: str, kind: str, imprint: bytes) -> bytes:
    _check_kind(kind)
    raw = check_name(name)
    if len(imprint) != 48:
        raise ValueError("an imprint is 48 bytes")
    return _h(b"VIPER-OBJ-ENTRY-V1", _KIND_BYTE[kind], len(raw).to_bytes(2, "big"), raw, imprint)


def tree_imprint_from_root(count: int, root: bytes) -> bytes:
    return _h(b"VIPER-OBJ-TREE-V1", count.to_bytes(8, "big"), root)


class Tree:
    """A tree: ``(name, kind, imprint)`` entries, ordered by the bytes of the name."""

    def __init__(self, entries: Iterable[tuple[str, str, bytes]]):
        self.entries = sorted(entries, key=lambda e: e[0].encode("utf-8"))
        for (a, _, _), (b, _, _) in zip(self.entries, self.entries[1:]):
            if a == b:
                raise ValueError(f"two entries are named {a!r}")
        self.leaves = [entry_leaf(*entry) for entry in self.entries]

    @property
    def imprint(self) -> bytes:
        root = merkle_root(self.leaves) if self.leaves else _h(b"VIPER-OBJ-EMPTY-V1")
        return tree_imprint_from_root(len(self.entries), root)

    def entry_step(self, name: str) -> dict:
        """The step that proves the entry called ``name`` is in this tree."""
        for index, (entry_name, kind, imprint) in enumerate(self.entries):
            if entry_name == name:
                return {
                    "tree": {
                        "count": len(self.entries),
                        "index": index,
                        "name": name,
                        "kind": kind,
                        "imprint": imprint.hex(),
                        "siblings": [s.hex() for s in merkle_proof(self.leaves, index)],
                    }
                }
        raise KeyError(name)


# ── files and folders ────────────────────────────────────────────────────────


def _tree_of_folder(path: str) -> Tree:
    entries = []
    for name in os.listdir(path):
        kind, imprint = imprint_of_path(os.path.join(path, name))
        entries.append((name, kind, imprint))
    return Tree(entries)


def imprint_of_path(path: Union[str, os.PathLike]) -> tuple[str, bytes]:
    """Kind and imprint of what is at ``path``: a file is a blob, a folder a tree.

    A symbolic link or a special file is refused, not followed.
    """
    path = os.fspath(path)
    if os.path.islink(path):
        raise ValueError(f"{path} is a symbolic link: it has no imprint")
    if os.path.isfile(path):
        with open(path, "rb") as stream:
            return BLOB, Blob.of(stream).imprint
    if os.path.isdir(path):
        return TREE, _tree_of_folder(path).imprint
    raise ValueError(f"{path} is neither a file nor a folder: it has no imprint")


def prove_part(
    root: Union[str, os.PathLike], part: str = "", chunk: Optional[int] = None
) -> dict:
    """A ``viper-object-proof-v1`` that the object at ``root`` holds ``part``.

    ``part`` is a path relative to ``root`` with ``/`` between names (empty:
    the object itself). With ``chunk`` the part must be a file and the proof
    ends at that chunk of it.
    """
    root = os.fspath(root)
    root_kind, root_imprint = imprint_of_path(root)
    steps, here, kind = [], root, root_kind
    for name in [n for n in part.split("/") if n]:
        if kind != TREE:
            raise ValueError(f"{here} is a file: it has no part {name!r}")
        try:
            step = _tree_of_folder(here).entry_step(name)
        except KeyError:
            raise ValueError(f"{here} has no entry {name!r}") from None
        kind = step["tree"]["kind"]
        steps.append(step)
        here = os.path.join(here, name)
    if chunk is not None:
        if kind != BLOB:
            raise ValueError(f"{here} is a folder: it has no chunks")
        with open(here, "rb") as stream:
            steps.append(Blob.of(stream).chunk_step(chunk))
    if len(steps) > MAX_PROOF_STEPS:
        raise ValueError(f"a proof has at most {MAX_PROOF_STEPS} steps")
    return {
        "format": PROOF_FORMAT,
        "root": {"kind": root_kind, "imprint": root_imprint.hex()},
        "steps": steps,
    }


def read_chunk(path: Union[str, os.PathLike], index: int) -> bytes:
    """Bytes of chunk ``index`` of the file at ``path``."""
    with open(path, "rb") as stream:
        stream.seek(index * CHUNK_SIZE)
        return stream.read(CHUNK_SIZE)


def _imprint_hex(text: str, what: str) -> bytes:
    try:
        raw = bytes.fromhex(text)
    except (ValueError, TypeError):
        raw = b""
    if len(raw) != 48:
        raise ValueError(f"{what} must be 48 bytes of hex")
    return raw


def follow_proof(proof: dict, chunk: Optional[bytes] = None) -> dict:
    """Walk a ``viper-object-proof-v1`` from its root down.

    Returns ``{"kind", "imprint"}`` of the part the proof ends at (compare it
    with :func:`imprint_of_path` of the file or folder you hold), or
    ``{"chunk": index}`` when the proof ends at a chunk and ``chunk`` are its
    bytes. Raises ``ValueError`` when the proof does not hold.

    This ties the part to the root, not the root to a chain: for that, check
    the evidence file of the attestation that anchors the root.
    """
    if proof.get("format") != PROOF_FORMAT:
        raise ValueError(f"not a {PROOF_FORMAT} file")
    steps = proof["steps"]
    if len(steps) > MAX_PROOF_STEPS:
        raise ValueError(f"a proof has at most {MAX_PROOF_STEPS} steps")
    kind = proof["root"]["kind"]
    _check_kind(kind)
    current = _imprint_hex(proof["root"]["imprint"], "the imprint of the root")
    for position, step in enumerate(steps):
        body = step.get("tree") or step.get("chunk")
        if body is None or len(step) != 1:
            raise ValueError(f"step {position} is neither a tree step nor a chunk step")
        if len(body["siblings"]) > MAX_STEP_SIBLINGS:
            raise ValueError(f"a step has at most {MAX_STEP_SIBLINGS} siblings")
        siblings = [_imprint_hex(s, "a sibling") for s in body["siblings"]]
        if "tree" in step:
            if kind != TREE:
                raise ValueError(f"step {position} is about a tree but the object reached is a blob")
            imprint = _imprint_hex(body["imprint"], "the imprint of an entry")
            leaf = entry_leaf(body["name"], body["kind"], imprint)
            root = merkle_root_from_proof(leaf, body["index"], body["count"], siblings)
            if tree_imprint_from_root(body["count"], root) != current:
                raise ValueError(f"step {position} does not lead to the imprint of the object above it")
            kind, current = body["kind"], imprint
        else:
            if kind != BLOB:
                raise ValueError(f"step {position} is about a chunk but the object reached is a tree")
            if position + 1 != len(steps):
                raise ValueError(f"step {position} is a chunk step and is not the last")
            if chunk is None:
                raise ValueError("the proof ends with a chunk step and no chunk was given")
            size, index = body["size"], body["index"]
            count = chunk_count(size)
            if not 0 <= index < count:
                raise ValueError(f"index {index} is outside a blob of {count} chunks")
            expected = CHUNK_SIZE if index + 1 < count else size - index * CHUNK_SIZE
            if len(chunk) != expected:
                raise ValueError(f"chunk {index} is {expected} bytes, got {len(chunk)}")
            root = merkle_root_from_proof(chunk_leaf(bytes(chunk)), index, count, siblings)
            if blob_imprint_from_root(size, root) != current:
                raise ValueError(f"step {position} does not lead to the imprint of the object above it")
            return {"chunk": index}
    return {"kind": kind, "imprint": current.hex()}
