"""The imprint of objects, against the vectors of specs/imprint.md."""

import io
import os
import tempfile
import unittest

from viper_pqchain import imprint as im


class Vectors(unittest.TestCase):
    def test_vectors(self):
        self.assertEqual(
            im.blob_imprint(b"").hex(),
            "4184f79fc4972b563078b1cc415a7432b947d796322167fb2a211143f89acacd709d752d2934c0ea2670c368728ea4cf",
        )
        self.assertEqual(
            im.blob_imprint(b"abc").hex(),
            "bf54550b3f604d18ebffcc610bb5d224d3706fa39cb378e5d65a051f761e7bc1e71974554cd411819462ce2224953d34",
        )
        three = bytes(i % 256 for i in range(2 * im.CHUNK_SIZE + 1))
        expected = "35f37b45da1d2f2172b3ee6ffc7b9a10e998ad7b6d12074b40ab814d6bc2b0a2e905a412c0c7b46d282b3af5dfb63457"
        self.assertEqual(im.blob_imprint(three).hex(), expected)
        self.assertEqual(im.blob_imprint(io.BytesIO(three)).hex(), expected)
        self.assertEqual(
            im.Tree([]).imprint.hex(),
            "609b8dc0d565960fa81dd9e246ed2f994594cdaf54dbf7e6e016220dd62e856bc6c70eed4d4ac41b9865a2d3c3b2e643",
        )
        tree = im.Tree(
            [
                ("b", im.BLOB, im.blob_imprint(b"abc")),
                ("a", im.TREE, im.Tree([]).imprint),
                ("c", im.BLOB, im.blob_imprint(b"")),
            ]
        )
        self.assertEqual(
            tree.imprint.hex(),
            "5981042743c2097f8f637621ac93ff6af1f89c1d201f7963a2bf8578858add86efaf0b956b5b90221ccf30f1bb925186",
        )
        self.assertEqual(
            im.BLOB_SCHEMA_ID.hex(),
            "8266bf66a5d5dd4b99bb9c817a4c21711273f848cc3e19c6cfd90d79e7632ee4",
        )
        self.assertEqual(
            im.TREE_SCHEMA_ID.hex(),
            "67225c710c66da06f5e85ec4d67d0e93f00067e485295511eff695ae2fc50357",
        )

    def test_every_leaf_proves_only_at_its_place(self):
        for n in range(1, 20):
            leaves = [im.chunk_leaf(bytes([i])) for i in range(n)]
            root = im.merkle_root(leaves)
            for i in range(n):
                proof = im.merkle_proof(leaves, i)
                self.assertEqual(im.merkle_root_from_proof(leaves[i], i, n, proof), root)
                for j in range(n):
                    if j == i:
                        continue
                    try:
                        self.assertNotEqual(
                            im.merkle_root_from_proof(leaves[i], j, n, proof), root
                        )
                    except ValueError:
                        pass

    def test_names(self):
        for bad in ["", ".", "..", "a/b", "a\0b", "n" * 256]:
            with self.assertRaises(ValueError):
                im.Tree([(bad, im.BLOB, bytes(48))])
        with self.assertRaises(ValueError):
            im.Tree([("a", im.BLOB, bytes(48)), ("a", im.BLOB, bytes(48))])


class Folder(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, "obj")
        os.makedirs(os.path.join(self.root, "model"))
        with open(os.path.join(self.root, "card.md"), "wb") as f:
            f.write(b"a model")
        self.weights = os.path.join(self.root, "model", "weights.bin")
        with open(self.weights, "wb") as f:
            f.write(bytes(i % 241 for i in range(im.CHUNK_SIZE + 17)))

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_file_and_a_chunk_of_a_folder(self):
        kind, root = im.imprint_of_path(self.root)
        self.assertEqual(kind, im.TREE)
        proof = im.prove_part(self.root, "model/weights.bin")
        self.assertEqual(proof["root"]["imprint"], root.hex())
        ended = im.follow_proof(proof)
        self.assertEqual(ended["kind"], im.BLOB)
        self.assertEqual(ended["imprint"], im.imprint_of_path(self.weights)[1].hex())

        proof = im.prove_part(self.root, "model/weights.bin", chunk=1)
        chunk = im.read_chunk(self.weights, 1)
        self.assertEqual(len(chunk), 17)
        self.assertEqual(im.follow_proof(proof, chunk), {"chunk": 1})
        with self.assertRaises(ValueError):
            im.follow_proof(proof)
        with self.assertRaises(ValueError):
            im.follow_proof(proof, chunk[1:])
        with self.assertRaises(ValueError):
            im.follow_proof(proof, bytes(17))
        proof["steps"][0]["tree"]["name"] = "modem"
        with self.assertRaises(ValueError):
            im.follow_proof(proof, chunk)

    def test_a_link_is_refused(self):
        os.symlink(self.weights, os.path.join(self.root, "link"))
        with self.assertRaises(ValueError):
            im.imprint_of_path(self.root)


if __name__ == "__main__":
    unittest.main()
