"""Adversarial manifests: everything a hostile or corrupted file can do.

Every case here must be rejected with ManifestError (CLI exit 2) — never a
traceback, never silent acceptance, and never a path escaping the root.
"""

import hashlib
import json
import random
import unittest
from unittest import mock

from preciseseal import core
from preciseseal.core import ManifestError, parse_manifest

DIGEST = hashlib.sha256(b"x").hexdigest()


def doc(entry_list=(), **overrides):
    base = {"format": "preciseseal-manifest", "version": 1,
            "algorithm": "sha256",
            "entries": overrides.pop("entries", list(entry_list))}
    base.update(overrides)
    return json.dumps(base).encode()


def file_entry(path="a.txt", **overrides):
    entry = {"path": path, "type": "file", "size": 1, "digest": DIGEST}
    entry.update(overrides)
    return entry


class RejectCase(unittest.TestCase):
    def assertRejected(self, data, needle=None):
        with self.assertRaises(ManifestError) as ctx:
            parse_manifest(data)
        if needle:
            self.assertIn(needle, str(ctx.exception))


class TestDocumentLevel(RejectCase):
    def test_not_json(self):
        self.assertRejected(b"this is not json", "not valid JSON")

    def test_empty_input(self):
        self.assertRejected(b"")

    def test_trailing_garbage(self):
        self.assertRejected(doc() + b" garbage")

    def test_bom_rejected(self):
        self.assertRejected(b"\xef\xbb\xbf" + doc(), "byte-order mark")

    def test_invalid_utf8(self):
        self.assertRejected(b'{"format": "\xff"}', "not valid UTF-8")

    def test_top_level_not_object(self):
        for data in [b"[]", b'"x"', b"42", b"null", b"true"]:
            with self.subTest(data):
                self.assertRejected(data, "top level")

    def test_missing_and_extra_keys(self):
        self.assertRejected(json.dumps({"format": "preciseseal-manifest"}).encode())
        self.assertRejected(doc(extra_key=1))

    def test_wrong_format(self):
        self.assertRejected(doc(format="something-else"), "format")

    def test_version_variants(self):
        for version in [0, 2, -1, "1", 1.0, True, None]:
            with self.subTest(version):
                self.assertRejected(doc(version=version), "version")

    def test_algorithm_variants(self):
        for algo in ["md5", "sha1", "SHA256", "", None, 256]:
            with self.subTest(algo):
                self.assertRejected(doc(algorithm=algo), "algorithm")

    def test_entries_not_a_list(self):
        for entries in [{}, "a.txt", 3, None]:
            with self.subTest(entries):
                self.assertRejected(doc(entries=entries), "entries")

    def test_duplicate_json_keys(self):
        raw = (b'{"format": "preciseseal-manifest", "format": "x",'
               b' "version": 1, "algorithm": "sha256", "entries": []}')
        self.assertRejected(raw, "duplicate JSON key")

    def test_duplicate_key_inside_entry(self):
        raw = (b'{"format": "preciseseal-manifest", "version": 1,'
               b' "algorithm": "sha256", "entries": ['
               b'{"path": "a", "path": "b", "type": "dir"}]}')
        self.assertRejected(raw, "duplicate JSON key")

    def test_nan_and_infinity_rejected(self):
        for const in [b"NaN", b"Infinity", b"-Infinity"]:
            raw = (b'{"format": "preciseseal-manifest", "version": 1,'
                   b' "algorithm": "sha256", "entries": ['
                   b'{"path": "a", "type": "file", "size": ' + const +
                   b', "digest": "' + DIGEST.encode() + b'"}]}')
            with self.subTest(const):
                self.assertRejected(raw)

    def test_deeply_nested_json_rejected_not_crash(self):
        self.assertRejected(b"[" * 10000 + b"]" * 10000)

    def test_oversized_manifest_rejected(self):
        with mock.patch.object(core, "MAX_MANIFEST_BYTES", 10):
            self.assertRejected(doc(), "larger")

    def test_too_many_entries_rejected(self):
        entries = [{"path": f"f{i}", "type": "dir"} for i in range(5)]
        with mock.patch.object(core, "MAX_ENTRIES", 3):
            self.assertRejected(doc(entries), "entries")


class TestEntryLevel(RejectCase):
    def test_entry_not_object(self):
        for entry in ["a.txt", 3, None, ["a"]]:
            with self.subTest(entry):
                self.assertRejected(doc([entry]))

    def test_unknown_type(self):
        self.assertRejected(doc([{"path": "a", "type": "hardlink"}]), "type")
        self.assertRejected(doc([{"path": "a"}]), "type")

    def test_wrong_keys_per_type(self):
        cases = [
            {"path": "a", "type": "dir", "size": 3},                # extra
            {"path": "a", "type": "file", "size": 1},               # no digest
            {"path": "a", "type": "file", "digest": DIGEST},        # no size
            {"path": "a", "type": "symlink"},                       # no target
            {"path": "a", "type": "symlink", "target": "b", "size": 1},
            {"path": "a", "type": "other"},                         # no kind
            {"path": "a", "type": "other", "kind": "fifo", "target": "b"},
        ]
        for entry in cases:
            with self.subTest(entry):
                self.assertRejected(doc([entry]), "exactly the keys")

    def test_size_variants(self):
        for size in [-1, True, False, 1.5, "1", None, [1]]:
            with self.subTest(size):
                self.assertRejected(doc([file_entry(size=size)]), "size")

    def test_digest_variants(self):
        cases = [
            DIGEST.upper(),          # uppercase hex
            DIGEST[:-1],             # too short
            DIGEST + "0",            # too long
            "z" * 64,                # non-hex
            "", None, 123,
            hashlib.sha512(b"x").hexdigest(),  # right hex, wrong algorithm
        ]
        for digest in cases:
            with self.subTest(digest):
                self.assertRejected(doc([file_entry(digest=digest)]), "digest")

    def test_symlink_target_variants(self):
        for target in ["", None, 3, "a\x00b"]:
            with self.subTest(target):
                self.assertRejected(
                    doc([{"path": "a", "type": "symlink", "target": target}]),
                    "target")

    def test_other_kind_variants(self):
        for kind in ["pipe", "", None, "FIFO"]:
            with self.subTest(kind):
                self.assertRejected(
                    doc([{"path": "a", "type": "other", "kind": kind}]), "kind")


class TestPaths(RejectCase):
    def test_escaping_and_malformed_paths(self):
        bad = [
            "", "/etc/passwd", "../outside", "a/../../outside", "..",
            ".", "./a", "a/./b", "a//b", "a/", "/", "//server/share",
            "C:/windows", "c:relative", "a\x00b",
        ]
        for path in bad:
            with self.subTest(path):
                self.assertRejected(doc([file_entry(path=path)]))

    def test_non_string_paths(self):
        for path in [None, 3, ["a"], {"a": 1}]:
            with self.subTest(path):
                self.assertRejected(doc([file_entry(path=path)]))

    def test_invalid_lone_surrogate(self):
        raw = (b'{"format": "preciseseal-manifest", "version": 1,'
               b' "algorithm": "sha256", "entries": ['
               b'{"path": "bad\\ud800name", "type": "dir"}]}')
        self.assertRejected(raw, "surrogate")

    def test_surrogateescape_byte_is_accepted(self):
        # A real POSIX filename containing byte 0xFF round-trips this way.
        raw = (b'{"format": "preciseseal-manifest", "version": 1,'
               b' "algorithm": "sha256", "entries": ['
               b'{"path": "bad\\udcffname", "type": "dir"}]}')
        manifest = parse_manifest(raw)
        self.assertEqual(manifest.entries[0]["path"], "bad\udcffname")

    def test_duplicate_paths(self):
        self.assertRejected(
            doc([file_entry("a"), file_entry("a")]), "duplicate entry path")
        self.assertRejected(
            doc([{"path": "a", "type": "dir"}, file_entry("a")]))

    def test_file_as_parent(self):
        self.assertRejected(
            doc([file_entry("a"), file_entry("a/b")]), "not a directory")

    def test_symlink_as_parent(self):
        self.assertRejected(doc([
            {"path": "a", "type": "symlink", "target": "elsewhere"},
            file_entry("a/b"),
        ]), "not a directory")

    def test_other_as_parent(self):
        self.assertRejected(doc([
            {"path": "a", "type": "other", "kind": "fifo"},
            file_entry("a/b"),
        ]))

    def test_dir_parent_and_implicit_parent_accepted(self):
        manifest = parse_manifest(doc([
            {"path": "a", "type": "dir"},
            file_entry("a/b"),
            file_entry("x/y/z"),  # implicit parents are fine
        ]))
        self.assertEqual(len(manifest.entries), 3)

    def test_unsorted_entries_accepted_and_sorted(self):
        manifest = parse_manifest(doc([
            file_entry("z.txt"), file_entry("a.txt"), file_entry("m.txt"),
        ]))
        self.assertEqual([e["path"] for e in manifest.entries],
                         ["a.txt", "m.txt", "z.txt"])

    def test_backslash_and_space_and_newline_names_accepted(self):
        manifest = parse_manifest(doc([
            file_entry("back\\slash"),
            file_entry("with space"),
            file_entry("with\nnewline"),
        ]))
        self.assertEqual(len(manifest.entries), 3)

    def test_absurdly_large_integer_rejected_not_crash(self):
        raw = (b'{"format": "preciseseal-manifest", "version": 1,'
               b' "algorithm": "sha256", "entries": [{"path": "a",'
               b' "type": "file", "size": ' + b"9" * 5000 +
               b', "digest": "' + DIGEST.encode() + b'"}]}')
        self.assertRejected(raw)

    def test_huge_but_valid_size_accepted(self):
        manifest = parse_manifest(doc([file_entry(size=2**63)]))
        self.assertEqual(manifest.entries[0]["size"], 2**63)

    def test_valid_minimal_manifest(self):
        manifest = parse_manifest(doc())
        self.assertEqual(manifest.entries, [])
        self.assertEqual(manifest.algorithm, "sha256")


class TestFuzz(RejectCase):
    def test_random_mutations_never_crash_the_parser(self):
        """500 seeded mutations of a valid manifest: each must either parse
        or raise ManifestError — any other exception is a bug."""
        valid = doc([
            file_entry("a.txt"),
            {"path": "sub", "type": "dir"},
            file_entry("sub/b.txt"),
            {"path": "link", "type": "symlink", "target": "a.txt"},
            {"path": "pipe", "type": "other", "kind": "fifo"},
        ])
        rng = random.Random(20261219)
        parsed = rejected = 0
        for _ in range(500):
            data = bytearray(valid)
            for _ in range(rng.randrange(1, 6)):
                op = rng.randrange(3)
                pos = rng.randrange(len(data))
                if op == 0:
                    data[pos] = rng.randrange(256)
                elif op == 1:
                    del data[pos:pos + rng.randrange(1, 20)]
                    if not data:
                        break
                else:
                    data.insert(pos, rng.randrange(256))
            try:
                parse_manifest(bytes(data))
                parsed += 1
            except ManifestError:
                rejected += 1
        # Both outcomes must actually occur, or the fuzz proves nothing.
        self.assertGreater(parsed, 0)
        self.assertGreater(rejected, 100)

    def test_random_garbage_never_crashes_the_parser(self):
        rng = random.Random(42)
        for _ in range(200):
            data = rng.randbytes(rng.randrange(0, 2000))
            with self.assertRaises(ManifestError):
                parse_manifest(data)


if __name__ == "__main__":
    unittest.main()
