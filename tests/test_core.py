"""Core behaviour: scanning, sealing, verifying, diffing real trees."""

import hashlib
import os
import random
import socket
import tempfile
import unittest
from unittest import mock

from preciseseal import core
from preciseseal.core import (
    Manifest,
    PreciseSealError,
    ScanError,
    create_manifest,
    diff_manifests,
    display_path,
    hash_file,
    parse_manifest,
    scan_tree,
    verify_tree,
    write_manifest_atomic,
)


class TreeCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel, data=b"data"):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def seal(self, **kw):
        return create_manifest(self.root, **kw)

    def problems(self, manifest, **kw):
        result = verify_tree(self.root, manifest, **kw)
        return [(p.category, p.path) for p in result.problems]


class TestCreate(TreeCase):
    def test_empty_tree(self):
        manifest = self.seal()
        self.assertEqual(manifest.entries, [])
        self.assertEqual(verify_tree(self.root, manifest).ok, True)

    def test_known_digests(self):
        self.write("empty", b"")
        self.write("abc", b"abc")
        by = self.seal().by_path()
        self.assertEqual(
            by["empty"]["digest"],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        self.assertEqual(
            by["abc"]["digest"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertEqual(by["abc"]["size"], 3)

    def test_sha512(self):
        self.write("a", b"abc")
        manifest = create_manifest(self.root, "sha512")
        entry = manifest.by_path()["a"]
        self.assertEqual(entry["digest"], hashlib.sha512(b"abc").hexdigest())
        self.assertEqual(len(entry["digest"]), 128)

    def test_unknown_algorithm_rejected(self):
        with self.assertRaises(PreciseSealError):
            create_manifest(self.root, "md5")

    def test_nested_dirs_recorded_and_sorted(self):
        self.write("z/y/x.txt")
        self.write("a.txt")
        paths = [e["path"] for e in self.seal().entries]
        self.assertEqual(paths, sorted(paths))
        self.assertIn("z", paths)
        self.assertIn("z/y", paths)

    def test_hidden_files_included(self):
        self.write(".hidden")
        self.write(".config/app.conf")
        paths = [e["path"] for e in self.seal().entries]
        self.assertIn(".hidden", paths)
        self.assertIn(".config/app.conf", paths)

    def test_binary_and_large_file(self):
        data = bytes(range(256)) * 20000  # ~5 MB, spans several chunks
        self.write("big.bin", data)
        entry = self.seal().by_path()["big.bin"]
        self.assertEqual(entry["size"], len(data))
        self.assertEqual(entry["digest"], hashlib.sha256(data).hexdigest())

    def test_deterministic_bytes(self):
        self.write("b.txt", b"2")
        self.write("a/c.txt", b"3")
        self.write("a.txt", b"1")
        first = self.seal().to_bytes()
        second = self.seal().to_bytes()
        self.assertEqual(first, second)
        self.assertTrue(first.endswith(b"\n"))

    def test_deterministic_across_creation_order_and_mtime(self):
        with tempfile.TemporaryDirectory() as other:
            for rel, data in [("x", b"1"), ("d/y", b"2"), ("d/z", b"3")]:
                self.write(rel, data)
            for rel, data in [("d/z", b"3"), ("x", b"1"), ("d/y", b"2")]:
                path = os.path.join(other, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "wb") as fh:
                    fh.write(data)
                os.utime(path, (1_000_000, 1_000_000))
            self.assertEqual(
                self.seal().to_bytes(),
                create_manifest(other).to_bytes())

    def test_roundtrip_through_bytes(self):
        self.write("a/b.txt", b"hello")
        manifest = self.seal()
        reparsed = parse_manifest(manifest.to_bytes())
        self.assertEqual(reparsed.entries, manifest.entries)
        self.assertEqual(reparsed.algorithm, manifest.algorithm)

    def test_case_sensitive_names_are_distinct(self):
        self.write("A.txt", b"upper")
        self.write("a.txt", b"lower")
        by = self.seal().by_path()
        self.assertEqual(set(by), {"A.txt", "a.txt"})
        self.assertNotEqual(by["A.txt"]["digest"], by["a.txt"]["digest"])

    def test_awkward_names(self):
        for name in ["with space.txt", "-rf", "quote'x", 'dquote"x',
                     "back\\slash", "emoji-\U0001f600.txt", "ünïcödé.txt"]:
            self.write(name, name.encode())
        manifest = self.seal()
        self.assertTrue(verify_tree(self.root, manifest).ok)
        reparsed = parse_manifest(manifest.to_bytes())
        self.assertTrue(verify_tree(self.root, reparsed).ok)

    def test_newline_and_ansi_in_name(self):
        name = "evil\nOK: forged\x1b[31m.txt"
        self.write(name, b"x")
        manifest = self.seal()
        self.assertTrue(verify_tree(self.root, manifest).ok)
        shown = display_path(name)
        self.assertNotIn("\n", shown)
        self.assertNotIn("\x1b", shown)
        self.assertIn("\\n", shown)

    def test_non_utf8_filename_roundtrips(self):
        fd = os.open(os.path.join(os.fsencode(self.root), b"\xff\xfe.txt"),
                     os.O_CREAT | os.O_WRONLY)
        os.write(fd, b"raw")
        os.close(fd)
        manifest = self.seal()
        self.assertEqual(len(manifest.entries), 1)
        reparsed = parse_manifest(manifest.to_bytes())
        self.assertTrue(verify_tree(self.root, reparsed).ok)
        self.assertIn("\\xff", display_path(manifest.entries[0]["path"]))

    def test_deep_nesting(self):
        rel = "/".join(f"d{i:02d}" for i in range(60)) + "/leaf.txt"
        self.write(rel, b"deep")
        manifest = self.seal()
        self.assertTrue(verify_tree(self.root, manifest).ok)

    def test_many_files(self):
        for i in range(300):
            self.write(f"dir{i % 10}/file{i:03d}.txt", str(i).encode())
        manifest = self.seal()
        self.assertEqual(manifest.counts()["file"], 300)
        self.assertTrue(verify_tree(self.root, manifest).ok)

    def test_random_tree_roundtrip_and_tamper(self):
        rng = random.Random(20261219)
        names = []
        for i in range(80):
            rel = f"g{rng.randrange(5)}/f{i}.bin"
            self.write(rel, rng.randbytes(rng.randrange(0, 5000)))
            names.append(rel)
        manifest = self.seal()
        self.assertTrue(verify_tree(self.root, manifest).ok)
        victim = os.path.join(self.root, names[0])
        with open(victim, "r+b") as fh:
            first = fh.read(1)
            fh.seek(0)
            fh.write(bytes([first[0] ^ 0xFF]) if first else b"!")
        cats = [c for c, _ in self.problems(manifest)]
        self.assertEqual(cats, ["modified"])

    def test_hard_links_both_recorded(self):
        path = self.write("orig.txt", b"shared")
        os.link(path, os.path.join(self.root, "alias.txt"))
        by = self.seal().by_path()
        self.assertEqual(by["orig.txt"]["digest"], by["alias.txt"]["digest"])


class TestSymlinksAndSpecial(TreeCase):
    def test_symlink_recorded_not_followed(self):
        self.write("real.txt", b"real")
        os.symlink("real.txt", os.path.join(self.root, "link"))
        by = self.seal().by_path()
        self.assertEqual(by["link"], {"path": "link", "type": "symlink",
                                      "target": "real.txt"})

    def test_broken_and_absolute_symlinks(self):
        os.symlink("no/such/target", os.path.join(self.root, "broken"))
        os.symlink("/etc/hostname", os.path.join(self.root, "abs"))
        os.symlink("../outside", os.path.join(self.root, "escape"))
        manifest = self.seal()
        self.assertTrue(verify_tree(self.root, manifest).ok)

    def test_symlink_to_dir_not_traversed_by_default(self):
        self.write("real/inside.txt", b"in")
        os.symlink("real", os.path.join(self.root, "alias"))
        paths = [e["path"] for e in self.seal().entries]
        self.assertIn("alias", paths)
        self.assertNotIn("alias/inside.txt", paths)

    def test_symlink_loop_is_safe_by_default(self):
        os.symlink(".", os.path.join(self.root, "loop"))
        os.symlink("loop", os.path.join(self.root, "loop2"))
        manifest = self.seal()  # must terminate
        self.assertEqual(manifest.counts()["symlink"], 2)

    def test_non_utf8_symlink_target_roundtrips(self):
        os.symlink(b"\xff\xfe", os.path.join(os.fsencode(self.root), b"rawlink"))
        manifest = self.seal()
        reparsed = parse_manifest(manifest.to_bytes())
        self.assertTrue(verify_tree(self.root, reparsed).ok)

    def test_follow_symlinks_file_and_dir(self):
        self.write("real/inside.txt", b"in")
        self.write("real.txt", b"data")
        os.symlink("real", os.path.join(self.root, "alias"))
        os.symlink("real.txt", os.path.join(self.root, "filelink"))
        by = create_manifest(self.root, follow_symlinks=True).by_path()
        self.assertEqual(by["alias"]["type"], "dir")
        self.assertEqual(by["alias/inside.txt"]["type"], "file")
        self.assertEqual(by["filelink"]["type"], "file")
        self.assertEqual(by["filelink"]["digest"],
                         hashlib.sha256(b"data").hexdigest())

    def test_follow_symlinks_broken_stays_symlink(self):
        os.symlink("gone", os.path.join(self.root, "broken"))
        by = create_manifest(self.root, follow_symlinks=True).by_path()
        self.assertEqual(by["broken"]["type"], "symlink")

    def test_follow_symlinks_cycle_is_an_error(self):
        self.write("a/file.txt", b"x")
        os.symlink("..", os.path.join(self.root, "a", "up"))
        with self.assertRaises(ScanError):
            create_manifest(self.root, follow_symlinks=True)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs mkfifo")
    def test_fifo_recorded_never_opened(self):
        os.mkfifo(os.path.join(self.root, "pipe"))
        self.write("a.txt")
        manifest = self.seal()  # would hang forever if the FIFO were opened
        self.assertEqual(manifest.by_path()["pipe"]["kind"], "fifo")
        self.assertTrue(verify_tree(self.root, manifest).ok)

    @unittest.skipUnless(hasattr(socket, "AF_UNIX"), "needs unix sockets")
    def test_socket_recorded_by_kind(self):
        sock = socket.socket(socket.AF_UNIX)
        try:
            sock.bind(os.path.join(self.root, "sock"))
            manifest = self.seal()
            self.assertEqual(manifest.by_path()["sock"]["kind"], "socket")
        finally:
            sock.close()


class TestExcludes(TreeCase):
    def setUp(self):
        super().setUp()
        self.write("keep.txt")
        self.write("skip.pyc")
        self.write("sub/skip.pyc")
        self.write("sub/keep.txt")
        self.write("build/out.bin")
        self.write("src/build/inner.txt")

    def paths(self, **kw):
        return [e["path"] for e in create_manifest(self.root, **kw).entries]

    def test_basename_glob_any_depth(self):
        paths = self.paths(excludes=["*.pyc"])
        self.assertNotIn("skip.pyc", paths)
        self.assertNotIn("sub/skip.pyc", paths)
        self.assertIn("keep.txt", paths)

    def test_directory_name_prunes_subtree(self):
        paths = self.paths(excludes=["build"])
        self.assertNotIn("build", paths)
        self.assertNotIn("build/out.bin", paths)
        self.assertNotIn("src/build/inner.txt", paths)
        self.assertIn("src", paths)

    def test_path_glob_only_matches_that_path(self):
        paths = self.paths(excludes=["sub/*.txt"])
        self.assertNotIn("sub/keep.txt", paths)
        self.assertIn("keep.txt", paths)
        self.assertIn("sub/skip.pyc", paths)

    def test_multiple_excludes(self):
        paths = self.paths(excludes=["*.pyc", "build"])
        self.assertEqual(sorted(paths), ["keep.txt", "src", "sub", "sub/keep.txt"])


class TestVerify(TreeCase):
    def setUp(self):
        super().setUp()
        self.write("a.txt", b"alpha")
        self.write("sub/b.txt", b"beta")
        os.symlink("a.txt", os.path.join(self.root, "link"))
        self.manifest = self.seal()

    def test_clean_tree_ok(self):
        result = verify_tree(self.root, self.manifest)
        self.assertTrue(result.ok)
        self.assertEqual(result.checked, len(self.manifest.entries))

    def test_modified_same_size(self):
        self.write("a.txt", b"ALPHA")
        self.assertEqual(self.problems(self.manifest), [("modified", "a.txt")])

    def test_modified_different_size(self):
        self.write("a.txt", b"alpha and more")
        result = verify_tree(self.root, self.manifest)
        self.assertEqual([(p.category, p.path) for p in result.problems],
                         [("modified", "a.txt")])
        self.assertIn("size 5 -> 14", result.problems[0].detail)

    def test_missing_file_and_dir(self):
        os.unlink(os.path.join(self.root, "sub/b.txt"))
        os.rmdir(os.path.join(self.root, "sub"))
        self.assertEqual(sorted(self.problems(self.manifest)),
                         [("missing", "sub"), ("missing", "sub/b.txt")])

    def test_extra_file_and_dir(self):
        self.write("new.txt")
        self.write("newdir/x.txt")
        self.assertEqual(sorted(self.problems(self.manifest)),
                         [("extra", "new.txt"), ("extra", "newdir"),
                          ("extra", "newdir/x.txt")])

    def test_type_changed_file_to_dir(self):
        os.unlink(os.path.join(self.root, "a.txt"))
        os.mkdir(os.path.join(self.root, "a.txt"))
        self.assertIn(("type_changed", "a.txt"), self.problems(self.manifest))

    def test_type_changed_file_to_symlink(self):
        os.unlink(os.path.join(self.root, "a.txt"))
        os.symlink("sub/b.txt", os.path.join(self.root, "a.txt"))
        self.assertIn(("type_changed", "a.txt"), self.problems(self.manifest))

    def test_symlink_target_changed(self):
        os.unlink(os.path.join(self.root, "link"))
        os.symlink("sub/b.txt", os.path.join(self.root, "link"))
        self.assertEqual(self.problems(self.manifest),
                         [("target_changed", "link")])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs mkfifo")
    def test_kind_changed_fifo_to_socket(self):
        os.mkfifo(os.path.join(self.root, "special"))
        manifest = self.seal()
        os.unlink(os.path.join(self.root, "special"))
        sock = socket.socket(socket.AF_UNIX)
        try:
            sock.bind(os.path.join(self.root, "special"))
            self.assertEqual(self.problems(manifest),
                             [("kind_changed", "special")])
        finally:
            sock.close()

    def test_implied_parent_dir_is_not_extra(self):
        digest = hashlib.sha256(b"beta").hexdigest()
        manifest = Manifest("sha256", [
            {"path": "sub/b.txt", "type": "file", "size": 4, "digest": digest},
        ])
        result = verify_tree(self.root, manifest, excludes=["a.txt", "link"])
        self.assertTrue(result.ok, result.problems)

    def test_unreadable_file_reported_not_fatal(self):
        real_hash = core.hash_file

        def flaky(path, algorithm, **kw):
            if path.endswith("a.txt"):
                raise ScanError("cannot open 'a.txt': Permission denied")
            return real_hash(path, algorithm, **kw)

        with mock.patch.object(core, "hash_file", flaky):
            result = verify_tree(self.root, self.manifest)
        self.assertEqual([(p.category, p.path) for p in result.problems],
                         [("unreadable", "a.txt")])

    def test_create_aborts_on_unreadable(self):
        with mock.patch.object(core, "hash_file",
                               side_effect=ScanError("boom")):
            with self.assertRaises(ScanError):
                self.seal()

    def test_verify_with_excludes(self):
        self.write("scratch.tmp")
        result = verify_tree(self.root, self.manifest, excludes=["*.tmp"])
        self.assertTrue(result.ok)

    def test_root_errors(self):
        with self.assertRaises(ScanError):
            create_manifest(os.path.join(self.root, "does-not-exist"))
        with self.assertRaises(ScanError):
            create_manifest(os.path.join(self.root, "a.txt"))


class TestHashFile(TreeCase):
    def test_hash_matches_hashlib(self):
        path = self.write("a.bin", b"\x00\x01\x02" * 1000)
        size, digest = hash_file(path, "sha256")
        self.assertEqual(size, 3000)
        self.assertEqual(digest, hashlib.sha256(b"\x00\x01\x02" * 1000).hexdigest())

    def test_symlink_not_followed_by_default(self):
        self.write("real", b"x")
        link = os.path.join(self.root, "link")
        os.symlink("real", link)
        with self.assertRaises(ScanError):
            hash_file(link, "sha256")
        size, _ = hash_file(link, "sha256", follow=True)
        self.assertEqual(size, 1)

    def test_identity_swap_detected(self):
        path = self.write("a", b"x")
        with self.assertRaises(ScanError):
            hash_file(path, "sha256", expect_inode=(0, 0))

    def test_change_during_hash_detected(self):
        path = self.write("a", b"x" * 100)
        real = os.stat(path)
        for label, mutated in [
            ("mtime", (real.st_mode, real.st_ino, real.st_dev, real.st_nlink,
                       real.st_uid, real.st_gid, real.st_size,
                       real.st_atime, real.st_mtime + 10, real.st_ctime)),
            ("size", (real.st_mode, real.st_ino, real.st_dev, real.st_nlink,
                      real.st_uid, real.st_gid, real.st_size + 1,
                      real.st_atime, real.st_mtime, real.st_ctime)),
        ]:
            with self.subTest(label):
                changed = os.stat_result(mutated)
                with mock.patch.object(core.os, "fstat",
                                       side_effect=[real, changed]):
                    with self.assertRaises(ScanError):
                        hash_file(path, "sha256")


class TestDiff(TreeCase):
    def manifest(self, entries, algorithm="sha256"):
        return Manifest(algorithm, entries)

    def file_entry(self, path, data):
        return {"path": path, "type": "file", "size": len(data),
                "digest": hashlib.sha256(data).hexdigest()}

    def test_identical(self):
        m = self.manifest([self.file_entry("a", b"1")])
        self.assertTrue(diff_manifests(m, m).identical)

    def test_added_removed_changed(self):
        old = self.manifest([self.file_entry("keep", b"1"),
                             self.file_entry("gone", b"2"),
                             self.file_entry("edit", b"aaa")])
        new = self.manifest([self.file_entry("keep", b"1"),
                             self.file_entry("fresh", b"3"),
                             self.file_entry("edit", b"bbb")])
        result = diff_manifests(old, new)
        self.assertEqual(result.added, ["fresh"])
        self.assertEqual(result.removed, ["gone"])
        self.assertEqual([c["path"] for c in result.changed], ["edit"])
        self.assertIn("size unchanged", result.changed[0]["detail"])

    def test_type_and_target_changes(self):
        old = self.manifest([
            {"path": "x", "type": "dir"},
            {"path": "y", "type": "symlink", "target": "a"},
        ])
        new = self.manifest([
            self.file_entry("x", b"now a file"),
            {"path": "y", "type": "symlink", "target": "b"},
        ])
        result = diff_manifests(old, new)
        details = {c["path"]: c["detail"] for c in result.changed}
        self.assertEqual(details["x"], "dir -> file")
        self.assertEqual(details["y"], "a -> b")

    def test_algorithm_mismatch_rejected(self):
        with self.assertRaises(PreciseSealError):
            diff_manifests(self.manifest([], "sha256"),
                           self.manifest([], "sha512"))


class TestAtomicWrite(TreeCase):
    def test_write_and_refuse_overwrite(self):
        dest = os.path.join(self.root, "seal.json")
        write_manifest_atomic(dest, b"one")
        with open(dest, "rb") as fh:
            self.assertEqual(fh.read(), b"one")
        with self.assertRaises(PreciseSealError):
            write_manifest_atomic(dest, b"two")
        with open(dest, "rb") as fh:
            self.assertEqual(fh.read(), b"one")  # untouched

    def test_force_overwrites(self):
        dest = os.path.join(self.root, "seal.json")
        write_manifest_atomic(dest, b"one")
        write_manifest_atomic(dest, b"two", force=True)
        with open(dest, "rb") as fh:
            self.assertEqual(fh.read(), b"two")

    def test_symlink_destination_replaced_not_followed(self):
        victim = self.write("victim.txt", b"precious")
        dest = os.path.join(self.root, "seal.json")
        os.symlink(victim, dest)
        write_manifest_atomic(dest, b"manifest", force=True)
        with open(victim, "rb") as fh:
            self.assertEqual(fh.read(), b"precious")
        self.assertFalse(os.path.islink(dest))

    def test_missing_parent_dir(self):
        with self.assertRaises(PreciseSealError):
            write_manifest_atomic(
                os.path.join(self.root, "nope", "seal.json"), b"x")

    def test_no_temp_files_left_behind(self):
        dest = os.path.join(self.root, "seal.json")
        write_manifest_atomic(dest, b"x")
        with self.assertRaises(PreciseSealError):
            write_manifest_atomic(dest, b"y")
        self.assertEqual(os.listdir(self.root), ["seal.json"])

    def test_manifest_inside_tree_excludes_itself(self):
        self.write("a.txt", b"a")
        dest = os.path.join(self.root, "seal.json")
        manifest = create_manifest(self.root, exclude_abs=[dest])
        write_manifest_atomic(dest, manifest.to_bytes())
        self.assertNotIn("seal.json", manifest.by_path())
        result = verify_tree(self.root, manifest, exclude_abs=[dest])
        self.assertTrue(result.ok)

    def test_scan_result_errors_empty_on_success(self):
        self.write("a.txt")
        scan = scan_tree(self.root, "sha256")
        self.assertEqual(scan.errors, {})


class TestHardening(TreeCase):
    def test_root_with_trailing_slash_and_dotdot(self):
        self.write("sub/a.txt", b"a")
        for root in [self.root + "/", os.path.join(self.root, "sub", "..")]:
            with self.subTest(root):
                manifest = create_manifest(root)
                self.assertIn("sub/a.txt", manifest.by_path())

    def test_root_may_be_symlink_to_dir(self):
        self.write("a.txt", b"a")
        link = os.path.join(self.root, "..",
                            os.path.basename(self.root) + "-link")
        os.symlink(self.root, link)
        try:
            manifest = create_manifest(link)
            self.assertIn("a.txt", manifest.by_path())
        finally:
            os.unlink(link)

    def test_dot_names_are_real_files(self):
        for name in ["...", "..hidden", ".a"]:
            self.write(name, name.encode())
        manifest = self.seal()
        reparsed = parse_manifest(manifest.to_bytes())
        self.assertTrue(verify_tree(self.root, reparsed).ok)

    def test_unicode_normalisation_forms_are_distinct(self):
        self.write("caf\u00e9.txt", b"nfc")       # é as one codepoint
        self.write("cafe\u0301.txt", b"nfd")      # e + combining accent
        manifest = self.seal()
        self.assertEqual(manifest.counts()["file"], 2)
        self.assertTrue(verify_tree(self.root, manifest).ok)

    def test_max_length_filename(self):
        name = "x" * 251 + ".txt"  # 255 bytes, the common NAME_MAX
        self.write(name, b"max")
        self.assertTrue(verify_tree(self.root, self.seal()).ok)

    def test_output_in_subdirectory_of_tree(self):
        self.write("a.txt", b"a")
        os.mkdir(os.path.join(self.root, "meta"))
        dest = os.path.join(self.root, "meta", "seal.json")
        manifest = create_manifest(self.root, exclude_abs=[dest])
        write_manifest_atomic(dest, manifest.to_bytes())
        self.assertIn("meta", manifest.by_path())
        self.assertNotIn("meta/seal.json", manifest.by_path())
        self.assertTrue(
            verify_tree(self.root, manifest, exclude_abs=[dest]).ok)

    def test_output_destination_is_directory(self):
        dest = os.path.join(self.root, "adir")
        os.mkdir(dest)
        with self.assertRaises(PreciseSealError):
            write_manifest_atomic(dest, b"x", force=True)
        self.assertEqual(os.listdir(dest), [])
        self.assertEqual(os.listdir(self.root), ["adir"])  # no temp left

    def test_unreadable_directory_not_reported_as_missing_children(self):
        self.write("sub/secret.txt", b"s")
        self.write("top.txt", b"t")
        manifest = self.seal()
        real_scandir = os.scandir

        def guarded(path):
            if str(path).endswith("sub"):
                raise PermissionError(13, "Permission denied")
            return real_scandir(path)

        with mock.patch.object(core.os, "scandir", guarded):
            result = verify_tree(self.root, manifest)
        self.assertEqual([(p.category, p.path) for p in result.problems],
                         [("unreadable", "sub")])


if __name__ == "__main__":
    unittest.main()
