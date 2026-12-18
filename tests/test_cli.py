"""CLI contract: subcommands, output shape, and stable exit codes."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_cli(*argv, stdin=b""):
    env = dict(os.environ, PYTHONPATH=REPO)
    return subprocess.run(
        [sys.executable, "-m", "preciseseal", *argv],
        input=stdin, capture_output=True, env=env, timeout=60,
    )


class CliCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self._tmp.name, "tree")
        os.makedirs(os.path.join(self.root, "sub"))
        with open(os.path.join(self.root, "a.txt"), "wb") as fh:
            fh.write(b"alpha")
        with open(os.path.join(self.root, "sub", "b.txt"), "wb") as fh:
            fh.write(b"beta!")
        self.seal = os.path.join(self._tmp.name, "seal.json")

    def tearDown(self):
        self._tmp.cleanup()

    def create(self, *extra):
        return run_cli("create", self.root, "-o", self.seal, *extra)


class TestMeta(unittest.TestCase):
    def test_help(self):
        proc = run_cli("--help")
        self.assertEqual(proc.returncode, 0)
        for word in [b"create", b"verify", b"diff", b"show"]:
            self.assertIn(word, proc.stdout)

    def test_subcommand_help(self):
        for cmd in ["create", "verify", "diff", "show"]:
            with self.subTest(cmd):
                self.assertEqual(run_cli(cmd, "--help").returncode, 0)

    def test_version(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertIn(b"preciseseal", proc.stdout)

    def test_no_arguments_is_usage_error(self):
        self.assertEqual(run_cli().returncode, 2)

    def test_unknown_command_and_flag(self):
        self.assertEqual(run_cli("frobnicate").returncode, 2)
        self.assertEqual(run_cli("create", "--nope").returncode, 2)


class TestCreateVerify(CliCase):
    def test_create_then_verify_ok(self):
        self.assertEqual(self.create().returncode, 0)
        proc = run_cli("verify", self.root, self.seal)
        self.assertEqual(proc.returncode, 0)
        self.assertIn(b"OK:", proc.stdout)

    def test_check_alias(self):
        self.create()
        self.assertEqual(run_cli("check", self.root, self.seal).returncode, 0)

    def test_create_to_stdout_is_pure_json(self):
        proc = run_cli("create", self.root)
        self.assertEqual(proc.returncode, 0)
        doc = json.loads(proc.stdout.decode())  # stdout must parse cleanly
        self.assertEqual(doc["format"], "preciseseal-manifest")
        self.assertIn(b"sealed", proc.stderr)    # summary goes to stderr

    def test_create_refuses_overwrite_then_force(self):
        self.assertEqual(self.create().returncode, 0)
        proc = self.create()
        self.assertEqual(proc.returncode, 2)
        self.assertIn(b"--force", proc.stderr)
        self.assertEqual(self.create("--force").returncode, 0)

    def test_manifest_inside_tree(self):
        inside = os.path.join(self.root, "seal.json")
        self.assertEqual(
            run_cli("create", self.root, "-o", inside).returncode, 0)
        proc = run_cli("verify", self.root, inside)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_verify_detects_tamper_exit_1(self):
        self.create()
        with open(os.path.join(self.root, "a.txt"), "wb") as fh:
            fh.write(b"ALPHA")
        proc = run_cli("verify", self.root, self.seal)
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"MODIFIED", proc.stdout)
        self.assertIn(b"a.txt", proc.stdout)

    def test_verify_json_report(self):
        self.create()
        os.unlink(os.path.join(self.root, "a.txt"))
        proc = run_cli("verify", self.root, self.seal, "--json")
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout.decode())
        self.assertFalse(report["ok"])
        self.assertEqual(report["problems"][0]["category"], "missing")
        self.assertEqual(report["problems"][0]["path"], "a.txt")

    def test_verify_quiet(self):
        self.create()
        proc = run_cli("verify", self.root, self.seal, "--quiet")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"")
        with open(os.path.join(self.root, "a.txt"), "ab") as fh:
            fh.write(b"!")
        proc = run_cli("verify", self.root, self.seal, "--quiet")
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, b"")

    def test_verify_manifest_from_stdin(self):
        proc = run_cli("create", self.root)
        verify = run_cli("verify", self.root, "-", stdin=proc.stdout)
        self.assertEqual(verify.returncode, 0)

    def test_sha512_roundtrip(self):
        self.assertEqual(self.create("--algorithm", "sha512").returncode, 0)
        self.assertEqual(run_cli("verify", self.root, self.seal).returncode, 0)
        with open(self.seal) as fh:
            self.assertEqual(json.load(fh)["algorithm"], "sha512")

    def test_exclude_flag(self):
        with open(os.path.join(self.root, "scratch.tmp"), "wb") as fh:
            fh.write(b"tmp")
        self.assertEqual(self.create("--exclude", "*.tmp").returncode, 0)
        os.unlink(os.path.join(self.root, "scratch.tmp"))
        self.assertEqual(run_cli("verify", self.root, self.seal).returncode, 0)

    def test_errors_exit_2_without_traceback(self):
        cases = [
            ("create", os.path.join(self.root, "missing")),
            ("create", os.path.join(self.root, "a.txt")),  # root is a file
            ("verify", self.root, os.path.join(self.root, "missing.json")),
            ("show", os.path.join(self.root, "missing.json")),
            ("create", self.root, "-o",
             os.path.join(self._tmp.name, "no-dir", "seal.json")),
        ]
        for argv in cases:
            with self.subTest(argv):
                proc = run_cli(*argv)
                self.assertEqual(proc.returncode, 2)
                self.assertIn(b"error:", proc.stderr)
                self.assertNotIn(b"Traceback", proc.stderr)

    def test_malformed_manifest_exit_2(self):
        bad = os.path.join(self._tmp.name, "bad.json")
        with open(bad, "wb") as fh:
            fh.write(b'{"format": "preciseseal-manifest", "version": 99}')
        proc = run_cli("verify", self.root, bad)
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn(b"Traceback", proc.stderr)


class TestDiffShow(CliCase):
    def test_diff_identical_and_different(self):
        self.create()
        other = os.path.join(self._tmp.name, "other.json")
        with open(os.path.join(self.root, "a.txt"), "wb") as fh:
            fh.write(b"changed!")
        run_cli("create", self.root, "-o", other)
        self.assertEqual(run_cli("diff", self.seal, self.seal).returncode, 0)
        proc = run_cli("diff", self.seal, other)
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"CHANGED", proc.stdout)
        self.assertIn(b"a.txt", proc.stdout)

    def test_diff_json(self):
        self.create()
        with open(os.path.join(self.root, "new.txt"), "wb") as fh:
            fh.write(b"new")
        other = os.path.join(self._tmp.name, "other.json")
        run_cli("create", self.root, "-o", other)
        proc = run_cli("diff", self.seal, other, "--json")
        report = json.loads(proc.stdout.decode())
        self.assertFalse(report["identical"])
        self.assertEqual(report["added"], ["new.txt"])

    def test_diff_both_stdin_rejected(self):
        proc = run_cli("diff", "-", "-")
        self.assertEqual(proc.returncode, 2)

    def test_diff_algorithm_mismatch(self):
        self.create()
        other = os.path.join(self._tmp.name, "sha512.json")
        run_cli("create", self.root, "-o", other, "--algorithm", "sha512")
        proc = run_cli("diff", self.seal, other)
        self.assertEqual(proc.returncode, 2)
        self.assertIn(b"different algorithms", proc.stderr)

    def test_show_human_and_json(self):
        self.create()
        proc = run_cli("show", self.seal)
        self.assertEqual(proc.returncode, 0)
        self.assertIn(b"sha256", proc.stdout)
        proc = run_cli("show", self.seal, "--json")
        summary = json.loads(proc.stdout.decode())
        self.assertEqual(summary["files"], 2)
        self.assertEqual(summary["dirs"], 1)
        self.assertEqual(summary["total_bytes"], 10)
        self.assertEqual(summary["largest_file"]["path"], "a.txt")


if __name__ == "__main__":
    unittest.main()
