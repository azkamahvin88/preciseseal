# PreciseSeal

**Deterministic checksum manifests for a directory tree: create, verify, and
diff — exactly.**

PreciseSeal seals a directory into a single canonical JSON manifest, then
later proves whether the tree still matches it: every file's content, every
symlink's target, every directory, and even FIFOs/sockets/device nodes by
kind. It is built for the cases where a naive `find | sha256sum` script
quietly lies: symlinks, hostile filenames, files changing mid-hash, and
manifests that were tampered with.

- **Zero dependencies** — Python 3.9+ standard library only.
- **Deterministic** — the same tree always produces byte-identical manifest
  bytes, regardless of filesystem enumeration or file creation order.
- **Stable exit codes** — `0` match, `1` problems/differences, `2` usage or
  input error, `130` interrupted. Safe to drive from scripts and CI.
- **132 tests**, including an adversarial suite that feeds the parser
  hostile manifests and expects clean rejection, never a traceback.

## Quick start

```sh
python3 -m preciseseal create ./my-tree -o seal.json
# sealed 5 entries (2 files, 1 dirs, 1 symlinks, 1 other), 11 bytes, sha256

python3 -m preciseseal verify ./my-tree seal.json
# OK: 5 entries match the manifest

# after someone tampers with a file:
python3 -m preciseseal verify ./my-tree seal.json
# MODIFIED       a.txt  (size 5 -> 6)
# FAIL: 1 problem(s) across 5 manifest entries   (exit code 1)
```

The manifest may live inside the tree it seals — it excludes itself:

```sh
python3 -m preciseseal create ./my-tree -o ./my-tree/seal.json
python3 -m preciseseal verify ./my-tree ./my-tree/seal.json   # still OK
```

## Commands

| Command | What it does | Exit codes |
|---|---|---|
| `create ROOT [-o FILE] [--algorithm sha256\|sha512] [--exclude GLOB]... [--follow-symlinks] [--force]` | Scan `ROOT`, write a manifest (default: stdout, summary on stderr) | 0, 2 |
| `verify ROOT MANIFEST [--json] [-q] [--exclude GLOB]... [--follow-symlinks]` (alias `check`) | Compare the tree against the manifest | 0 match, 1 problems, 2 error |
| `diff OLD NEW [--json]` | Compare two manifests | 0 identical, 1 differ, 2 error |
| `show MANIFEST [--json]` | Summarise a manifest | 0, 2 |

`MANIFEST` may be `-` to read from stdin (for `diff`, at most one side).
`create` refuses to overwrite an existing output unless `--force` is given,
and writes atomically: a failed or interrupted create never leaves a partial
manifest and never clobbers the previous one.

`--exclude` globs: a pattern without `/` matches the basename at any depth
(`*.pyc`); a pattern with `/` matches the whole relative path
(`build/*.o`); matching a directory prunes its subtree.

## Manifest format (v1)

```json
{
  "algorithm": "sha256",
  "entries": [
    {"digest": "2cf24dba…9824", "path": "a.txt", "size": 5, "type": "file"},
    {"path": "link", "target": "a.txt", "type": "symlink"},
    {"kind": "fifo", "path": "pipe", "type": "other"},
    {"path": "sub", "type": "dir"}
  ],
  "format": "preciseseal-manifest",
  "version": 1
}
```

Entries are sorted by path; paths are relative, POSIX-separated, and carry
no `.`/`..`/empty components. Output is canonical JSON (sorted keys, ASCII
escapes, trailing newline), so manifests diff cleanly in version control.

## Precision guarantees

Each of these is covered by a test:

- **Symlinks are recorded, not followed** (verbatim target, broken and
  absolute links included). `--follow-symlinks` opts in, with directory
  cycle detection. A symlink swapped in between listing and hashing is
  caught (`O_NOFOLLOW` + inode identity check).
- **Non-regular files are never opened** — a FIFO is recorded by kind, so
  sealing a tree containing one cannot hang.
- **A file that changes while being hashed is an error**, not a digest of
  bytes that never coexisted (size/mtime/inode re-checked after reading).
- **Hostile filenames round-trip**: spaces, quotes, backslashes, newlines,
  ANSI escape sequences, emoji, NFC vs NFD spellings, 255-byte names, and
  even non-UTF-8 byte names (via surrogateescape JSON escapes). Terminal
  output escapes control characters so a crafted name cannot forge an
  `OK` line.
- **Hostile manifests are rejected cleanly**: path traversal (`../`,
  absolute, drive-letter), duplicate paths, duplicate JSON keys,
  `NaN`/`Infinity`, BOM, invalid UTF-8, wrong types (`"size": true`,
  `"version": 1.0`), uppercase or wrong-length digests, a file listed as
  another entry's parent, absurd sizes/counts, deeply nested JSON.
- **Unreadable entries are reported, not hidden**: verify lists them as
  `UNREADABLE` and keeps checking everything else; children of an
  unlistable directory are not falsely reported as missing.
- **Atomic, race-free output**: temp file + fsync + rename; without
  `--force` the final step is `link(2)`, which fails rather than clobber
  a file that appeared in the meantime. A symlink at the destination is
  replaced itself, never followed into its target.
- **Deep and wide trees**: iterative walk (no recursion limit), streaming
  hashes (constant memory), 300-file and 60-level trees in tests.

## What it deliberately does not record

PreciseSeal seals *content and structure*, not metadata: permissions,
ownership, timestamps, xattrs, and hard-link identity are out of scope.
Changing a file's mtime does not break a seal; changing one byte does.

## Development

```sh
python3 -m unittest discover -s tests   # 132 tests, no dependencies
```

Layout: `preciseseal/core.py` (manifest model, scanner, verify/diff,
atomic write), `preciseseal/cli.py` (argparse front end, exit-code
contract), `tests/` (`test_core.py`, `test_adversarial.py`, `test_cli.py`).

## AI disclosure

This project was built with AI assistance (an AI coding agent wrote the
code and tests under the author's direction, during the Code Olympics
Winter Championship 2026 build window), as permitted by the competition
rules. Every behaviour described above is exercised by the included test
suite.

## License

MIT — see [LICENSE](LICENSE).
