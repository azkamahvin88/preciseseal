"""Core logic for PreciseSeal.

A *manifest* is a canonical JSON document describing every entry in a
directory tree: regular files (size + digest), directories, symlinks
(verbatim target), and "other" entries such as FIFOs, sockets and device
nodes (recorded by kind, never opened).

Design rules, in priority order:

1. Never follow a symlink unless explicitly asked, and never open a
   non-regular file (opening a FIFO would block forever).
2. Never trust a manifest: every field is type-checked, paths must be
   relative and free of ``.``/``..`` components, duplicate JSON keys and
   duplicate paths are rejected, and a file entry may not also be the
   parent of another entry.
3. Determinism: the same tree always produces byte-identical manifest
   bytes, regardless of filesystem enumeration order or creation order.
4. Fail loudly and precisely: a file that changes while it is being
   hashed is an error, not a silently wrong digest.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass, field

FORMAT = "preciseseal-manifest"
VERSION = 1

#: Supported digest algorithms and their hex-digest lengths.
ALGORITHMS = {"sha256": 64, "sha512": 128}

#: Refuse absurd manifests instead of trying to load them into memory.
MAX_MANIFEST_BYTES = 512 * 1024 * 1024
MAX_ENTRIES = 10_000_000

_CHUNK = 1024 * 1024
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_HEX_RE = re.compile(r"^[0-9a-f]+$")

_ENTRY_KEYS = {
    "file": {"path", "type", "size", "digest"},
    "dir": {"path", "type"},
    "symlink": {"path", "type", "target"},
    "other": {"path", "type", "kind"},
}
_OTHER_KINDS = {"fifo", "socket", "block", "char", "unknown"}


class PreciseSealError(Exception):
    """An expected, user-facing error (exit code 2)."""


class ManifestError(PreciseSealError):
    """The manifest document is malformed or inconsistent."""


class ScanError(PreciseSealError):
    """The tree could not be scanned faithfully."""


# --------------------------------------------------------------------------
# Path handling
# --------------------------------------------------------------------------

def _check_surrogates(value: str, what: str) -> None:
    """Allow only surrogateescape bytes (U+DC80..U+DCFF) as lone surrogates.

    POSIX filenames are byte strings; Python surfaces undecodable bytes as
    lone surrogates in that range, and JSON can carry them as ``\\udcXX``
    escapes, so such names round-trip exactly.  Any other lone surrogate
    (e.g. a hand-crafted ``\\ud800``) is not a real filename and is rejected.
    """
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF and not (0xDC80 <= code <= 0xDCFF):
            raise ManifestError(f"{what} contains an invalid lone surrogate U+{code:04X}")


def validate_rel_path(path: object) -> str:
    """Return ``path`` if it is a safe manifest-relative path, else raise."""
    if not isinstance(path, str):
        raise ManifestError(f"entry path must be a string, got {type(path).__name__}")
    if path == "":
        raise ManifestError("entry path must not be empty")
    if "\x00" in path:
        raise ManifestError(f"entry path contains a NUL byte: {path!r}")
    _check_surrogates(path, "entry path")
    if path.startswith("/"):
        raise ManifestError(f"entry path must be relative, not absolute: {path!r}")
    if _DRIVE_RE.match(path):
        raise ManifestError(f"entry path must not start with a drive letter: {path!r}")
    if path.endswith("/"):
        raise ManifestError(f"entry path must not end with '/': {path!r}")
    for part in path.split("/"):
        if part in ("", ".", ".."):
            raise ManifestError(
                f"entry path contains an empty, '.' or '..' component: {path!r}"
            )
    return path


def display_path(path: str) -> str:
    """Escape a path for safe printing on a terminal.

    Filenames may contain newlines or ANSI escape sequences; printing them
    verbatim would let a crafted tree spoof verification output.  Control
    characters are shown as ``\\xNN`` and undecodable bytes likewise.
    """
    out = []
    for ch in path:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif 0xDC80 <= code <= 0xDCFF:
            out.append(f"\\x{code - 0xDC00:02x}")
        elif code < 0x20 or code == 0x7F:
            named = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}
            out.append(named.get(ch, f"\\x{code:02x}"))
        else:
            out.append(ch)
    return "".join(out)


# --------------------------------------------------------------------------
# Manifest model
# --------------------------------------------------------------------------

@dataclass
class Manifest:
    algorithm: str
    entries: list  # list[dict], sorted by path

    def by_path(self) -> dict:
        return {e["path"]: e for e in self.entries}

    def to_bytes(self) -> bytes:
        doc = {
            "format": FORMAT,
            "version": VERSION,
            "algorithm": self.algorithm,
            "entries": self.entries,
        }
        text = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True)
        return (text + "\n").encode("ascii")

    def total_bytes(self) -> int:
        return sum(e["size"] for e in self.entries if e["type"] == "file")

    def counts(self) -> dict:
        result = {"file": 0, "dir": 0, "symlink": 0, "other": 0}
        for e in self.entries:
            result[e["type"]] += 1
        return result


def _reject_constant(value: str):
    raise ManifestError(f"manifest contains a non-JSON constant: {value}")


def _object_no_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ManifestError(f"manifest contains a duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _validate_entry(raw: object, algorithm: str, index: int) -> dict:
    where = f"entries[{index}]"
    if not isinstance(raw, dict):
        raise ManifestError(f"{where} must be an object")
    etype = raw.get("type")
    if etype not in _ENTRY_KEYS:
        raise ManifestError(f"{where}.type must be one of {sorted(_ENTRY_KEYS)}, got {etype!r}")
    if set(raw) != _ENTRY_KEYS[etype]:
        raise ManifestError(
            f"{where} ({etype}) must have exactly the keys "
            f"{sorted(_ENTRY_KEYS[etype])}, got {sorted(raw)}"
        )
    entry = {"path": validate_rel_path(raw["path"]), "type": etype}
    if etype == "file":
        size = raw["size"]
        # bool is a subclass of int in Python; True is not a file size.
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ManifestError(f"{where}.size must be a non-negative integer, got {size!r}")
        digest = raw["digest"]
        want = ALGORITHMS[algorithm]
        if (
            not isinstance(digest, str)
            or len(digest) != want
            or not _HEX_RE.match(digest)
        ):
            raise ManifestError(
                f"{where}.digest must be {want} lowercase hex characters for {algorithm}"
            )
        entry["size"] = size
        entry["digest"] = digest
    elif etype == "symlink":
        target = raw["target"]
        if not isinstance(target, str) or target == "" or "\x00" in target:
            raise ManifestError(f"{where}.target must be a non-empty string without NUL")
        _check_surrogates(target, f"{where}.target")
        entry["target"] = target
    elif etype == "other":
        if raw["kind"] not in _OTHER_KINDS:
            raise ManifestError(f"{where}.kind must be one of {sorted(_OTHER_KINDS)}")
        entry["kind"] = raw["kind"]
    return entry


def parse_manifest(data: bytes) -> Manifest:
    """Parse and strictly validate manifest bytes."""
    if len(data) > MAX_MANIFEST_BYTES:
        raise ManifestError(f"manifest is larger than {MAX_MANIFEST_BYTES} bytes")
    if data.startswith(b"\xef\xbb\xbf"):
        raise ManifestError("manifest must be UTF-8 without a byte-order mark")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestError(f"manifest is not valid UTF-8: {exc}") from exc
    try:
        doc = json.loads(
            text,
            object_pairs_hook=_object_no_duplicates,
            parse_constant=_reject_constant,
        )
    except ManifestError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ManifestError(f"manifest is not valid JSON: {exc}") from exc

    if not isinstance(doc, dict):
        raise ManifestError("manifest top level must be a JSON object")
    if set(doc) != {"format", "version", "algorithm", "entries"}:
        raise ManifestError(
            "manifest must have exactly the keys "
            "['algorithm', 'entries', 'format', 'version'], "
            f"got {sorted(doc)}"
        )
    if doc["format"] != FORMAT:
        raise ManifestError(f"manifest format must be {FORMAT!r}, got {doc['format']!r}")
    version = doc["version"]
    # Exact int only: True == 1 and 1.0 == 1 in Python, neither is a version.
    if type(version) is not int or version != VERSION:
        raise ManifestError(f"unsupported manifest version: {version!r}")
    algorithm = doc["algorithm"]
    if algorithm not in ALGORITHMS:
        raise ManifestError(
            f"unsupported algorithm {algorithm!r}; expected one of {sorted(ALGORITHMS)}"
        )
    raw_entries = doc["entries"]
    if not isinstance(raw_entries, list):
        raise ManifestError("manifest entries must be a list")
    if len(raw_entries) > MAX_ENTRIES:
        raise ManifestError(f"manifest has more than {MAX_ENTRIES} entries")

    entries = [_validate_entry(raw, algorithm, i) for i, raw in enumerate(raw_entries)]

    seen = {}
    for entry in entries:
        path = entry["path"]
        if path in seen:
            raise ManifestError(f"duplicate entry path in manifest: {path!r}")
        seen[path] = entry
    for entry in entries:
        parts = entry["path"].split("/")
        for i in range(1, len(parts)):
            parent = "/".join(parts[:i])
            parent_entry = seen.get(parent)
            if parent_entry is not None and parent_entry["type"] != "dir":
                raise ManifestError(
                    f"entry {entry['path']!r} is nested under "
                    f"{parent!r}, which is a {parent_entry['type']}, not a directory"
                )
    entries.sort(key=lambda e: e["path"])
    return Manifest(algorithm=algorithm, entries=entries)


def load_manifest(path: str) -> Manifest:
    """Load a manifest from ``path`` (``-`` means stdin, binary)."""
    if path == "-":
        import sys

        data = sys.stdin.buffer.read(MAX_MANIFEST_BYTES + 1)
    else:
        try:
            with open(path, "rb") as fh:
                data = fh.read(MAX_MANIFEST_BYTES + 1)
        except OSError as exc:
            raise PreciseSealError(f"cannot read manifest {display_path(path)!r}: {exc.strerror or exc}") from exc
    return parse_manifest(data)


# --------------------------------------------------------------------------
# Scanning a tree
# --------------------------------------------------------------------------

@dataclass
class ScanResult:
    entries: list = field(default_factory=list)  # list[dict], sorted by path
    errors: dict = field(default_factory=dict)  # rel path -> message


def _other_kind(mode: int) -> str:
    if stat.S_ISFIFO(mode):
        return "fifo"
    if stat.S_ISSOCK(mode):
        return "socket"
    if stat.S_ISBLK(mode):
        return "block"
    if stat.S_ISCHR(mode):
        return "char"
    return "unknown"


def _is_excluded(rel: str, patterns) -> bool:
    """Match exclude globs against a POSIX relative path.

    A pattern containing ``/`` matches the whole relative path; a pattern
    without one matches the basename at any depth (``*.pyc``).  Matching a
    directory prunes its whole subtree.
    """
    base = rel.rsplit("/", 1)[-1]
    for pat in patterns:
        if "/" in pat:
            if fnmatch.fnmatchcase(rel, pat):
                return True
        elif fnmatch.fnmatchcase(base, pat):
            return True
    return False


def hash_file(path: str, algorithm: str, *, follow: bool = False,
              expect_inode=None) -> tuple:
    """Hash a regular file, returning ``(size, hexdigest)``.

    The file is opened without following symlinks (unless ``follow``), the
    opened descriptor must be the same inode that was listed and must be a
    regular file, and size/mtime/inode are re-checked after reading: a file
    that changes mid-hash raises :class:`ScanError` instead of producing a
    digest of bytes that never coexisted.
    """
    flags = os.O_RDONLY
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if not follow and hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ScanError(f"cannot open {display_path(path)!r}: {exc.strerror or exc}") from exc
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ScanError(f"{display_path(path)!r} is not a regular file")
        if expect_inode is not None and (before.st_dev, before.st_ino) != expect_inode:
            raise ScanError(f"{display_path(path)!r} changed identity while scanning")
        hasher = hashlib.new(algorithm)
        total = 0
        with os.fdopen(fd, "rb", closefd=True) as fh:
            fd = None
            while True:
                chunk = fh.read(_CHUNK)
                if not chunk:
                    break
                hasher.update(chunk)
                total += len(chunk)
            after = os.fstat(fh.fileno())
    except ScanError:
        raise
    except OSError as exc:
        raise ScanError(f"cannot read {display_path(path)!r}: {exc.strerror or exc}") from exc
    finally:
        if fd is not None:
            os.close(fd)
    if (
        total != before.st_size
        or after.st_size != before.st_size
        or after.st_mtime_ns != before.st_mtime_ns
        or (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino)
    ):
        raise ScanError(f"{display_path(path)!r} changed while it was being hashed")
    return total, hasher.hexdigest()


def scan_tree(root: str, algorithm: str, *, excludes=(), follow_symlinks=False,
              exclude_abs=(), collect_errors=False) -> ScanResult:
    """Scan ``root`` into manifest entries.

    ``exclude_abs`` holds absolute paths (e.g. the manifest being written)
    to skip if they live inside the tree.  With ``collect_errors`` an
    unreadable file is recorded in ``result.errors`` (and as a file entry
    without a digest) instead of aborting the scan — used by ``verify`` so
    one bad file does not hide every other problem.
    """
    if algorithm not in ALGORITHMS:
        raise PreciseSealError(f"unsupported algorithm {algorithm!r}")
    try:
        root_stat = os.stat(root)
    except OSError as exc:
        raise ScanError(f"cannot access root {display_path(root)!r}: {exc.strerror or exc}") from exc
    if not stat.S_ISDIR(root_stat.st_mode):
        raise ScanError(f"root {display_path(root)!r} is not a directory")

    excluded_abs = {os.path.abspath(p) for p in exclude_abs}
    result = ScanResult()

    # Iterative walk: arbitrarily deep trees must not hit the recursion
    # limit.  Each stack item is (abs_dir, rel_dir, ancestor_inodes).
    root_inode = (root_stat.st_dev, root_stat.st_ino)
    stack = [(root, "", frozenset({root_inode}))]
    while stack:
        abs_dir, rel_dir, ancestors = stack.pop()
        try:
            with os.scandir(abs_dir) as it:
                children = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            msg = f"cannot list directory {display_path(abs_dir)!r}: {exc.strerror or exc}"
            if collect_errors and rel_dir:
                result.errors[rel_dir] = msg
                continue
            raise ScanError(msg) from exc
        for child in children:
            rel = f"{rel_dir}/{child.name}" if rel_dir else child.name
            abs_path = os.path.join(abs_dir, child.name)
            if os.path.abspath(abs_path) in excluded_abs:
                continue
            if _is_excluded(rel, excludes):
                continue
            try:
                lst = os.lstat(abs_path)
            except OSError as exc:
                msg = f"cannot stat {display_path(rel)!r}: {exc.strerror or exc}"
                if collect_errors:
                    result.errors[rel] = msg
                    continue
                raise ScanError(msg) from exc
            mode = lst.st_mode

            if stat.S_ISLNK(mode) and not follow_symlinks:
                try:
                    target = os.readlink(abs_path)
                except OSError as exc:
                    msg = f"cannot read symlink {display_path(rel)!r}: {exc.strerror or exc}"
                    if collect_errors:
                        result.errors[rel] = msg
                        continue
                    raise ScanError(msg) from exc
                result.entries.append({"path": rel, "type": "symlink", "target": target})
                continue

            if stat.S_ISLNK(mode) and follow_symlinks:
                try:
                    followed = os.stat(abs_path)
                except OSError:
                    # Broken symlink: record it as a symlink, faithfully.
                    result.entries.append(
                        {"path": rel, "type": "symlink", "target": os.readlink(abs_path)}
                    )
                    continue
                mode = followed.st_mode
                lst = followed

            if stat.S_ISDIR(mode):
                inode = (lst.st_dev, lst.st_ino)
                if inode in ancestors:
                    msg = f"directory cycle detected at {display_path(rel)!r}"
                    if collect_errors:
                        result.errors[rel] = msg
                        continue
                    raise ScanError(msg)
                result.entries.append({"path": rel, "type": "dir"})
                stack.append((abs_path, rel, ancestors | {inode}))
            elif stat.S_ISREG(mode):
                try:
                    size, digest = hash_file(
                        abs_path, algorithm,
                        follow=follow_symlinks,
                        expect_inode=(lst.st_dev, lst.st_ino),
                    )
                except ScanError as exc:
                    if not collect_errors:
                        raise
                    result.errors[rel] = str(exc)
                    result.entries.append({"path": rel, "type": "file"})
                    continue
                result.entries.append(
                    {"path": rel, "type": "file", "size": size, "digest": digest}
                )
            else:
                # FIFO / socket / device: record the kind, never open it.
                result.entries.append(
                    {"path": rel, "type": "other", "kind": _other_kind(mode)}
                )

    result.entries.sort(key=lambda e: e["path"])
    return result


def create_manifest(root: str, algorithm: str = "sha256", **scan_kwargs) -> Manifest:
    scan = scan_tree(root, algorithm, **scan_kwargs)
    return Manifest(algorithm=algorithm, entries=scan.entries)


# --------------------------------------------------------------------------
# Verify and diff
# --------------------------------------------------------------------------

@dataclass
class Problem:
    category: str  # missing|extra|modified|type_changed|target_changed|kind_changed|unreadable
    path: str
    detail: str = ""

    def as_dict(self) -> dict:
        return {"category": self.category, "path": self.path, "detail": self.detail}


@dataclass
class VerifyResult:
    problems: list = field(default_factory=list)
    checked: int = 0

    @property
    def ok(self) -> bool:
        return not self.problems


def _implied_dirs(entries) -> set:
    implied = set()
    for e in entries:
        parts = e["path"].split("/")
        for i in range(1, len(parts)):
            implied.add("/".join(parts[:i]))
    return implied


def verify_tree(root: str, manifest: Manifest, *, excludes=(),
                follow_symlinks=False, exclude_abs=()) -> VerifyResult:
    scan = scan_tree(
        root, manifest.algorithm, excludes=excludes,
        follow_symlinks=follow_symlinks, exclude_abs=exclude_abs,
        collect_errors=True,
    )
    expected = manifest.by_path()
    actual = {e["path"]: e for e in scan.entries}
    implied = _implied_dirs(manifest.entries)
    result = VerifyResult(checked=len(manifest.entries))

    for path in sorted(scan.errors):
        result.problems.append(Problem("unreadable", path, scan.errors[path]))

    unreadable_dirs = [p for p in scan.errors
                       if actual.get(p, {}).get("type") == "dir"]
    for path, exp in expected.items():
        act = actual.get(path)
        if act is None:
            # A path under a directory we could not list is not proven
            # missing; the unreadable directory is the honest report.
            if path in scan.errors:
                continue
            if any(path.startswith(d + "/") for d in unreadable_dirs):
                continue
            result.problems.append(Problem("missing", path))
            continue
        if path in scan.errors:
            continue  # already reported as unreadable
        if act["type"] != exp["type"]:
            result.problems.append(
                Problem("type_changed", path, f"{exp['type']} -> {act['type']}")
            )
        elif exp["type"] == "file":
            if act["size"] != exp["size"] or act["digest"] != exp["digest"]:
                detail = (
                    f"size {exp['size']} -> {act['size']}"
                    if act["size"] != exp["size"]
                    else "content changed, size unchanged"
                )
                result.problems.append(Problem("modified", path, detail))
        elif exp["type"] == "symlink":
            if act["target"] != exp["target"]:
                result.problems.append(
                    Problem(
                        "target_changed", path,
                        f"{display_path(exp['target'])} -> {display_path(act['target'])}",
                    )
                )
        elif exp["type"] == "other":
            if act["kind"] != exp["kind"]:
                result.problems.append(
                    Problem("kind_changed", path, f"{exp['kind']} -> {act['kind']}")
                )

    for path, act in actual.items():
        if path not in expected:
            if act["type"] == "dir" and path in implied:
                continue  # parent dir implied by a manifest entry
            result.problems.append(Problem("extra", path, act["type"]))

    result.problems.sort(key=lambda p: (p.path, p.category))
    return result


@dataclass
class DiffResult:
    added: list = field(default_factory=list)    # paths only in new
    removed: list = field(default_factory=list)  # paths only in old
    changed: list = field(default_factory=list)  # list[Problem]-like dicts

    @property
    def identical(self) -> bool:
        return not (self.added or self.removed or self.changed)


def diff_manifests(old: Manifest, new: Manifest) -> DiffResult:
    if old.algorithm != new.algorithm:
        raise PreciseSealError(
            f"cannot diff manifests with different algorithms: "
            f"{old.algorithm} vs {new.algorithm}"
        )
    old_map, new_map = old.by_path(), new.by_path()
    result = DiffResult(
        added=sorted(set(new_map) - set(old_map)),
        removed=sorted(set(old_map) - set(new_map)),
    )
    for path in sorted(set(old_map) & set(new_map)):
        a, b = old_map[path], new_map[path]
        if a == b:
            continue
        if a["type"] != b["type"]:
            detail = f"{a['type']} -> {b['type']}"
        elif a["type"] == "file":
            detail = (
                f"size {a['size']} -> {b['size']}"
                if a["size"] != b["size"]
                else "content changed, size unchanged"
            )
        elif a["type"] == "symlink":
            detail = f"{display_path(a['target'])} -> {display_path(b['target'])}"
        else:
            detail = f"{a.get('kind')} -> {b.get('kind')}"
        result.changed.append({"path": path, "detail": detail})
    return result


# --------------------------------------------------------------------------
# Atomic output
# --------------------------------------------------------------------------

def write_manifest_atomic(path: str, data: bytes, *, force: bool = False) -> None:
    """Write ``data`` to ``path`` atomically; never leave a partial file.

    Refuses to overwrite an existing path unless ``force``.  The data goes
    to a temporary file in the same directory, is fsynced, then renamed
    over the destination (so a pre-existing symlink at ``path`` is replaced
    itself, never followed).  On any failure the previous destination, if
    any, is left byte-for-byte intact and the temp file is removed.
    """
    parent = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(parent):
        raise PreciseSealError(f"output directory does not exist: {display_path(parent)!r}")
    if os.path.lexists(path) and not force:
        raise PreciseSealError(
            f"output already exists (use --force to overwrite): {display_path(path)!r}"
        )
    fd, tmp = tempfile.mkstemp(prefix=".preciseseal-", dir=parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if force:
            os.replace(tmp, path)
            tmp = None
        else:
            # link(2) fails if the destination appeared in the meantime,
            # so a no-force write can never clobber a racing file; the
            # temp file is in the same directory, hence the same filesystem.
            try:
                os.link(tmp, path)
            except FileExistsError:
                raise PreciseSealError(
                    f"output already exists (use --force to overwrite): "
                    f"{display_path(path)!r}"
                )
            os.unlink(tmp)
            tmp = None
        # Best-effort fsync of the directory so the rename itself is durable.
        try:
            dir_fd = os.open(parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except PreciseSealError:
        raise
    except OSError as exc:
        raise PreciseSealError(
            f"cannot write manifest {display_path(path)!r}: {exc.strerror or exc}"
        ) from exc
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
