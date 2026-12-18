"""Command-line interface for PreciseSeal.

Exit codes (stable, documented, tested):
    0  success / tree matches / manifests identical
    1  verification found problems / manifests differ
    2  usage error, unreadable input, or malformed manifest
    130 interrupted (SIGINT)
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .core import (
    ALGORITHMS,
    PreciseSealError,
    create_manifest,
    diff_manifests,
    display_path,
    load_manifest,
    verify_tree,
    write_manifest_atomic,
)


def _add_scan_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--exclude", action="append", default=[], metavar="GLOB",
        help="exclude paths matching GLOB (repeatable); a pattern without "
             "'/' matches the basename at any depth, matching a directory "
             "prunes its subtree",
    )
    parser.add_argument(
        "--follow-symlinks", action="store_true",
        help="follow symlinks instead of recording them (cycles are an error)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="preciseseal",
        description="Create, verify, and diff deterministic checksum "
                    "manifests of a directory tree.",
    )
    parser.add_argument("--version", action="version",
                        version=f"preciseseal {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_create = sub.add_parser(
        "create", help="scan a directory and write a manifest")
    p_create.add_argument("root", help="directory to scan")
    p_create.add_argument(
        "-o", "--output", default="-", metavar="FILE",
        help="manifest destination (default: '-' = stdout); a destination "
             "inside the scanned tree is excluded from the manifest")
    p_create.add_argument(
        "--algorithm", choices=sorted(ALGORITHMS), default="sha256",
        help="digest algorithm (default: sha256)")
    p_create.add_argument(
        "--force", action="store_true",
        help="overwrite the output file if it already exists")
    _add_scan_options(p_create)

    p_verify = sub.add_parser(
        "verify", aliases=["check"],
        help="check a directory against a manifest")
    p_verify.add_argument("root", help="directory to check")
    p_verify.add_argument("manifest",
                          help="manifest file ('-' reads stdin)")
    p_verify.add_argument("--json", action="store_true",
                          help="emit a machine-readable JSON report")
    p_verify.add_argument("-q", "--quiet", action="store_true",
                          help="print nothing; report only via exit code")
    _add_scan_options(p_verify)

    p_diff = sub.add_parser(
        "diff", help="compare two manifests (exit 1 if they differ)")
    p_diff.add_argument("old", help="old manifest file ('-' reads stdin)")
    p_diff.add_argument("new", help="new manifest file")
    p_diff.add_argument("--json", action="store_true",
                        help="emit a machine-readable JSON report")

    p_show = sub.add_parser("show", help="summarise a manifest")
    p_show.add_argument("manifest", help="manifest file ('-' reads stdin)")
    p_show.add_argument("--json", action="store_true",
                        help="emit a machine-readable JSON summary")
    return parser


def _cmd_create(args) -> int:
    exclude_abs = []
    if args.output != "-":
        # The manifest (and the temp file used to write it atomically,
        # which is created after scanning) must not seal itself.
        exclude_abs.append(os.path.abspath(args.output))
        if os.path.lexists(args.output) and not args.force:
            raise PreciseSealError(
                f"output already exists (use --force to overwrite): "
                f"{display_path(args.output)!r}"
            )
    manifest = create_manifest(
        args.root, args.algorithm,
        excludes=args.exclude, follow_symlinks=args.follow_symlinks,
        exclude_abs=exclude_abs,
    )
    data = manifest.to_bytes()
    if args.output == "-":
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    else:
        write_manifest_atomic(args.output, data, force=args.force)
    counts = manifest.counts()
    print(
        f"sealed {len(manifest.entries)} entries "
        f"({counts['file']} files, {counts['dir']} dirs, "
        f"{counts['symlink']} symlinks, {counts['other']} other), "
        f"{manifest.total_bytes()} bytes, {manifest.algorithm}",
        file=sys.stderr,
    )
    return 0


def _cmd_verify(args) -> int:
    manifest = load_manifest(args.manifest)
    exclude_abs = []
    if args.manifest != "-":
        exclude_abs.append(os.path.abspath(args.manifest))
    result = verify_tree(
        args.root, manifest,
        excludes=args.exclude, follow_symlinks=args.follow_symlinks,
        exclude_abs=exclude_abs,
    )
    if args.quiet:
        return 0 if result.ok else 1
    if args.json:
        report = {
            "ok": result.ok,
            "checked": result.checked,
            "problems": [p.as_dict() for p in result.problems],
        }
        print(json.dumps(report, indent=2, sort_keys=True))
    elif result.ok:
        print(f"OK: {result.checked} entries match the manifest")
    else:
        for p in result.problems:
            line = f"{p.category.upper():<14} {display_path(p.path)}"
            if p.detail:
                line += f"  ({p.detail})"
            print(line)
        print(f"FAIL: {len(result.problems)} problem(s) "
              f"across {result.checked} manifest entries")
    return 0 if result.ok else 1


def _cmd_diff(args) -> int:
    if args.old == "-" and args.new == "-":
        raise PreciseSealError("only one manifest may be read from stdin")
    old = load_manifest(args.old)
    new = load_manifest(args.new)
    result = diff_manifests(old, new)
    if args.json:
        print(json.dumps(
            {"identical": result.identical, "added": result.added,
             "removed": result.removed, "changed": result.changed},
            indent=2, sort_keys=True))
    elif result.identical:
        print("identical")
    else:
        for path in result.added:
            print(f"ADDED    {display_path(path)}")
        for path in result.removed:
            print(f"REMOVED  {display_path(path)}")
        for item in result.changed:
            print(f"CHANGED  {display_path(item['path'])}  ({item['detail']})")
    return 0 if result.identical else 1


def _cmd_show(args) -> int:
    manifest = load_manifest(args.manifest)
    counts = manifest.counts()
    largest = None
    for e in manifest.entries:
        if e["type"] == "file" and (largest is None or e["size"] > largest["size"]):
            largest = e
    summary = {
        "algorithm": manifest.algorithm,
        "entries": len(manifest.entries),
        "files": counts["file"],
        "dirs": counts["dir"],
        "symlinks": counts["symlink"],
        "other": counts["other"],
        "total_bytes": manifest.total_bytes(),
        "largest_file": (
            {"path": largest["path"], "size": largest["size"]} if largest else None
        ),
    }
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(f"algorithm:   {summary['algorithm']}")
        print(f"entries:     {summary['entries']} "
              f"({summary['files']} files, {summary['dirs']} dirs, "
              f"{summary['symlinks']} symlinks, {summary['other']} other)")
        print(f"total bytes: {summary['total_bytes']}")
        if largest:
            print(f"largest:     {display_path(largest['path'])} "
                  f"({largest['size']} bytes)")
    return 0


_COMMANDS = {
    "create": _cmd_create,
    "verify": _cmd_verify,
    "check": _cmd_verify,
    "diff": _cmd_diff,
    "show": _cmd_show,
}


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return _COMMANDS[args.command](args)
    except PreciseSealError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        # Downstream closed the pipe (e.g. `| head`): exit quietly.
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        return 2
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
