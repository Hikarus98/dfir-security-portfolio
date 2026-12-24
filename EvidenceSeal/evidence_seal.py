#!/usr/bin/env python3
"""EvidenceSeal: read-only evidence-directory hash manifest and verifier."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys

FORMAT = "evidenceseal/v1"
ALGORITHMS = ("sha256", "sha512")
BUFFER = 1024 * 1024


class EvidenceError(Exception):
    """An input cannot be safely processed."""


def is_link(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0)
        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    )


def checked_path(path):
    """Reject symlinks and Windows reparse points in existing path components."""
    path = Path(os.path.abspath(path))
    for part in reversed((path, *path.parents)):
        if is_link(part.lstat()):
            raise EvidenceError(f"Symlink or reparse-point component: {part}")
    return path


def type_of(info):
    if is_link(info):
        return "link_or_reparse"
    if stat.S_ISDIR(info.st_mode):
        return "directory"
    if stat.S_ISREG(info.st_mode):
        return "file"
    return "non_regular"


def fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def hash_file(path, scanned):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as handle:
        before = os.fstat(handle.fileno())
        if type_of(before) != "file" or fingerprint(before) != fingerprint(scanned):
            raise EvidenceError(f"File changed while opening: {path}")
        hashes = {name: hashlib.new(name) for name in ALGORITHMS}
        read = 0
        while chunk := handle.read(BUFFER):
            read += len(chunk)
            for digest in hashes.values():
                digest.update(chunk)
        after = os.fstat(handle.fileno())
        # Detect ordinary concurrent replacement or modification. This isn't a
        # filesystem snapshot, and precision depends on filesystem metadata.
        if (fingerprint(before) != fingerprint(after)
                or read != before.st_size
                or fingerprint(after) != fingerprint(path.lstat())):
            raise EvidenceError(f"File changed while hashing: {path}")
    return {"size": read, **{name: digest.hexdigest() for name, digest in hashes.items()}}


def path_key(value):
    if not isinstance(value, str) or not value or '\\' in value or '\0' in value or ':' in value:
        raise EvidenceError(f"Invalid/non-portable relative path: {value!r}")
    pieces = value.split("/")
    if any(piece in ("", ".", "..") for piece in pieces) or PurePosixPath(value).is_absolute():
        raise EvidenceError(f"Invalid relative path: {value!r}")
    return value


def scan(root):
    root = checked_path(root)
    if type_of(root.lstat()) != "directory":
        raise EvidenceError("Evidence source must be a directory")
    files, skipped = {}, {}

    def walk(directory):
        directory = checked_path(directory)
        before = directory.lstat()
        if type_of(before) != "directory":
            raise EvidenceError(f"Directory changed while scanning: {directory}")
        with os.scandir(directory) as entries:
            items = sorted(entries, key=lambda x: x.name)
        for item in items:
            path = Path(item.path)
            rel = path_key(path.relative_to(root).as_posix())
            info = path.lstat()
            kind = type_of(info)
            if kind == "directory":
                walk(path)
            elif kind == "file":
                checked_path(path)
                files[rel] = hash_file(path, info)
            else:
                skipped[rel] = kind
        if fingerprint(before) != fingerprint(directory.lstat()):
            raise EvidenceError(f"Directory changed while scanning: {directory}")

    walk(root)
    return {"format": FORMAT, "algorithms": list(ALGORITHMS),
            "files": files, "skipped": skipped}


def dumps(value):
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def outside_root(root, output):
    root = checked_path(root)
    output = Path(os.path.abspath(output))
    parent = checked_path(output.parent)
    output = parent / output.name
    if output.is_relative_to(root):
        raise EvidenceError("Keep the manifest outside the evidence directory")
    return output


def create(root, output):
    output = outside_root(root, output)
    manifest = scan(root)
    # Do not overwrite any existing path; no write is made inside the evidence.
    with output.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(dumps(manifest))
    return manifest


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError(f"Duplicate manifest key: {key!r}")
        result[key] = value
    return result


def validate_manifest(data):
    if not isinstance(data, dict) or set(data) != {"format", "algorithms", "files", "skipped"}:
        raise EvidenceError("Invalid manifest top-level fields")
    if data["format"] != FORMAT or data["algorithms"] != list(ALGORITHMS):
        raise EvidenceError("Unsupported manifest format or hash algorithms")
    if not isinstance(data["files"], dict) or not isinstance(data["skipped"], dict):
        raise EvidenceError("Invalid manifest entries")
    for name, item in data["files"].items():
        path_key(name)
        if not isinstance(item, dict) or set(item) != {"size", *ALGORITHMS}:
            raise EvidenceError(f"Invalid file entry: {name}")
        if type(item["size"]) is not int or item["size"] < 0:
            raise EvidenceError(f"Invalid size: {name}")
        for alg, length in (("sha256", 64), ("sha512", 128)):
            value = item[alg]
            if not isinstance(value, str) or not re.fullmatch(f"[0-9a-f]{{{length}}}", value):
                raise EvidenceError(f"Invalid {alg}: {name}")
    for name, kind in data["skipped"].items():
        path_key(name)
        if kind not in ("link_or_reparse", "non_regular") or name in data["files"]:
            raise EvidenceError(f"Invalid skipped entry: {name}")
    names = data["files"].keys() | data["skipped"].keys()
    for name in names:
        if any(parent.as_posix() in names for parent in PurePosixPath(name).parents):
            raise EvidenceError(f"Manifest entry has a non-directory ancestor: {name}")
    return data


def verify(root, manifest_path):
    manifest_path = checked_path(outside_root(root, manifest_path))
    scanned = manifest_path.lstat()
    if type_of(scanned) != "file":
        raise EvidenceError("Manifest must be a regular file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(manifest_path, flags)
    with os.fdopen(fd, "r", encoding="utf-8") as handle:
        before = os.fstat(handle.fileno())
        if type_of(before) != "file" or fingerprint(before) != fingerprint(scanned):
            raise EvidenceError("Manifest changed while opening")
        expected = validate_manifest(json.load(handle, object_pairs_hook=unique_pairs))
        after = os.fstat(handle.fileno())
        if (fingerprint(before) != fingerprint(after)
                or fingerprint(after) != fingerprint(manifest_path.lstat())):
            raise EvidenceError("Manifest changed while reading")
    actual = scan(root)
    old, new = expected["files"], actual["files"]
    modified = sorted(key for key in old.keys() & new.keys() if old[key] != new[key])
    missing = sorted(old.keys() - new.keys())
    added = sorted(new.keys() - old.keys())
    skip_old, skip_new = expected["skipped"], actual["skipped"]
    changed_skip = sorted(key for key in skip_old.keys() | skip_new.keys()
                          if skip_old.get(key) != skip_new.get(key))
    match = not any((modified, missing, added, changed_skip))
    return {"status": "MATCH" if match else "DIFFERENT",
            "unchanged": len(old.keys() & new.keys()) - len(modified),
            "modified": modified, "missing": missing, "new": added,
            "changed_skipped": changed_skip,
            "skipped_expected": skip_old, "skipped_current": skip_new}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("create", "verify"):
        command = commands.add_parser(action)
        command.add_argument("evidence_dir", type=Path)
        command.add_argument("manifest", type=Path,
                             help="JSON manifest path outside evidence directory")
    args = parser.parse_args(argv)
    try:
        if args.action == "create":
            result = create(args.evidence_dir, args.manifest)
            print(dumps({"status": "CREATED", "files": len(result["files"]),
                         "skipped": result["skipped"]}), end="")
            return 0
        report = verify(args.evidence_dir, args.manifest)
        print(dumps(report), end="")
        return 0 if report["status"] == "MATCH" else 1
    except (EvidenceError, OSError, ValueError, RecursionError) as exc:
        print(f"EvidenceSeal: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
