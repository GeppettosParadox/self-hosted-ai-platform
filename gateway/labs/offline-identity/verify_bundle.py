"""Verify a flat, read-only offline bundle against an independently pinned manifest."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

MANIFEST = "manifest.json"
MAX_MANIFEST = 131072
MAX_FILES = 64
MAX_BYTES = 8 * 1024**3
HEX = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


class Rejected(Exception):
    """Fixed, sanitized failure message."""


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise Rejected("duplicate JSON key")
        out[key] = value
    return out


def open_regular(directory, name):
    # Linux optical media / trusted read-only staging directory only.
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Rejected("not a regular file")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def verify(root, expected_manifest_sha256):
    if not HEX.fullmatch(expected_manifest_sha256):
        raise Rejected("invalid externally pinned manifest digest")
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with open_regular(directory, MANIFEST) as file:
            raw = file.read(MAX_MANIFEST + 1)
        if len(raw) > MAX_MANIFEST:
            raise Rejected("manifest exceeds size limit")
        if hashlib.sha256(raw).hexdigest() != expected_manifest_sha256:
            raise Rejected("manifest digest mismatch")
        try:
            manifest = json.loads(raw, object_pairs_hook=unique_object)
        except (UnicodeError, ValueError, RecursionError):
            raise Rejected("invalid JSON manifest") from None
        if (not isinstance(manifest, dict) or set(manifest) != {"version", "files"}
                or type(manifest["version"]) is not int or manifest["version"] != 1):
            raise Rejected("invalid manifest schema")
        files = manifest["files"]
        if not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES:
            raise Rejected("invalid file count")
        names = set()
        total = 0
        for entry in files:
            if not isinstance(entry, dict) or set(entry) != {"name", "size", "sha256"}:
                raise Rejected("invalid file entry")
            name, size, digest = entry["name"], entry["size"], entry["sha256"]
            if (not isinstance(name, str) or not NAME.fullmatch(name)
                    or name == MANIFEST or name.casefold() == MANIFEST.casefold()
                    or name.casefold() in names):
                raise Rejected("invalid or duplicate filename")
            if type(size) is not int or not 1 <= size <= MAX_BYTES:
                raise Rejected("invalid file size")
            if not isinstance(digest, str) or not HEX.fullmatch(digest):
                raise Rejected("invalid file digest")
            names.add(name.casefold())
            total += size
            if total > MAX_BYTES:
                raise Rejected("bundle exceeds size limit")
        expected = {MANIFEST, *(entry["name"] for entry in files)}
        if set(os.listdir(directory)) != expected:
            raise Rejected("unexpected or missing directory entry")
        for entry in files:
            with open_regular(directory, entry["name"]) as file:
                if os.fstat(file.fileno()).st_size != entry["size"]:
                    raise Rejected("file size mismatch")
                digest = hashlib.sha256()
                remaining = entry["size"]
                while remaining:
                    chunk = file.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise Rejected("truncated file")
                    remaining -= len(chunk)
                    digest.update(chunk)
                if file.read(1) or digest.hexdigest() != entry["sha256"]:
                    raise Rejected("file digest mismatch")
        if set(os.listdir(directory)) != expected:
            raise Rejected("directory changed during verification")
        return len(files)
    finally:
        os.close(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args()
    try:
        count = verify(args.directory, args.manifest_sha256)
    except Rejected as exc:
        print("REJECTED:", exc, file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError):
        print("REJECTED: unreadable or invalid bundle", file=sys.stderr)
        return 1
    print(f"VERIFIED: {count} file(s); integrity only, not vendor trust or installation")
    return 0


if __name__ == "__main__":
    sys.exit(main())
