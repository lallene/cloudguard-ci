"""Extract a GitHub artifact zip after verifying its digest; refuse unsafe members.

Exit 0: extracted. Exit 2: refused.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import stat
import sys
import zipfile

MAX_TOTAL = 900 * 1024 * 1024


class Refused(Exception):
    pass


def extract(path: str, dest: str, expected_digest: str) -> int:
    sha = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            sha.update(block)
    digest = "sha256:" + sha.hexdigest()
    if digest != expected_digest:
        raise Refused(f"artifact digest {digest} differs from the API digest {expected_digest}")
    os.makedirs(dest, exist_ok=True)
    root = os.path.realpath(dest)
    count = total = 0
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            name = info.filename
            if name.startswith(("/", "\\")) or "\\" in name or ".." in name.split("/") or ":" in name:
                raise Refused(f"unsafe member {name!r}")
            if stat.S_ISLNK(info.external_attr >> 16):
                raise Refused(f"symbolic link {name!r}")
            total += info.file_size
            if total > MAX_TOTAL:
                raise Refused("archive too large")
            target = os.path.realpath(os.path.join(root, name))
            if not target.startswith(root + os.sep):
                raise Refused(f"member outside destination {name!r}")
            if not info.is_dir():
                count += 1
        archive.extractall(root)
    return count


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("zip")
    parser.add_argument("dest")
    parser.add_argument("--digest", required=True)
    args = parser.parse_args(argv)
    try:
        count = extract(args.zip, args.dest, args.digest)
    except (Refused, zipfile.BadZipFile, OSError) as exc:
        print(f"ARTIFACT_EXTRACTION=REFUSED {exc}", file=sys.stderr)
        return 2
    print(f"ARTIFACT_EXTRACTION=PASS files={count} digest={args.digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
