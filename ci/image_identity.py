"""Identity of a container image, from a `docker save` archive and from the registry.

The config digest is the content address of the image configuration, which names
every layer: two images with the same config digest are the same image. It is
read from the archive that was scanned, then compared with the pushed manifest.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tarfile

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
MANIFEST_TYPES = ("application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json")
INDEX_TYPES = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")


class Mismatch(Exception):
    pass


def archive_config(path: str) -> str:
    """Config digest of the single image in a docker save archive, verified by hashing."""
    with tarfile.open(path) as archive:
        names = archive.getnames()
        if any(n.startswith("/") or ".." in n.split("/") for n in names):
            raise Mismatch("unsafe path in archive")
        manifest = json.load(archive.extractfile("manifest.json"))
        if not isinstance(manifest, list) or len(manifest) != 1:
            raise Mismatch("archive must hold exactly one image")
        config = manifest[0]["Config"]
        member = archive.extractfile(config)
        if member is None:
            raise Mismatch("config blob missing")
        digest = "sha256:" + hashlib.sha256(member.read()).hexdigest()
    expected = config.rsplit("/", 1)[-1].removesuffix(".json")
    if digest != "sha256:" + expected:
        raise Mismatch("config blob does not match its name")
    return digest


def manifest_config(raw: str) -> str:
    """Config digest of a single-platform image manifest (index refused)."""
    data = json.loads(raw)
    media = data.get("mediaType")
    if media in INDEX_TYPES or "manifests" in data:
        raise Mismatch("registry holds an index, not a single image manifest")
    if media not in MANIFEST_TYPES or data.get("schemaVersion") != 2:
        raise Mismatch(f"unexpected manifest type {media!r}")
    digest = data["config"]["digest"]
    if not DIGEST.fullmatch(digest):
        raise Mismatch("invalid config digest")
    return digest


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="kind", required=True)
    a = sub.add_parser("archive"); a.add_argument("path")
    m = sub.add_parser("manifest"); m.add_argument("path"); m.add_argument("--expect", required=True)
    args = parser.parse_args(argv)
    try:
        if args.kind == "archive":
            print(archive_config(args.path))
        else:
            with open(args.path, encoding="utf-8") as handle:
                found = manifest_config(handle.read())
            if found != args.expect:
                raise Mismatch(f"pushed config {found} differs from scanned config {args.expect}")
            print(f"IMAGE_IDENTITY=PASS {found}")
    except (Mismatch, KeyError, ValueError, OSError, tarfile.TarError) as exc:
        print(f"IMAGE_IDENTITY=REFUSED {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
