"""External base images of a Dockerfile (multi-stage aware), for pinning with BuildKit named contexts.

BuildKit does not load base images into the local image store, so `docker image inspect <base>`
cannot tell which base was used. Instead each external base is resolved to a registry digest
before the build and injected with `--build-context <ref>=docker-image://<ref>@<digest>`,
which makes BuildKit use exactly that digest.
Exit 0: one reference per line. Exit 2: refused (unsupported syntax such as ARG in FROM).
"""
from __future__ import annotations

import argparse
import re
import sys

REF = re.compile(r"^[a-z0-9][a-z0-9._/:-]*(@sha256:[0-9a-f]{64})?$")


class Refused(Exception):
    pass


def logical_lines(text: str):
    buffer = ""
    for raw in text.replace("\r\n", "\n").split("\n"):
        stripped = raw.strip()
        if not buffer and (not stripped or stripped.startswith("#")):
            continue
        if raw.rstrip().endswith("\\"):
            buffer += raw.rstrip()[:-1] + " "
            continue
        yield (buffer + raw).strip()
        buffer = ""
    if buffer.strip():
        yield buffer.strip()


def external_bases(text: str) -> list[str]:
    stages: set[str] = set()
    bases: list[str] = []
    for line in logical_lines(text):
        words = line.split()
        if words[0].upper() != "FROM":
            continue
        args = [w for w in words[1:] if not w.startswith("--")]
        if any(w.startswith("--") and not w.startswith("--platform=") for w in words[1:]):
            raise Refused(f"unsupported FROM option in {line!r}")
        if not args:
            raise Refused(f"empty FROM: {line!r}")
        image = args[0]
        if len(args) not in (1, 3) or (len(args) == 3 and args[1].upper() != "AS"):
            raise Refused(f"unsupported FROM syntax {line!r}")
        if "$" in image:
            raise Refused(f"variable in FROM cannot be pinned: {line!r}")
        if image.lower() in stages:
            pass  # previous stage, not an external image
        elif image.lower() == "scratch":
            pass
        else:
            if not REF.match(image.lower()):
                raise Refused(f"invalid image reference {image!r}")
            if image not in bases:
                bases.append(image)
        if len(args) == 3:
            stages.add(args[2].lower())
    if not bases:
        raise Refused("no external base image")
    return bases


def platform_digest(raw: bytes, os_name: str = "linux", arch: str = "amd64") -> str:
    """Digest of the single-platform manifest that BuildKit will use for linux/amd64."""
    import hashlib
    import json
    data = json.loads(raw)
    if "manifests" in data:
        found = [m["digest"] for m in data["manifests"]
                 if (m.get("platform") or {}).get("os") == os_name and (m.get("platform") or {}).get("architecture") == arch
                 and not (m.get("platform") or {}).get("variant")]
        if len(found) != 1 or not re.match(r"^sha256:[0-9a-f]{64}$", found[0]):
            raise Refused(f"{len(found)} {os_name}/{arch} manifest(s) in the index")
        return found[0]
    if data.get("schemaVersion") != 2 or "config" not in data:
        raise Refused("not an image manifest")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("dockerfile", nargs="?")
    parser.add_argument("--platform-digest", metavar="RAW_MANIFEST_FILE")
    args = parser.parse_args(argv)
    try:
        if args.platform_digest:
            with open(args.platform_digest, "rb") as handle:
                print(platform_digest(handle.read()))
            return 0
        with open(args.dockerfile, encoding="utf-8") as handle:
            for ref in external_bases(handle.read()):
                print(ref)
    except (Refused, OSError, ValueError, KeyError, TypeError) as exc:
        print(f"DOCKERFILE_BASES=REFUSED {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
