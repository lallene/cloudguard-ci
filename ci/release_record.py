#!/usr/bin/env python3
"""GL14.04-R1 - checks the image record produced by release readiness and writes the GitLab release files.

Exit codes: 0 PASS, 2 REFUSED.
"""
import argparse
import json
import re
import sys
from pathlib import Path

HEX40 = re.compile(r"^[0-9a-f]{40}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
TAG = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
AI_VALUES = {"backend": {"na"}, "frontend": {"true", "false"}}
REQUIRED = ("component", "sha", "ai", "config_digest", "tar_sha256", "github_run_id",
            "github_run_attempt", "vulnerability_policy", "local_tag", "qualification_run",
            "sast_grave_count", "sast_review_digest")


class Refused(Exception):
    pass


def check_record(record, *, component, sha, run_id, attempt, approved_digest, tar_sha256, archive_digest, sast_ack):
    missing = [k for k in REQUIRED if k not in record]
    if missing:
        raise Refused(f"missing keys: {missing}")
    if record["component"] != component:
        raise Refused("component mismatch")
    if not HEX40.match(sha) or record["sha"] != sha:
        raise Refused("source SHA mismatch")
    if record["ai"] not in AI_VALUES[component]:
        raise Refused(f"unexpected AI flag {record['ai']!r}")
    if str(record["github_run_id"]) != str(run_id) or str(record["github_run_attempt"]) != str(attempt):
        raise Refused("run or attempt mismatch")
    if record["vulnerability_policy"] != "PASS":
        raise Refused("vulnerability policy did not pass")
    for name, value in (("approved", approved_digest), ("record", record["config_digest"]), ("archive", archive_digest)):
        if not DIGEST.match(value or ""):
            raise Refused(f"invalid {name} digest")
    if not (approved_digest == record["config_digest"] == archive_digest):
        raise Refused("config digest differs between approval, record and archive")
    if not re.match(r"^[0-9a-f]{64}$", tar_sha256) or record["tar_sha256"] != tar_sha256:
        raise Refused("archive sha256 mismatch")
    grave = record["sast_grave_count"]
    if not isinstance(grave, int) or grave < 0:
        raise Refused("invalid SAST grave count")
    expected_ack = "AUCUN" if grave == 0 else record["sast_review_digest"]
    if grave and not re.match(r"^[0-9a-f]{16}$", str(expected_ack)):
        raise Refused("invalid SAST review digest")
    if sast_ack != expected_ack:
        raise Refused(f"SAST review not acknowledged: {grave} grave finding(s) need sast_review={expected_ack}")
    tag = f"src-{sha}-ai-{record['ai']}-gh{run_id}-a{attempt}"
    if not TAG.match(tag) or tag == "latest":
        raise Refused("invalid tag")
    return tag


def release_files(out, *, repository, manifest_digest, sha, pipeline, ai, component):
    if not DIGEST.match(manifest_digest):
        raise Refused("invalid manifest digest")
    if not re.match(r"^registry\.gitlab\.com/cloudguard-application/cloudguard-(backend|frontend)/cloudguard-(backend|frontend)$", repository):
        raise Refused("unexpected repository")
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    flag = "not-applicable" if component == "backend" else ai
    (out / "cloudguard-release-image.txt").write_text(f"{repository}@{manifest_digest}\n")
    (out / "cloudguard-release-context.txt").write_text(f"{sha}:{pipeline}\n")
    (out / "cloudguard-release-ai.txt").write_text(f"{flag}\n")
    return f"{repository}@{manifest_digest}"


def main(argv=None):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    for name in ("record", "component", "sha", "run-id", "attempt", "approved-digest", "tar-sha256", "archive-digest", "sast-ack"):
        c.add_argument(f"--{name}", required=True)
    r = sub.add_parser("files")
    for name in ("out", "repository", "manifest-digest", "sha", "pipeline", "ai", "component"):
        r.add_argument(f"--{name}", required=True)
    args = parser.parse_args(argv)
    try:
        if args.cmd == "check":
            record = json.loads(Path(args.record).read_text())
            if not isinstance(record, dict):
                raise Refused("record is not an object")
            tag = check_record(record, component=args.component, sha=args.sha, run_id=args.run_id, attempt=args.attempt,
                               approved_digest=args.approved_digest, tar_sha256=args.tar_sha256,
                               archive_digest=args.archive_digest, sast_ack=args.sast_ack)
            print(f"IMMUTABLE_TAG={tag}")
        else:
            print("RELEASE_IMAGE=" + release_files(args.out, repository=args.repository, manifest_digest=args.manifest_digest,
                                                   sha=args.sha, pipeline=args.pipeline, ai=args.ai, component=args.component))
        return 0
    except (Refused, ValueError, OSError) as exc:
        print(f"RELEASE_RECORD=REFUSED {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
