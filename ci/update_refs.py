"""Update the pinned GitLab SHAs (and the qualification run) consistently in the three workflows.

Only references change: every control stays as it is. The workflow blob pins are recomputed
from the bytes written, so readiness verifies the exact qualification workflow and publication
verifies the exact readiness workflow.
Exit 0: files rewritten and summary printed. Exit 2: refused.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

HEX40 = re.compile(r"^[0-9a-f]{40}$")


class Refused(Exception):
    pass


def blob(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def env_value(text: str, key: str) -> str:
    found = re.findall(rf"(?m)^  {key}: ([^\n]+)$", text)
    if len(found) != 1:
        raise Refused(f"{key} not found exactly once")
    return found[0].strip()


def replace_sha(text: str, old: str, new: str, *, minimum: int, label: str) -> str:
    count = text.count(old)
    if count < minimum:
        raise Refused(f"{label}: {count} occurrence(s) of the current SHA, expected at least {minimum}")
    return text.replace(old, new)


def update(qualification: Path, readiness: Path, publish: Path, backend: str, frontend: str, run_id: str | None) -> dict:
    for value in (backend, frontend):
        if not HEX40.match(value):
            raise Refused(f"invalid SHA {value!r}")
    if run_id is not None and not re.fullmatch(r"[0-9]{1,20}", run_id):
        raise Refused("invalid run id")
    q, r, p = (f.read_text(encoding="utf-8") for f in (qualification, readiness, publish))
    old_be, old_fe = env_value(r, "BACKEND_SHA"), env_value(r, "FRONTEND_SHA")
    if (env_value(p, "BACKEND_SHA"), env_value(p, "FRONTEND_SHA")) != (old_be, old_fe):
        raise Refused("readiness and publish do not pin the same SHAs")
    if blob(q.encode()) != env_value(r, "QUALIFICATION_WORKFLOW_BLOB"):
        raise Refused("qualification workflow is not the one pinned by readiness")
    if blob(r.encode()) != env_value(p, "READINESS_WORKFLOW_BLOB"):
        raise Refused("readiness workflow is not the one pinned by publish")
    q = replace_sha(replace_sha(q, old_be, backend, minimum=5, label="qualification backend"), old_fe, frontend, minimum=5, label="qualification frontend")
    r = replace_sha(replace_sha(r, old_be, backend, minimum=1, label="readiness backend"), old_fe, frontend, minimum=1, label="readiness frontend")
    p = replace_sha(replace_sha(p, old_be, backend, minimum=1, label="publish backend"), old_fe, frontend, minimum=1, label="publish frontend")
    if run_id is not None:
        old_run = re.findall(r"inputs\.qualification_run_id \|\| '([0-9]+)'", r)
        if len(old_run) != 1:
            raise Refused("qualification run default not found exactly once")
        r = r.replace(f"inputs.qualification_run_id || '{old_run[0]}'", f"inputs.qualification_run_id || '{run_id}'")
        r = re.sub(r"(qualification_run_id:\n(?:        [^\n]*\n)*?        default: )'[0-9]+'", rf"\g<1>'{run_id}'", r, count=1)
    qb = blob(q.encode())
    r = re.sub(r"(?m)^(  QUALIFICATION_WORKFLOW_BLOB: )[0-9a-f]{40}$", rf"\g<1>{qb}", r)
    rb = blob(r.encode())
    p = re.sub(r"(?m)^(  READINESS_WORKFLOW_BLOB: )[0-9a-f]{40}$", rf"\g<1>{rb}", p)
    for f, text in ((qualification, q), (readiness, r), (publish, p)):
        f.write_text(text, encoding="utf-8")
    return {"backend": backend, "frontend": frontend, "qualification_blob": qb, "readiness_blob": rb,
            "qualification_run_default": run_id or "unchanged"}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--qualification", required=True, type=Path)
    parser.add_argument("--readiness", required=True, type=Path)
    parser.add_argument("--publish", required=True, type=Path)
    parser.add_argument("--backend-sha", required=True)
    parser.add_argument("--frontend-sha", required=True)
    parser.add_argument("--qualification-run")
    args = parser.parse_args(argv)
    try:
        summary = update(args.qualification, args.readiness, args.publish, args.backend_sha, args.frontend_sha, args.qualification_run)
    except (Refused, OSError) as exc:
        print(f"UPDATE_REFS=REFUSED {exc}", file=sys.stderr)
        return 2
    for key, value in summary.items():
        print(f"{key.upper()}={value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
