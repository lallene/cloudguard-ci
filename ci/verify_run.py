"""Check that a GitHub Actions run and its artifact are exactly the expected ones.

Inputs are the raw GitHub API answers saved by the workflow, so the same checks
can be replayed offline. Exit 0: accepted. Exit 2: refused (reason on stderr).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from datetime import datetime, timezone


class Refused(Exception):
    pass


def _load(path: str):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def check_run(run: dict, *, run_id: int, attempt: int, repo: str, workflow_path: str, workflow_name: str, branch: str = "main") -> str:
    """Return the head SHA of the run, or raise Refused."""
    expected = {
        "id": run_id, "run_attempt": attempt, "status": "completed", "conclusion": "success",
        "path": workflow_path, "name": workflow_name, "head_branch": branch, "event": "workflow_dispatch",
    }
    for key, value in expected.items():
        if run.get(key) != value:
            raise Refused(f"run.{key}={run.get(key)!r}, expected {value!r}")
    if (run.get("repository") or {}).get("full_name") != repo or (run.get("head_repository") or {}).get("full_name") != repo:
        raise Refused("run does not belong to the expected repository")
    head = run.get("head_sha", "")
    if len(head) != 40 or any(c not in "0123456789abcdef" for c in head):
        raise Refused("invalid head_sha")
    return head


def check_workflow_file(content_answer: dict, *, required: list[str], path: str, blob_sha: str) -> None:
    """The workflow file at the run's commit must be byte-for-byte the reviewed one.

    The git blob SHA is recomputed from the returned bytes and compared with both the
    API's own value and the expected value pinned in the consuming workflow.
    """
    if content_answer.get("encoding") != "base64" or content_answer.get("path") != path:
        raise Refused("workflow content not readable or wrong path")
    raw = base64.b64decode(content_answer["content"])
    computed = hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest()
    if computed != content_answer.get("sha") or computed != blob_sha:
        raise Refused(f"workflow blob {computed} differs from the reviewed blob {blob_sha}")
    text = raw.decode("utf-8")
    for needle in required:
        if needle not in text:
            raise Refused(f"workflow file of the run does not contain {needle!r}")


def check_on_branch(compare: dict, *, head: str) -> None:
    """compare/<branch>...<head>: the run commit must be in the history of the branch."""
    if (compare.get("merge_base_commit") or {}).get("sha") != head or compare.get("status") not in ("identical", "behind"):
        raise Refused("run commit is not in the history of main")


def pick_artifact(answer: dict, *, name: str, now: datetime, run_id: int | None = None, head: str | None = None, repo_id: int | None = None) -> dict:
    """Exactly one artifact with this exact name, not expired, not empty."""
    artifacts = answer.get("artifacts")
    if not isinstance(artifacts, list) or answer.get("total_count") != len(artifacts):
        raise Refused("artifact list incomplete or malformed")
    matches = [a for a in artifacts if a.get("name") == name]
    if len(matches) != 1:
        raise Refused(f"{len(matches)} artifact(s) named {name!r}")
    artifact = matches[0]
    if artifact.get("expired") is not False or _time(artifact["expires_at"]) <= now:
        raise Refused("artifact expired")
    if not isinstance(artifact.get("size_in_bytes"), int) or artifact["size_in_bytes"] <= 0:
        raise Refused("artifact empty")
    if not str(artifact.get("digest", "")).startswith("sha256:") or len(artifact["digest"]) != 71:
        raise Refused("artifact has no digest")
    origin = artifact.get("workflow_run") or {}
    if run_id is not None and origin.get("id") != run_id:
        raise Refused("artifact produced by another run")
    if head is not None and origin.get("head_sha") != head:
        raise Refused("artifact produced from another commit")
    if repo_id is not None and (origin.get("repository_id") != repo_id or origin.get("head_repository_id") != repo_id):
        raise Refused("artifact produced in another repository")
    return artifact


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifacts", required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--artifact-name", required=True)
    parser.add_argument("--artifact-only", action="store_true", help="artifact of the current, still running run")
    parser.add_argument("--run")
    parser.add_argument("--workflow-content")
    parser.add_argument("--compare")
    parser.add_argument("--attempt", type=int)
    parser.add_argument("--repo")
    parser.add_argument("--workflow-path")
    parser.add_argument("--workflow-name")
    parser.add_argument("--workflow-blob-sha")
    parser.add_argument("--require", action="append", default=[])
    parser.add_argument("--now", default=None)
    args = parser.parse_args(argv)
    now = _time(args.now) if args.now else datetime.now(timezone.utc)
    try:
        head = repo_id = None
        if not args.artifact_only:
            needed = ("run", "workflow_content", "compare", "attempt", "repo", "workflow_path", "workflow_name", "workflow_blob_sha")
            missing = [n for n in needed if getattr(args, n) in (None, "")]
            if missing:
                raise Refused(f"missing arguments {missing}")
            run = _load(args.run)
            head = check_run(run, run_id=args.run_id, attempt=args.attempt, repo=args.repo,
                             workflow_path=args.workflow_path, workflow_name=args.workflow_name)
            repo_id = (run.get("repository") or {}).get("id")
            if not isinstance(repo_id, int):
                raise Refused("run without repository id")
            check_workflow_file(_load(args.workflow_content), required=args.require, path=args.workflow_path, blob_sha=args.workflow_blob_sha)
            check_on_branch(_load(args.compare), head=head)
        artifact = pick_artifact(_load(args.artifacts), name=args.artifact_name, now=now, run_id=args.run_id, head=head, repo_id=repo_id)
    except (Refused, KeyError, ValueError, TypeError, OSError) as exc:
        print(f"RUN_VERIFICATION=REFUSED {exc}", file=sys.stderr)
        return 2
    if head:
        print(f"RUN_HEAD_SHA={head}")
    print(f"ARTIFACT_ID={artifact['id']}")
    print(f"ARTIFACT_DIGEST={artifact['digest']}")
    print(f"ARTIFACT_SIZE={artifact['size_in_bytes']}")
    print("RUN_VERIFICATION=PASS", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
