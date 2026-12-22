import base64, copy, hashlib, json, os, sys, tempfile, unittest
from datetime import datetime, timezone
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import verify_run as v

NOW = datetime(2026, 12, 22, 14, 0, tzinfo=timezone.utc)
SHA = "79597f4d061757536262300b058fe5f3cdd94985"
RUN = {"id": 51062402302, "run_attempt": 1, "status": "completed", "conclusion": "success",
       "path": ".github/workflows/gl14-04-qualification.yml", "name": "GL14.04 - CloudGuard qualification",
       "head_branch": "main", "event": "workflow_dispatch", "head_sha": "a" * 40,
       "repository": {"full_name": "lallene/cloudguard-ci", "id": 77}, "head_repository": {"full_name": "lallene/cloudguard-ci", "id": 77}}
ORIGIN = {"id": 51062402302, "repository_id": 77, "head_repository_id": 77, "head_branch": "main", "head_sha": "a" * 40}
ART = {"total_count": 2, "artifacts": [
    {"id": 11, "name": "backend-qualification-51062402302-1", "expired": False, "expires_at": "2026-12-29T13:00:00Z", "size_in_bytes": 1000, "digest": "sha256:" + "b" * 64, "workflow_run": ORIGIN},
    {"id": 12, "name": "frontend-qualification-51062402302-1", "expired": False, "expires_at": "2026-12-29T13:00:00Z", "size_in_bytes": 1000, "digest": "sha256:" + "c" * 64, "workflow_run": ORIGIN}]}
RAW = f'test "$(git -C source rev-parse HEAD)" = {SHA}\n'.encode()
BLOB = hashlib.sha1(b"blob %d\0" % len(RAW) + RAW).hexdigest()
WF = {"encoding": "base64", "path": ".github/workflows/gl14-04-qualification.yml", "sha": BLOB, "content": base64.b64encode(RAW).decode()}
CMP = {"status": "behind", "merge_base_commit": {"sha": "a" * 40}}


class RunTests(unittest.TestCase):
    def run_main(self, run=RUN, art=ART, wf=WF, cmp=CMP, **over):
        d = tempfile.mkdtemp(); paths = {}
        for name, data in (("run", run), ("art", art), ("wf", wf), ("cmp", cmp)):
            paths[name] = os.path.join(d, name)
            with open(paths[name], "w") as h: json.dump(data, h)
        args = dict(run_id="51062402302", attempt="1", repo="lallene/cloudguard-ci", workflow_path=RUN["path"],
                    workflow_name=RUN["name"], artifact_name="backend-qualification-51062402302-1", now="2026-12-22T14:00:00Z",
                    workflow_blob_sha=BLOB) | over
        argv = ["--run", paths["run"], "--artifacts", paths["art"], "--workflow-content", paths["wf"], "--compare", paths["cmp"], "--require", SHA]
        for k, val in args.items(): argv += ["--" + k.replace("_", "-"), val]
        return v.main(argv)

    def test_expected_run_and_artifact_are_accepted(self):
        self.assertEqual(self.run_main(), 0)

    def test_every_run_mismatch_is_refused(self):
        for key, value in (("conclusion", "failure"), ("status", "in_progress"), ("run_attempt", 2), ("head_branch", "feature"),
                           ("path", ".github/workflows/other.yml"), ("name", "copy"), ("event", "push"), ("id", 1), ("head_sha", "zz")):
            with self.subTest(key=key):
                self.assertEqual(self.run_main(run=RUN | {key: value}), 2)
        self.assertEqual(self.run_main(run=RUN | {"head_repository": {"full_name": "fork/cloudguard-ci"}}), 2)

    def test_wrong_attempt_expected_by_the_caller_is_refused(self):
        self.assertEqual(self.run_main(attempt="2"), 2)

    def test_artifact_problems_are_refused(self):
        def changed(**fields):
            a = copy.deepcopy(ART); a["artifacts"][0].update(fields); return a
        for label, art in (("expired flag", changed(expired=True)), ("past expiry", changed(expires_at="2026-12-22T13:59:59Z")),
                           ("empty", changed(size_in_bytes=0)), ("no digest", changed(digest="")),
                           ("ambiguous", {"total_count": 2, "artifacts": [ART["artifacts"][0]] * 2}),
                           ("other attempt only", changed(name="backend-qualification-51062402302-2")),
                           ("truncated list", ART | {"total_count": 5})):
            with self.subTest(label):
                self.assertEqual(self.run_main(art=art), 2)

    def test_provenance_beyond_strings(self):
        # same text plus one byte: string still present, blob differs
        raw2 = RAW + b"# changed\n"
        forged = WF | {"content": base64.b64encode(raw2).decode()}
        self.assertEqual(self.run_main(wf=forged), 2)
        self.assertEqual(self.run_main(wf=forged | {"sha": hashlib.sha1(b"blob %d\0" % len(raw2) + raw2).hexdigest()}), 2)
        self.assertEqual(self.run_main(wf=WF | {"path": ".github/workflows/x.yml"}), 2)
        self.assertEqual(self.run_main(workflow_blob_sha="0" * 40), 2)
        for cmp in ({"status": "diverged", "merge_base_commit": {"sha": "b" * 40}}, {"status": "ahead", "merge_base_commit": {"sha": "a" * 40}}, {}):
            with self.subTest(cmp=cmp):
                self.assertEqual(self.run_main(cmp=cmp), 2)
        self.assertEqual(self.run_main(cmp={"status": "identical", "merge_base_commit": {"sha": "a" * 40}}), 0)
        for key, value in (("id", 1), ("head_sha", "b" * 40), ("repository_id", 78), ("head_repository_id", 78)):
            art = copy.deepcopy(ART); art["artifacts"][0]["workflow_run"] = ORIGIN | {key: value}
            with self.subTest(origin=key):
                self.assertEqual(self.run_main(art=art), 2)
        self.assertEqual(self.run_main(run=RUN | {"repository": {"full_name": "lallene/cloudguard-ci"}}), 2)

    def test_artifact_only_mode(self):
        d = tempfile.mkdtemp(); p = os.path.join(d, "a")
        with open(p, "w") as h: json.dump(ART, h)
        base = ["--artifacts", p, "--run-id", "51062402302", "--artifact-name", "backend-qualification-51062402302-1", "--now", "2026-12-22T14:00:00Z"]
        self.assertEqual(v.main(base + ["--artifact-only"]), 0)
        self.assertEqual(v.main(base), 2)  # full mode without run evidence is refused
        self.assertEqual(v.main(["--artifacts", p, "--run-id", "1", "--artifact-name", "backend-qualification-51062402302-1", "--artifact-only", "--now", "2026-12-22T14:00:00Z"]), 2)

    def test_workflow_of_the_run_must_pin_the_expected_commit(self):
        o = b"clone something else"
        other = WF | {"content": base64.b64encode(o).decode(), "sha": hashlib.sha1(b"blob %d\0" % len(o) + o).hexdigest()}
        self.assertEqual(self.run_main(wf=other, workflow_blob_sha=other["sha"]), 2)
        self.assertEqual(self.run_main(wf={"encoding": "none"}), 2)


if __name__ == "__main__":
    unittest.main()
