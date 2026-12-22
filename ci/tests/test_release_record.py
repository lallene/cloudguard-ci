import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release_record as rr  # noqa: E402

SHA = "79597f4d061757536262300b058fe5f3cdd94985"
D = "sha256:" + "a" * 64
T = "b" * 64


def record(**over):
    base = {"component": "backend", "sha": SHA, "ai": "na", "config_digest": D, "tar_sha256": T,
            "github_run_id": "100", "github_run_attempt": "1", "vulnerability_policy": "PASS",
            "local_tag": "x", "qualification_run": "51062402302-1", "sast_grave_count": 0, "sast_review_digest": "AUCUN"}
    base.update(over)
    return base


def check(rec, **over):
    kw = dict(component="backend", sha=SHA, run_id="100", attempt="1", approved_digest=D, tar_sha256=T, archive_digest=D, sast_ack="AUCUN")
    kw.update(over)
    return rr.check_record(rec, **kw)


class ReleaseRecordTests(unittest.TestCase):
    def test_valid_record_gives_immutable_tag(self):
        self.assertEqual(check(record()), f"src-{SHA}-ai-na-gh100-a1")

    def test_refusals(self):
        cases = [
            (record(vulnerability_policy="FAIL"), {}),
            (record(), {"approved_digest": "sha256:" + "c" * 64}),
            (record(), {"archive_digest": "sha256:" + "c" * 64}),
            (record(), {"tar_sha256": "c" * 64}),
            (record(), {"attempt": "2"}),
            (record(), {"run_id": "101"}),
            (record(sha="0" * 40), {}),
            (record(component="frontend"), {}),
            (record(ai="true"), {}),
            (record(), {"approved_digest": "latest"}),
        ]
        for rec, over in cases:
            with self.subTest(over=over, rec=rec):
                with self.assertRaises(rr.Refused):
                    check(rec, **over)
        bad = record(); del bad["config_digest"]
        with self.assertRaises(rr.Refused):
            check(bad)

    def test_grave_sast_findings_need_the_exact_acknowledgement(self):
        rec = record(sast_grave_count=2, sast_review_digest="0123456789abcdef")
        self.assertTrue(check(rec, sast_ack="0123456789abcdef").startswith("src-"))
        for ack in ("AUCUN", "", "0123456789abcdee"):
            with self.subTest(ack=ack), self.assertRaises(rr.Refused):
                check(rec, sast_ack=ack)
        with self.assertRaises(rr.Refused):
            check(record(), sast_ack="0123456789abcdef")
        with self.assertRaises(rr.Refused):
            check(record(sast_grave_count="1"))

    def test_frontend_ai_flag(self):
        self.assertTrue(check(record(component="frontend", ai="true"), component="frontend").startswith("src-"))
        with self.assertRaises(rr.Refused):
            check(record(component="frontend", ai="na"), component="frontend")

    def test_release_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = "registry.gitlab.com/cloudguard-application/cloudguard-frontend/cloudguard-frontend"
            ref = rr.release_files(tmp, repository=repo, manifest_digest=D, sha=SHA, pipeline="gh100-a1", ai="true", component="frontend")
            self.assertEqual(ref, f"{repo}@{D}")
            self.assertEqual((Path(tmp) / "cloudguard-release-ai.txt").read_text(), "true\n")
            self.assertEqual((Path(tmp) / "cloudguard-release-context.txt").read_text(), f"{SHA}:gh100-a1\n")
            rr.release_files(tmp, repository=repo.replace("frontend", "backend"), manifest_digest=D, sha=SHA, pipeline="p", ai="na", component="backend")
            self.assertEqual((Path(tmp) / "cloudguard-release-ai.txt").read_text(), "not-applicable\n")
            with self.assertRaises(rr.Refused):
                rr.release_files(tmp, repository="docker.io/evil/x", manifest_digest=D, sha=SHA, pipeline="p", ai="na", component="backend")
            with self.assertRaises(rr.Refused):
                rr.release_files(tmp, repository=repo, manifest_digest="latest", sha=SHA, pipeline="p", ai="true", component="frontend")


if __name__ == "__main__":
    unittest.main()
