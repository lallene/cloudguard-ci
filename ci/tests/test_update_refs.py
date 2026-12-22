"""update_refs: consistent, idempotent and repeatable updates of the pinned GitLab SHAs.

The fixtures are derived from the readiness/publish workflows actually present (whatever SHAs they
currently pin), so the test stays valid after each legitimate reference update.
"""
import os, re, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import update_refs as ur

ROOT = Path(__file__).resolve().parents[2]
# In cloudguard-ci the workflows live in .github/workflows; in the proposition folder, in workflows/.
HERE = next(d for d in (ROOT / ".github", ROOT) if (d / "workflows" / "gl14-04-release-readiness.yml").exists())
READINESS = (HERE / "workflows" / "gl14-04-release-readiness.yml").read_text()
PUBLISH = (HERE / "workflows" / "gl14-04-publish.yml").read_text()
CUR_BE, CUR_FE = ur.env_value(READINESS, "BACKEND_SHA"), ur.env_value(READINESS, "FRONTEND_SHA")
A_BE, A_FE, B_BE, B_FE = "a" * 40, "b" * 40, "c" * 40, "d" * 40


def qualification(be, fe):
    return "\n".join([f'test "$(git -C source rev-parse HEAD)" = {be}'] * 5 + [f'test "$(git -C source rev-parse HEAD)" = {fe}'] * 5) + "\n"


class UpdateRefs(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.q = self.d / "q.yml"; self.r = self.d / "r.yml"; self.p = self.d / "p.yml"
        q = qualification(CUR_BE, CUR_FE)
        r = re.sub(r"(?m)^(  QUALIFICATION_WORKFLOW_BLOB: )[0-9a-f]{40}$", rf"\g<1>{ur.blob(q.encode())}", READINESS)
        p = re.sub(r"(?m)^(  READINESS_WORKFLOW_BLOB: )[0-9a-f]{40}$", rf"\g<1>{ur.blob(r.encode())}", PUBLISH)
        self.q.write_text(q); self.r.write_text(r); self.p.write_text(p)

    def files(self):
        return tuple(f.read_bytes() for f in (self.q, self.r, self.p))

    def assert_consistent(self, be, fe, absent=()):
        q, r, p = (f.read_text() for f in (self.q, self.r, self.p))
        self.assertEqual(q.count(be), 5); self.assertEqual(q.count(fe), 5)
        for old in absent:
            for text in (q, r, p):
                self.assertNotIn(old, text)
        self.assertEqual((ur.env_value(r, "BACKEND_SHA"), ur.env_value(r, "FRONTEND_SHA")), (be, fe))
        self.assertEqual((ur.env_value(p, "BACKEND_SHA"), ur.env_value(p, "FRONTEND_SHA")), (be, fe))
        self.assertEqual(ur.env_value(r, "QUALIFICATION_WORKFLOW_BLOB"), ur.blob(q.encode()))
        self.assertEqual(ur.env_value(p, "READINESS_WORKFLOW_BLOB"), ur.blob(r.encode()))

    def test_consistent_update(self):
        s = ur.update(self.q, self.r, self.p, A_BE, A_FE, "52000000001")
        self.assert_consistent(A_BE, A_FE, absent=(CUR_BE, CUR_FE))
        r = self.r.read_text()
        self.assertIn("inputs.qualification_run_id || '52000000001'", r)
        self.assertIn("default: '52000000001'", r)
        self.assertEqual(s["readiness_blob"], ur.blob(r.encode()))

    def test_idempotence(self):
        ur.update(self.q, self.r, self.p, A_BE, A_FE, "52000000001")
        first = self.files()
        ur.update(self.q, self.r, self.p, A_BE, A_FE, "52000000001")
        self.assertEqual(self.files(), first)
        ur.update(self.q, self.r, self.p, A_BE, A_FE, None)       # run unchanged when not given
        self.assertEqual(self.files(), first)
        self.assert_consistent(A_BE, A_FE)

    def test_successive_updates(self):
        ur.update(self.q, self.r, self.p, A_BE, A_FE, None)          # new SHAs first (as in the procedure)
        self.assert_consistent(A_BE, A_FE, absent=(CUR_BE, CUR_FE))
        ur.update(self.q, self.r, self.p, A_BE, A_FE, "52000000001")  # then the qualification run
        self.assertIn("inputs.qualification_run_id || '52000000001'", self.r.read_text())
        ur.update(self.q, self.r, self.p, B_BE, B_FE, "52000000002")  # a later release
        self.assert_consistent(B_BE, B_FE, absent=(CUR_BE, CUR_FE, A_BE, A_FE))
        r = self.r.read_text()
        self.assertIn("inputs.qualification_run_id || '52000000002'", r)
        self.assertNotIn("52000000001", r)

    def test_refusals(self):
        with self.assertRaises(ur.Refused):
            ur.update(self.q, self.r, self.p, "xyz", A_FE, None)
        with self.assertRaises(ur.Refused):
            ur.update(self.q, self.r, self.p, A_BE, A_FE, "12x")
        q = self.q.read_text()
        self.q.write_text(q + "# changed\n")
        with self.assertRaises(ur.Refused):  # qualification file is not the one pinned by readiness
            ur.update(self.q, self.r, self.p, A_BE, A_FE, None)
        self.q.write_text(q)
        # consistent pins, but the qualification workflow does not contain the current backend SHA
        r0, p0 = self.r.read_text(), self.p.read_text()
        q2 = qualification("e" * 40, CUR_FE)
        r2 = re.sub(r"(?m)^(  QUALIFICATION_WORKFLOW_BLOB: )[0-9a-f]{40}$", rf"\g<1>{ur.blob(q2.encode())}", r0)
        p2 = re.sub(r"(?m)^(  READINESS_WORKFLOW_BLOB: )[0-9a-f]{40}$", rf"\g<1>{ur.blob(r2.encode())}", p0)
        self.q.write_text(q2); self.r.write_text(r2); self.p.write_text(p2)
        with self.assertRaisesRegex(ur.Refused, "qualification backend: 0 occurrence"):
            ur.update(self.q, self.r, self.p, A_BE, A_FE, None)
        self.q.write_text(q); self.r.write_text(r0); self.p.write_text(p0)
        before = self.files()
        self.p.write_text(self.p.read_text().replace(CUR_FE, "f" * 40))
        with self.assertRaises(ur.Refused):  # publish and readiness disagree
            ur.update(self.q, self.r, self.p, A_BE, A_FE, None)
        self.assertEqual(self.files()[:2], before[:2])  # refused update leaves files untouched


if __name__ == "__main__":
    unittest.main()
