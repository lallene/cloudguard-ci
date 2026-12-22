import os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import check_coverage as c

XML = """<?xml version="1.0" ?>
<coverage version="7.10.7" line-rate="0.9" lines-valid="10" lines-covered="9">
 <sources><source>{src}</source><source>scripts</source></sources>
 <packages><package name="app"><classes>
  <class name="main.py" filename="main.py" line-rate="1"/>
  <class name="tool.py" filename="tool.py" line-rate="1"/>
 </classes></package></packages>
</coverage>"""
def write(path, text):
    with open(path, "w") as h: h.write(text)


def read(path):
    with open(path) as h: return h.read()


CTX = "component=backend\ngitlab_sha=abc\ngithub_run_id=7\ngithub_run_attempt=1\nproduction_change=NOT_RUN\n"


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.root = os.path.join(self.d, "source")
        for f in ("app/main.py", "scripts/tool.py", "src/App.tsx", "scripts/x.py"):
            os.makedirs(os.path.dirname(os.path.join(self.root, f)), exist_ok=True); write(os.path.join(self.root, f), "x\n")
        self.ctx = os.path.join(self.d, "ctx"); write(self.ctx, CTX)

    def call(self, component, report, expect=("component=backend", "gitlab_sha=abc", "github_run_id=7", "github_run_attempt=1")):
        path = os.path.join(self.d, "report"); write(path, report)
        argv = [component, "--report", path, "--root", self.root, "--output", os.path.join(self.d, "out"), "--context", self.ctx]
        for e in expect: argv += ["--expect", e]
        return c.main(argv)


class BackendTests(Base):
    def test_relative_and_runner_absolute_roots_are_accepted(self):
        self.assertEqual(self.call("backend", XML.format(src="app")), 0)
        self.assertEqual(self.call("backend", XML.format(src="/__w/cloudguard-ci/cloudguard-ci/source/app")), 0)
        self.assertIn("<source>app</source>", read(os.path.join(self.d, "out")))

    def test_unsafe_or_foreign_reports_are_refused(self):
        for label, report in (("foreign absolute root", XML.format(src="/home/x/app")), ("parent", XML.format(src="../app")),
                              ("root outside allow-list", XML.format(src="tests")), ("missing file", XML.format(src="app").replace("main.py\" line", "gone.py\" line")),
                              ("dotdot filename", XML.format(src="app").replace('filename="main.py"', 'filename="../main.py"')),
                              ("entity", '<!DOCTYPE x [<!ENTITY e "x">]>' + XML.format(src="app")), ("not coverage", "<other/>"),
                              ("no lines", XML.format(src="app").replace('lines-valid="10"', 'lines-valid="0"')), ("empty", ""), ("garbage", "<coverage")):
            with self.subTest(label):
                self.assertEqual(self.call("backend", report), 2)

    def test_context_must_match(self):
        self.assertEqual(self.call("backend", XML.format(src="app"), expect=("gitlab_sha=other",)), 2)
        self.assertEqual(self.call("backend", XML.format(src="app"), expect=("github_run_attempt=2",)), 2)
        write(self.ctx, CTX + "garbage line\n")
        self.assertEqual(self.call("backend", XML.format(src="app")), 2)


class FrontendTests(Base):
    LCOV = "TN:\nSF:{p}\nDA:1,1\nLF:1\nLH:1\nend_of_record\n"

    def test_relative_and_runner_paths_are_accepted(self):
        self.assertEqual(self.call("frontend", self.LCOV.format(p="src/App.tsx"), expect=()), 0)
        self.assertEqual(self.call("frontend", self.LCOV.format(p="/__w/cloudguard-ci/cloudguard-ci/source/src/App.tsx"), expect=()), 0)
        self.assertIn("SF:src/App.tsx", read(os.path.join(self.d, "out")))

    def test_bad_lcov_is_refused(self):
        for label, report in (("foreign absolute", self.LCOV.format(p="/tmp/src/App.tsx")), ("parent", self.LCOV.format(p="../src/App.tsx")),
                              ("outside roots", self.LCOV.format(p="node_modules/x.js")), ("missing file", self.LCOV.format(p="src/Gone.tsx")),
                              ("truncated", "SF:src/App.tsx\nDA:1,1\n"), ("no record", "TN:\n"), ("bad DA", self.LCOV.format(p="src/App.tsx").replace("DA:1,1", "DA:x")),
                              ("nested", "SF:src/App.tsx\nSF:src/App.tsx\nend_of_record\n")):
            with self.subTest(label):
                self.assertEqual(self.call("frontend", report, expect=()), 2)


if __name__ == "__main__":
    unittest.main()
