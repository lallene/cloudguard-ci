"""The versioned gitleaks exceptions are exact, justified, and never hide a new finding (run 51086372577)."""
import json, os, sys, tempfile, unittest
from datetime import date
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import security_policy as sp

EXCEPTIONS = os.path.join(os.path.dirname(__file__), "..", "..", "security", "secret-exceptions.json")
TODAY = date(2026, 12, 22)


def finding(fp):
    commit, path, rule, line = fp.split(":")
    return {"RuleID": rule, "File": path, "StartLine": int(line), "Commit": commit, "Secret": "REDACTED",
            "Match": "x = REDACTED", "Fingerprint": fp}


class SecretExceptions(unittest.TestCase):
    def setUp(self):
        with open(EXCEPTIONS, encoding="utf-8") as h:
            self.entries = json.load(h)

    def report(self, findings):
        d = tempfile.mkdtemp(); p = os.path.join(d, "g.json")
        with open(p, "w") as h: json.dump(findings, h)
        return p

    def test_entries_are_exact_and_justified(self):
        self.assertEqual(len(self.entries), 5)
        for e in self.entries:
            commit, path, rule, line = e["fingerprint"].split(":")
            self.assertRegex(commit, r"^[0-9a-f]{40}$")
            self.assertEqual(rule, "generic-api-key")
            self.assertTrue(line.isdigit())
            self.assertGreaterEqual(len(e["justification"]), 20)
            self.assertGreater(date.fromisoformat(e["expires"]), TODAY)

    def test_the_five_reviewed_findings_pass(self):
        p = self.report([finding(e["fingerprint"]) for e in self.entries])
        self.assertEqual(sp.secrets(p, EXCEPTIONS, TODAY), sp.PASS)

    def test_any_other_finding_still_blocks(self):
        known = [finding(e["fingerprint"]) for e in self.entries]
        moved = known[0]["Fingerprint"].rsplit(":", 1)[0] + ":15"   # same file, other line
        other_commit = "f" * 40 + known[3]["Fingerprint"][40:]        # same file, other commit
        for fp in (moved, other_commit, "a" * 40 + ":app/config.py:generic-api-key:3"):
            with self.subTest(fp=fp):
                self.assertEqual(sp.secrets(self.report(known + [finding(fp)]), EXCEPTIONS, TODAY), sp.VIOLATION)

    def test_exceptions_expire(self):
        p = self.report([finding(e["fingerprint"]) for e in self.entries])
        self.assertEqual(sp.secrets(p, EXCEPTIONS, date(2027, 7, 1)), sp.VIOLATION)


if __name__ == "__main__":
    unittest.main()
