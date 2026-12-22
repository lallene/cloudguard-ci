import json, os, sys, tempfile, unittest
from contextlib import redirect_stdout, redirect_stderr
import io
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import security_policy as s

TODAY = "2026-12-22"
LEAK = {"RuleID": "generic-api-key", "File": "app/x.py", "StartLine": 3, "Secret": "REDACTED", "Match": "token=REDACTED", "Fingerprint": "c0ffee:app/x.py:generic-api-key:3"}


def vuln(sev, fixed="1.2.4", vid="CVE-2026-0001", pkg="openssl"):
    return {"VulnerabilityID": vid, "PkgName": pkg, "InstalledVersion": "1.2.3", "FixedVersion": fixed, "Severity": sev}


def trivy(*vulns):
    return {"SchemaVersion": 2, "ArtifactName": "cloudguard-backend.tar", "Results": [{"Target": "debian", "Vulnerabilities": list(vulns)}]}


class Base(unittest.TestCase):
    def call(self, kind, report, exceptions=None, raw=None):
        d = tempfile.mkdtemp(); rp = os.path.join(d, "r"); ep = os.path.join(d, "e")
        with open(rp, "w") as h: h.write(raw if raw is not None else json.dumps(report))
        with open(ep, "w") as h: json.dump(exceptions or [], h)
        argv = ["--today", TODAY, kind, "--report", rp] + (["--exceptions", ep] if kind != "sast" else [])
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = s.main(argv)
        self.output = out.getvalue() + err.getvalue()
        return code


class SecretTests(Base):
    def test_no_finding_passes(self):
        self.assertEqual(self.call("secrets", []), 0)

    def test_confirmed_secret_blocks_and_value_never_printed(self):
        self.assertEqual(self.call("secrets", [LEAK]), 10)
        self.assertIn("CONFIRMED", self.output); self.assertNotIn("c0ffee:app", self.output)

    def test_documented_false_positive_passes(self):
        ok = {"fingerprint": LEAK["Fingerprint"], "justification": "Exemple de jeton factice dans la documentation", "approved_by": "lallene", "expires": "2027-03-31"}
        self.assertEqual(self.call("secrets", [LEAK], [ok]), 0)
        self.assertEqual(self.call("secrets", [LEAK], [ok | {"expires": "2026-12-01"}]), 10)
        self.assertEqual(self.call("secrets", [LEAK], [ok | {"justification": "fp"}]), 20)
        self.assertEqual(self.call("secrets", [LEAK], [{"fingerprint": LEAK["Fingerprint"]}]), 20)

    def test_unredacted_or_malformed_report_is_a_scanner_error(self):
        self.assertEqual(self.call("secrets", [LEAK | {"Secret": "ghp_realvalue"}]), 20)
        self.assertNotIn("ghp_realvalue", self.output)
        self.assertEqual(self.call("secrets", None, raw="not json"), 20)
        self.assertEqual(self.call("secrets", {"a": 1}), 20)
        self.assertEqual(self.call("secrets", [{"RuleID": "x"}]), 20)


class VulnerabilityTests(Base):
    def test_policy(self):
        self.assertEqual(self.call("vulnerabilities", trivy()), 0)
        self.assertEqual(self.call("vulnerabilities", trivy(vuln("MEDIUM"), vuln("LOW", fixed=""))), 0)
        self.assertEqual(self.call("vulnerabilities", trivy(vuln("HIGH", fixed=""))), 0)
        self.assertIn("REVIEW_WITHIN_30_DAYS", self.output)
        self.assertEqual(self.call("vulnerabilities", trivy(vuln("HIGH"))), 10)
        self.assertEqual(self.call("vulnerabilities", trivy(vuln("CRITICAL"))), 10)
        self.assertEqual(self.call("vulnerabilities", trivy(vuln("CRITICAL", fixed=""))), 10)

    def test_approved_exception(self):
        ok = {"id": "CVE-2026-0001", "package": "openssl", "justification": "Composant non atteignable, correctif attendu", "approved_by": "lallene", "expires": "2027-01-15"}
        self.assertEqual(self.call("vulnerabilities", trivy(vuln("CRITICAL")), [ok]), 0)
        self.assertEqual(self.call("vulnerabilities", trivy(vuln("CRITICAL", pkg="zlib")), [ok]), 10)
        self.assertEqual(self.call("vulnerabilities", trivy(vuln("CRITICAL")), [ok | {"expires": "2026-12-21"}]), 10)

    def test_scanner_errors_are_not_findings(self):
        for raw in ("", "{}", json.dumps({"SchemaVersion": 1, "ArtifactName": "x", "Results": []}), json.dumps(trivy({"Severity": "HIGH"}))):
            with self.subTest(raw=raw[:30]):
                self.assertEqual(self.call("vulnerabilities", None, raw=raw), 20)


class SastTests(Base):
    def test_report_only_but_errors_detected(self):
        self.assertEqual(self.call("sast", {"results": [{"check_id": "r", "path": "a.py", "extra": {"severity": "ERROR"}}], "errors": []}), 0)
        self.assertEqual(self.call("sast", {"results": [], "errors": [{"level": "warn", "type": "Syntax error"}]}), 0)
        self.assertEqual(self.call("sast", {"results": [], "errors": [{"level": "error", "type": "Timeout"}]}), 20)
        self.assertEqual(self.call("sast", None, raw="[]"), 20)


if __name__ == "__main__":
    unittest.main()
