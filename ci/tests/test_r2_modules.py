import base64, hashlib, json, os, sys, tempfile, unittest, zipfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import dockerfile_bases as db
import safe_unzip as su
import security_policy as sp

BACKEND = "FROM python:3.12-slim\n\nENV A=1 \\\n    B=2\nWORKDIR /app\nCMD [\"python\"]\n"
FRONTEND = ("# Etape 1\nFROM node:24-alpine AS build\nWORKDIR /app\nRUN npm ci\n"
            "ARG VITE_CLOUDGUARD_AI_ENABLED=false\n\n# Etape 2\nFROM nginx:stable-alpine\n"
            "COPY --from=build /app/dist /usr/share/nginx/html\n")


class DockerfileBases(unittest.TestCase):
    def test_gitlab_dockerfiles(self):
        self.assertEqual(db.external_bases(BACKEND), ["python:3.12-slim"])
        self.assertEqual(db.external_bases(FRONTEND), ["node:24-alpine", "nginx:stable-alpine"])

    def test_stage_reference_platform_continuation_and_crlf(self):
        text = "FROM --platform=linux/amd64 \\\n  python:3.12-slim AS base\r\nFROM base AS final\nFROM scratch\n"
        self.assertEqual(db.external_bases(text), ["python:3.12-slim"])

    def test_refusals(self):
        for text in ("ARG V=1\nFROM python:$V\n", "FROM\n", "FROM a b\n", "FROM --mount=x img\n", "RUN x\n", "FROM Bad Ref!\n"):
            with self.subTest(text=text), self.assertRaises(db.Refused):
                db.external_bases(text)


class PlatformDigest(unittest.TestCase):
    def test_index_and_single_manifest(self):
        amd = "sha256:" + "a" * 64
        index = {"schemaVersion": 2, "manifests": [
            {"digest": amd, "platform": {"os": "linux", "architecture": "amd64"}},
            {"digest": "sha256:" + "b" * 64, "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}},
            {"digest": "sha256:" + "c" * 64, "platform": {"os": "unknown", "architecture": "unknown"}}]}
        self.assertEqual(db.platform_digest(json.dumps(index).encode()), amd)
        single = json.dumps({"schemaVersion": 2, "config": {"digest": "x"}}).encode()
        self.assertEqual(db.platform_digest(single), "sha256:" + hashlib.sha256(single).hexdigest())
        dup = {"manifests": index["manifests"][:1] * 2}
        for bad in (json.dumps(dup).encode(), json.dumps({"manifests": []}).encode(), b'{"schemaVersion": 1}'):
            with self.subTest(bad=bad), self.assertRaises(db.Refused):
                db.platform_digest(bad)


class SafeUnzip(unittest.TestCase):
    def make(self, members, symlink=None):
        d = tempfile.mkdtemp(); p = os.path.join(d, "a.zip")
        with zipfile.ZipFile(p, "w") as z:
            for name, data in members.items():
                z.writestr(name, data)
            if symlink:
                info = zipfile.ZipInfo(symlink); info.external_attr = (0o120777 << 16)
                z.writestr(info, "/etc/passwd")
        with open(p, "rb") as h:
            return p, "sha256:" + hashlib.sha256(h.read()).hexdigest(), d

    def test_extracts_when_digest_matches(self):
        p, dig, d = self.make({"image/identity.json": "{}", "reports/x.txt": "x"})
        self.assertEqual(su.extract(p, os.path.join(d, "out"), dig), 2)
        self.assertTrue(os.path.isfile(os.path.join(d, "out", "image", "identity.json")))

    def test_refusals(self):
        p, dig, d = self.make({"a": "x"})
        with self.assertRaises(su.Refused):
            su.extract(p, os.path.join(d, "o"), "sha256:" + "0" * 64)
        for members, link in (({"../evil": "x"}, None), ({"/abs": "x"}, None), ({"a\\b": "x"}, None), ({}, "link")):
            p, dig, d = self.make(members, link)
            with self.subTest(members=members, link=link), self.assertRaises(su.Refused):
                su.extract(p, os.path.join(d, "o"), dig)


class SastSanitizeAndReview(unittest.TestCase):
    def write(self, data):
        d = tempfile.mkdtemp(); p = os.path.join(d, "s.json")
        with open(p, "w") as h: json.dump(data, h)
        return d, p

    def test_sanitized_report_has_no_code_and_grave_needs_review(self):
        secret = "AKIAZZZZZZZZZZZZZZZZ"
        data = {"version": "1.190.0", "errors": [{"type": ["PartialParsing", [{"path": "x"}]], "level": "error", "path": "x"}],
                "results": [{"check_id": "python.lang.security.audit.x", "path": "app/a.py", "start": {"line": 3}, "end": {"line": 3},
                             "extra": {"severity": "ERROR", "message": "m", "lines": f"key = '{secret}'",
                                       "metavars": {"$X": {"abstract_content": secret}}, "metadata": {"cwe": ["CWE-1"]}}},
                            {"check_id": "r.info", "path": "app/b.py", "start": {"line": 9}, "extra": {"severity": "INFO", "message": "i"}}]}
        d, p = self.write(data)
        out, summ = os.path.join(d, "o.json"), os.path.join(d, "sum.json")
        self.assertEqual(sp.sast(p, out, summ), sp.PASS)
        with open(out) as h: text = h.read()
        self.assertNotIn(secret, text)
        with open(summ) as h: summary = json.load(h)
        self.assertEqual(summary["grave_count"], 1)
        self.assertRegex(summary["review_digest"], r"^[0-9a-f]{16}$")

    def test_no_grave_gives_aucun_and_fatal_error_fails(self):
        d, p = self.write({"results": [], "errors": []})
        summ = os.path.join(d, "sum.json")
        sp.sast(p, None, summ)
        with open(summ) as h: self.assertEqual(json.load(h)["review_digest"], "AUCUN")
        d, p = self.write({"results": [], "errors": [{"type": ["Rule parse error"], "level": "error"}]})
        with self.assertRaises(sp.ReportError):
            sp.sast(p)


if __name__ == "__main__":
    unittest.main()
