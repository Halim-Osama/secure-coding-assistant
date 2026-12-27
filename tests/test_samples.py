import io, pathlib, sys, unittest, zipfile
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from analyzer import analyze, analyze_zip
from analyzer.rules import RULES

EXPECTED = {"sqli.py": "SQLI", "cmdi.py": "CMDI", "xss.js": "XSS", "bof.c": "BOF",
            "secret.py": "SECRET", "path.py": "PATH", "deser.py": "DESER", "hash.py": "HASH",
            "codei.py": "CODEI", "ssrf.py": "SSRF", "input.py": "INPUT",
            "fmt.c": "FMT", "rand.py": "RAND", "tls.py": "TLS", "debug.py": "DEBUG"}

def rules(folder, name):
    found, error = analyze((ROOT / "samples" / folder / name).read_text(), name)
    assert error is None, error
    return {f["rule"] for f in found}

class Samples(unittest.TestCase):
    def test_autofix_removes_finding(self):
        item = analyze("h = hashlib.md5(b'x')\n", "a.py")[0][0]
        self.assertEqual("h = hashlib.sha256(b'x')", item["fixed_line"])
        self.assertEqual([], analyze(item["fixed_line"] + "\n", "a.py")[0])

    def test_samples_api(self):
        from app import app
        data = app.test_client().get("/api/samples").get_json()["samples"]
        self.assertEqual(len(EXPECTED), len(data))
        self.assertEqual(set(EXPECTED), {s["name"] for s in data})

    def test_low_severity_is_reported(self):
        self.assertEqual("Low", analyze("x = random.random()\n", "a.py")[0][0]["severity"])

    def test_code_after_block_comment_is_scanned(self):
        for code in ("/* a */ eval(x);\n", "/*\n a */ eval(x);\n"):
            self.assertEqual("CODEI", analyze(code, "a.js")[0][0]["rule"])
        self.assertEqual([], analyze("/*\n eval(x)\n*/\n", "a.js")[0])

    def test_constant_concatenation_is_not_sqli(self):
        self.assertEqual([], analyze("db.execute('a' + 'b' + 'c')\n", "a.py")[0])

    def test_zip_skips_third_party_folders(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("app/venv/lib/x.py", "eval(input())\n")
            z.writestr("app/main.py", "eval(input())\n")
        found, _, count = analyze_zip(buf.getvalue())
        self.assertEqual((1, "app/main.py"), (count, found[0]["file"]))

    def test_trace_and_guide(self):
        code = "name = input()\nq = 'SELECT ' + name\ndb.execute(q)\n"
        item = analyze(code, "a.py")[0][0]
        self.assertEqual([1, 2, 3], [s["line"] for s in item["trace"]])
        self.assertTrue(item["attack"] and item["example"])

    def test_vulnerable_is_detected(self):
        for name, rule in EXPECTED.items():
            with self.subTest(name):
                self.assertIn(rule, rules("vulnerable", name))

    def test_fixed_is_clean(self):
        for name in EXPECTED:
            with self.subTest(name):
                self.assertEqual(set(), rules("fixed", name))

    def test_all_rules_demonstrated(self):
        seen = set()
        for name in EXPECTED:
            seen |= rules("vulnerable", name)
        self.assertEqual(set(RULES), seen)

    def test_api_preserves_filename(self):
        from app import app
        res = app.test_client().post("/api/scan", json={
            "code": "age = int(input())\n", "language": "python", "filename": "my_app.py"})
        found = res.get_json()["findings"]
        self.assertEqual(1, len(found))
        self.assertEqual("my_app.py", found[0]["file"])
        self.assertEqual(1, found[0]["line"])

    def test_zip_scan_keeps_member_names(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("src/sqli.py", "cursor.execute('SELECT ' + input())\n")
            z.writestr("src/notes.txt", "not source code\n")
        found, errors, count = analyze_zip(buf.getvalue())
        self.assertEqual([], errors)
        self.assertEqual(1, count)
        self.assertEqual("src/sqli.py", found[0]["file"])
        self.assertEqual("SQLI", found[0]["rule"])

    def test_upload_api_reports_real_names(self):
        from app import app
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("pkg/demo.py", "import pickle\npickle.loads(b)\n")
        client = app.test_client()
        res = client.post("/api/upload", data={
            "files": (io.BytesIO(buf.getvalue()), "proj.zip"),
        }, content_type="multipart/form-data")
        data = res.get_json()
        self.assertEqual([], data["errors"])
        self.assertEqual(1, data["files"])
        self.assertEqual("pkg/demo.py", data["findings"][0]["file"])
        self.assertEqual("DESER", data["findings"][0]["rule"])

if __name__ == "__main__":
    unittest.main()
